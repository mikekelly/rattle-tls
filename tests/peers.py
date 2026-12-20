"""Helpers for D2's handshake tests: the tlscli driver's engine sessions, OpenSSL peers on
127.0.0.1, and byte relays. Transport only: nothing here decides acceptance, builds facts or
verifies anything for the engine (PLAN-D2 §7.3).

The transport model follows the engine's I3 contract exactly:
- `write:HEX` is the engine's whole outstanding queue (`NetWrite(n)` exposes the first n bytes
  of `output()`, re-exposing any unwritten prefix when the queue grows). A session keeps the
  current exposure in `exposed`; the transport writes some prefix of it, and only the bytes it
  actually wrote are reported with `write-completed K`. A new exposure that does not begin with
  the outstanding bytes is recorded in `anomalies`.
- Bytes received but not yet consumed are kept in the session (`held`) across relay calls and
  presented again, with any new bytes, until the engine stops consuming.
- Every step's actions are kept in order (`steps`); completions and failures are lists, so a
  duplicate is visible. `check_history` checks the ordering rules that every test relies on.
"""

import atexit
import hashlib
import os
import select
import shutil
import socket
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PKI = os.path.join(HERE, "..", "testdata", "pki")
NOW = 1797771600  # 2026-12-20T13:00:00Z, inside chain2's validity (11:59 to 12:00 next day)
NAME = b"example.test"


def chain(which="chain2"):
    d = os.path.join(PKI, which)
    return {k: open(os.path.join(d, k + ".der"), "rb").read() for k in ("root", "int", "leaf")}


def fixture_seed(name):
    """The first draw of rattle_http_shared's FixtureEntropy named `name`."""
    return hashlib.shake_256(name + (0).to_bytes(8, "little")).digest(32)


def fixed_entropy(label, n):
    """Test-only fixed bytes for a deterministic run (the same handshake under different
    segmentations); never used by the positive interoperability rows."""
    return hashlib.shake_256(b"rattle-tls test entropy " + label).digest(n)


class Driver:
    """One tlscli process; one request line in, one answer line out."""

    def __init__(self, binary):
        self.p = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.servers = 0

    def ask(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline()
        if not out:
            raise SystemExit(f"FAIL: the driver stopped (status {self.p.wait()}) at: {line[:120]}")
        return out.rstrip("\n")

    def close(self):
        self.p.stdin.close()
        return self.p.wait()

    def client(self, root, name=NAME, deterministic=None, ack=None, used=False):
        if deterministic is None:
            r, m, x = os.urandom(32), os.urandom(64), os.urandom(32)
        else:
            e = fixed_entropy(b"client " + deterministic, 128)
            r, m, x = e[:32], e[32:96], e[96:]
        cmd = "client-new-used" if used else "client-new"
        a = self.ask(f"{cmd} {root.hex()} {name.hex()} {r.hex()} {m.hex()} {x.hex()}")
        if a == "refused":
            raise SystemExit("FAIL: client-new refused")
        return Session(self, int(a), "client", ack)

    def server(self, leaf, inter, name=NAME, key_seed=b"rattle-pki fixture leaf", deterministic=None, ack=None, used=False):
        self.servers += 1
        if deterministic is None:
            r, m, x = os.urandom(32), os.urandom(32), os.urandom(32)
            cv = b"rattle-tls interop cv " + str(self.servers).encode() + b" " + os.urandom(8).hex().encode()
        else:
            e = fixed_entropy(b"server " + deterministic, 96)
            r, m, x = e[:32], e[32:64], e[64:]
            cv = b"rattle-tls deterministic cv " + deterministic
        cmd = "server-new-used" if used else "server-new"
        a = self.ask(f"{cmd} {leaf.hex()} {inter.hex()} {name.hex()} {key_seed.hex()} "
                     f"{r.hex()} {m.hex()} {x.hex()} {cv.hex()}")
        if a == "refused":
            raise SystemExit("FAIL: server-new refused")
        return Session(self, int(a), "server", ack)


    def server_config(self, leaf, inter, name=NAME, key_seed=b"rattle-pki fixture leaf"):
        """A reusable server configuration (`server-config`); its slot."""
        a = self.ask(f"server-config {leaf.hex()} {inter.hex()} {name.hex()} {key_seed.hex()}")
        if a == "refused":
            raise SystemExit("FAIL: server-config refused")
        return int(a)

    def server_from(self, slot, ack=None):
        """A server session under configuration `slot`, with fresh entropy and a fresh log."""
        self.servers += 1
        r, m, x = os.urandom(32), os.urandom(32), os.urandom(32)
        cv = b"rattle-tls interop cv " + str(self.servers).encode() + b" " + os.urandom(8).hex().encode()
        a = self.ask(f"server-from {slot} {r.hex()} {m.hex()} {x.hex()} {cv.hex()}")
        if a == "refused":
            raise SystemExit("FAIL: server-from refused")
        return Session(self, int(a), "server", ack)


class Session:
    """One engine, its ordered step history, its outstanding exposure and its held input."""

    def __init__(self, driver, sid, role, ack=None):
        self.d, self.id, self.role = driver, sid, role
        self.ack = ack            # in memory: how many of n exposed bytes the transport writes now
        self.writer = None        # a real transport: bytes -> written count, or None (would block)
        self.completes, self.fails = [], []
        self.data, self.eof, self.closed = b"", None, False
        self.steps = []           # (event, consumed, [(action, value)]) in order
        self.exposed = b""        # the engine's current NetWrite exposure, not yet reported written
        self.out = b""            # written to the in-memory transport, not yet taken by a relay
        self.wire_out = b""       # every byte written to the transport, in order
        self.wire_in = b""        # every byte received from the transport, in order
        self.held = b""           # received, not yet consumed
        self.anomalies = []       # transport-contract breaches the helper saw
        self.transport_eof = False
        self.transport_errors = []
        self.consumed_in = 0      # input bytes the engine consumed, in all
        self.complete_out = None  # len(wire_out) and consumed_in at the completing step
        self.complete_in = None

    @property
    def facts(self):
        return self.completes[0] if self.completes else None

    @property
    def fail(self):
        return self.fails[-1] if self.fails else None

    def _event(self, kind, arg=None):
        line = f"event {self.id} {NOW} {kind}" + ("" if arg is None else f" {arg}")
        ans = self.d.ask(line)
        parts = ans.split(" ")
        consumed = int(parts[0])
        if kind == "net-input":
            self.consumed_in += consumed
        acts = []
        for a in parts[1:]:
            if self.closed:
                self.anomalies.append(f"step {len(self.steps)}: action {a[:20]} after Close")
            if a.startswith("write:"):
                b = a[6:]
                exp = b"" if b == "-" else bytes.fromhex(b)
                if not exp.startswith(self.exposed):
                    self.anomalies.append(f"step {len(self.steps)}: exposure of {len(exp)} drops outstanding {len(self.exposed)}")
                self.exposed = exp
                acts.append(("write", len(exp)))
            elif a.startswith("complete:"):
                f = a[9:].split(":")
                self.completes.append(f)
                if self.complete_out is None:
                    self.complete_out, self.complete_in = len(self.wire_out), self.consumed_in
                acts.append(("complete", tuple(f)))
            elif a.startswith("data:"):
                b = b"" if a[5:] == "-" else bytes.fromhex(a[5:])
                self.data += b
                acts.append(("data", len(b)))
            elif a.startswith("eof:"):
                self.eof = a[4:] == "1"
                acts.append(("eof", self.eof))
            elif a == "close":
                if self.exposed:
                    self.anomalies.append(f"step {len(self.steps)}: Close with {len(self.exposed)} bytes exposed")
                self.closed = True
                self.exposed = b""
                acts.append(("close", None))
            elif a.startswith("fail:"):
                # The engine discards its queue on failure and revokes the exposure; a NetWrite
                # that follows in this step exposes the alert alone (PLAN-D2 §5.5).
                self.fails.append(int(a[5:]))
                self.exposed = b""
                acts.append(("fail", int(a[5:])))
            elif a == "need":
                acts.append(("need", None))
            else:
                self.anomalies.append(f"step {len(self.steps)}: unknown action {a[:40]}")
        self.steps.append((kind, consumed, acts))
        return consumed

    def pump(self):
        """Writes what the transport takes of the exposure, reporting exactly the bytes written.
        Returns True if any byte moved."""
        moved = False
        while self.exposed and not self.closed:
            if self.writer is not None:
                k = self.writer(self.exposed)
                if k is None:
                    break
            else:
                k = len(self.exposed) if self.ack is None else self.ack(len(self.exposed))
                self.out += self.exposed[:k]
            self.wire_out += self.exposed[:k]
            self.exposed = self.exposed[k:]
            self._event("write-completed", k)
            if k == 0:
                break
            moved = True
        return moved

    def start(self):
        self._event("net-input", "-")
        self.pump()

    def feed(self, data):
        """Adds `data` to the held input and presents it until the engine stops consuming;
        returns what is still held."""
        self.wire_in += data
        self.held += data
        while self.held:
            c = self._event("net-input", self.held.hex())
            self.held = self.held[c:]
            self.pump()
            if c == 0:
                break
        return self.held

    def send(self, data):
        c = self._event("app-send", data.hex() if data else "-")
        self.pump()
        return c

    def close_app(self):
        self._event("app-close")
        self.pump()

    def net_eof(self):
        self._event("net-eof")
        self.pump()

    def take_out(self):
        b, self.out = self.out, b""
        return b

    # ── observations ──────────────────────────────────────────────────────────────────────
    def actions(self):
        """[(step index, action, value)] in order."""
        return [(i, k, v) for i, (_, _, acts) in enumerate(self.steps) for (k, v) in acts]

    def fail_step(self):
        for i, k, v in self.actions():
            if k == "fail":
                return i
        return None

    def alert_sent(self):
        """True iff the step that failed exposed output after its Fail (the engine's rule: the
        alert is sent iff a NetWrite follows in the same step) and that output was written."""
        i = self.fail_step()
        if i is None:
            return False
        acts = self.steps[i][2]
        j = [k for k, _ in acts].index("fail")
        return any(k == "write" for k, _ in acts[j + 1:]) and not self.exposed

    def last_record_out(self):
        rs = records(self.wire_out)
        return rs[-1] if rs else None

    def check_history(self, completes, fail=None, alert_sent=None, closed=None):
        """Violations of the ordering rules over the ordered steps (empty if none):
        - exactly one HandshakeComplete if `completes`, else none; no AppData before it;
        - at most one AppEof and one Close; nothing after Close, in its step or later;
        - the failure (exactly [fail], or none): never in the step that completed; in the
          failing step exactly one of `write` (the alert; `Close` then comes in a later step,
          once it is written) or `Close` (no alert: at once) follows it; in every later step
          nothing but that one `Close`;
        - the expected alert transmission and closure; no transport anomaly."""
        v = list(self.anomalies)
        acts = self.actions()
        kinds = [k for _, k, _ in acts]
        cs = [n for n, (_, k, _) in enumerate(acts) if k == "complete"]
        if len(cs) != (1 if completes else 0):
            v.append(f"{len(cs)} completions (expected {1 if completes else 0})")
        if "data" in kinds and (not cs or kinds.index("data") < cs[0]):
            v.append("AppData before HandshakeComplete")
        if kinds.count("eof") > 1 or kinds.count("close") > 1:
            v.append(f"{kinds.count('eof')} AppEof, {kinds.count('close')} Close")
        if fail is None and self.fails:
            v.append(f"unexpected failure {self.fails}")
        if fail is not None and self.fails != [fail]:
            v.append(f"failures {self.fails} (expected [{fail}])")
        fs = [n for n, (_, k, _) in enumerate(acts) if k == "fail"]
        if fs:
            n = fs[0]
            step = acts[n][0]
            if any(acts[c][0] == step for c in cs):
                v.append("HandshakeComplete and Fail in one step")
            same = [k for (i, k, _) in acts[n + 1:] if i == step]
            later = [k for (i, k, _) in acts[n + 1:] if i != step]
            if same not in (["write"], ["close"]):
                # PLAN-D2 §5.5: with no alert queued, Close follows at once, in the same step.
                v.append(f"in the failing step after Fail: {same}")
            if any(k != "close" for k in later):
                v.append(f"after the failing step: {later}")
        if "close" in kinds:
            n = kinds.index("close")
            if kinds[n + 1:]:
                v.append(f"actions after Close: {kinds[n + 1:]}")
        if alert_sent is not None and self.alert_sent() != alert_sent:
            v.append(f"alert sent {self.alert_sent()} (expected {alert_sent})")
        if closed is not None and self.closed != closed:
            v.append(f"closed {self.closed} (expected {closed})")
        return v


def records(stream):
    """[(content type, legacy version, fragment)] of a byte stream; a partial tail is ignored."""
    out, i = [], 0
    while i + 5 <= len(stream):
        n = int.from_bytes(stream[i + 3:i + 5], "big")
        if i + 5 + n > len(stream):
            break
        out.append((stream[i], stream[i + 1:i + 3], stream[i + 5:i + 5 + n]))
        i += 5 + n
    return out


def relay_pair(a, b, rounds=2000, chunker=None, inject=None):
    """Two sessions of one driver talking in memory. Each direction's written bytes are
    delivered as `chunker(bytes)` pieces (whole by default), after `inject(src, bytes)` if
    given (a test's extra records). Stops when nothing moves."""
    for _ in range(rounds):
        moved = False
        for src, dst in ((a, b), (b, a)):
            if src.pump():
                moved = True
            if src.exposed and src.ack is not None:
                moved = True  # a stalled transport (zero progress) retries next round
            x = src.take_out()
            if inject:
                x = inject(src, x)
            if x:
                moved = True
                for piece in (chunker(x) if chunker else [x]):
                    dst.feed(piece)
        if not moved:
            return
    raise SystemExit("FAIL: relay_pair did not settle")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class OpenSSLFiles:
    """PEM files for an OpenSSL peer: the chain, the leaf key from its public fixture seed, the
    root; in a private temporary directory removed at exit."""

    def __init__(self, which="chain2", key_seed=b"rattle-pki fixture leaf"):
        self.dir = tempfile.mkdtemp(prefix="rattle-tls-peer-")
        atexit.register(shutil.rmtree, self.dir, True)
        c = chain(which)
        for k in ("root", "int", "leaf"):
            subprocess.run(["openssl", "x509", "-inform", "DER", "-in", "/dev/stdin", "-out", self.path(k + ".pem")],
                           input=c[k], check=True, capture_output=True)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt",
                        "hexseed:" + fixture_seed(key_seed).hex(), "-out", self.path("leaf.key")],
                       check=True, capture_output=True)

    def path(self, name):
        return os.path.join(self.dir, name)


def _socket_writer(sock, session):
    def write(b):
        try:
            return sock.send(b)
        except BlockingIOError:
            return None
        except OSError as e:
            session.transport_errors.append(f"send: {e!r}")
            return None
    return write


def attach(sock, session):
    """Makes `sock` the session's transport: from now on its exposure is written only as far
    as the socket accepts it. Attach before `start`, so the first flight goes to the socket."""
    sock.setblocking(False)
    session.writer = _socket_writer(sock, session)


def tcp_relay_many(pairs, until, timeout=20.0):
    """Relays between connected sockets and their sessions until `until()` or the timeout.
    Each session writes only what its socket accepts; its held input persists across calls;
    a peer's EOF is reported once. Transport errors are recorded, not suppressed."""
    for sock, s in pairs:
        if s.writer is None:
            attach(sock, s)
    deadline = time.time() + timeout
    while time.time() < deadline and not until():
        for _, s in pairs:
            s.pump()
        rd = [sock for sock, s in pairs if not s.transport_eof]
        wr = [sock for sock, s in pairs if s.exposed]
        if not rd and not wr:
            break
        r, _, _ = select.select(rd, wr, [], 0.05)
        for sock, s in pairs:
            if sock not in r:
                continue
            try:
                b = sock.recv(65536)
            except BlockingIOError:
                continue
            except OSError as e:
                s.transport_errors.append(f"recv: {e!r}")
                b = b""
            if b == b"":
                s.transport_eof = True
                s.net_eof()
            else:
                s.feed(b)
    # Drain what is still exposed, briefly, so that a final alert or close_notify leaves.
    end = time.time() + 1.0
    while time.time() < end and any(s.exposed for _, s in pairs):
        for _, s in pairs:
            s.pump()
        select.select([], [sock for sock, s in pairs if s.exposed], [], 0.05)


def tcp_relay(sock, session, until, timeout=20.0):
    tcp_relay_many([(sock, session)], lambda: until(session), timeout)
    return session.held


def loopback_pair():
    """Two connected TCP sockets on 127.0.0.1 (an ephemeral port): (client side, server side)."""
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)
    lst.settimeout(10)
    a = socket.create_connection(lst.getsockname(), timeout=5)
    b, _ = lst.accept()
    lst.close()
    return a, b
