"""Helpers for D2's handshake tests: the tlscli driver's engine sessions, OpenSSL peers on
127.0.0.1, and a byte relay. Transport only: nothing here decides acceptance, builds facts or
verifies anything for the engine (PLAN-D2 §7.3)."""

import hashlib
import os
import select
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

    def client(self, root, name=NAME):
        r = self.ask(f"client-new {root.hex()} {name.hex()} {os.urandom(32).hex()} {os.urandom(64).hex()} {os.urandom(32).hex()}")
        if r == "refused":
            raise SystemExit("FAIL: client-new refused")
        return Session(self, int(r))

    def server(self, leaf, inter, name=NAME, key_seed=b"rattle-pki fixture leaf"):
        self.servers += 1
        cv = b"rattle-tls interop cv " + str(self.servers).encode()
        r = self.ask(f"server-new {leaf.hex()} {inter.hex()} {name.hex()} {key_seed.hex()} "
                     f"{os.urandom(32).hex()} {os.urandom(32).hex()} {os.urandom(32).hex()} {cv.hex()}")
        if r == "refused":
            raise SystemExit("FAIL: server-new refused")
        return Session(self, int(r))


class Session:
    """One engine. Collects what it emitted."""

    def __init__(self, driver, sid):
        self.d, self.id = driver, sid
        self.facts, self.data, self.eof, self.closed, self.fail = None, b"", None, False, None
        self.out = b""          # bytes the engine asked to be written, not yet sent
        self.events = []        # every answer, for the evidence of a test

    def _event(self, kind, arg=None):
        line = f"event {self.id} {NOW} {kind}" + ("" if arg is None else f" {arg}")
        ans = self.d.ask(line)
        self.events.append((kind, ans[:200]))
        parts = ans.split(" ")
        consumed = int(parts[0])
        writes = 0
        for a in parts[1:]:
            if a.startswith("write:"):
                b = a[6:]
                chunk = b"" if b == "-" else bytes.fromhex(b)
                self.out += chunk
                writes = len(chunk)
            elif a.startswith("complete:"):
                self.facts = a[9:].split(":")
            elif a.startswith("data:"):
                self.data += b"" if a[5:] == "-" else bytes.fromhex(a[5:])
            elif a.startswith("eof:"):
                self.eof = a[4:] == "1"
            elif a == "close":
                self.closed = True
            elif a.startswith("fail:"):
                self.fail = int(a[5:])
        return consumed, writes

    def _complete(self, n):
        return self._event("write-completed", n)

    def start(self):
        _, w = self._event("net-input", "-")
        self._drain(w)

    def _drain(self, w):
        while w:
            _, w = self._complete(w)

    def feed(self, data):
        """Presents `data` (with any held prefix) until the engine stops consuming; returns the rest."""
        while True:
            c, w = self._event("net-input", data.hex() if data else "-")
            self._drain(w)
            data = data[c:]
            if c == 0 or not data:
                return data

    def send(self, data):
        c, w = self._event("app-send", data.hex() if data else "-")
        self._drain(w)
        return c

    def close_app(self):
        _, w = self._event("app-close")
        self._drain(w)

    def net_eof(self):
        _, w = self._event("net-eof")
        self._drain(w)

    def take_out(self):
        b, self.out = self.out, b""
        return b


def relay_pair(a, b, rounds=200):
    """Two sessions of one driver talking to each other in memory."""
    held_a, held_b = b"", b""
    for _ in range(rounds):
        moved = False
        x = a.take_out()
        if x:
            held_b = b.feed(held_b + x)
            moved = True
        y = b.take_out()
        if y:
            held_a = a.feed(held_a + y)
            moved = True
        if not moved:
            break


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class OpenSSLFiles:
    """PEM files for an OpenSSL peer: the chain, the leaf key from its public fixture seed, the
    root, and an OPENSSL_CONF that restricts OpenSSL to the profile unless told otherwise."""

    def __init__(self, which="chain2", key_seed=b"rattle-pki fixture leaf"):
        self.dir = tempfile.mkdtemp(prefix="rattle-tls-peer-")
        c = chain(which)
        for k in ("root", "int", "leaf"):
            subprocess.run(["openssl", "x509", "-inform", "DER", "-in", "/dev/stdin", "-out", self.path(k + ".pem")],
                           input=c[k], check=True, capture_output=True)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt",
                        "hexseed:" + fixture_seed(key_seed).hex(), "-out", self.path("leaf.key")],
                       check=True, capture_output=True)

    def path(self, name):
        return os.path.join(self.dir, name)


def tcp_relay(sock, session, until, timeout=20.0):
    """Relays between a connected socket and an engine session until `until(session)` or EOF."""
    sock.setblocking(False)
    held = b""
    deadline = time.time() + timeout
    eof = False
    while time.time() < deadline and not until(session):
        out = session.take_out()
        if out:
            sock.setblocking(True)
            sock.sendall(out)
            sock.setblocking(False)
        r, _, _ = select.select([sock], [], [], 0.05)
        if r:
            try:
                b = sock.recv(65536)
            except BlockingIOError:
                b = None
            if b == b"":
                if not eof:
                    eof = True
                    session.net_eof()
            elif b:
                held = session.feed(held + b)
        if eof and not session.out:
            break
    out = session.take_out()
    if out:
        try:
            sock.setblocking(True)
            sock.sendall(out)
        except OSError:
            pass
    return held
