"""D2's handshake matrix through the proved driver (tlscli), on 127.0.0.1 only.

    python3 -I tests/handshakes.py bazel-bin/cli/tlscli

Positive pairings (PLAN-D2 §1, §7.2), each with the full-size ML-DSA-87/65 chain of B's
fixture (rattle-pki testdata/chain2, made through I1), the server flight spread over several
records, application bytes in both directions and orderly close_notify closure:
  1. Rattle client ↔ Rattle server, two engine sessions of one driver joined over loopback TCP;
  2. Rattle client → `openssl s_server` 3.5.5 (its leaf key rebuilt from the fixture's public
     seed; `-rev` echoes each line reversed; tickets left on, so the client must discard them);
  3. `openssl s_client` 3.5.5 → Rattle server (`-verify_return_error -verify_hostname
     example.test -attime -showcerts`, so OpenSSL validates the chain under the fixture root).
Each positive checks, from the bytes on the wire: the session-id echo, the dummy CCS count,
the protected flight's record count and sizes; and from the peer: certificate count, group,
suite, signature type, ALPN, closure.

Must-fail rows (PLAN-D2 §7.1) check the deciding endpoint's ordered action history (its Fail,
no completion unless the row requires one first, nothing after Fail but the alert's write and
Close), that the alert was written to the wire (its record), and what the peer observed:
OpenSSL's reported alert number (and `-msg` for the KeyUpdate transmission), or the Rattle
peer's received-alert failure with no alert of its own. The Python code is transport only.
"""

import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import peers  # noqa: E402

PROFILE_CLIENT = ["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-groups", "X25519MLKEM768",
                  "-sigalgs", "mldsa65:mldsa87", "-alpn", "http/1.1"]
RESULTS = []
PROTECTED_ALERT = 2 + 1 + 16   # a protected alert record's fragment: alert, inner type, tag


def record(name, problems, detail):
    ok = not problems
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}" + ("" if ok else f"\n     problems: {problems}"))


def facts_problems(f, role):
    if f is None:
        return [f"{role}: no facts"]
    want = [role, "772", "4866", "4588", "2309", "2310", b"http/1.1".hex(), peers.NAME.hex()]
    p = [] if f[:8] == want else [f"{role} facts {f[:8]} != {want}"]
    peer = peers.chain()["leaf"].hex() if role == "client" else "-"
    if len(f) < 10 or f[9] != peer:
        p.append(f"{role} facts' peer is not {'the fixture leaf' if role == 'client' else '-'}")
    return p


def hs_msgs(frag):
    out, i = [], 0
    while i + 4 <= len(frag):
        n = int.from_bytes(frag[i + 1:i + 4], "big")
        out.append((frag[i], frag[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def hello_sid(body):
    """legacy_session_id of a ClientHello or ServerHello body."""
    n = body[34]
    return body[35:35 + n]


def wire_facts(client_stream, server_stream):
    """From the bytes on the wire: the ClientHello's record version and session id, the
    ServerHello's echo, the server's dummy CCS records, and its protected flight's records.
    `server_stream` must end at the handshake boundary (the record carrying the server
    Finished), so that tickets, application data and closure are not counted as flight."""
    p = []
    cr, sr = peers.records(client_stream), peers.records(server_stream)
    if not cr or cr[0][0] != 22 or cr[0][1] != b"\x03\x01":
        return ["the first client record is not a handshake record with version 0x0301"], {}
    ch = hs_msgs(cr[0][2])[0]
    if not sr or sr[0][0] != 22:
        return ["the first server record is not a handshake record"], {}
    sh = hs_msgs(sr[0][2])[0]
    ccs = [r for r in sr if r[0] == 20]
    if any(r[1] != b"\x03\x03" or r[2] != b"\x01" for r in ccs):
        p.append("a dummy CCS record is not 14 03 03 00 01 01")
    flight, i = [], 1
    while i < len(sr) and sr[i][0] in (20, 23):
        if sr[i][0] == 23:
            flight.append(len(sr[i][2]))
        i += 1
    info = dict(ch_sid=hello_sid(ch[1]).hex() or "empty", sh_echo=hello_sid(sh[1]).hex() or "empty",
                ccs=len(ccs), ccs_after_sh=len(sr) > 1 and sr[1][0] == 20, flight=flight)
    if ch[0] != 1 or sh[0] != 2 or hello_sid(ch[1]) != hello_sid(sh[1]):
        p.append("the ServerHello does not echo the ClientHello's session id")
    return p, info


def peer_flight_problems(info):
    """An OpenSSL server's flight: several protected records, each at most 2^14 + 256 bytes
    (RFC 9846 §5.2), more than 2^14 bytes in all. Its CCS count is the peer's choice."""
    fl = info.get("flight", [])
    if len(fl) < 2 or any(n > 2 ** 14 + 256 for n in fl) or sum(fl) - 17 * len(fl) <= 2 ** 14:
        return [f"s_server flight records {fl}"]
    return []


def server_wire_problems(info, ch_sid_empty):
    """Our server's records: one plaintext CCS right after the ServerHello iff the session id
    was non-empty; a protected flight over several records, each at most 2^14 + 17 bytes,
    carrying more than 2^14 bytes of handshake (more than one record can hold)."""
    p = []
    if info.get("ccs") != (0 if ch_sid_empty else 1) or (not ch_sid_empty and not info.get("ccs_after_sh")):
        p.append(f"server CCS count {info.get('ccs')}, right after the ServerHello {info.get('ccs_after_sh')}")
    fl = info.get("flight", [])
    if len(fl) < 2 or any(n > 2 ** 14 + 17 for n in fl) or sum(fl) - 17 * len(fl) <= 2 ** 14:
        p.append(f"server flight records {fl} (expected a flight of > 2^14 bytes over several records)")
    return p


def protected_alert_last(s):
    last = s.last_record_out()
    return last is not None and last[0] == 23 and len(last[2]) == PROTECTED_ALERT


# ── 1. Rattle ↔ Rattle over loopback TCP ──────────────────────────────────────────────────────
def rattle_rattle(binary):
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"])
    cl = d.client(c["root"])
    a, b = peers.loopback_pair()
    pairs = [(a, cl), (b, srv)]
    peers.attach(a, cl)
    peers.attach(b, srv)
    cl.start()
    srv.start()
    peers.tcp_relay_many(pairs, lambda: (cl.facts and srv.facts) or cl.fails or srv.fails)
    req = b"GET /health HTTP/1.1\r\nHost: example.test\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    cl.send(req)
    peers.tcp_relay_many(pairs, lambda: srv.data == req or srv.fails, timeout=10)
    srv.send(resp)
    peers.tcp_relay_many(pairs, lambda: cl.data == resp or cl.fails, timeout=10)
    cl.close_app()
    peers.tcp_relay_many(pairs, lambda: srv.eof is not None or srv.fails, timeout=10)
    srv.close_app()
    peers.tcp_relay_many(pairs, lambda: (cl.closed and srv.closed) or cl.fails or srv.fails, timeout=10)
    a.close()
    b.close()
    logs = (d.ask(f"log-len {cl.id}"), d.ask(f"log-len {srv.id}"))
    states = (state_of(d, cl.id), state_of(d, srv.id))
    d.close()
    wp, info = wire_facts(cl.wire_out, srv.wire_out[:srv.complete_out or 0])
    p = (facts_problems(cl.facts, "client") + facts_problems(srv.facts, "server")
         + cl.check_history(True, closed=True) + srv.check_history(True, closed=True) + wp
         + server_wire_problems(info, True) + cl.transport_errors + srv.transport_errors)
    if srv.data != req or cl.data != resp:
        p.append("application bytes differ")
    if cl.eof is not True or srv.eof is not True:
        p.append(f"close_notify: client eof {cl.eof}, server eof {srv.eof}")
    if (cl.facts and cl.facts[8] != "2") or logs != ("3", "1"):
        p.append(f"logs {logs}, CV index {cl.facts and cl.facts[8]}")
    # M6: no failure recorded, and the application byte counts are the bytes delivered and sent.
    want = ({"failure": "-", "rx": str(len(resp)), "tx": str(len(req))},
            {"failure": "-", "rx": str(len(req)), "tx": str(len(resp))})
    for who, st, w in (("client", states[0], want[0]), ("server", states[1], want[1])):
        if any(st.get(k) != v for k, v in w.items()):
            p.append(f"{who} state {st} (expected {w})")
    if cl.wire_out != srv.wire_in or srv.wire_out != cl.wire_in:
        p.append("the bytes written and received differ")
    record("Rattle client <-> Rattle server (loopback TCP)", p,
           f"facts {cl.facts[:6] if cl.facts else None}; session id {info.get('ch_sid')} echoed {info.get('sh_echo')}; "
           f"server CCS {info.get('ccs')}; flight records {info.get('flight')}; data both ways; close_notify both ways; "
           f"client log {logs[0]} (2 validation + 1 CV verify, CV index {cl.facts and cl.facts[8]}), server log {logs[1]}")


# ── 2. Rattle client → openssl s_server ───────────────────────────────────────────────────────
def s_server(files, port, extra=(), sigalgs="mldsa65", groups="X25519MLKEM768", suites="TLS_AES_256_GCM_SHA384"):
    cmd = ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-naccept", "1", "-tls1_3",
           "-ciphersuites", suites, "-groups", groups, "-sigalgs", sigalgs, "-alpn", "http/1.1",
           "-cert", files.path("leaf.pem"), "-cert_chain", files.path("int.pem"),
           "-key", files.path("leaf.key"), *extra]
    p = openssl(cmd, files.path(f"s_server-{port}.log"))
    deadline = time.time() + 10
    while time.time() < deadline and "ACCEPT" not in open(p.log).read():  # s_server listens
        time.sleep(0.05)
    return p


def openssl(cmd, log):
    """An OpenSSL peer whose output goes to a file (with -msg it is too large for a pipe that
    is read only at the end)."""
    out = open(log, "wb")
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT)
    p.log = log
    out.close()
    return p


def wait_for(p, *texts, timeout=5.0):
    """Waits (bounded) until the peer's output shows one of `texts` or it exits, so that closing
    its stdin cannot race its reading of our last record."""
    end = time.time() + timeout
    while time.time() < end and p.poll() is None:
        out = open(p.log, "rb").read().decode(errors="replace")
        if any(t in out for t in texts):
            return
        time.sleep(0.05)


def finish(p, timeout=10):
    try:
        p.stdin.close()
    except OSError:
        pass
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return open(p.log, "rb").read().decode(errors="replace")


def sent_keyupdate(out):
    """-msg shows the peer sending a KeyUpdate message (`>>> TLS 1.3, Handshake …, KeyUpdate`)."""
    return any(l.startswith(">>>") and l.rstrip().endswith("KeyUpdate") for l in out.splitlines())


def grab(out, *keys):
    return " | ".join(l.strip() for l in out.splitlines() if any(k in l for k in keys))[:300]


def rattle_client_vs_s_server(binary, files):
    port = peers.free_port()
    p = s_server(files, port, extra=["-rev"])
    d = peers.Driver(binary)
    cl = d.client(peers.chain()["root"])
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    peers.attach(s, cl)
    cl.start()
    peers.tcp_relay(s, cl, lambda x: x.facts is not None or x.fails)
    cl.send(b"hello rattle\n")
    peers.tcp_relay(s, cl, lambda x: b"\n" in x.data or x.fails, timeout=10)
    cl.close_app()
    peers.tcp_relay(s, cl, lambda x: x.closed or x.fails, timeout=10)
    s.close()
    out = finish(p)
    d.close()
    wp, info = wire_facts(cl.wire_out, cl.wire_in[:cl.complete_in or 0])
    pr = (facts_problems(cl.facts, "client") + cl.check_history(True, closed=True) + wp + peer_flight_problems(info)
          + cl.transport_errors)
    if cl.data != b"elttar olleh\n":
        pr.append(f"echo {cl.data!r}")
    if cl.eof is not True:
        pr.append(f"eof {cl.eof} (expected the server's close_notify)")
    if info.get("ch_sid") != "empty":
        pr.append("our ClientHello's session id is not empty")
    # After completion s_server sends its tickets (two by default), the echo and close_notify:
    # every protected record after the handshake boundary but the echo must deliver nothing.
    after = [r for r in peers.records(cl.wire_in[cl.complete_in or 0:]) if r[0] == 23]
    if len(after) < 4:
        pr.append(f"only {len(after)} protected records after the handshake (expected tickets, echo, close_notify)")
    record("Rattle client -> openssl s_server", pr,
           f"client facts {cl.facts[:6] if cl.facts else None}; echoed {cl.data!r}; session id {info.get('ch_sid')}, "
           f"echo {info.get('sh_echo')}; s_server CCS {info.get('ccs')} (its choice); server flight records {info.get('flight')}; "
           f"{len(after)} protected records after completion, only the echo delivered (consistent with "
           f"s_server's tickets being discarded; their contents are not visible); "
           f"close {cl.closed}, eof {cl.eof}; s_server: "
           f"{grab(out, 'ERROR', 'CIPHER', 'Shared', 'Peer signature', 'DONE')}")


# ── 3. openssl s_client → Rattle server ───────────────────────────────────────────────────────
def s_client_vs_rattle(binary, files, extra=None, servername="example.test", send=b"hello server\n",
                       keyupdate=False, srv_name=peers.NAME):
    c = peers.chain()
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)
    lst.settimeout(15)
    port = lst.getsockname()[1]
    args = extra if extra is not None else PROFILE_CLIENT
    cmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", servername,
           "-CAfile", files.path("root.pem"), "-verify_return_error", "-verify_hostname", "example.test",
           "-attime", str(peers.NOW), "-showcerts", "-msg", *args]
    p = openssl(cmd, files.path(f"s_client-{port}.log"))
    conn, _ = lst.accept()
    lst.close()
    d = peers.Driver(binary)
    srv = d.server(c["leaf"], c["int"], name=srv_name)
    peers.attach(conn, srv)
    srv.start()
    peers.tcp_relay(conn, srv, lambda x: x.facts is not None or x.fails or x.closed, timeout=15)
    if srv.facts is not None:
        if keyupdate:
            p.stdin.write(b"k\n")
            p.stdin.flush()
            peers.tcp_relay(conn, srv, lambda x: x.fails or x.closed, timeout=10)
            wait_for(p, "SSL alert number")
        else:
            p.stdin.write(send)
            p.stdin.flush()
            peers.tcp_relay(conn, srv, lambda x: send in x.data or x.fails, timeout=10)
            srv.send(b"hello client\n")
            srv.close_app()
            peers.tcp_relay(conn, srv, lambda x: x.closed or x.fails, timeout=10)
    try:
        p.stdin.close()
    except OSError:
        pass
    peers.tcp_relay(conn, srv, lambda x: x.closed or x.fails, timeout=5)
    conn.close()
    out = finish(p)
    srv.state = state_of(d, srv.id)
    d.close()
    return srv, out


def positive_s_client(binary, files):
    srv, out = s_client_vs_rattle(binary, files)
    wp, info = wire_facts(srv.wire_in, srv.wire_out[:srv.complete_out or 0])
    p = (facts_problems(srv.facts, "server") + srv.check_history(True, closed=True) + wp
         + server_wire_problems(info, info.get("ch_sid") == "empty") + srv.transport_errors)
    if srv.data != b"hello server\n":
        p.append(f"server got {srv.data!r}")
    if srv.eof is not True:
        p.append(f"server eof {srv.eof} (expected s_client's close_notify)")
    certs = out.count("-----BEGIN CERTIFICATE-----")
    for want in ("hello client", "Verification: OK", "Negotiated TLS1.3 group: X25519MLKEM768",
                 "Cipher is TLS_AES_256_GCM_SHA384", "ALPN protocol: http/1.1", "Peer signature type: mldsa65"):
        if want not in out:
            p.append(f"s_client did not say {want!r}")
    if certs != 2:
        p.append(f"s_client saw {certs} certificates")
    record("openssl s_client -> Rattle server", p,
           f"server facts {srv.facts[:6] if srv.facts else None}; s_client session id {info.get('ch_sid', '')[:16]}…, "
           f"echoed {info.get('sh_echo') == info.get('ch_sid')}; server CCS {info.get('ccs')}; flight records "
           f"{info.get('flight')}; certificates on the wire {certs}; close_notify both ways; s_client: "
           + grab(out, "Verification:", "Negotiated TLS1.3 group", "Cipher is", "Peer signature type", "ALPN protocol"))


# ── must-fail rows ────────────────────────────────────────────────────────────────────────────
def plaintext_alert(a):
    return bytes([21, 3, 3, 0, 2, 2, a])


def server_refuses(binary, files, name, args, alert, servername="example.test", keyupdate=False):
    srv, out = s_client_vs_rattle(binary, files, extra=args, servername=servername, keyupdate=keyupdate)
    p = srv.check_history(keyupdate, fail=alert, alert_sent=True, closed=True) + srv.transport_errors
    # M6: the server decided it, refusing a message: the ClientHello, or after completion a
    # KeyUpdate at stage 2 (a type not permitted in Connected).
    want = "handshake" if keyupdate else "message-AwaitClientHello"
    if srv.state.get("failure") != f"{want}:{alert}":
        p.append(f"server state {srv.state} (expected failure {want}:{alert})")
    if keyupdate:
        if not sent_keyupdate(out):
            p.append("-msg does not show s_client sending the KeyUpdate")
        if not protected_alert_last(srv):
            p.append("the last record written is not a protected alert")
    elif srv.wire_out[-7:] != plaintext_alert(alert):
        p.append(f"the wire ends {srv.wire_out[-7:].hex()} (expected the plaintext alert)")
    if f"SSL alert number {alert}" not in out:
        p.append(f"s_client did not report alert {alert}")
    if srv.data:
        p.append("application data delivered")
    record(name, p, f"deciding endpoint: Rattle server, Fail({srv.fail}) (expected {alert}); completed first: "
           f"{bool(srv.completes)}; alert written: {srv.alert_sent()}; s_client: "
           f"{grab(out, 'SSL alert number', 'KeyUpdate')}")


def state_of(d, sid):
    """`state ID` → {field: value}."""
    return dict(f.split(":", 1) for f in d.ask(f"state {sid}").split(" "))


def client_refuses(binary, name, root, alert, kind, expected=peers.NAME, srv_name=peers.NAME):
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"], name=srv_name)
    cl = d.client(root, name=expected)
    cl.start()
    srv.start()
    peers.relay_pair(cl, srv)
    logs = d.ask(f"log-len {cl.id}")
    state = d.ask(f"state {cl.id}")
    sstate = state_of(d, srv.id)
    d.close()
    p = cl.check_history(False, fail=alert, alert_sent=True, closed=True)
    # The failure category beyond the alert (F-CR9): B's ValidationError, by the projection.
    if f"validation:{kind}" not in state.split(" ") or "status:closed" not in state.split(" "):
        p.append(f"state {state!r} (expected validation:{kind})")
    # M6: the client decided it, refusing the Certificate (validation_failure), and the server
    # records the peer's alert.
    if f"failure:message-AwaitCertificate:{alert}" not in state.split(" "):
        p.append(f"state {state!r} (expected failure:message-AwaitCertificate:{alert})")
    if sstate.get("failure") != f"peer:{alert}":
        p.append(f"server state {sstate} (expected failure peer:{alert})")
    if not protected_alert_last(cl):
        p.append("the client's last record is not a protected alert")
    # The peer fails with the received alert, in a step that consumed input, and sends nothing.
    p += ["server: " + x for x in srv.check_history(False, fail=alert, alert_sent=False, closed=True)]
    if srv.data or cl.data:
        p.append("application data")
    elif srv.fails and srv.steps[srv.fail_step()][0] != "net-input":
        p.append("the server's failure did not come from received input")
    record(name, p, f"deciding endpoint: Rattle client, Fail({cl.fail}) (expected {alert}), ValidationError "
           f"{kind}, protected alert written; client log {logs} entries; server received alert {srv.fail} and "
           f"sent none; no completion, no data")


def client_vs_keyupdate(binary, files):
    port = peers.free_port()
    p = s_server(files, port, extra=["-msg"])
    d = peers.Driver(binary)
    cl = d.client(peers.chain()["root"])
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    peers.attach(s, cl)
    cl.start()
    peers.tcp_relay(s, cl, lambda x: x.facts is not None or x.fails)
    completed = cl.facts is not None
    if completed:
        p.stdin.write(b"k\n")
        p.stdin.flush()
        peers.tcp_relay(s, cl, lambda x: x.fails or x.closed, timeout=10)
        wait_for(p, "SSL alert number", "unexpected_message")
    s.close()
    out = finish(p, timeout=5)
    st = state_of(d, cl.id)
    d.close()
    pr = cl.check_history(True, fail=10, alert_sent=True, closed=True) + cl.transport_errors
    # M6: the client decided it at stage 2 (KeyUpdate is not permitted in Connected).
    if st.get("failure") != "handshake:10":
        pr.append(f"client state {st} (expected failure handshake:10)")
    if cl.data:
        pr.append(f"application data delivered: {cl.data[:20]!r}")
    if not protected_alert_last(cl):
        pr.append("the client's last record is not a protected alert")
    if not sent_keyupdate(out):
        pr.append("-msg does not show s_server sending the KeyUpdate")
    if "SSL alert number 10" not in out and "unexpected_message" not in grab(out, "<<<"):
        pr.append("s_server did not report alert 10")
    record("KeyUpdate from openssl s_server -> Rattle client", pr,
           f"completed first {completed}; Fail({cl.fail}) (expected 10, deviation D-T2), protected alert written; "
           f"s_server: {grab(out, 'KeyUpdate', 'SSL alert number', 'unexpected_message')}")


def other_root(files):
    """An ML-DSA-87 root with a different subject, made by OpenSSL for the wrong-anchor row."""
    k = files.path("other.key")
    r = files.path("other.der")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ML-DSA-87", "-out", k], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-x509", "-new", "-key", k, "-subj", "/CN=another root", "-days", "2",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-outform", "DER", "-out", r], check=True, capture_output=True)
    return open(r, "rb").read()


def main():
    binary = sys.argv[1]
    v = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    print(f"OpenSSL: {v}")
    files = peers.OpenSSLFiles()
    rattle_rattle(binary)
    rattle_client_vs_s_server(binary, files)
    positive_s_client(binary, files)
    base = ["-tls1_3", "-alpn", "http/1.1"]
    server_refuses(binary, files, "classical exchange only (s_client -groups X25519)",
                   base + ["-ciphersuites", "TLS_AES_256_GCM_SHA384", "-groups", "X25519", "-sigalgs", "mldsa65:mldsa87"], 40)
    server_refuses(binary, files, "0x1303 only (s_client -ciphersuites TLS_CHACHA20_POLY1305_SHA256)",
                   base + ["-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-groups", "X25519MLKEM768", "-sigalgs", "mldsa65:mldsa87"], 40)
    server_refuses(binary, files, "no 0x0906, fallback branch (s_client -sigalgs mldsa65)",
                   base + ["-ciphersuites", "TLS_AES_256_GCM_SHA384", "-groups", "X25519MLKEM768", "-sigalgs", "mldsa65"], 40)
    server_refuses(binary, files, "wrong SNI (s_client -servername cat.test)", PROFILE_CLIENT, 112, servername="cat.test")
    server_refuses(binary, files, "KeyUpdate from openssl s_client -> Rattle server", PROFILE_CLIENT, 10, keyupdate=True)
    client_refuses(binary, "wrong anchor, another root's subject", other_root(files), 48, "WrongAnchor")
    client_refuses(binary, "wrong anchor, same subject, another key (chain1's root)", peers.chain("chain1")["root"], 42,
                   "BadSignature")
    client_refuses(binary, "wrong certificate identity (client expects cat.test; server named cat.test serves example.test's chain)",
                   peers.chain()["root"], 42, "WrongName", expected=b"cat.test", srv_name=b"cat.test")
    client_vs_keyupdate(binary, files)
    bad = [r for r in RESULTS if not r[1]]
    print(f"handshakes: {len(RESULTS) - len(bad)} of {len(RESULTS)} rows as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
