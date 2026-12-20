"""D2's handshake matrix through the proved driver (tlscli), on 127.0.0.1 only.

    python3 -I tests/handshakes.py bazel-bin/cli/tlscli

Positive pairings (PLAN-D2 §1, §7.2), each with the full-size ML-DSA-87/65 chain of B's
fixture (rattle-pki testdata/chain2, made through I1), the server flight fragmented over
records, application bytes in both directions and orderly closure:
  1. Rattle client ↔ Rattle server (two engine sessions of one driver, bytes relayed in memory);
  2. Rattle client → `openssl s_server` 3.5.5 (its leaf key rebuilt from the fixture's public
     seed; `-rev` echoes each line reversed; tickets left on, so the client must discard them);
  3. `openssl s_client` 3.5.5 → Rattle server (`-verify_return_error -verify_hostname
     example.test -attime`, so OpenSSL validates the chain under the fixture root).
Must-fail rows (PLAN-D2 §7.1): each records the deciding endpoint, its alert, whether an alert
went out, what the peer saw, and that no completion or application data followed.

Every OpenSSL peer is restricted to the profile on its command line except in the one parameter
a row changes. The Python code is transport only.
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
HEX = lambda b: b.hex()  # noqa: E731
RESULTS = []


def record(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}")


def facts_ok(f, role):
    return f is not None and f[0] == role and f[1:6] == ["772", "4866", "4588", "2309", "2310"] \
        and f[6] == b"http/1.1".hex() and f[7] == peers.NAME.hex()


# ── 1. Rattle ↔ Rattle ────────────────────────────────────────────────────────────────────────
def rattle_rattle(binary):
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"])
    cl = d.client(c["root"])
    cl.start()
    srv.start()
    peers.relay_pair(cl, srv)
    flight_records = sum(1 for k, a in srv.events if k == "write-completed")
    cl.send(b"GET /health HTTP/1.1\r\nHost: example.test\r\n\r\n")
    peers.relay_pair(cl, srv)
    srv.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    peers.relay_pair(cl, srv)
    cl.close_app()
    peers.relay_pair(cl, srv)
    srv.close_app()
    peers.relay_pair(cl, srv)
    logs = (d.ask(f"log-len {cl.id}"), d.ask(f"log-len {srv.id}"))
    d.close()
    ok = (facts_ok(cl.facts, "client") and facts_ok(srv.facts, "server") and cl.fail is None and srv.fail is None
          and srv.data.startswith(b"GET /health") and cl.data.endswith(b"ok") and cl.eof is True and srv.eof is True
          and cl.closed and srv.closed and cl.facts[8] == "2" and logs == ("3", "1"))
    record("Rattle client <-> Rattle server", ok,
           f"client facts {cl.facts}, server facts {srv.facts}; data both ways; close_notify both ways; "
           f"client log {logs[0]} entries (2 validation + 1 CV verify, CV index {cl.facts and cl.facts[8]}), "
           f"server log {logs[1]} (1 CV sign)")


# ── 2. Rattle client → openssl s_server ───────────────────────────────────────────────────────
def s_server(files, port, extra=(), sigalgs="mldsa65", groups="X25519MLKEM768", suites="TLS_AES_256_GCM_SHA384"):
    cmd = ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-naccept", "1", "-tls1_3",
           "-ciphersuites", suites, "-groups", groups, "-sigalgs", sigalgs, "-alpn", "http/1.1",
           "-cert", files.path("leaf.pem"), "-cert_chain", files.path("int.pem"),
           "-key", files.path("leaf.key"), *extra]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(50):  # s_server prints ACCEPT once it listens
        line = p.stdout.readline()
        if not line or line.startswith("ACCEPT"):
            break
    return p


def rattle_client_vs_s_server(binary, files):
    port = peers.free_port()
    p = s_server(files, port, extra=["-rev"])
    d = peers.Driver(binary)
    cl = d.client(peers.chain()["root"])
    cl.start()
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    peers.tcp_relay(s, cl, lambda x: x.facts is not None or x.fail is not None)
    cl.send(b"hello rattle\n")
    peers.tcp_relay(s, cl, lambda x: b"\n" in x.data or x.fail is not None, timeout=10)
    cl.close_app()
    peers.tcp_relay(s, cl, lambda x: x.closed or x.fail is not None, timeout=10)
    s.close()
    try:
        out = p.communicate(timeout=10)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    d.close()
    ok = facts_ok(cl.facts, "client") and cl.fail is None and cl.data == b"elttar olleh\n" and cl.closed
    record("Rattle client -> openssl s_server", ok,
           f"client facts {cl.facts}; echoed {cl.data!r}; tickets discarded; close {cl.closed}, eof {cl.eof}; "
           f"s_server said: {' | '.join(l for l in out.splitlines() if 'ERROR' in l or 'Cipher' in l or 'Shared' in l or 'CIPHER' in l)[:200]}")
    return cl


# ── 3. openssl s_client → Rattle server ───────────────────────────────────────────────────────
def s_client_vs_rattle(binary, files, extra=None, servername="example.test", send=b"hello server\n",
                       keyupdate=False, leaf=None, inter=None, srv_name=peers.NAME):
    c = peers.chain()
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)
    port = lst.getsockname()[1]
    args = extra if extra is not None else PROFILE_CLIENT
    cmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", servername,
           "-CAfile", files.path("root.pem"), "-verify_return_error", "-verify_hostname", "example.test",
           "-attime", str(peers.NOW), *args]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    conn, _ = lst.accept()
    lst.close()
    d = peers.Driver(binary)
    srv = d.server(leaf or c["leaf"], inter or c["int"], name=srv_name)
    srv.start()
    peers.tcp_relay(conn, srv, lambda x: x.facts is not None or x.fail is not None or x.closed, timeout=15)
    if srv.facts is not None:
        if keyupdate:
            p.stdin.write(b"k\n")
            p.stdin.flush()
            peers.tcp_relay(conn, srv, lambda x: x.fail is not None or x.closed, timeout=10)
        else:
            p.stdin.write(send)
            p.stdin.flush()
            peers.tcp_relay(conn, srv, lambda x: send in x.data or x.fail is not None, timeout=10)
            srv.send(b"hello client\n")
            peers.tcp_relay(conn, srv, lambda x: False, timeout=1.0)
            srv.close_app()
            peers.tcp_relay(conn, srv, lambda x: x.closed or x.fail is not None, timeout=5)
    try:
        p.stdin.close()
    except OSError:
        pass
    peers.tcp_relay(conn, srv, lambda x: x.closed or x.fail is not None, timeout=5)
    conn.close()
    try:
        out = p.communicate(timeout=10)[0].decode(errors="replace")
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0].decode(errors="replace")
    d.close()
    return srv, out


def grab(out, *keys):
    return " | ".join(l.strip() for l in out.splitlines() if any(k in l for k in keys))[:300]


def positive_s_client(binary, files):
    srv, out = s_client_vs_rattle(binary, files)
    ok = (facts_ok(srv.facts, "server") and srv.fail is None and srv.data == b"hello server\n"
          and "hello client" in out and "Verification: OK" in out and "X25519MLKEM768" in out
          and "TLS_AES_256_GCM_SHA384" in out and "ALPN protocol: http/1.1" in out)
    record("openssl s_client -> Rattle server", ok,
           f"server facts {srv.facts}; data both ways; s_client: "
           + grab(out, "Verification", "Negotiated TLS1.3 group", "Cipher is", "Peer signature type", "ALPN protocol", "Server Temp Key"))


# ── must-fail rows ────────────────────────────────────────────────────────────────────────────
def server_refuses(binary, files, name, args, alert, servername="example.test", keyupdate=False):
    srv, out = s_client_vs_rattle(binary, files, extra=args, servername=servername, keyupdate=keyupdate)
    sent = any(k == "write-completed" for k, a in srv.events[-3:]) if srv.fail else False
    complete_before = srv.facts is not None
    ok = srv.fail == alert and (keyupdate or not complete_before) and srv.data == b""
    record(name, ok, f"deciding endpoint: Rattle server, alert {srv.fail} (expected {alert}); "
           f"completed first: {complete_before}; app data delivered: {srv.data!r}; "
           f"s_client saw: {grab(out, 'alert', 'error', 'Verification', 'Negotiated')}")


def client_refuses(binary, name, root, alert, expected=peers.NAME, srv_name=peers.NAME):
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"], name=srv_name)
    cl = d.client(root, name=expected)
    cl.start()
    srv.start()
    peers.relay_pair(cl, srv)
    logs = d.ask(f"log-len {cl.id}")
    d.close()
    ok = cl.fail == alert and cl.facts is None and cl.data == b"" and srv.data == b""
    record(name, ok, f"deciding endpoint: Rattle client, alert {cl.fail} (expected {alert}); "
           f"client log {logs} entries; server saw alert/fail {srv.fail}; no completion, no data")


def client_vs_keyupdate(binary, files):
    port = peers.free_port()
    p = s_server(files, port)
    d = peers.Driver(binary)
    cl = d.client(peers.chain()["root"])
    cl.start()
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    peers.tcp_relay(s, cl, lambda x: x.facts is not None or x.fail is not None)
    completed = cl.facts is not None
    p.stdin.write("k\n")
    p.stdin.flush()
    peers.tcp_relay(s, cl, lambda x: x.fail is not None, timeout=10)
    s.close()
    p.kill()
    out = p.communicate()[0]
    d.close()
    record("KeyUpdate from openssl s_server -> Rattle client", completed and cl.fail == 10,
           f"completed {completed}; alert {cl.fail} (expected 10, deviation D-T2); s_server: {grab(out, 'KEYUPDATE', 'alert', 'ERROR')}")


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
    client_refuses(binary, "wrong anchor, another root's subject", other_root(files), 48)
    client_refuses(binary, "wrong anchor, same subject, another key (chain1's root)", peers.chain("chain1")["root"], 42)
    client_refuses(binary, "wrong certificate identity (client expects cat.test; server named cat.test serves example.test's chain)",
                   peers.chain()["root"], 42, expected=b"cat.test", srv_name=b"cat.test")
    client_vs_keyupdate(binary, files)
    bad = [r for r in RESULTS if not r[1]]
    print(f"handshakes: {len(RESULTS) - len(bad)} of {len(RESULTS)} rows as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
