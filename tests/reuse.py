"""F-CR7 (rattle-http CR-8): one server configuration serving sequential connections, through
tlscli (`server-config`, `server-from`, `server-retire`), on 127.0.0.1 only.

    python3 -I tests/reuse.py bazel-bin/cli/tlscli

One ServerConfig (B's chain2 and the fixture leaf key, made once) serves, in turn:
  1. `openssl s_client` 3.5.5 over loopback TCP (`-verify_return_error -verify_hostname`);
  2. a Rattle client over loopback TCP;
  3. a Rattle client expecting another name, whose ClientHello the server refuses (112): the
     failure path also gives the configuration back;
  4. and 5. Rattle clients in memory.
Each connection gets fresh entropy and a fresh empty log: every server session's log ends with
exactly its one CertificateVerify signing entry (none after the refusal), and every log id is
new. Each successful handshake verifies on both sides (the client's facts and its three log
entries; `Verification: OK` from s_client). While a connection holds the configuration, a second
`server-from` on it is refused; after `server-retire` the next connection gets it. The engines'
projections (`state`) show each connection's closure and its log identity.
"""

import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import handshakes  # noqa: E402
import peers  # noqa: E402

RESULTS = []


def record(name, problems, detail=""):
    ok = not problems
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}" + ("" if ok else f"\n     problems: {problems}"), flush=True)


def state(d, sid):
    """`state ID` → {field: value}."""
    return dict(f.split(":", 1) for f in d.ask(f"state {sid}").split(" "))


def main():
    binary = sys.argv[1]
    files = peers.OpenSSLFiles()
    c = peers.chain()
    d = peers.Driver(binary)
    cid = d.server_config(c["leaf"], c["int"])
    log_ids = []

    # 1. s_client.
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)
    lst.settimeout(15)
    port = lst.getsockname()[1]
    cmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "example.test",
           "-CAfile", files.path("root.pem"), "-verify_return_error", "-verify_hostname", "example.test",
           "-attime", str(peers.NOW), *handshakes.PROFILE_CLIENT]
    p = handshakes.openssl(cmd, files.path(f"reuse-s_client-{port}.log"))
    conn, _ = lst.accept()
    lst.close()
    srv = d.server_from(cid)
    busy = d.ask(f"server-from {cid} {'00' * 32} {'00' * 32} {'00' * 32} {b'x'.hex()}")
    peers.attach(conn, srv)
    srv.start()
    peers.tcp_relay(conn, srv, lambda x: x.facts is not None or x.fails, timeout=15)
    p.stdin.write(b"hello server\n")
    p.stdin.flush()
    peers.tcp_relay(conn, srv, lambda x: b"\n" in x.data or x.fails, timeout=10)
    srv.send(b"hello client\n")
    srv.close_app()
    peers.tcp_relay(conn, srv, lambda x: x.closed or x.fails, timeout=10)
    handshakes.wait_for(p, "hello client")
    conn.close()
    out = handshakes.finish(p)
    st = state(d, srv.id)
    log_ids.append(st.get("log"))
    logs = d.ask(f"log-len {srv.id}")
    back = d.ask(f"server-retire {srv.id}")
    pr = srv.check_history(True, closed=True) + handshakes.facts_problems(srv.facts, "server")
    for want in ("Verification: OK", "hello client"):
        if want not in out:
            pr.append(f"s_client did not say {want!r}")
    if busy != "refused":
        pr.append(f"a second server-from on a configuration in use answered {busy!r}")
    if logs != "1" or back != str(cid):
        pr.append(f"server log {logs}, retire {back!r}")
    record("connection 1: openssl s_client, verified; the configuration is in use until retired", pr,
           f"server facts {srv.facts[:6] if srv.facts else None}; second server-from: {busy}; log {logs} entry; "
           f"state {st}; retired, config {back}")

    # 2. A Rattle client over loopback TCP.
    srv = d.server_from(cid)
    cl = d.client(c["root"])
    a, b = peers.loopback_pair()
    pairs = [(a, cl), (b, srv)]
    peers.attach(a, cl)
    peers.attach(b, srv)
    cl.start()
    srv.start()
    peers.tcp_relay_many(pairs, lambda: (cl.facts and srv.facts) or cl.fails or srv.fails)
    cl.send(b"ping")
    peers.tcp_relay_many(pairs, lambda: srv.data == b"ping" or srv.fails, timeout=10)
    cl.close_app()
    srv.close_app()
    peers.tcp_relay_many(pairs, lambda: (cl.closed and srv.closed) or cl.fails or srv.fails, timeout=10)
    a.close()
    b.close()
    st = state(d, srv.id)
    log_ids.append(st.get("log"))
    logs = (d.ask(f"log-len {cl.id}"), d.ask(f"log-len {srv.id}"))
    back = d.ask(f"server-retire {srv.id}")
    pr = (cl.check_history(True, closed=True) + srv.check_history(True, closed=True)
          + handshakes.facts_problems(cl.facts, "client") + handshakes.facts_problems(srv.facts, "server"))
    if logs != ("3", "1") or back != str(cid) or srv.data != b"ping":
        pr.append(f"logs {logs}, retire {back!r}, data {srv.data!r}")
    record("connection 2: a Rattle client over loopback TCP, verified", pr,
           f"client log {logs[0]}, server log {logs[1]}; state {st}; retired, config {back}")

    # 3. A refused ClientHello (the client expects another name): the failure path.
    srv = d.server_from(cid)
    cl = d.client(c["root"], name=b"cat.test")
    cl.start()
    srv.start()
    peers.relay_pair(cl, srv)
    st = state(d, srv.id)
    log_ids.append(st.get("log"))
    logs = d.ask(f"log-len {srv.id}")
    back = d.ask(f"server-retire {srv.id}")
    pr = srv.check_history(False, fail=112, alert_sent=True, closed=True)
    if logs != "0" or back != str(cid):
        pr.append(f"server log {logs}, retire {back!r}")
    # M6: the server decided it, refusing the ClientHello.
    if st.get("failure") != "message-AwaitClientHello:112":
        pr.append(f"state {st} (expected failure message-AwaitClientHello:112)")
    record("connection 3: SNI refused (112); the failed server gives the configuration back", pr,
           f"Fail({srv.fail}); server log {logs}; state {st}; retired, config {back}")

    # 4, 5. Rattle clients in memory.
    for n in (4, 5):
        srv = d.server_from(cid)
        cl = d.client(c["root"])
        cl.start()
        srv.start()
        peers.relay_pair(cl, srv)
        cl.send(b"x" * 100)
        peers.relay_pair(cl, srv)
        st = state(d, srv.id)
        log_ids.append(st.get("log"))
        logs = (d.ask(f"log-len {cl.id}"), d.ask(f"log-len {srv.id}"))
        back = d.ask(f"server-retire {srv.id}")
        pr = (cl.check_history(True) + srv.check_history(True) + handshakes.facts_problems(cl.facts, "client")
              + handshakes.facts_problems(srv.facts, "server"))
        if logs != ("3", "1") or back != str(cid) or srv.data != b"x" * 100:
            pr.append(f"logs {logs}, retire {back!r}")
        record(f"connection {n}: a Rattle client in memory, verified", pr,
               f"client log {logs[0]}, server log {logs[1]}; retired, config {back}")

    after = d.ask(f"server-retire {srv.id}")
    d.close()
    pr = []
    if len(set(log_ids)) != len(log_ids) or None in log_ids:
        pr.append(f"log ids {log_ids}")
    if after != "refused":
        pr.append(f"a second retire answered {after!r}")
    record("every connection had its own fresh log; a retired session cannot be retired again", pr,
           f"server log ids {log_ids}")

    bad = [r for r in RESULTS if not r[1]]
    print(f"reuse: {len(RESULTS) - len(bad)} of {len(RESULTS)} cases as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
