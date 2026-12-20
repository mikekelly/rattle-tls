"""A live TLS 1.3 session between two OpenSSL endpoints, opened by tlscli from its keylog.

    python3 -I tests/openssl_session.py bazel-bin/cli/tlscli

Evidence boundary: this exercises no Rattle peer, and it checks the profile's cryptographic
algorithms and record layer, not the whole programme profile (ALPN, SNI and the strict
extension policy are D2's). Two OpenSSL endpoints (Python `ssl` over
memory BIOs, in one process, on no socket) run the profile: TLS 1.3, TLS_AES_256_GCM_SHA384,
X25519MLKEM768, an ML-DSA-65 leaf for `example.test` under an ML-DSA-87 intermediate and root,
all generated for this run by the `openssl` command in a temporary folder. OpenSSL is restricted
to the profile by an OPENSSL_CONF file. The bytes each side writes are kept, and the keylog's
traffic secrets (the keylog has no shared secret, so the hybrid secret's Extract is not checked
here: tests/illustrated.py and tests/differential.py cover the schedule) are given to the
driver, which must:
- derive each direction's keys (`traffic`) and open every protected record in sequence
  (`open-records`), handshake and application;
- give back a server flight of more than 17 KB that arrived in several records, and reassemble
  it into EncryptedExtensions, Certificate, CertificateVerify and Finished;
- recompute both Finished values (`finished`, `verify-finished`) from the transcript.
The test also reads, from the actual bytes, the negotiated suite and group (ServerHello), the
CertificateVerify scheme, and the chain's signature algorithms, and prints the versions of
Python's `ssl` and of `cryptography`'s OpenSSL.
"""

import hashlib
import os
import ssl
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from driver import answers, hx  # noqa: E402

CONF = """openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768
Ciphersuites = TLS_AES_256_GCM_SHA384
SignatureAlgorithms = mldsa65:mldsa87
"""

OID_MLDSA65 = "2.16.840.1.101.3.4.3.18"
OID_MLDSA87 = "2.16.840.1.101.3.4.3.19"


def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def make_chain(d):
    """An ML-DSA-87 root and intermediate and an ML-DSA-65 leaf for example.test."""
    with open(os.path.join(d, "ca.ext"), "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
    with open(os.path.join(d, "leaf.ext"), "w") as f:
        f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.test\n")
    sh("openssl", "genpkey", "-algorithm", "ML-DSA-87", "-out", "root.key", cwd=d)
    sh("openssl", "req", "-x509", "-new", "-key", "root.key", "-subj", "/CN=rattle-tls test root",
       "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign", "-out", "root.pem", cwd=d)
    sh("openssl", "genpkey", "-algorithm", "ML-DSA-87", "-out", "int.key", cwd=d)
    sh("openssl", "req", "-new", "-key", "int.key", "-subj", "/CN=rattle-tls test intermediate",
       "-out", "int.csr", cwd=d)
    sh("openssl", "x509", "-req", "-in", "int.csr", "-CA", "root.pem", "-CAkey", "root.key",
       "-days", "1", "-extfile", "ca.ext", "-out", "int.pem", cwd=d)
    sh("openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", "leaf.key", cwd=d)
    sh("openssl", "req", "-new", "-key", "leaf.key", "-subj", "/CN=example.test", "-out", "leaf.csr", cwd=d)
    sh("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key",
       "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem", cwd=d)
    with open(os.path.join(d, "chain.pem"), "w") as out:
        for name in ("leaf.pem", "int.pem"):
            with open(os.path.join(d, name)) as f:
                out.write(f.read())


def session(d):
    """Runs the handshake and one exchange; returns the bytes each side wrote."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(os.path.join(d, "chain.pem"), os.path.join(d, "leaf.key"))
    server_ctx.keylog_filename = os.path.join(d, "keylog.txt")
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client_ctx.load_verify_locations(os.path.join(d, "root.pem"))
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname="example.test")
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    to_server, to_client = bytearray(), bytearray()

    def pump():
        moved = False
        data = c_out.read()
        if data:
            to_server.extend(data)
            s_in.write(data)
            moved = True
        data = s_out.read()
        if data:
            to_client.extend(data)
            c_in.write(data)
            moved = True
        return moved

    done = [False, False]
    for _ in range(20):
        for i, end in enumerate((client, server)):
            if not done[i]:
                try:
                    end.do_handshake()
                    done[i] = True
                except ssl.SSLWantReadError:
                    pass
        if not pump() and all(done):
            break
    assert all(done), "the handshake did not complete"
    facts = {"cipher": client.cipher(), "version": client.version()}
    client.write(b"ping")
    pump()
    assert server.read(100) == b"ping"
    pump()
    server.write(b"pong")
    pump()
    assert client.read(100) == b"pong"
    pump()
    return bytes(to_server), bytes(to_client), facts


def records(stream):
    out = []
    while stream:
        n = 5 + int.from_bytes(stream[3:5], "big")
        out.append(stream[:n])
        stream = stream[n:]
    return out


def messages(stream):
    out = []
    while stream:
        n = 4 + int.from_bytes(stream[1:4], "big")
        out.append(stream[:n])
        stream = stream[n:]
    return out


def server_hello_facts(sh):
    body = sh[4:]
    sid = body[34]
    suite = body[35 + sid:37 + sid]
    ext = body[38 + sid + 2:]
    group = None
    while ext:
        t, n = int.from_bytes(ext[:2], "big"), int.from_bytes(ext[2:4], "big")
        if t == 0x0033:
            group = ext[4:6]
        ext = ext[4 + n:]
    return suite.hex(), group.hex() if group else None


def chain_facts(cert_msg):
    from cryptography import x509
    body = cert_msg[4:]
    ctx = body[0]
    rest = body[1 + ctx + 3:]
    out = []
    while rest:
        n = int.from_bytes(rest[:3], "big")
        der = rest[3:3 + n]
        e = int.from_bytes(rest[3 + n:5 + n], "big")
        rest = rest[5 + n + e:]
        cert = x509.load_der_x509_certificate(der)
        spki = cert.public_key_algorithm_oid.dotted_string if hasattr(cert, "public_key_algorithm_oid") else None
        out.append((len(der), cert.signature_algorithm_oid.dotted_string, spki))
    return out


def main():
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="rattle-tls-session-") as d:
        conf = os.path.join(d, "openssl.cnf")
        with open(conf, "w") as f:
            f.write(CONF)
        make_chain(d)
        if os.environ.get("OPENSSL_CONF") != conf:
            env = dict(os.environ, OPENSSL_CONF=conf)
            raise SystemExit(subprocess.run([sys.executable, "-I", __file__, binary, d], env=env).returncode
                             if len(sys.argv) == 2 else 1)
    return 0


def run_in(binary, d):
    import cryptography
    from cryptography.hazmat.backends.openssl import backend
    to_server, to_client, facts = session(d)
    log = {}
    with open(os.path.join(d, "keylog.txt")) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 3:
                log[parts[0]] = parts[2]
    c_recs, s_recs = records(to_server), records(to_client)
    ch, sh_rec = c_recs[0], s_recs[0]
    assert ch[0] == 22 and sh_rec[0] == 22, "plaintext hellos"
    ch, sh_msg = ch[5:], sh_rec[5:]
    suite, group = server_hello_facts(sh_msg)
    s_prot = [r for r in s_recs[1:] if r[0] == 23]
    c_prot = [r for r in c_recs[1:] if r[0] == 23]
    ccs = [r for r in s_recs[1:] + c_recs[1:] if r[0] == 20]

    def keys(label):
        out = answers(binary, [f"traffic {log[label]}"])[0].split()
        return out[0], out[1]

    def open_all(label, recs):
        k, v = keys(label)
        out = answers(binary, [f"open-records {k} {v} {','.join(r.hex() for r in recs)}"])[0].split()
        assert len(out) == len(recs), out
        got = []
        for o in out:
            t, c = o.split(":")
            if t.startswith("alert") or t in ("closed", "exhausted"):
                raise SystemExit(f"FAIL: {label}: a record gave {o}")
            got.append((int(t), bytes.fromhex(c) if c != "-" else b""))
        return got

    # The server's handshake records: everything up to and including its Finished.
    k, v = keys("SERVER_HANDSHAKE_TRAFFIC_SECRET")
    n_hs, flight, opened, hs_types = 0, b"", [], []
    for r in s_prot:
        out = answers(binary, [f"open-records {k} {v} {','.join(x.hex() for x in s_prot[:n_hs + 1])}"])[0].split()
        last = out[-1]
        if ":" not in last or last.startswith("alert"):
            break
        n_hs += 1
        t, c = last.split(":")
        hs_types.append(int(t))
        flight += bytes.fromhex(c)
        ms = messages(flight)
        if ms and ms[-1][0] == 20 and len(ms[-1]) == 4 + int.from_bytes(ms[-1][1:4], "big"):
            break
    hs_recs = s_prot[:n_hs]
    msgs = messages(flight)
    types = [m[0] for m in msgs]
    if types != [8, 11, 15, 20]:
        raise SystemExit(f"FAIL: server flight messages {types}")
    ee, cert, cv, sfin = msgs
    flight_bytes = sum(len(r) for r in hs_recs)
    scheme = cv[4:6].hex()
    chain = chain_facts(cert)

    th_cv = hashlib.sha384(ch + sh_msg + ee + cert + cv).hexdigest()
    th_sfin = hashlib.sha384(ch + sh_msg + ee + cert + cv + sfin).hexdigest()
    s_hs, c_hs = log["SERVER_HANDSHAKE_TRAFFIC_SECRET"], log["CLIENT_HANDSHAKE_TRAFFIC_SECRET"]
    fin = answers(binary, [f"finished {s_hs} {th_cv}"])[0].split()
    ok_s = fin[1] == sfin[4:].hex()
    vf = answers(binary, [f"verify-finished {fin[0]} {th_cv} {sfin[4:].hex()}"])[0]

    c_hs_recs = open_all("CLIENT_HANDSHAKE_TRAFFIC_SECRET", c_prot[:1])
    cfin = c_hs_recs[0][1]
    finc = answers(binary, [f"finished {c_hs} {th_sfin}"])[0].split()
    ok_c = c_hs_recs[0][0] == 22 and cfin[0] == 20 and finc[1] == cfin[4:].hex()

    s_app = open_all("SERVER_TRAFFIC_SECRET_0", s_prot[n_hs:])
    c_app = open_all("CLIENT_TRAFFIC_SECRET_0", c_prot[1:])
    s_app_types = [(t, c[0] if t == 22 else c) for t, c in s_app]
    ok_app = (s_app and s_app[-1] == (23, b"pong") and c_app == [(23, b"ping")]
              and all(t == 22 and c[0] == 4 for t, c in s_app[:-1]))

    print(f"openssl_session: Python ssl {ssl.OPENSSL_VERSION}; cryptography {cryptography.__version__} "
          f"over {backend.openssl_version_text()}")
    print(f"  negotiated: {facts['version']}, {facts['cipher'][0]}; ServerHello suite 0x{suite}, group 0x{group}; "
          f"CertificateVerify scheme 0x{scheme}")
    print(f"  chain: " + "; ".join(f"{n} B DER, signed {sig}, key {spki}" for n, sig, spki in chain))
    print(f"  server handshake flight: {flight_bytes} bytes in {len(hs_recs)} protected records "
          f"({len(flight)} bytes of messages), opened and reassembled into {types}; "
          f"{len(ccs)} compatibility CCS records seen (not opened)")
    print(f"  server Finished recomputed: {ok_s}, verify_finished: {vf}; client Finished recomputed: {ok_c}")
    print(f"  application records: server {s_app_types}, client {c_app}")
    checks = [
        (suite == "1302", "suite 0x1302"),
        (group == "11ec", "group 0x11ec (X25519MLKEM768)"),
        (scheme == "0905", "CertificateVerify 0x0905 (ML-DSA-65)"),
        (len(chain) == 2 and chain[0][1] == OID_MLDSA87 and chain[1][1] == OID_MLDSA87,
         "leaf and intermediate signed with ML-DSA-87"),
        (chain[0][2] == OID_MLDSA65, "leaf key ML-DSA-65 (fails if cryptography cannot report it)"),
        (hs_types == [22] * len(hs_recs), "every server handshake record has inner type 22"),
        (flight_bytes > 17000 and len(hs_recs) >= 2, "server flight over 17 KB in several records"),
        (ok_s and vf == "true", "server Finished"),
        (ok_c, "client Finished"),
        (ok_app, "application records"),
    ]
    bad = [name for ok, name in checks if not ok]
    if bad:
        raise SystemExit("FAIL: " + ", ".join(bad))
    print(f"openssl_session: all {len(checks)} checks pass")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        run_in(sys.argv[1], sys.argv[2])
    else:
        sys.exit(main())
