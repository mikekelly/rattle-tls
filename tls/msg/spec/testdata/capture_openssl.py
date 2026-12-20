"""Records one live post-quantum TLS 1.3 session between two OpenSSL endpoints (Python `ssl`
over memory BIOs, in one process, on no socket), restricted to the profile, and writes its
handshake messages as hex lines to the file named on the command line:

    python3 -I tls/msg/spec/testdata/capture_openssl.py tls/msg/spec/testdata/openssl-pq.hex

Each line is `NAME HEX`: ClientHello and ServerHello (from the plaintext records, without the
5-byte header), and EncryptedExtensions, Certificate, CertificateVerify and the server Finished,
decrypted with the keylog's server handshake traffic secret (RFC 9846 §7.3, AES-256-GCM via
`cryptography`) and reassembled. Both ends use ALPN ["http/1.1"], as the profile does. The
chain, the configuration and the record and message splitting are tests/openssl_session.py's
(D1), imported unchanged; `session` below is its `session` with ALPN set on both contexts. The capture is kept: the session is random, and the KATs in
lemmas/Kats.antt pin these bytes.
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import openssl_session as osess  # noqa: E402


def hkdf_expand_label(secret, label, length):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([0])
    return HKDFExpand(hashes.SHA384(), length, info).derive(secret)


def session(d):
    import ssl
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(os.path.join(d, "chain.pem"), os.path.join(d, "leaf.key"))
    server_ctx.keylog_filename = os.path.join(d, "keylog.txt")
    server_ctx.set_alpn_protocols(["http/1.1"])
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client_ctx.load_verify_locations(os.path.join(d, "root.pem"))
    client_ctx.set_alpn_protocols(["http/1.1"])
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
    assert client.selected_alpn_protocol() == "http/1.1"
    return bytes(to_server), bytes(to_client)


def capture(d, out):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    to_server, to_client = session(d)
    log = {}
    with open(os.path.join(d, "keylog.txt")) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 3:
                log[parts[0]] = parts[2]
    c_recs, s_recs = osess.records(to_server), osess.records(to_client)
    assert c_recs[0][0] == 22 and s_recs[0][0] == 22
    ch, sh = c_recs[0][5:], s_recs[0][5:]
    secret = bytes.fromhex(log["SERVER_HANDSHAKE_TRAFFIC_SECRET"])
    key, iv = hkdf_expand_label(secret, b"key", 32), hkdf_expand_label(secret, b"iv", 12)
    aead, flight, seq = AESGCM(key), b"", 0
    for r in s_recs[1:]:
        if r[0] != 23:
            continue
        nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
        try:
            inner = aead.decrypt(nonce, r[5:], r[:5])
        except Exception:
            break  # application traffic: another key
        seq += 1
        inner = inner.rstrip(b"\0")
        assert inner[-1] == 22
        flight += inner[:-1]
    msgs = osess.messages(flight)
    names = ["ee", "cert", "cv", "fin"]
    assert [m[0] for m in msgs[:4]] == [8, 11, 15, 20], [m[0] for m in msgs]
    with open(out, "w") as f:
        f.write(f"ch {ch.hex()}\nsh {sh.hex()}\n")
        for n, m in zip(names, msgs):
            f.write(f"{n} {m.hex()}\n")


def main():
    out = os.path.abspath(sys.argv[1])
    if len(sys.argv) == 3:
        capture(sys.argv[2], out)
        return 0
    with tempfile.TemporaryDirectory(prefix="rattle-tls-msg-capture-") as d:
        conf = os.path.join(d, "openssl.cnf")
        with open(conf, "w") as f:
            f.write(osess.CONF)
        osess.make_chain(d)
        env = dict(os.environ, OPENSSL_CONF=conf)
        return subprocess.run([sys.executable, "-I", __file__, out, d], env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
