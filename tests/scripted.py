"""Protected-epoch boundary tests of D2's engines through tlscli (PLAN-D2 §7.1 "scripted peers
with their own fixture keys", §7.4), Rattle to Rattle in memory.

    python3 -I tests/scripted.py bazel-bin/cli/tlscli

The script stands between a Rattle client and a Rattle server. The client runs from fixed test
entropy (peers.fixed_entropy), so the script knows its ML-KEM seed and X25519 secret and derives
the handshake keys itself, independently of the engines and the driver: ML-KEM-768
decapsulation by `openssl pkeyutl -decap` (the key rebuilt from the seed with `openssl genpkey
-pkeyopt hexseed:`, its public key checked against the ClientHello's share), X25519 by
`cryptography`, and RFC 9846 §7's schedule over SHA-384 written here with hashlib/hmac, records
sealed and opened with `cryptography`'s AES-256-GCM. It then rewrites protected records and
checks what the engines do, each expectation written by hand from PLAN-D2 §4:
- a complete and a partial message after the server Finished in its record → the client fails
  with unexpected_message (10) (§4.6: the client's second read-key change follows it);
- the same after the client Finished → the server fails with 10 (its second change);
- a protected record of inner type 20 (a protected CCS) → 10, to either engine (§4.8);
- the server's Certificate cut over two records with a protected close_notify between the
  fragments → the client fails with 10 (§4.8: a record of another type between fragments);
  the client's own AppClose while the Certificate is partly held → it closes in order;
- a CertificateVerify whose signature is changed → the client fails with decrypt_error (51)
  after its verification entry is logged (I1: a failed verify appends an `ok = false` entry);
- the hybrid exchange refused: a ServerHello share whose X25519 part is zero (ZeroX25519Secret)
  → the client fails with illegal_parameter (47); a ClientHello share whose ML-KEM key is not
  a valid encapsulation key, or whose X25519 part is zero → the server fails with 47 (§4.2
  row 21, §4.3 row 10).
- the fresh-log rule: a client or server built with a log that already holds an entry
  (`client-new-used`, `server-new-used`) fails at its first step with internal_error (80),
  sending and appending nothing.
The first case of each kind is checked unchanged first: the rewritten-but-identical flight must
complete, which shows the script's keys are right. A full log cannot be reached through an
engine: the log must start empty and a handshake appends three entries, under LOG_LIMIT 256.
"""

import hashlib
import hmac
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import peers  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

LABEL = b"scripted"
RESULTS = []


def record(name, problems, detail=""):
    ok = not problems
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}" + ("" if ok else f"\n     problems: {problems}"), flush=True)


# ── RFC 9846 §7 over SHA-384, written from the RFC ────────────────────────────────────────────
def extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha384).digest()


def expand_label(secret, label, context, n):
    full = b"tls13 " + label
    info = n.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(secret, t + info + bytes([i]), hashlib.sha384).digest()
        out += t
        i += 1
    return out[:n]


def derive(secret, label, messages):
    return expand_label(secret, label, hashlib.sha384(messages).digest(), 48)


class Direction:
    """One direction's protection: key, IV and sequence number (RFC 9846 §5.2–§5.3)."""

    def __init__(self, secret):
        self.key = expand_label(secret, b"key", b"", 32)
        self.iv = expand_label(secret, b"iv", b"", 12)
        self.seq = 0

    def nonce(self):
        n = bytes(a ^ b for a, b in zip(self.iv, self.seq.to_bytes(12, "big")))
        self.seq += 1
        return n

    def seal(self, ctype, content):
        inner = content + bytes([ctype])
        header = bytes([23, 3, 3]) + (len(inner) + 16).to_bytes(2, "big")
        return header + AESGCM(self.key).encrypt(self.nonce(), inner, header)

    def open(self, rec):
        header, body = rec[:5], rec[5:]
        inner = AESGCM(self.key).decrypt(self.nonce(), body, header).rstrip(b"\x00")
        return inner[-1], inner[:-1]


def split_records(stream):
    out, i = [], 0
    while i + 5 <= len(stream):
        n = int.from_bytes(stream[i + 3:i + 5], "big")
        out.append(stream[i:i + 5 + n])
        i += 5 + n
    return out


def hs_messages(frag):
    out, i = [], 0
    while i + 4 <= len(frag):
        n = int.from_bytes(frag[i + 1:i + 4], "big")
        out.append(frag[i:i + 4 + n])
        i += 4 + n
    return out


def key_share(msg_body_exts, group=0x11EC):
    """The key_exchange of `group` in a ClientHello's or ServerHello's key_share extension."""
    exts, i = msg_body_exts, 0
    while i + 4 <= len(exts):
        t, n = int.from_bytes(exts[i:i + 2], "big"), int.from_bytes(exts[i + 2:i + 4], "big")
        body = exts[i + 4:i + 4 + n]
        if t == 51:
            if len(body) >= 4 and int.from_bytes(body[:2], "big") == group:  # ServerHello: one entry
                return body[4:4 + int.from_bytes(body[2:4], "big")]
            j = 2  # ClientHello: a vector of entries
            while j + 4 <= len(body):
                g, m = int.from_bytes(body[j:j + 2], "big"), int.from_bytes(body[j + 2:j + 4], "big")
                if g == group:
                    return body[j + 4:j + 4 + m]
                j += 4 + m
        i += 4 + n
    return None


def hello_extensions(msg):
    body = msg[4:]
    i = 2 + 32
    i += 1 + body[i]                                   # session id
    if msg[0] == 1:
        i += 2 + int.from_bytes(body[i:i + 2], "big")  # cipher suites
        i += 1 + body[i]                               # compression methods
    else:
        i += 2 + 1                                     # cipher suite, compression method
    return body[i + 2:i + 2 + int.from_bytes(body[i:i + 2], "big")]


class Keys:
    """The client's handshake keys, derived by the script from the client's fixed entropy and
    the ClientHello and ServerHello on the wire."""

    def __init__(self, ch, sh):
        e = peers.fixed_entropy(b"client " + LABEL, 128)
        seed, x = e[32:96], e[96:]
        d = tempfile.mkdtemp(prefix="rattle-tls-scripted-")
        k, ct, ss = (os.path.join(d, n) for n in ("k.pem", "ct.bin", "ss.bin"))
        subprocess.run(["openssl", "genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + seed.hex(),
                        "-out", k], check=True, capture_output=True)
        pub = subprocess.run(["openssl", "pkey", "-in", k, "-pubout", "-outform", "DER"], check=True,
                             capture_output=True).stdout
        ours = key_share(hello_extensions(ch))
        self.ek_matches = pub[-1184:] == ours[:1184]
        share = key_share(hello_extensions(sh))
        open(ct, "wb").write(share[:1088])
        subprocess.run(["openssl", "pkeyutl", "-decap", "-inkey", k, "-in", ct, "-secret", ss], check=True,
                       capture_output=True)
        k_mlkem = open(ss, "rb").read()
        k_x = X25519PrivateKey.from_private_bytes(x).exchange(X25519PublicKey.from_public_bytes(share[1088:]))
        for f in (k, ct, ss):
            os.unlink(f)
        os.rmdir(d)
        shared = k_mlkem + k_x
        early = extract(bytes(48), bytes(48))
        hs = extract(derive(early, b"derived", b""), shared)
        self.th = ch + sh
        self.c_hs, self.s_hs = derive(hs, b"c hs traffic", self.th), derive(hs, b"s hs traffic", self.th)


def setup(binary, srv_ch_edit=None):
    """A deterministic client and a server; returns (driver, client, server, ClientHello record,
    the server's output: its ServerHello record and its protected records)."""
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"], deterministic=LABEL)
    cl = d.client(c["root"], deterministic=LABEL)
    cl.start()
    srv.start()
    ch_rec = cl.take_out()
    srv.feed(srv_ch_edit(ch_rec) if srv_ch_edit else ch_rec)
    rs = split_records(srv.take_out())
    return d, cl, srv, ch_rec, rs


def flight(binary):
    """Setup, the derived keys and the server flight's plaintext records."""
    d, cl, srv, ch_rec, rs = setup(binary)
    keys = Keys(ch_rec[5:], rs[0][5:])
    s = Direction(keys.s_hs)
    plain = [s.open(r) for r in rs[1:]]
    return d, cl, srv, rs, keys, plain


def reseal(secret, items):
    w = Direction(secret)
    return b"".join(w.seal(t, c) for t, c in items)


def main():
    binary = sys.argv[1]

    # The script's keys are right: the server flight, opened and resealed unchanged, completes.
    d, cl, srv, rs, keys, plain = flight(binary)
    types = [hs_messages(c)[0][0] for t, c in plain]
    cl.feed(rs[0] + reseal(keys.s_hs, plain))
    fin = cl.take_out()
    c_rec = split_records(fin)
    ctype, cfin = Direction(keys.c_hs).open(c_rec[0])
    srv.feed(fin)
    d.close()
    p = cl.check_history(True) + srv.check_history(True)
    if not keys.ek_matches:
        p.append("OpenSSL's ML-KEM key from the seed does not match the ClientHello's share")
    if types != [8, 11, 15, 20] or (ctype, cfin[0]) != (22, 20):
        p.append(f"flight types {types}, client record {ctype}/{cfin[:1].hex()}")
    record("the script's keys: the flight opened and resealed completes; the client Finished opens", p,
           f"flight {types} (EE, Certificate, CertificateVerify, Finished), one record each; both completed")

    # Bytes after the server Finished in its record.
    for name, extra in (("a complete message", bytes([8, 0, 0, 2, 0, 0])), ("a partial message", bytes([8, 0]))):
        d, cl, srv, rs, keys, plain = flight(binary)
        edited = plain[:3] + [(22, plain[3][1] + extra)]
        cl.feed(rs[0] + reseal(keys.s_hs, edited))
        d.close()
        p = cl.check_history(False, fail=10, alert_sent=True, closed=True)
        record(f"§4.6: {name} after the server Finished in its record (client)", p, f"Fail({cl.fail})")

    # Bytes after the client Finished in its record.
    for name, extra in (("a complete message", bytes([8, 0, 0, 2, 0, 0])), ("a partial message", bytes([8, 0]))):
        d, cl, srv, rs, keys, plain = flight(binary)
        cl.feed(b"".join(rs))
        c_rec = split_records(cl.take_out())
        t, content = Direction(keys.c_hs).open(c_rec[0])
        srv.feed(reseal(keys.c_hs, [(t, content + extra)]))
        d.close()
        p = srv.check_history(False, fail=10, alert_sent=True, closed=True) + cl.check_history(True)
        record(f"§4.6: {name} after the client Finished in its record (server)", p, f"Fail({srv.fail})")

    # A protected CCS, to the client before EncryptedExtensions and to the server before Finished.
    d, cl, srv, rs, keys, plain = flight(binary)
    cl.feed(rs[0] + reseal(keys.s_hs, [(20, b"\x01")] + plain))
    d.close()
    record("§4.8: a protected record of inner type 20 (client, before EncryptedExtensions)",
           cl.check_history(False, fail=10, alert_sent=True, closed=True), f"Fail({cl.fail})")
    d, cl, srv, rs, keys, plain = flight(binary)
    cl.feed(b"".join(rs))
    cl.take_out()
    srv.feed(reseal(keys.c_hs, [(20, b"\x01")]))
    d.close()
    record("§4.8: a protected record of inner type 20 (server, before the client Finished)",
           srv.check_history(False, fail=10, alert_sent=True, closed=True), f"Fail({srv.fail})")

    # Closure while the Certificate is partly reassembled.
    d, cl, srv, rs, keys, plain = flight(binary)
    cert = plain[1][1]
    cl.feed(rs[0] + reseal(keys.s_hs, [plain[0], (22, cert[:5000]), (21, b"\x01\x00"), (22, cert[5000:])]))
    d.close()
    record("§4.8: a protected close_notify between the Certificate's fragments (client)",
           cl.check_history(False, fail=10, alert_sent=True, closed=True), f"Fail({cl.fail})")
    d, cl, srv, rs, keys, plain = flight(binary)
    cl.feed(rs[0] + reseal(keys.s_hs, [plain[0], (22, cert[:5000])]))
    cl.close_app()
    d.close()
    p = cl.check_history(False, closed=True)
    last = cl.last_record_out()
    if not (last and last[0] == 23 and len(last[2]) == 19):
        p.append("no protected close_notify written")
    record("§4.8: the client's AppClose while the Certificate is partly held: close_notify, Close", p,
           f"closed {cl.closed}")

    # Closure in each of the client's protected handshake phases, nothing partly held: after
    # EncryptedExtensions, Certificate and CertificateVerify. Our AppClose: a protected
    # close_notify and Close (CloseSent before completion). The peer's protected close_notify:
    # the handshake is abandoned in order — our close_notify, then Close; no failure (§4.8).
    phases = {1: "EncryptedExtensions", 2: "Certificate", 3: "CertificateVerify"}
    for k, after in phases.items():
        d, cl, srv, rs, keys, plain = flight(binary)
        cl.feed(b"".join(rs[:1 + k]))
        cl.close_app()
        d.close()
        p = cl.check_history(False, closed=True)
        last = cl.last_record_out()
        if not (last and last[0] == 23 and len(last[2]) == 19):
            p.append("no protected close_notify written")
        record(f"§4.8: the client's AppClose after the {after} (nothing partly held)", p, f"closed {cl.closed}")
        d, cl, srv, rs, keys, plain = flight(binary)
        cl.feed(rs[0] + reseal(keys.s_hs, plain[:k] + [(21, b"\x01\x00")]))
        d.close()
        p = cl.check_history(False, closed=True)
        last = cl.last_record_out()
        if not (last and last[0] == 23 and len(last[2]) == 19):
            p.append("no protected close_notify written in answer")
        record(f"§4.8: the server's close_notify after the {after}: the client abandons in order", p,
               f"closed {cl.closed}, eof {cl.eof}")
    d, cl, srv, rs, keys, plain = flight(binary)
    srv.close_app()
    d.close()
    p = srv.check_history(False, closed=True)
    last = srv.last_record_out()
    if not (last and last[0] == 23 and len(last[2]) == 19):
        p.append("no protected close_notify written")
    record("§4.8: the server's AppClose after its flight, before the client Finished", p, f"closed {srv.closed}")

    # A changed CertificateVerify signature.
    d, cl, srv, rs, keys, plain = flight(binary)
    cv = bytearray(plain[2][1])
    cv[100] ^= 1
    cl.feed(rs[0] + reseal(keys.s_hs, [plain[0], plain[1], (22, bytes(cv)), plain[3]]))
    logs = d.ask(f"log-len {cl.id}")
    d.close()
    p = cl.check_history(False, fail=51, alert_sent=True, closed=True)
    if logs != "3":
        p.append(f"client log {logs} entries (expected B's two and the failed verification)")
    record("§4.5: a CertificateVerify signature changed (client): decrypt_error, the failed entry logged", p,
           f"Fail({cl.fail}), client log {logs} entries")

    # The hybrid exchange refused.
    d, cl, srv, ch_rec, rs = setup(binary)
    sh = bytearray(rs[0])
    share = key_share(hello_extensions(bytes(sh[5:])))
    at = bytes(sh).index(share) + 1088
    sh[at:at + 32] = bytes(32)
    cl.feed(bytes(sh))
    d.close()
    record("§4.3 row 10: a ServerHello share with an all-zero X25519 part (ZeroX25519Secret, client)",
           cl.check_history(False, fail=47, alert_sent=True, closed=True), f"Fail({cl.fail})")

    def ch_edit(offset, value):
        def edit(rec):
            r = bytearray(rec)
            share = key_share(hello_extensions(bytes(r[5:])))
            at = bytes(r).index(share) + offset
            r[at:at + len(value)] = value
            return bytes(r)
        return edit
    for name, edit in (("ML-KEM key with a coefficient of 4095 (InvalidEncapsulationKey)", ch_edit(0, b"\xff\xff")),
                       ("all-zero X25519 part (ZeroX25519Secret)", ch_edit(1184, bytes(32)))):
        d, cl, srv, ch_rec, rs = setup(binary, srv_ch_edit=edit)
        d.close()
        p = srv.check_history(False, fail=47, alert_sent=True, closed=True)
        if b"".join(rs) != bytes([21, 3, 3, 0, 2, 2, 47]):
            p.append(f"wrote {b''.join(rs)[:12].hex()}")
        record(f"§4.2 row 21: a ClientHello share with an {name} (server)", p, f"Fail({srv.fail})")

    # The fresh-log rule (I1, W0-3): an engine given a log that already holds an entry queues
    # nothing and fails at its first step with internal_error (80), no alert, then Close.
    d = peers.Driver(binary)
    c = peers.chain()
    cl = d.client(c["root"], deterministic=LABEL, used=True)
    srv = d.server(c["leaf"], c["int"], deterministic=LABEL, used=True)
    cl.start()
    srv.start()
    logs = (d.ask(f"log-len {cl.id}"), d.ask(f"log-len {srv.id}"))
    d.close()
    p = cl.check_history(False, fail=80, alert_sent=False, closed=True) + \
        ["server: " + x for x in srv.check_history(False, fail=80, alert_sent=False, closed=True)]
    if cl.wire_out or srv.wire_out or logs != ("1", "1"):
        p.append(f"wrote {len(cl.wire_out)}/{len(srv.wire_out)} bytes; logs {logs}")
    record("the fresh-log rule: a client and a server given a non-empty log fail at once (80), nothing written",
           p, f"Fail({cl.fail}) / Fail({srv.fail}); logs {logs} (the prior entry only)")

    bad = [r for r in RESULTS if not r[1]]
    print(f"scripted: {len(RESULTS) - len(bad)} of {len(RESULTS)} cases as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
