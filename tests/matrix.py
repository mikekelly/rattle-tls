"""PLAN-D2 §4.2's ClientHello rows on the executable: a Rattle server session (through tlscli)
fed ClientHellos edited from the Rattle client's own, each with the alert written by hand from
the frozen matrix, and the plaintext alert record the server sends checked byte for byte.

    python3 -I tests/matrix.py bazel-bin/cli/tlscli

The edits are made here (Python), on the ClientHello's extension list, with every length
recomputed; nothing here decides acceptance. Rows that need the hybrid secret or a protected
record (§4.3–§4.5) are covered by tests/handshakes.py and by tls_accept's proofs and KATs.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import peers  # noqa: E402

RESULTS = []


def u16(b, i):
    return struct.unpack(">H", b[i:i + 2])[0]


def parse_ch(msg):
    """ClientHello handshake message → its fields and ordered extension list."""
    assert msg[0] == 1
    body = msg[4:]
    i = 0
    legacy = body[i:i + 2]; i += 2
    random = body[i:i + 32]; i += 32
    sid = body[i + 1:i + 1 + body[i]]; i += 1 + body[i]
    cs_len = u16(body, i); suites = body[i + 2:i + 2 + cs_len]; i += 2 + cs_len
    comp = body[i + 1:i + 1 + body[i]]; i += 1 + body[i]
    ext_len = u16(body, i); i += 2
    exts = []
    end = i + ext_len
    while i < end:
        t, n = u16(body, i), u16(body, i + 2)
        exts.append([t, body[i + 4:i + 4 + n]])
        i += 4 + n
    return dict(legacy=legacy, random=random, sid=sid, suites=suites, comp=comp, exts=exts)


def build_ch(f, with_ext_block=True):
    body = f["legacy"] + f["random"] + bytes([len(f["sid"])]) + f["sid"] + struct.pack(">H", len(f["suites"])) \
        + f["suites"] + bytes([len(f["comp"])]) + f["comp"]
    if with_ext_block:
        e = b"".join(struct.pack(">HH", t, len(v)) + v for t, v in f["exts"])
        body += struct.pack(">H", len(e)) + e
    return bytes([1]) + len(body).to_bytes(3, "big") + body


def record(msg, version=b"\x03\x01"):
    return bytes([22]) + version + struct.pack(">H", len(msg)) + msg


def u16list(*vals):
    b = b"".join(struct.pack(">H", v) for v in vals)
    return struct.pack(">H", len(b)) + b


def ext(f, t):
    for e in f["exts"]:
        if e[0] == t:
            return e
    return None


def run_row(binary, name, edit, alert, with_ext_block=True, prefix=b""):
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"])
    cl = d.client(c["root"])
    cl.start()
    srv.start()
    rec = cl.take_out()
    f = parse_ch(rec[5:])
    edit(f)
    msg = build_ch(f, with_ext_block)
    srv.feed(prefix + record(msg))
    out = srv.take_out()
    d.close()
    sent = bytes.fromhex("1503030002") + bytes([2, alert]) if alert else None
    ok = (srv.fail == alert and srv.facts is None and (out == sent if alert else True)) if alert else (srv.fail is None and out[:1] == b"\x16")
    RESULTS.append((name, ok))
    what = f"alert {srv.fail}, sent {out[:7].hex()}" if alert else f"accepted, ServerHello record {out[:5].hex()}"
    print(f"{'PASS' if ok else 'FAIL'} {name}: expected {alert or 'accept'}; {what}")


def main():
    binary = sys.argv[1]
    R = lambda *a, **k: run_row(binary, *a, **k)  # noqa: E731

    def drop(t):
        return lambda f: f.__setitem__("exts", [e for e in f["exts"] if e[0] != t])

    def setx(t, v):
        def g(f):
            e = ext(f, t)
            if e is None:
                f["exts"].append([t, v])
            else:
                e[1] = v
        return g

    def dup(t):
        return lambda f: f["exts"].append([t, ext(f, t)[1]])

    R("our ClientHello, unchanged", lambda f: None, None)
    R("a dummy CCS before the first ClientHello (outside the window, §4.8)", lambda f: None, 10,
      prefix=bytes.fromhex("140303000101"))
    R("row 1: legacy_version 0x0301", lambda f: f.__setitem__("legacy", b"\x03\x01"), 70)
    R("row 2: no extensions block", lambda f: None, 70, with_ext_block=False)
    R("row 2: no supported_versions", drop(43), 70)
    R("row 3: supported_versions without 0x0304", setx(43, bytes([4]) + b"\x03\x03\x03\x02"), 70)
    R("row 5: compression [1]", lambda f: f.__setitem__("comp", b"\x01"), 47)
    R("classifier: a duplicate extension", dup(16), 47)
    R("classifier: status_request (5) is fine in a ClientHello", setx(5, b"\x01\x00\x00\x00\x00"), None)
    R("classifier: oid_filters (48) misplaced in a ClientHello", setx(48, b"\x00\x00"), 47)
    R("row 6: key_share without supported_groups", drop(10), 109)
    R("row 7: pre_shared_key not last", lambda f: f["exts"].insert(0, [41, b"\x00\x00\x00\x00"]), 47)
    R("row 8: early_data offered", setx(42, b""), 47)
    R("row 9: no signature_algorithms", drop(13), 109)
    R("row 10: no server_name", drop(0), 109)
    R("row 11: cipher_suites without 0x1302", lambda f: f.__setitem__("suites", b"\x13\x01\x13\x03"), 40)
    R("row 12: supported_groups without 0x11EC (X25519 only)", setx(10, u16list(0x001D)), 40)
    R("row 13a: an empty key_exchange", setx(51, struct.pack(">H", 4) + b"\x11\xec\x00\x00"), 50)
    R("row 15: a 0x11EC share of 1,215 bytes", lambda f: ext(f, 51).__setitem__(1, struct.pack(">H", 4 + 1215) + b"\x11\xec" + struct.pack(">H", 1215) + ext(f, 51)[1][6:6 + 1215]), 47)
    R("row 16: signature_algorithms without 0x0905", setx(13, u16list(0x0906)), 40)
    R("row 17: explicit signature_algorithms_cert without 0x0906", setx(50, u16list(0x0905)), 40)
    R("row 17: no signature_algorithms_cert, signature_algorithms with both", lambda f: (drop(50)(f), setx(13, u16list(0x0905, 0x0906))(f)), None)
    R("row 17: no signature_algorithms_cert, signature_algorithms 0x0905 only", drop(50), 40)
    R("row 18: no ALPN", drop(16), 120)
    R("row 18: ALPN h2 only", setx(16, struct.pack(">H", 3) + b"\x02h2"), 120)
    R("row 20: server_name cat.test", setx(0, struct.pack(">H", 11) + b"\x00" + struct.pack(">H", 8) + b"cat.test"), 112)
    R("row 20: server_name EXAMPLE.TEST (case is normalised)", setx(0, struct.pack(">H", 15) + b"\x00" + struct.pack(">H", 12) + b"EXAMPLE.TEST"), None)
    bad = [r for r in RESULTS if not r[1]]
    print(f"matrix: {len(RESULTS) - len(bad)} of {len(RESULTS)} rows as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
