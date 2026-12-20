"""PLAN-D2 §4.2's ClientHello rows on the executable: a Rattle server session (through tlscli)
fed ClientHellos edited from the Rattle client's own, each with the alert written by hand from
the frozen matrix; the server's ordered actions (Fail, the alert's write, Close; no completion)
and the plaintext alert record it writes are checked byte for byte. Also §4.6's read-key-change
rule at both plaintext changes (bytes after the ClientHello, after the ServerHello).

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


def run_row(binary, name, edit, alert, with_ext_block=True, prefix=b"", suffix=b"", split=None):
    """Feeds the server one edited ClientHello (`suffix` appended inside its record; `split`
    cuts the message over two records at that offset) and checks its ordered actions: a
    refusal is exactly Fail(alert), the plaintext alert written and Close, with no completion
    and no other output; an acceptance writes a ServerHello record and does not fail."""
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
    wire = record(msg + suffix) if split is None else record(msg[:split]) + record(msg[split:] + suffix)
    srv.feed(prefix + wire)
    out = srv.take_out()
    d.close()
    if alert:
        problems = srv.check_history(False, fail=alert, alert_sent=True, closed=True) + cl.check_history(False)
        if out != bytes.fromhex("1503030002") + bytes([2, alert]):
            problems.append(f"wrote {out[:12].hex()}")
        what = f"Fail({srv.fail}), wrote {out[:7].hex()}, closed {srv.closed}"
    else:
        problems = srv.check_history(False) + cl.check_history(False)
        if out[:1] != b"\x16" or not srv.steps or any(k == "fail" for _, k, _ in srv.actions()):
            problems.append("no ServerHello")
        what = f"accepted, ServerHello record {out[:5].hex()}"
    RESULTS.append((name, not problems))
    print(f"{'PASS' if not problems else 'FAIL'} {name}: expected {alert or 'accept'}; {what}"
          + (f" {problems}" if problems else ""))


def client_row(binary, name, suffix, alert):
    """The Rattle client given the Rattle server's ServerHello record with `suffix` appended
    inside it (the client's first read-key change follows ServerHello, §4.6)."""
    d = peers.Driver(binary)
    c = peers.chain()
    srv = d.server(c["leaf"], c["int"])
    cl = d.client(c["root"])
    cl.start()
    srv.start()
    srv.feed(cl.take_out())
    flight = srv.take_out()
    rs = peers.records(flight)
    sh = rs[0][2] + suffix
    cl.feed(bytes([22, 3, 3]) + struct.pack(">H", len(sh)) + sh + flight[5 + len(rs[0][2]):])
    d.close()
    problems = cl.check_history(False, fail=alert, alert_sent=True, closed=True) + srv.check_history(False)
    RESULTS.append((name, not problems))
    print(f"{'PASS' if not problems else 'FAIL'} {name}: expected {alert}; Fail({cl.fail}), alert written "
          f"{cl.alert_sent()}, last record type {cl.last_record_out()[0] if cl.last_record_out() else None}"
          + (f" {problems}" if problems else ""))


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

    R("our ClientHello, unchanged (explicit cert list [0x0906], ordinary list [0x0905])", lambda f: None, None)
    R("our ClientHello over two records (split inside the handshake header)", lambda f: None, None, split=2)
    R("our ClientHello over two records (split inside the body)", lambda f: None, None, split=700)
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
    R("row 9: no signature_algorithms", drop(13), 109)
    R("row 9 before row 8: early_data offered, no signature_algorithms", lambda f: (setx(42, b"")(f), drop(13)(f)), 109)
    R("row 8 after row 9: early_data offered, everything else present", setx(42, b""), 47)
    R("row 10: no server_name", drop(0), 109)
    R("row 11: cipher_suites without 0x1302", lambda f: f.__setitem__("suites", b"\x13\x01\x13\x03"), 40)
    R("row 12: supported_groups without 0x11EC (X25519 only)", setx(10, u16list(0x001D)), 40)
    R("row 13a: an empty key_exchange", setx(51, struct.pack(">H", 4) + b"\x11\xec\x00\x00"), 50)
    R("row 15: a 0x11EC share of 1,215 bytes", lambda f: ext(f, 51).__setitem__(1, struct.pack(">H", 4 + 1215) + b"\x11\xec" + struct.pack(">H", 1215) + ext(f, 51)[1][6:6 + 1215]), 47)
    R("row 16: signature_algorithms without 0x0905", setx(13, u16list(0x0906)), 40)
    R("row 17: explicit signature_algorithms_cert without 0x0906", setx(50, u16list(0x0905)), 40)
    R("row 17: explicit cert list [0x0905], ordinary list [0x0905, 0x0906] (the explicit list decides)",
      lambda f: (setx(50, u16list(0x0905))(f), setx(13, u16list(0x0905, 0x0906))(f)), 40)
    R("row 17: no signature_algorithms_cert, signature_algorithms with both", lambda f: (drop(50)(f), setx(13, u16list(0x0905, 0x0906))(f)), None)
    R("row 17: no signature_algorithms_cert, signature_algorithms 0x0905 only", drop(50), 40)
    R("row 18: no ALPN", drop(16), 120)
    R("row 18: ALPN h2 only", setx(16, struct.pack(">H", 3) + b"\x02h2"), 120)
    R("row 20: server_name cat.test", setx(0, struct.pack(">H", 11) + b"\x00" + struct.pack(">H", 8) + b"cat.test"), 112)
    R("row 20: server_name EXAMPLE.TEST (case is normalised)", setx(0, struct.pack(">H", 15) + b"\x00" + struct.pack(">H", 12) + b"EXAMPLE.TEST"), None)
    R("§4.6: a complete message after the ClientHello in its record", lambda f: None, 10,
      suffix=bytes([20, 0, 0, 48]) + bytes(48))
    R("§4.6: a partial message after the ClientHello in its record", lambda f: None, 10, suffix=bytes([20, 0]))
    client_row(binary, "§4.6: a complete message after the ServerHello in its record", bytes([8, 0, 0, 2, 0, 0]), 10)
    client_row(binary, "§4.6: a partial message after the ServerHello in its record", bytes([8, 0, 0]), 10)
    bad = [r for r in RESULTS if not r[1]]
    print(f"matrix: {len(RESULTS) - len(bad)} of {len(RESULTS)} rows as expected")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
