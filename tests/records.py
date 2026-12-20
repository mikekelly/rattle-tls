"""RFC 9846 §5 record protection through tlscli: every boundary, refusal and transition of
docs/PLAN.md §4, against tests/model.py (an independent model over Python's `cryptography`) and
records built directly with `cryptography`'s AESGCM.

    python3 -I tests/records.py bazel-bin/cli/tlscli

- seal: refusals and limits (types, empty handshake, alerts of 0, 1, 2 and 3 bytes, inner
  plaintexts of 2^14 + 1 and 2^14 + 2 bytes, `close`), each followed by `?` (the sequence number
  and the send budget left), so that a refusal is seen to change nothing;
- open: every receive failure, followed by a valid record that must then be `closed`, with the
  sequence number unchanged: outer types 21 and 22, length-field mismatches, bodies of 0 to 15
  bytes, 16 (a valid tag over an empty inner plaintext), 16,402 and 16,640 (authenticated, then
  over the inner limit), 16,640 unauthenticated (bad_record_mac, not record_overflow) and
  16,641 (record_overflow before decryption), flipped version and tag bits, the wrong sequence
  number, authenticated malformed inner plaintexts; accepted: 17 bytes of empty application
  data, 16,401 bytes (the largest valid record), a 2-byte alert with padding, and a record whose
  authenticated header has legacy version 0x0301;
- framing: every header split, two records and part of a third, headers declaring 2^14,
  2^14 + 1, 2^14 + 256, 2^14 + 257 and 65,535 bytes, protected and not;
- fragmentation: streams of 0 to 40,000 bytes at representative maxima, and flights of up to
  40,000 bytes fragmented at 2^14, sealed as handshake records, opened in sequence and joined;
  maxima 0, 2^14 + 1 and 100,000 refused; and two flights composed on the executable alone,
  each request fed the driver's previous answer;
- a failure after progress: two records, a forged third (closing the direction at sequence
  number 2), then the real third, refused as `closed`.
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from driver import answers, check, hx  # noqa: E402
import model  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

def crafted(key, iv, seq, inner, header=None):
    """A record whose inner plaintext is exactly `inner` (no parsing rules applied)."""
    length = len(inner) + 16
    header = header or bytes([23, 3, 3]) + length.to_bytes(2, "big")
    return header + AESGCM(key).encrypt(model.nonce(iv, seq), inner, header)


def main():
    binary = sys.argv[1]
    rng = random.Random(9846)
    rb = lambda n: bytes(rng.getrandbits(8) for _ in range(n))  # noqa: E731
    lines, wanted, labels = [], [], []

    def add(line, want, label):
        lines.append(line)
        wanted.append(want)
        labels.append(label)

    key, iv = rb(32), rb(12)
    k, v = key.hex(), iv.hex()
    big = rb(2 ** 14)

    # Seal: each case, then `?` (sequence/seals left), so a refusal is seen to change nothing.
    cases = [(23, big, 0), (23, big, 1), (23, big + b"x", 0), (23, b"", 0), (23, b"", 2 ** 14),
             (23, b"", 2 ** 14 + 1), (22, b"", 0), (22, b"", 5), (21, b"", 0), (21, b"\x01", 0),
             (21, b"\x01\x00\x00", 0), (21, b"\x01\x00", 3), (20, b"\x01", 0), (0, b"a", 0),
             (24, b"a", 0), (255, b"a", 0), (22, b"\x01", 0), (22, rb(2 ** 14 - 9), 9),
             (22, rb(2 ** 14 - 9), 10)]
    d = model.Direction(key, iv)
    items, want = [], []
    for ctype, content, pad in cases:
        items += [f"{ctype}:{hx(content)}:{pad}", "?"]
        want += [model.show(d.seal(ctype, content, pad)), f"{d.seq}/{d.seals_left()}"]
    items += ["x", "?", "23:61:0"]
    d.close()
    want += ["x", f"{d.seq}/{d.seals_left()}", model.show(d.seal(23, b"a", 0))]
    add(f"seal-records {k} {v} {','.join(items)}", " ".join(want), "seal refusals and limits")

    # Open: each failing record, then `?`, then a valid record, which must be refused because
    # the direction is now terminal (with the sequence number unchanged).
    good0 = crafted(key, iv, 0, b"hello\x17")
    good1 = crafted(key, iv, 1, b"world\x17")

    def run(name, recs):
        d = model.Direction(key, iv)
        items, want = [], []
        for r in recs:
            items += [r.hex(), "?"]
            want += [model.show(d.open(r)), f"{d.seq}/{d.seals_left()}"]
        add(f"open-records {k} {v} {','.join(items)}", " ".join(want), name)

    def fails(name, record):
        run(name, [record, good0])

    fails("outer type 22", bytes([22]) + good0[1:])
    fails("outer type 21", bytes([21]) + good0[1:])
    fails("length field short", good0[:3] + (len(good0) - 6).to_bytes(2, "big") + good0[5:])
    fails("body longer than length", good0 + b"\x00")
    fails("wrong sequence number", good1)
    for n in range(0, 16):
        fails(f"body of {n} bytes", bytes([23, 3, 3]) + n.to_bytes(2, "big") + rb(n))
    fails("16 bytes: valid tag over an empty inner plaintext", crafted(key, iv, 0, b""))
    run("17 bytes: empty application data", [crafted(key, iv, 0, b"\x17"), good1])
    run("16,401 bytes: the largest valid record", [crafted(key, iv, 0, big + b"\x17"), good1])
    fails("16,402 bytes: authenticated, inner 2^14 + 2", crafted(key, iv, 0, big + b"\x17\x00"))
    fails("16,640 bytes: authenticated, inner 2^14 + 240", crafted(key, iv, 0, big + b"\x17" + bytes(239)))
    fails("16,640 bytes unauthenticated: bad_record_mac, not record_overflow",
          bytes([23, 3, 3]) + (16640).to_bytes(2, "big") + rb(16640))
    fails("16,641 bytes: record_overflow before decryption",
          bytes([23, 3, 3]) + (16641).to_bytes(2, "big") + rb(16641))
    for byte in (1, 2):
        bad = bytearray(good0)
        bad[byte] ^= 1
        fails(f"header version byte {byte} flipped", bytes(bad))
    flipped = bytearray(good0)
    flipped[-1] ^= 0x80
    fails("tag bit flipped", bytes(flipped))
    fails("only zeros", crafted(key, iv, 0, bytes(20)))
    fails("inner type 20", crafted(key, iv, 0, b"\x01\x14"))
    fails("inner type 24", crafted(key, iv, 0, b"abc\x18"))
    fails("inner type 0, all padding", crafted(key, iv, 0, b"\x00\x00"))
    fails("empty handshake", crafted(key, iv, 0, b"\x16\x00\x00"))
    fails("empty alert", crafted(key, iv, 0, b"\x15"))
    fails("alert of 1 byte", crafted(key, iv, 0, b"\x02\x15"))
    fails("alert of 3 bytes", crafted(key, iv, 0, b"\x02\x28\x00\x15"))
    run("alert of 2 bytes with padding", [crafted(key, iv, 0, b"\x02\x28\x15\x00\x00"), good1])
    legacy = bytes([23, 3, 1, 0, 22])
    run("legacy version 0x0301, authenticated: accepted", [crafted(key, iv, 0, b"hello\x17", legacy), good1])
    changed = crafted(key, iv, 0, b"hello\x17")
    fails("legacy version changed after sealing", changed[:2] + b"\x01" + changed[3:])
    good2 = crafted(key, iv, 2, b"third\x17")
    tampered2 = bytearray(good2)
    tampered2[-1] ^= 1
    run("failure after progress: two records, a forged third, then the real third",
        [good0, good1, bytes(tampered2), good2])
    run("close then open", [good0])
    lines[-1] = lines[-1].replace(f" {good0.hex()},?", f" x,?,{good0.hex()},?")
    wanted[-1] = "x 0/0 closed 0/0"

    # Framing.
    two = good0 + good1
    for protected in (1, 0):
        for cut in [0, 1, 2, 3, 4, 5, len(good0) - 1, len(good0), len(good0) + 3, len(two) - 1, len(two)]:
            buf = (two + good0[:7])[:cut] if cut <= len(two) else two
            add(f"frame {protected} {hx(buf)}", model.split(buf, protected), f"frame {protected} cut {cut}")
        add(f"frame {protected} {hx(two + good0[:7])}", model.split(two + good0[:7], protected),
            f"frame {protected} two records and part of a third")
        for n in (16384, 16385, 16640, 16641, 65535):
            head = bytes([23, 3, 3]) + n.to_bytes(2, "big")
            add(f"frame {protected} {head.hex()}", model.split(head, protected), f"frame {protected} header {n}")
        add(f"frame {protected} 1603010000", model.split(bytes.fromhex("1603010000"), protected),
            f"frame {protected} empty body")

    # Fragmentation at representative maxima, then a flight sealed, opened and joined.
    for n in [0, 1, 2, 17, 100, 16383, 16384, 16385, 17107, 32768, 40000]:
        stream = rb(n)
        for size in sorted({1, 2, 7, 16, 17, 1000, 16383, 16384, max(1, n // 3), rng.randint(1, 2 ** 14)}):
            if n > 5000 and size < 100:
                continue
            pieces = model.fragments(stream, size)
            add(f"fragment {size} {hx(stream)}", ",".join(p.hex() for p in pieces) or "-",
                f"fragment {n} by {size}")
        pieces = model.fragments(stream, 2 ** 14)
        if pieces:
            s = model.Direction(key, iv)
            recs = [s.seal(22, p, 0) for p in pieces]
            add(f"seal-records {k} {v} {','.join(f'22:{p.hex()}:0' for p in pieces)}",
                " ".join(r.hex() for r in recs), f"seal flight of {n} bytes")
            add(f"open-records {k} {v} {','.join(r.hex() for r in recs)}",
                " ".join(f"22:{p.hex()}" for p in pieces), f"open flight of {n} bytes")
            assert b"".join(pieces) == stream
    for size in (0, 16385, 100000):
        add(f"fragment {size} {rb(10).hex()}", "refused", f"fragment max {size}")

    out = answers(binary, lines)
    n = check("records", lines, wanted, out, labels)

    # Composition on the executable: the driver's own pieces are sealed by the driver, its own
    # records opened by the driver, and the contents joined, for flights of 17,107 and 40,000
    # bytes (each step's output feeds the next request; only the final join is compared).
    for size in (17107, 40000):
        stream = rb(size)
        pieces = answers(binary, [f"fragment 16384 {stream.hex()}"])[0].split(",")
        recs = answers(binary, [f"seal-records {k} {v} {','.join(f'22:{p}:0' for p in pieces)}"])[0].split()
        opened = answers(binary, [f"open-records {k} {v} {','.join(recs)}"])[0].split()
        joined = b"".join(bytes.fromhex(o.split(":")[1]) for o in opened if o.startswith("22:"))
        if len(pieces) < 2 or len(opened) != len(pieces) or joined != stream:
            raise SystemExit(f"FAIL: composed flight of {size} bytes: {len(pieces)} pieces, "
                             f"{len(opened)} opened, joined equal: {joined == stream}")
        n += 3
    print(f"records: {n} requests in all, including 2 flights composed from the driver's own outputs")


if __name__ == "__main__":
    main()
