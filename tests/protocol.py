"""The tlscli driver's line protocol (cli/src/main.rt's header).

    python3 -I tests/protocol.py bazel-bin/cli/tlscli

Each malformed request must stop the driver with exit status 2 after it has answered the
well-formed request before it; each line that is not UTF-8 must stop it with status 1, likewise.
Well-formed edge cases (empty lines, upper-case hex, `-` fields, a missing final newline) must
be answered.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from driver import run, run_bytes  # noqa: E402

K32, IV, S48 = "00" * 32, "00" * 12, "11" * 48
GOOD = f"aes {K32} {'00' * 16}"
GOOD_ANSWER = "dc95c078a2408989ad48a21492842087"  # AES-256 of zeros under the zero key

MALFORMED = [
    "aes", f"aes {K32}", f"aes {K32} {'00' * 15}", f"aes {'00' * 31} {'00' * 16}",
    f"aes {K32} {'00' * 16} extra", f"aes {K32} 0", f"aes {K32} zz{'00' * 15}", f"aes {K32} -",
    f"AES {K32} {'00' * 16}", f"aes  {K32} {'00' * 16}", f" aes {K32} {'00' * 16}",
    f"aesmct {K32} {'00' * 17}",
    f"seal {K32} {IV} -", f"seal {K32} {'00' * 11} - -", f"seal {K32} {IV} 0 -", f"seal {K32} {IV} - g0",
    f"open {K32} {IV} - -  ", f"open {K32} {'00' * 13} - -",
    "extract -", "extract 0 -", "extract - - -",
    f"label {S48} 01 - ", f"label {S48} 01 - x", f"label {S48} 01 - 65536", f"label {S48} 01 - 1000000000",
    f"label {'11' * 47} 01 - 12", f"label {S48} 01 - -1", f"label {S48} 01 - 1.5",
    f"derive {S48} 01 {'00' * 47}", f"derive {S48} 01", f"derive {'11' * 49} 01 {'00' * 48}",
    f"schedule - {'00' * 48}", f"schedule - {'00' * 48} {'00' * 49}",
    "traffic -", f"traffic {S48} {S48}", f"finished {S48}", f"verify-finished {S48} {S48}",
    f"update {'11' * 47}",
    f"seal-records {K32} {IV}", f"seal-records {K32} {IV} 23:00", f"seal-records {K32} {IV} 256:00:0",
    f"seal-records {K32} {IV} 23:00:65536", f"seal-records {K32} {IV} 23:0:0", f"seal-records {K32} {IV} 23:00:0:1",
    f"seal-records {K32} {IV} 23:00:0,", f"seal-records {K32} {IV} x23:00:0",
    f"open-records {K32} {IV} 17030300", f"open-records {K32} {IV} -", f"open-records {K32} {IV} 170303000,",
    f"open-records {K32} {IV} ", f"open-records {'00' * 31} {IV} 1703030000",
    "frame 2 -", "frame - -", "frame 1", "frame 1 0", "fragment - 00", "fragment 1", "fragment 1 0",
    "hello", "-",
    "event 0 1797771600 net-eof", "event x 1 net-eof", "event 0 1 net-input", "event 0 1 bogus -",
    "client-new 00 6578616d706c652e74657374", f"client-new 00 00 {'00' * 32} {'00' * 63} {'00' * 32}",
    "server-new 00 00 00 00", "log-len 0", "log-len x",
    "hs-header", "hs-header 0 1", "parse-extensions", "parse-finished zz", "hybrid-alert 4", "hybrid-alert x",
    "reassemble 0b", "reassemble 0b 0b000001aa,", "reassemble 0b 0b0,00",
    f"msg-finished {'00' * 47}", "msg-finished -", "msg-alert 2", "msg-alert 256 0", "msg-alert 2 x",
    "client-new-used 00 6578616d706c652e74657374", "server-new-used 00 00 00 00",
    "server-config 00 00 00", f"server-from x {'00' * 32} {'00' * 32} {'00' * 32} 00", "server-retire", "state", "state 0",
]
ACCEPTED = [
    (f"aes {K32.upper()} {'00' * 16}", GOOD_ANSWER),
    (f"aes {'aA' * 32} {'Ff' * 16}", None), (f"seal {K32} {IV} - -", None), (f"open {K32} {IV} - -", "fail"),
    ("extract - -", None), (f"label {S48} 01 - 0", "-"), (f"label {S48} - - 0", "refused"),
    (f"derive {S48} - {'00' * 48}", "refused"), (f"seal-records {K32} {IV} ?", "0/16777216"),
    (f"open-records {K32} {IV} x,?", "x 0/0"), ("frame 1 -", "need"), ("fragment 1 -", "-"),
    ("fragment 0 -", "refused"),
    (f"client-new 00 6578616d706c652e74657374 {'00' * 32} {'00' * 64} {'00' * 32}", "refused"),
    (f"server-new 00 00 6578616d706c652e74657374 00 {'00' * 32} {'00' * 32} {'00' * 32} 00", "refused"),
    # The D2 parsers that the engine reaches only through its own paths (review finding 14),
    # with answers written by hand from tls_msg, tls_rec and tls_accept's documented contracts.
    ("hs-header 0b00012c", "11 300"), ("hs-header 14000030ff", "20 48"), ("hs-header 0b0001", "none"),
    ("hs-header -", "none"),
    ("parse-extensions 000000000010000b000908687474702f312e31", "ok 0:- 16:000908687474702f312e31"),
    ("parse-extensions -", "ok"), ("parse-extensions 0000", "alert:50"), ("parse-extensions 00000001", "alert:50"),
    ("parse-finished abababababababababababababababababababababababababababababababababababababababababababababababab", "ok abababababababababababababababababababababababababababababababababababababababababababababababab"), ("parse-finished ababababababababababababababababababababababababababababababababababababababababababababababab", "alert:50"),
    ("parse-finished abababababababababababababababababababababababababababababababababababababababababababababababab00", "alert:50"), ("parse-finished -", "alert:50"),
    ("hybrid-alert 0", "none"), ("hybrid-alert 1", "47"), ("hybrid-alert 2", "80"), ("hybrid-alert 3", "47"),
    ("reassemble 0b 0b000002,aabb", "0 1:0b000002aabb held:0"),
    ("reassemble 0b 0b000001aa0b000001bb", "2:0b000001aa:0b000001bb held:0"),
    ("reassemble 0b 08000000", "alert:10 held:0"), ("reassemble 0b 0b0000", "0 held:1"),
    ("reassemble 0b 0b008005", "alert:50 held:0"), ("reassemble 0b 0b008004", "0 held:1"),
    ("reassemble 0b 0b000001aa08000000", "alert:10 held:0"), ("reassemble 0b -", "0 held:0"),
    ("reassemble 0b14 0b000001aa14000001bb", "2:0b000001aa:14000001bb held:0"),
    (f"msg-finished {'5a' * 48}", "5a" * 48), ("msg-alert 2 40", "0228"), ("msg-alert 1 0", "0100"),
    ("msg-alert 255 255", "ffff"),
    (f"client-new-used 00 6578616d706c652e74657374 {'00' * 32} {'00' * 64} {'00' * 32}", "refused"),
    (f"server-new-used 00 00 6578616d706c652e74657374 00 {'00' * 32} {'00' * 32} {'00' * 32} 00", "refused"),
    ("server-config 00 00 6578616d706c652e74657374 00", "refused"),
    (f"server-from 0 {'00' * 32} {'00' * 32} {'00' * 32} 00", "refused"), ("server-retire 0", "refused"),
]


def main():
    binary = sys.argv[1]
    failures = 0
    for line in MALFORMED:
        status, out = run(binary, [GOOD, line, GOOD])
        if status != 2 or out != [GOOD_ANSWER]:
            print(f"FAIL malformed {line[:80]!r}: status {status}, output {out}")
            failures += 1
    for line, want in ACCEPTED:
        status, out = run(binary, [line, GOOD])
        if status != 0 or len(out) != 2 or out[1] != GOOD_ANSWER or (want is not None and out[0] != want):
            print(f"FAIL accepted {line[:80]!r}: status {status}, output {[o[:60] for o in out]}")
            failures += 1
    for raw in (b"\xff\n", b"aes \xc3\x28\n", b"\x80" * 3 + b"\n", b"seal \xed\xa0\x80\n", b"\xc0\xaf\n"):
        status, out = run_bytes(binary, (GOOD + "\n").encode() + raw + (GOOD + "\n").encode())
        if status != 1 or out != [GOOD_ANSWER]:
            print(f"FAIL not UTF-8 {raw!r}: status {status}, output {out}")
            failures += 1
    status, out = run(binary, ["", GOOD, "", GOOD])
    if status != 0 or out != [GOOD_ANSWER, GOOD_ANSWER]:
        print(f"FAIL empty lines: status {status}, output {out}")
        failures += 1
    status, out = run_bytes(binary, GOOD.encode())
    if status != 0 or out != [GOOD_ANSWER]:
        print(f"FAIL no final newline: status {status}, output {out}")
        failures += 1
    total = len(MALFORMED) + len(ACCEPTED) + 7
    print(f"protocol: {total - failures} of {total} cases behave "
          f"({len(MALFORMED)} malformed → 2, 5 not UTF-8 → 1, {len(ACCEPTED) + 2} accepted)")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
