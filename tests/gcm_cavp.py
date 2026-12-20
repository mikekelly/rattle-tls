"""AES-256-GCM through the tlscli driver, against NIST CAVP's GCM vectors.

    python3 -I tests/gcm_cavp.py bazel-bin/cli/tlscli

testdata/cavp/gcmtestvectors.zip: gcmEncryptExtIV256.rsp (seal) and gcmDecrypt256.rsp (open),
the records with IVlen = 96 and Taglen = 128, the only IV and tag lengths this library (and
TLS 1.3) takes. The others are skipped and counted. A seal must give CT ‖ Tag exactly. An open
must give PT exactly when the record has no FAIL flag, and fail when it has one.
"""

import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
from driver import answers, check, hx  # noqa: E402
import nist  # noqa: E402


def main():
    binary = sys.argv[1]
    lines, wanted, labels = [], [], []
    counts = collections.Counter()
    for r in nist.rsp("gcmEncryptExtIV256.rsp"):
        if r["IVlen"] != "96" or r["Taglen"] != "128":
            counts["encrypt skipped"] += 1
            continue
        key, iv = r["Key"], r["IV"]
        aad, pt, ct, tag = (bytes.fromhex(r[k]) for k in ("AAD", "PT", "CT", "Tag"))
        lines.append(f"seal {key} {iv} {hx(aad)} {hx(pt)}")
        wanted.append((ct + tag).hex())
        labels.append(f"encrypt PTlen={r['PTlen']} AADlen={r['AADlen']} Count={r['Count']}")
        counts["encrypt"] += 1
    for r in nist.rsp("gcmDecrypt256.rsp"):
        if r["IVlen"] != "96" or r["Taglen"] != "128":
            counts["decrypt skipped"] += 1
            continue
        key, iv = r["Key"], r["IV"]
        aad, ct, tag = (bytes.fromhex(r[k]) for k in ("AAD", "CT", "Tag"))
        lines.append(f"open {key} {iv} {hx(aad)} {hx(ct + tag)}")
        if "FAIL" in r:
            wanted.append("fail")
            counts["decrypt FAIL"] += 1
        else:
            wanted.append(f"ok {hx(bytes.fromhex(r['PT']))}")
            counts["decrypt pass"] += 1
        labels.append(f"decrypt PTlen={r['PTlen']} AADlen={r['AADlen']} Count={r['Count']}")
    assert dict(counts) == {"encrypt": 375, "encrypt skipped": 7500, "decrypt pass": 184,
                            "decrypt FAIL": 191, "decrypt skipped": 7500}, counts
    out = answers(binary, lines)
    check("gcm_cavp", lines, wanted, out, labels)
    print("gcm_cavp: " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))


if __name__ == "__main__":
    main()
