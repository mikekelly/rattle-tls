"""Wycheproof's AES-GCM tests (testdata/wycheproof/aes_gcm_test.json) through tlscli.

    python3 -I tests/wycheproof.py bazel-bin/cli/tlscli

The groups with keySize 256, ivSize 96 and tagSize 128 are run; the others (other key sizes,
and IVs of other lengths, which this library's types cannot express) are skipped and counted.
A valid test must seal to ct ‖ tag exactly and open back to msg. An invalid test (a modified
tag, ciphertext or IV flagged in its `flags`) must fail to open; its seal is not compared.
"""

import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from driver import answers, check, hx  # noqa: E402

DATA = os.path.join(HERE, "..", "testdata", "wycheproof", "aes_gcm_test.json")


def main():
    binary = sys.argv[1]
    with open(DATA) as f:
        data = json.load(f)
    lines, wanted, labels = [], [], []
    counts = collections.Counter()
    for g in data["testGroups"]:
        for t in g["tests"]:
            if (g["keySize"], g["ivSize"], g["tagSize"]) != (256, 96, 128):
                counts["skipped"] += 1
                continue
            key, iv = t["key"], t["iv"]
            aad, msg, ct, tag = (bytes.fromhex(t[k]) for k in ("aad", "msg", "ct", "tag"))
            if t["result"] == "valid":
                lines.append(f"seal {key} {iv} {hx(aad)} {hx(msg)}")
                wanted.append((ct + tag).hex())
                labels.append(f"tcId {t['tcId']} seal")
                lines.append(f"open {key} {iv} {hx(aad)} {hx(ct + tag)}")
                wanted.append(f"ok {hx(msg)}")
                labels.append(f"tcId {t['tcId']} open")
                counts["valid"] += 1
            else:
                assert t["result"] == "invalid" and t["flags"] == ["ModifiedTag"], t["tcId"]
                lines.append(f"open {key} {iv} {hx(aad)} {hx(ct + tag)}")
                wanted.append("fail")
                labels.append(f"tcId {t['tcId']} open ({','.join(t['flags'])})")
                counts["invalid"] += 1
    assert dict(counts) == {"valid": 39, "invalid": 27, "skipped": 250}, counts
    out = answers(binary, lines)
    check("wycheproof", lines, wanted, out, labels)
    print("wycheproof: " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))


if __name__ == "__main__":
    main()
