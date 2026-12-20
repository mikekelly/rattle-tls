"""AES-256 block encryption through the tlscli driver, against NIST's known answers.

    python3 -I tests/aes_kat.py bazel-bin/cli/tlscli

- FIPS 197 (2001) Appendix C.3, the AES-256 example, typed from the standard (the 2023
  update replaced its Appendix C examples with a pointer to NIST's example files).
- NIST AESAVS (testdata/cavp/KAT_AES.zip): every ENCRYPT record of ECBGFSbox256.rsp,
  ECBKeySbox256.rsp, ECBVarKey256.rsp and ECBVarTxt256.rsp (the DECRYPT records test the
  inverse cipher, which this library does not have; they are skipped and counted).
- NIST AESAVS Monte Carlo test (testdata/cavp/aesmct.zip, ECBMCT256.rsp): the 100 ENCRYPT
  checkpoints, each of which the driver's `aesmct` computes from the first record's key and
  plaintext (AESAVS §6.4.1: 1,000 encryptions per checkpoint, then the next key is the key
  XOR the last 32 bytes of the last two ciphertexts).
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
from driver import answers, check  # noqa: E402
import nist  # noqa: E402

# FIPS 197 Appendix C.3 (AES-256, Nk = 8, Nr = 14).
C3_KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
C3_IN = "00112233445566778899aabbccddeeff"
C3_OUT = "8ea2b7ca516745bfeafc49904b496089"


def main():
    binary = sys.argv[1]
    lines, wanted, labels = [f"aes {C3_KEY} {C3_IN}"], [C3_OUT], ["FIPS 197 C.3"]
    skipped = 0
    expected = {"ECBGFSbox256.rsp": 5, "ECBKeySbox256.rsp": 16, "ECBVarKey256.rsp": 256, "ECBVarTxt256.rsp": 128}
    for name in expected:
        n = 0
        for r in nist.rsp(name):
            if r.get("section") != "ENCRYPT":
                skipped += 1
                continue
            n += 1
            lines.append(f"aes {r['KEY'].lower()} {r['PLAINTEXT'].lower()}")
            wanted.append(r["CIPHERTEXT"].lower())
            labels.append(f"{name} {r['COUNT']}")
        assert n == expected[name], (name, n)
    assert skipped == 405, skipped
    mct = [r for r in nist.rsp("ECBMCT256.rsp") if r.get("section") == "ENCRYPT"]
    assert len(mct) == 100, len(mct)
    lines.append(f"aesmct {mct[0]['KEY'].lower()} {mct[0]['PLAINTEXT'].lower()}")
    wanted.append(" ".join(r["CIPHERTEXT"].lower() for r in mct))
    labels.append("ECBMCT256.rsp 100 checkpoints")
    out = answers(binary, lines)
    n = check("aes_kat", lines, wanted, out, labels)
    print(f"aes_kat: {n - 2} AESAVS ECB encrypt KATs, FIPS 197 C.3, and 100 MCT checkpoints agree; "
          f"{skipped} DECRYPT records skipped (no inverse cipher)")


if __name__ == "__main__":
    main()
