"""Random requests to tlscli, compared with Python's `cryptography` 46 over OpenSSL 3.5.5
(AESGCM, HMAC, HKDFExpand) and with tests/model.py, an independent model of RFC 9846 §5 and
§7 written over them.

    python3 -I tests/differential.py bazel-bin/cli/tlscli COUNT SEED

Per seed, COUNT requests of each kind:
- `seal` and `open` with random keys and IVs, additional data of 0 to 300 bytes and texts of
  0 to 600 bytes, clustered at the block boundaries (15, 16, 17, 31, 32, 33 bytes...), and a
  few of 16 KiB + 1; each sealed text is also opened, and opened again with one random bit of
  the ciphertext, the tag, the additional data or the IV flipped, which must fail;
- `extract`, `label` (labels of 1 to 249 bytes, contexts of 0 to 255, lengths 0 to 48; and
  refusals for an empty label, a 250-byte label, a 256-byte context and lengths over 48), `derive`, `traffic`, `finished`, `update`, and `schedule`
  with shared secrets of 64 bytes (X25519MLKEM768's) and of 0 to 100 bytes;
- `seal-records`/`open-records` sessions of 1 to 6 records with random types, contents and
  padding up to the 2^14 + 1 limit, opened in order; and `verify-finished` with the right MAC,
  one with a flipped bit, a short one, and a 49-byte one with the right 48-byte prefix;
  `derive` with labels of 249 and 250 bytes.
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from driver import answers, check, hx  # noqa: E402
import model  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

SIZES = [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 255, 256, 257]


def size(rng, top):
    if rng.random() < 0.5:
        return rng.choice([s for s in SIZES if s <= top])
    return rng.randint(0, top)


def open_answer(result):
    return "fail" if result is None else f"ok {hx(result)}"


def main():
    binary, count, seed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    rng = random.Random(seed)
    rb = lambda n: bytes(rng.getrandbits(8) for _ in range(n))  # noqa: E731
    lines, wanted, labels = [], [], []

    def add(line, want, label):
        lines.append(line)
        wanted.append(want)
        labels.append(label)

    for i in range(count):
        key, iv = rb(32), rb(12)
        aad = rb(size(rng, 300))
        pt = rb(16385 if i % 97 == 0 else size(rng, 600))
        sealed = AESGCM(key).encrypt(iv, pt, aad)
        add(f"seal {key.hex()} {iv.hex()} {hx(aad)} {hx(pt)}", sealed.hex(), f"seal {i}")
        add(f"open {key.hex()} {iv.hex()} {hx(aad)} {hx(sealed)}", f"ok {hx(pt)}", f"open {i}")
        where = rng.choice(["body", "aad", "iv"] if aad else ["body", "iv"])
        k_aad, k_iv, k_sealed = aad, iv, sealed
        if where == "body":
            b = rng.randrange(len(sealed) * 8)
            k_sealed = bytearray(sealed)
            k_sealed[b // 8] ^= 1 << (b % 8)
            k_sealed = bytes(k_sealed)
        elif where == "aad":
            b = rng.randrange(len(aad) * 8)
            k_aad = bytearray(aad)
            k_aad[b // 8] ^= 1 << (b % 8)
            k_aad = bytes(k_aad)
        else:
            b = rng.randrange(96)
            k_iv = bytearray(iv)
            k_iv[b // 8] ^= 1 << (b % 8)
            k_iv = bytes(k_iv)
        add(f"open {key.hex()} {k_iv.hex()} {hx(k_aad)} {hx(k_sealed)}", "fail", f"open flipped {where} {i}")
        if i % 50 == 0:  # shorter than a tag
            add(f"open {key.hex()} {iv.hex()} {hx(aad)} {hx(rb(rng.randint(0, 15)))}", "fail", f"short {i}")

        secret = rb(48)
        salt, ikm = rb(size(rng, 200)), rb(size(rng, 200))
        add(f"extract {hx(salt)} {hx(ikm)}", model.extract(salt, ikm).hex(), f"extract {i}")
        label = rb(rng.choice([1, 5, 12, 249, rng.randint(1, 249)]))
        context = rb(rng.choice([0, 1, 48, 255, rng.randint(0, 255)]))
        n = rng.choice([0, 1, 12, 32, 48, rng.randint(0, 48)])
        add(f"label {secret.hex()} {hx(label)} {hx(context)} {n}",
            hx(model.expand_label(secret, label, context, n)), f"label {i}")
        bad = rng.choice(["label", "context", "length", "empty"])
        if bad == "empty":
            add(f"label {secret.hex()} - {hx(context)} {n}", "refused", f"empty label {i}")
            add(f"derive {secret.hex()} - {rb(48).hex()}", "refused", f"derive empty label {i}")
        elif bad == "label":
            add(f"label {secret.hex()} {hx(rb(250))} {hx(context)} {n}", "refused", f"label too long {i}")
        elif bad == "context":
            add(f"label {secret.hex()} {hx(label)} {hx(rb(256))} {n}", "refused", f"context too long {i}")
        else:
            add(f"label {secret.hex()} {hx(label)} {hx(context)} {rng.randint(49, 300)}", "refused", f"length {i}")
        th = rb(48)
        add(f"derive {secret.hex()} {hx(label)} {th.hex()}", model.derive_secret(secret, label, th).hex(), f"derive {i}")
        k, v = model.traffic(secret)
        add(f"traffic {secret.hex()}", f"{k.hex()} {v.hex()}", f"traffic {i}")
        fk, vd = model.finished(secret, th)
        add(f"finished {secret.hex()} {th.hex()}", f"{fk.hex()} {vd.hex()}", f"finished {i}")
        add(f"update {secret.hex()}", model.next_secret(secret).hex(), f"update {i}")
        shared = rb(64 if i % 2 == 0 else rng.randint(0, 100))
        h1, h2 = rb(48), rb(48)
        add(f"schedule {hx(shared)} {h1.hex()} {h2.hex()}",
            " ".join(x.hex() for x in model.schedule(shared, h1, h2)), f"schedule {i}")

        key, iv = rb(32), rb(12)
        sender, receiver = model.Direction(key, iv), model.Direction(key, iv)
        items, records, want_seal, want_open = [], [], [], []
        for _ in range(rng.randint(1, 6)):
            ctype = rng.choice([21, 22, 23, 23, 20, 0])
            content = rb(2 if ctype == 21 and rng.random() < 0.7 else
                         rng.choice([0, 1, 2, 100, rng.randint(0, 2000), 16384, 16385]))
            pad = rng.choice([0, 0, 1, 255, rng.randint(0, 300), 16384 - len(content), 16385 - len(content)])
            pad = max(pad, 0)
            items.append(f"{ctype}:{hx(content)}:{pad}")
            rec = sender.seal(ctype, content, pad)
            want_seal.append(model.show(rec))
            if isinstance(rec, bytes):
                records.append(rec)
                want_open.append(model.show(receiver.open(rec)))
        add(f"seal-records {key.hex()} {iv.hex()} {','.join(items)}", " ".join(want_seal), f"seal-records {i}")
        if records:
            add(f"open-records {key.hex()} {iv.hex()} {','.join(r.hex() for r in records)}",
                " ".join(want_open), f"open-records {i}")
        # verify_finished: the right MAC, a MAC with one bit flipped, and a short one.
        fk, vd = model.finished(secret, th)
        bad = bytearray(vd)
        bad[rng.randrange(48)] ^= 1 << rng.randrange(8)
        add(f"verify-finished {fk.hex()} {th.hex()} {vd.hex()}", "true", f"verify-finished {i}")
        add(f"verify-finished {fk.hex()} {th.hex()} {bytes(bad).hex()}", "false", f"verify-finished bad {i}")
        add(f"verify-finished {fk.hex()} {th.hex()} {hx(vd[:rng.randint(0, 47)])}", "false", f"verify-finished short {i}")
        add(f"verify-finished {fk.hex()} {th.hex()} {(vd + rb(1)).hex()}", "false", f"verify-finished 49 bytes {i}")
        add(f"derive {secret.hex()} {rb(250).hex()} {th.hex()}", "refused", f"derive 250-byte label {i}")
        add(f"derive {secret.hex()} {rb(249).hex()} {th.hex()}", None, f"derive 249-byte label {i}")
        wanted[-1] = model.derive_secret(secret, bytes.fromhex(lines[-1].split()[2]), th).hex()
    out = answers(binary, lines)
    check(f"differential (seed {seed})", lines, wanted, out, labels)


if __name__ == "__main__":
    main()
