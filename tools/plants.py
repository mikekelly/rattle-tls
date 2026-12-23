#!/usr/bin/env python3
"""Planted bugs, re-run with their exact replacements, in a disposable worktree only.

    git worktree add --detach /path/to/disposable COMMIT
    python3 tools/plants.py /path/to/disposable docs/plants/RUN.md [ID ...]

For each plant below (all of them, or the IDs given): replace the exact text `old` (which must
occur exactly once) by `new` in `file`, build `target` through the worktree's tools/b (which
checks the compiler's digest and pins Bazel to the CPUs in RATTLE_CPUS when that is set), record
whether the build refused it and the build's diagnostic lines, then restore the file and check it
byte for byte (SHA-256) against the original. The report is Markdown with each replacement
verbatim. The script refuses to run in a main checkout (a `.git` directory): plants never touch
a checkout that other work builds from (the programme's CONVENTIONS).

For a focused diagnostic, set PLANT_ONLY to a Rattle function prefix and give a single plant
ID. This runs the target's .dev trial with --only PREFIX. A trial gives no build verdict.
"""

import hashlib
import os
import subprocess
import sys
import time

# (id, what, file, old, new, target). The texts are exact; `old` must occur once.
PLANTS = [
    # ── D1: AES-256 (W1) ─────────────────────────────────────────────────────────────────────
    ("D1-aes-subword", "AES-256's SubWord at i mod 8 = 4 dropped", "aes/src/lib.rt",
     "    } else if i % 8 == 4 {\n        sub_word(temp)\n", "    } else if i % 8 == 4 {\n        *temp\n", "//aes:aes256"),
    ("D1-aes-sbox", "One S-box table byte, SBOX[0x53] 0xed → 0xee", "aes/src/lib.rt",
     "    0x53, 0xd1, 0x00, 0xed, 0x20,", "    0x53, 0xd1, 0x00, 0xee, 0x20,", "//aes:aes256"),
    ("D1-aes-shiftrows", "ShiftRows of row 3 rotated by 1 instead of 3", "aes/src/lib.rt",
     "        s[0], s[5], s[10], s[15],\n        s[4], s[9], s[14], s[3],\n        s[8], s[13], s[2], s[7],\n        s[12], s[1], s[6], s[11],",
     "        s[0], s[5], s[10], s[7],\n        s[4], s[9], s[14], s[11],\n        s[8], s[13], s[2], s[15],\n        s[12], s[1], s[6], s[3],",
     "//aes:aes256"),
    ("D1-aes-xtimes", "XTIMES's reduction 0x1b → 0x1a", "aes/src/lib.rt",
     "    (b << 1) ^ ((b >> 7) * 0x1b)", "    (b << 1) ^ ((b >> 7) * 0x1a)", "//aes:aes256"),
    ("D1-fips197-affine", "In the twin, the affine constant 0x63 → 0x62", "fips197/specs/Aes.antt",
     "affine_constant = 99", "affine_constant = 98", "//fips197:fips197"),
    # ── D1: AES-256-GCM (W2) ─────────────────────────────────────────────────────────────────
    ("D1-gcm-r", "The GHASH reduction constant R 0xe1 → 0xe0", "gcm/src/lib.rt",
     "const R: u128 = 0xe1000000000000000000000000000000;", "const R: u128 = 0xe0000000000000000000000000000000;", "//gcm:aesgcm"),
    ("D1-gcm-counter", "The data counter starting at J0 instead of J0 + 1 (seal)", "gcm/src/lib.rt",
     "    let mut out = gctr(&rk, iv, 2, plaintext);", "    let mut out = gctr(&rk, iv, 1, plaintext);", "//gcm:aesgcm"),
    ("D1-gcm-tag15", "Only 15 tag bytes compared", "gcm/src/lib.rt",
     "    for j in 0..16usize {\n        diff = diff | (expected[j] ^ received[j]);", "    for j in 0..15usize {\n        diff = diff | (expected[j] ^ received[j]);", "//gcm:aesgcm"),
    ("D1-gcm-early-decrypt", "The guarded decryption called before the tag comparison", "gcm/src/lib.rt",
     "    let expected = compute_tag(&rk, iv, aad, c);\n    let mut diff: u8 = 0;",
     "    let expected = compute_tag(&rk, iv, aad, c);\n    let _early = decrypt_verified(key, &rk, iv, aad, c, received);\n    let mut diff: u8 = 0;",
     "//gcm:aesgcm"),
    ("D1-gcm-lengths", "len(A) and len(C) swapped in the length block", "gcm/src/lib.rt",
     "    let lb = (aad.len() as u128) * 8 * 18446744073709551616 + (c.len() as u128) * 8;",
     "    let lb = (c.len() as u128) * 8 * 18446744073709551616 + (aad.len() as u128) * 8;", "//gcm:aesgcm"),
    ("D1-sp80038d-r", "In the twin, R = 0xe0 · 2^120", "sp80038d/specs/Gcm.antt",
     "R = 225 * 2 ^ 120", "R = 224 * 2 ^ 120", "//sp80038d:sp80038d"),
    # ── D1: the key schedule (W3) ─────────────────────────────────────────────────────────────
    ("D1-keys-tls13space", "\"tls13\" without its space in HkdfLabel (0x20 → 0x00)", "keys/src/lib.rt",
     "    let prefix: [u8; 6] = [116, 108, 115, 49, 51, 32];", "    let prefix: [u8; 6] = [116, 108, 115, 49, 51, 0];", "//keys:tls13keys"),
    ("D1-keys-derive-false", "`derive_secret` always returning false", "keys/src/lib.rt",
     "    expand_label_48(secret, label, transcript_hash, out);\n    true\n}",
     "    expand_label_48(secret, label, transcript_hash, out);\n    false\n}", "//keys:tls13keys"),
    ("D1-keys-counter0", "Expand's counter byte 0 instead of 1", "keys/src/lib.rt",
     "    append(&mut input, context);\n    input.push(1u8);", "    append(&mut input, context);\n    input.push(0u8);", "//keys:tls13keys"),
    ("D1-keys-finished47", "`verify_finished` comparing 47 bytes", "keys/src/lib.rt",
     "    while i < 48 {\n        diff = diff | (expected[i] ^ received[i]);", "    while i < 47 {\n        diff = diff | (expected[i] ^ received[i]);", "//keys:tls13keys"),
    ("D1-rfc9846keys-derived", "In the twin, the label \"derived\" misspelt \"dervied\"", "rfc9846/keys/specs/KeySchedule.antt",
     "label_derived = [ 100, 101, 114, 105, 118, 101, 100 ]", "label_derived = [ 100, 101, 114, 118, 105, 101, 100 ]", "//rfc9846/keys:rfc9846keys"),
    # ── D1: record protection (W4, and the D1 review) ─────────────────────────────────────────
    ("D1-record-seq", "A successful open not incrementing the sequence number", "record/src/lib.rt",
     "                self.seq += 1;\n                Ok((content_type, content))", "                Ok((content_type, content))", "//record:tls13record"),
    ("D1-record-nonce-offset", "The sequence number XORed into IV bytes 0–7 instead of 4–11", "record/src/lib.rt",
     "        iv[0],\n        iv[1],\n        iv[2],\n        iv[3],\n        iv[4] ^ ((seq >> 56) as u8),\n        iv[5] ^ (((seq >> 48) % 256) as u8),\n        iv[6] ^ (((seq >> 40) % 256) as u8),\n        iv[7] ^ (((seq >> 32) % 256) as u8),\n        iv[8] ^ (((seq >> 24) % 256) as u8),\n        iv[9] ^ (((seq >> 16) % 256) as u8),\n        iv[10] ^ (((seq >> 8) % 256) as u8),\n        iv[11] ^ ((seq % 256) as u8),",
     "        iv[0] ^ ((seq >> 56) as u8),\n        iv[1] ^ (((seq >> 48) % 256) as u8),\n        iv[2] ^ (((seq >> 40) % 256) as u8),\n        iv[3] ^ (((seq >> 32) % 256) as u8),\n        iv[4] ^ (((seq >> 24) % 256) as u8),\n        iv[5] ^ (((seq >> 16) % 256) as u8),\n        iv[6] ^ (((seq >> 8) % 256) as u8),\n        iv[7] ^ ((seq % 256) as u8),\n        iv[8],\n        iv[9],\n        iv[10],\n        iv[11],",
     "//record:tls13record"),
    ("D1-record-unpad-front", "The padding scan from the front", "record/src/lib.rt",
     "    let mut end = text.len();\n    'scan: while end > 0 && text[end - 1] == 0 {\n        end -= 1;\n    }",
     "    let mut end = 0;\n    'scan: while end < text.len() && text[end] != 0 {\n        end += 1;\n    }", "//record:tls13record"),
    ("D1-record-unpad-content", "The padding scan's content off by one (the type byte kept in the content)", "record/src/lib.rt",
     "    content.extend_from_slice(&text[..end - 1]);", "    content.extend_from_slice(&text[..end]);", "//record:tls13record"),
    ("D1-record-unpad-early", "The padding scan stopping one byte early (byte 0 never examined)", "record/src/lib.rt",
     "    'scan: while end > 0 && text[end - 1] == 0 {", "    'scan: while end > 1 && text[end - 1] == 0 {", "//record:tls13record"),
    ("D1-record-overflow-ge", "`>=` for `>` at 2^14 + 256 in open", "record/src/lib.rt",
     "        if len > MAX_CIPHER {\n            self.closed = true;\n            return Err(OpenError::Alert(Alert::RecordOverflow));",
     "        if len >= MAX_CIPHER {\n            self.closed = true;\n            return Err(OpenError::Alert(Alert::RecordOverflow));", "//record:tls13record"),
    ("D1-rfc9846record-padded-seq", "In the twin, the padded sequence number with its zeros last", "rfc9846/record/specs/Record.antt",
     "    [ 0, 0, 0, 0,\n      seq / 2 ^ 56 % 256, seq / 2 ^ 48 % 256, seq / 2 ^ 40 % 256, seq / 2 ^ 32 % 256,\n      seq / 2 ^ 24 % 256, seq / 2 ^ 16 % 256, seq / 2 ^ 8 % 256, seq % 256 ]",
     "    [ seq / 2 ^ 56 % 256, seq / 2 ^ 48 % 256, seq / 2 ^ 40 % 256, seq / 2 ^ 32 % 256,\n      seq / 2 ^ 24 % 256, seq / 2 ^ 16 % 256, seq / 2 ^ 8 % 256, seq % 256,\n      0, 0, 0, 0 ]",
     "//rfc9846/record:rfc9846record"),
    # ── M6 (roadmap item 6): the failure origin, the counts, the server's Extends ────────────
    ("M6-eof-origin", "Transport EOF recorded as a local failure", "tls/engine/src/lib.rt",
     "                    self.fail(0, false, FailOrigin::TransportEof, actions);",
     "                    self.fail(0, false, FailOrigin::Local, actions);", "//tls/engine:tls_engine"),
    ("M6-peer-origin", "The peer's fatal alert recorded as our refusal of the record", "tls/engine/src/lib.rt",
     "            self.fail(desc, false, FailOrigin::PeerAlert, actions);",
     "            self.fail(desc, false, FailOrigin::RefusedRecord, actions);", "//tls/engine:tls_engine"),
    ("M6-message-phase", "A refused message recorded with the phase Connected instead of the one it arrived in", "tls/engine/src/lib.rt",
     "                        self.fail(a, true, FailOrigin::RefusedMessage(ph), actions);",
     "                        self.fail(a, true, FailOrigin::RefusedMessage(Phase::Connected), actions);", "//tls/engine:tls_engine"),
    ("M6-unrecorded", "A failure not recorded (Fail emitted, failure left None)", "tls/engine/src/lib.rt",
     "            self.failure = Some(Failure { origin, alert: code });",
     "            self.failure = None;", "//tls/engine:tls_engine"),
    ("M6-rx-off", "The delivered count one more than the AppData bytes", "tls/engine/src/lib.rt",
     "        self.rx = rx.wrapping_add(n);", "        self.rx = rx.wrapping_add(n).wrapping_add(1);", "//tls/engine:tls_engine"),
    ("M6-tx-any", "The accepted count advanced by every event's consumption", "tls/engine/src/lib.rt",
     "        if sending {\n            self.tx = tx.wrapping_add(consumed as u64);",
     "        if true {\n            self.tx = tx.wrapping_add(consumed as u64);", "//tls/engine:tls_engine"),
    ("M6-send-half", "AppSend reporting half of what it consumed", "tls/engine/src/lib.rt",
     "            self.failure = Some(Failure { origin: FailOrigin::Local, alert: 80 });\n        }\n        n\n",
     "            self.failure = Some(Failure { origin: FailOrigin::Local, alert: 80 });\n        }\n        n / 2\n", "//tls/engine:tls_engine"),
    ("M6-server-th", "The server's transcript dropped when it retires", "tls/engine/src/lib.rt",
     "    s.phase = Phase::AwaitServerHello;\n    s.entropy = None;",
     "    s.phase = Phase::AwaitServerHello;\n    s.th = Transcript::new();\n    s.entropy = None;", "//tls/engine:tls_engine"),
    # ── HIST (roadmap item 9): the client's history, the read epoch, I3 (3) and (4) ──────────
    ("HIST-validated-at", "The validation time recorded as 0 instead of the validating step's now", "tls/engine/src/lib.rt",
     "            c.validated_at = now;", "            c.validated_at = 0;", "//tls/engine:tls_engine"),
    ("HIST-cert-scheme", "The certificate scheme taken from ML-DSA-65 instead of the validated leaf", "tls/engine/src/lib.rt",
     "            c.cert_scheme = cert_scheme_of(peer.leaf_der());", "            c.cert_scheme = scheme_of_alg(65);", "//tls/engine:tls_engine"),
    ("HIST-ch-transcript", "The transcript started with our random instead of our ClientHello", "tls/engine/src/lib.rt",
     "                    th.absorb(ch.as_slice());", "                    th.absorb(&e.random);", "//tls/engine:tls_engine"),
    ("HIST-share-zero", "The ClientHello's share all zeros instead of the kept private state's", "tls/engine/src/lib.rt",
     "client_hello(&e.random, &kex.share, cfg.expected.as_slice())", "client_hello(&e.random, &[0u8; 1216], cfg.expected.as_slice())", "//tls/engine:tls_engine"),
    ("HIST-deliver-omit", "One-byte application records admitted but not delivered", "tls/engine/src/lib.rt",
     "                if d.len() > 0 {", "                if d.len() > 1 {", "//tls/engine:tls_engine"),
    ("HIST-read-key", "The client reading application data under its own application key", "tls/engine/src/lib.rt",
     "            set_read(conn, protection(&app.server_key, &app.server_iv), at_end);",
     "            set_read(conn, protection(&app.client_key, &app.client_iv), at_end);", "//tls/engine:tls_engine"),
    ("HIST-complete-fail", "A step that completes and then fails", "tls/engine/src/lib.rt",
     "            if !was && self.conn.complete {\n                return;",
     "            if !was && self.conn.complete {\n                self.fail(80, false, FailOrigin::Local, actions);\n                return;", "//tls/engine:tls_engine"),
    ("HIST-client-group-const", "The client's group from the constant 0x11EC instead of the ServerHello (D2's neither plant)", "tls/engine/src/lib.rt",
     "            c.group = group;", "            c.group = 0x11EC;", "//tls/engine:tls_engine"),
    # ── HIST, the server mirror ──────────────────────────────────────────────────────────────
    ("HIST-server-cv-index", "The server's CertificateVerify index 1 instead of its log entry's", "tls/engine/src/lib.rt",
     "            s.cv_index = auth.cv_index;", "            s.cv_index = 1;", "//tls/engine:tls_engine"),
    ("HIST-server-sni-config", "The server facts' SNI from the configured name instead of the accepted ClientHello's", "tls/engine/src/lib.rt",
     "                sni: copy(s.sni.as_slice()),", "                sni: copy(s.cfg.name.as_slice()),", "//tls/engine:tls_engine"),
    ("HIST-server-alpn-const", "The server state's ALPN from the constant http/1.1 (D2's neither plant)", "tls/engine/src/lib.rt",
     "            s.alpn = protocol;", "            s.alpn = copy(b\"http/1.1\");", "//tls/engine:tls_engine"),
    ("HIST-server-cvscheme-const", "The server state's CertificateVerify scheme from the constant 0x0905 (D2's neither plant)", "tls/engine/src/lib.rt",
     "            s.cv_scheme = cv_scheme;", "            s.cv_scheme = 0x0905;", "//tls/engine:tls_engine"),
    # ── HIST, the handshake input through both step contracts and over runs ─────────────────
    ("WIRE-held", "The engine discards held handshake bytes at the end of each step", "tls/engine/src/lib.rt",
     "        self.end();\n        let n = app_bytes(actions.as_slice());",
     "        self.end();\n        self.reasm = Reassembler::new();\n        let n = app_bytes(actions.as_slice());", "//tls/engine:tls_engine"),
    ("WIRE-run", "The run counts all offered input, including the unconsumed suffix", "tls/engine/lemmas/Wire.antt",
     "consumed-wire (s ∷ ss) = take s.1 (evbytes s.0) ++ consumed-wire ss",
     "consumed-wire (s ∷ ss) = evbytes s.0 ++ consumed-wire ss", "//tls/engine:tls_engine"),
    ("WIRE-start", "The client's initial reassembly buffer is claimed to hold a byte", "tls/engine/src/lib.rt",
     "(specs.mphase result.e.m ≡ acc.AwaitServerHello) × (result.e.reasm ≡ [])",
     "(specs.mphase result.e.m ≡ acc.AwaitServerHello) × (result.e.reasm ≡ [ 0 ])", "//tls/engine:tls_engine"),
    # ── HIST, message boundaries and completion facts ──────────────────────────────────────
    ("MATCH-role", "A server completion reports the client role", "tls/engine/src/lib.rt",
     "                role: TlsRole::Server,", "                role: TlsRole::Client,", "//tls/engine:tls_engine"),
    ("MATCH-client", "The client witness swaps Certificate and CertificateVerify", "tls/engine/specs/Lib.antt",
     "(true, w.ee), (true, w.cert), (true, w.cv), (true, w.sfin)",
     "(true, w.ee), (true, w.cv), (true, w.cert), (true, w.sfin)", "//tls/engine:tls_engine"),
    ("MATCH-server", "The server witness counts its own Finished as received", "tls/engine/specs/Lib.antt",
     "server_segments w = server_flight w ++ [ (true, w.cfin) ]",
     "server_segments w = server_flight w ++ [ (true, w.sfin), (true, w.cfin) ]", "//tls/engine:tls_engine"),
    ("MATCH-run", "The history counts offered but unconsumed network bytes", "tls/engine/lemmas/Wire.antt",
     "trace-input (s ∷ ss) = take s.1 (evbytes s.0) ++ trace-input ss",
     "trace-input (s ∷ ss) = evbytes s.0 ++ trace-input ss", "//tls/engine:tls_engine"),
    # ── HIST, outbound flights and write acknowledgements ─────────────────────────────────
    ("FLIGHT-hello", "The ClientHello is framed with version 0x0303", "tls/engine/src/lib.rt",
     "conn.accept(22, 1, ch.as_slice())", "conn.accept(22, 3, ch.as_slice())", "//tls/engine:tls_engine"),
    ("FLIGHT-epoch", "The client output witness uses the server handshake epoch", "tls/engine/specs/Lib.antt",
     "Seals (fresh u.h.client_key u.h.client_iv) x u.cfin", "Seals (fresh u.h.server_key u.h.server_iv) x u.cfin", "//tls/engine:tls_engine"),
    ("FLIGHT-condition", "The server output witness reverses the CCS condition", "tls/engine/specs/Lib.antt",
     "elim (ltb 0 (length sid)) [ true ↦ Plain 20", "elim (eqb 0 (length sid)) [ true ↦ Plain 20", "//tls/engine:tls_engine"),
    ("FLIGHT-server", "The server queues CertificateVerify in place of its Certificate", "tls/engine/src/lib.rt",
     "if !conn.accept(22, 3, cert)", "if !conn.accept(22, 3, cv)", "//tls/engine:tls_engine"),
    ("FLIGHT-written", "The history counts the entire queue for a partial write", "tls/engine/specs/Lib.antt",
     "paid (ENetWriteCompleted k) c = take k c.queue", "paid (ENetWriteCompleted k) c = c.queue", "//tls/engine:tls_engine"),
]


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def diagnostic(text):
    keep = [l for l in text.splitlines()
            if l.startswith("error") or l.lstrip().startswith("-->") or "goal " in l or "differ" in l or "found no proof" in l or "expected" in l]
    return keep[:14]


def main():
    wt, out = os.path.abspath(sys.argv[1]), sys.argv[2]
    only = set(sys.argv[3:])
    prefix = os.environ.get("PLANT_ONLY")
    if prefix and (len(only) != 1 or not only.issubset({plant[0] for plant in PLANTS})):
        raise SystemExit("plants.py: PLANT_ONLY needs a single known plant ID")
    if not os.path.isfile(os.path.join(wt, ".git")):
        raise SystemExit("plants.py: refusing: not a linked (disposable) worktree")
    rows = []
    for pid, what, f, old, new, target in PLANTS:
        if only and pid not in only:
            continue
        path = os.path.join(wt, f)
        before = sha(path)
        text = open(path).read()
        if text.count(old) != 1:
            rows.append((pid, what, f, old, new, target, "NOT APPLIED", [f"`old` occurs {text.count(old)} times"], before))
            continue
        jobs = f"--jobs={os.environ.get('PLANT_JOBS', '4')}"
        command = ["tools/b", "build", jobs, target]
        if prefix:
            command = ["tools/b", "run", jobs, target + ".dev", "--", "--only", prefix]
            target = " ".join(command)
        try:
            open(path, "w").write(text.replace(old, new))
            t0 = time.time()
            r = subprocess.run(command, cwd=wt, capture_output=True, text=True)
            secs = time.time() - t0
        finally:
            open(path, "w").write(text)
            if sha(path) != before:
                raise SystemExit(f"plants.py: {f} not restored after {pid}")
        outcome = "refused" if r.returncode != 0 else "ACCEPTED"
        if prefix:
            if r.returncode != 0 and "error:" not in r.stdout + r.stderr:
                raise SystemExit(f"plants.py: {pid} trial failed without a proof diagnostic\n{r.stdout}{r.stderr}")
            outcome = "trial refused" if r.returncode != 0 else "trial passed"
        rows.append((pid, what, f, old, new, target, f"{outcome} ({secs:.0f} s)", diagnostic(r.stdout + r.stderr), before))
        print(f"{pid}: {outcome}", flush=True)
    with open(out, "w") as o:
        o.write(f"# Planted bugs re-run with exact replacements\n\nWorktree at `{subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=wt, capture_output=True, text=True).stdout.strip()}`; "
                f"each file restored byte for byte (SHA-256) after its plant. Generated by `tools/plants.py`.\n\n")
        for pid, what, f, old, new, target, outcome, diag, before in rows:
            o.write(f"## {pid}: {what}\n\n- file: `{f}` (SHA-256 {before[:16]}… before and after)\n- target: `{target}`\n- outcome: **{outcome}**\n\n")
            o.write("Replaced:\n\n```\n" + old + "\n```\n\nby:\n\n```\n" + new + "\n```\n\nDiagnostic:\n\n```\n" + "\n".join(diag) + "\n```\n\n")


if __name__ == "__main__":
    main()
