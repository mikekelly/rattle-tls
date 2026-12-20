# Reviews

## 1. Plan review (D1 and D2 outline), 20 December 2026

Reviewer: Astra (gpt-6.3-astra, reasoning effort high), headless and read-only through Codex
CLI 0.179.0, on `docs/PLAN.md` as first written (scaffolding only, nothing built). The question,
the event log and the full verdict are in `rattle/logs/astra-tls-plan/` (`question.md`,
`events.jsonl`, `verdict.md`), outside this repository.

**Verdict: revise.** Approve the architecture and the D1/D2 division; revise the frozen
contracts before dispatching the four workers. The reviewer recounted the selected vectors
(405 AES KATs, 100 MCT checkpoints, 375 + 375 GCM with 191 FAIL, 66 Wycheproof with 39 valid
and 27 invalid), reproduced the trace's two transcript hashes from the pinned captures, and
confirmed the vendored Verilith files match the donor byte for byte.

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1 | `expand_label`/`derive_secret` contracts incomplete: label must be 1–249 bytes, Expand's PRK at least HashLen, `derive_secret` could always fail | must-fix | **Adopted.** Secrets are `[u8; 48]`; success ↔ 1 ≤ label ≤ 249, context ≤ 255, output ≤ 48; failure leaves the output; `derive_secret` states equality with Expand-Label of the supplied hash, the messages form a corollary. Expand documented as deliberately one block (PLAN §4) |
| 2 | Alert records must carry exactly 2 content bytes | must-fix | **Adopted** (seal refuses; open: 0 bytes `unexpected_message`, 1 or > 2 `decode_error`) |
| 3 | `split_record` needs an exact contract and the 2^14 plaintext limit | must-fix | **Adopted**: `split_record(buffer, protected)`, exact order of outcomes, total consumed, suffix-independence lemma |
| 4 | `fragment`'s postcondition impossible for max = 0; success too weak | must-fix | **Adopted**: `Option`, `None` iff max = 0 or > 2^14, exact chunking twin |
| 5 | Separate local refusal, authentication failure and terminal state | must-fix | **Adopted**: `SealError {Closed, InvalidRecord, KeyLimit}`, `OpenError {Alert, Closed, Exhausted}`, the transition table of PLAN §4, exact constructor, `.now` in clauses; D2 must close both directions |
| 6 | Freeze the key-usage policy with its transition out | must-fix | **Adopted**: at most 2^24 seals per key, `seals_left()` and `sequence()` with contracts, D2 starts KeyUpdate/closure with one record left; receive not limited; epoch count is D2's |
| 7 | AES block contract conditional on a key witness | must-fix | **Adopted**: two-layer twin, `encrypt_block` ensures `cipher_expanded rk input` |
| 8 | W3's and W4's twins share a crate, tying W3 to the GCM chain | must-fix | **Adopted**: `rfc9846keys` (fips180 only) and `rfc9846record` (sp80038d); W2 delivers the complete GCM outcome twin and contracts first |
| 9 | FIPS 197 transcription details (eq. 5.2 vs 5.3; C.3 is in the 2001 edition; word packing; `xtimes` widening) | should-fix | **Adopted** in PLAN §3 and W1's brief; Appendix A.3 expanded-key KAT added |
| 10 | GCM byte limits; keep limits in the outcome; extra lemmas (be128 inverse, GCTR length, padding, length block, last counter) | should-fix | **Adopted** in PLAN §3 and W2's brief |
| 11 | Verification-before-release: the `requires` must be about the twin's tag of exactly these inputs; three separate claims | should-fix | **Adopted** (PLAN §5, README claims) |
| 12 | Split M2 into M2a–M2d; record round trip with explicit hypotheses | should-fix | **Adopted** (PLAN §5) |
| 13 | Narrow the source-level and driver claims | should-fix | **Adopted** (PLAN §5) |
| 14 | Record-layer choices mostly correct; legacy version: Appendix E permits ignoring it on encrypted records; boundary table | note | **Adopted**: citation corrected, boundary table in PLAN §4 and `tests/records.py` |
| 15 | Freeze transcript checkpoints; add `verify_finished` | should-fix | **Adopted** (PLAN §4 table; W3's brief) |
| 16 | Vector selection correct; assert the counts; credit McGrew–Viega for cases 13–16 | note | **Adopted** |
| 17 | Pin the trace's shared secret and normalise the capture format | must-fix | **Adopted**: values pinned with provenance in `tests/illustrated.py` and W3's brief; the harness strips record headers and inner type bytes as the reviewer did |
| 18 | Prioritise boundary and state tests over sweeps | should-fix | **Adopted** (`tests/records.py`: representative maxima only; the listed high-priority cases) |
| 19 | One planted bug backwards (`>` vs `>=` at 16,640); first batch of eight | should-fix | **Adopted** (PLAN §6) |
| 20 | The live OpenSSL test needs an explicit evidence boundary | should-fix | **Adopted**; time-boxed, first to defer |
| 21 | W2 and the lead oversubscribed; two output bases at 8 jobs oversubscribe 8 cores | should-fix | **Adopted**: first deliverables re-sequenced; W1 helps W2 after M1; `--jobs=4` per base; last 45 minutes reserved |
| 22 | Freeze the D1–D2 boundary for handshake record rules | should-fix | **Adopted** (PLAN §9) |
| 23 | Tighten D2's profile wording | note | **Adopted** (PLAN §9) |

Work done before the verdict arrived, and kept: repository scaffolding, pins, vectors, the
independent Python model and harnesses (amended for findings 2–6, 14, 18), and worker briefs
(amended before dispatch). No twin or implementation was written before the review.
