# Reviews

## 1. Plan review (D1 and D2 outline), 20 December 2026

Reviewer: Astra (gpt-6.3-astra, reasoning effort high), headless and read-only through Codex
CLI 0.179.0, on `docs/PLAN.md` as first written (scaffolding only, nothing built). The question,
the event log and the full verdict were kept outside this repository.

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
| 21 | W2 and the lead oversubscribed; two output bases at 8 jobs oversubscribe the cores allotted | should-fix | **Adopted**: first deliverables re-sequenced; W1 helps W2 after M1; `--jobs=4` per base; last 45 minutes reserved |
| 22 | Freeze the D1–D2 boundary for handshake record rules | should-fix | **Adopted** (PLAN §9) |
| 23 | Tighten D2's profile wording | note | **Adopted** (PLAN §9) |

Work done before the verdict arrived, and kept: repository scaffolding, pins, vectors, the
independent Python model and harnesses (amended for findings 2–6, 14, 18), and worker briefs
(amended before dispatch). No twin or implementation was written before the review.

## 2. Independent review of D1 as built, 20 December 2026

Reviewer: Astra (gpt-6.3-astra, high), headless and read-only, on commit e6808c1 (question,
events and verdict kept outside this repository). The reviewer reran every harness on
the built driver (all agreed), verified every hash in `SOURCES.md`, the driver and compiler
digests, compared both S-box literals with FIPS 197 Table 4 and the A.3 words, and found no
substantive discrepancy in any computation on its intended domain, no axiom, hole, unproved
module or public `requires`, and all eight plan-review must-fix findings addressed.

**Verdict: accept with changes** (correct findings 1–4 before the README counts as signed-off
evidence).

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1 | The driver never called `Alert::code()` | must-fix | **Fixed**: `open-records` prints `alert:CODE` from `code()`; all four codes are exercised (records, differential); verdict rebuilt (driver SHA-256 23692bd1…) |
| 2 | "105 published vectors" misclassifies hand-worked, generated and boundary checks | must-fix | **Fixed**: "105 known-answer and boundary checks …", with sources per group; "every refusal" qualified |
| 3 | The `padded_seq` twin mutant cannot fail the sequence-0 nonce KAT | must-fix | **Fixed**: 3 nonce KATs and `nonce-elems` (as W4's log shows), with the reason |
| 4 | The timing description missed branches on the decrypted inner type and length-dependent copies | must-fix | **Fixed**: README row rewritten; new "Source-level shape" section in SPEC-REVIEW.md |
| 5 | Distinguish D1's per-direction policy from the whole record layer | should-fix | **Adopted** in the README (per-instance budget, delivered alerts, `Exhausted` after the header checks, `split_record`'s scope, `Overflow` fatal, key disposal) |
| 6 | HKDF's PRK ≥ HashLen domain; the 100-byte KAT covers 4 bytes of T(3); SHA-2's link to HACL* is reviewed, not proved | should-fix | **Adopted** (SPEC-REVIEW.md, README) |
| 7 | Counts printed but not asserted | should-fix | **Fixed**: per-file AESAVS counts, GCM selections and FAILs, Wycheproof classes (all `ModifiedTag`) asserted; C.3 attributed to 2001 |
| 8 | Promised executable evidence missing (output preservation, 250-byte `derive` label, 49-byte Finished, failure after progress, executable flight composition) | should-fix | **Added** the last four tests; output preservation on refusal is stated as proved-only (the driver cannot observe it); the other three key/IV pairs are tested on the executable, not in the kernel |
| 9 | Scope the live OpenSSL claim; the `"?"` SPKI escape; inner types not asserted | should-fix | **Fixed**: no escape, inner type 22 asserted, wording scoped to the profile's algorithms and record layer |
| 10 | PLAN §9 still mentioned KeyUpdate; queued output and sequence gaps on failure; `Overflow`; key disposal | should-fix | PLAN §9 corrected to the programme's no-KeyUpdate profile; the queue/sequence obligation is carried into PLAN-D2 with that plan's review |
| 11–14 | Twins conform; frozen findings addressed; verify-before-decrypt meets its three claims; proof hygiene and theorem statements satisfactory (with a wording refinement for `Machine.antt`) | note | Wording refined in the README claims row for M4 |

## 3. Programme changes acknowledged (rattle-http WORKSTREAMS.md)

- **W0-1** (Wave 0 freeze): records (padding 0, fragments ≤ 2^14, `KeyLimit` at 2^24, no
  KeyUpdate in phase 1, receive limits), the pin set and D1's crate names, as already in
  PLAN.md and the code. Acknowledged; no change needed. `split_record(protected = false)`
  passes every content type up, type 20 included.
- **W0-2** (Wave 0 revision 2): exactly 2^24 seals per key with the last reserved by D2 for
  `close_notify` (D1's contract already allows sequence 0 to 2^24 − 1; `seals_left()` exposes
  it); no KeyUpdate (PLAN §9 corrected); twin names `rfc9846keys` and `rfc9846record` (as
  built); the nonce-offset and padding-scan plants are mandatory: both done, the padding scan
  three ways (from the front; content off by one; scan stopping one byte early, which only the
  proof of `unpad` catches); D2 items carried into docs/PLAN-D2.md.

## 4. D2 plan review, 20 December 2026

Reviewer: Astra (gpt-6.3-astra, high), headless and read-only, on `docs/PLAN-D2.md` at commit
646a617 (question, events and verdict kept outside this repository). **Verdict:
revise** — approve the D1/D2 boundary, the sans-IO architecture and the refinement-then-invariant
approach; do not dispatch workers before the matrix, the trace and provider theorems, and the
executable acceptance table are corrected. Disposition, all in `docs/PLAN-D2.md` revision 2:

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1 | ClientHello `legacy_version` ≠ 0x0303 must be `protocol_version` | must-fix | Adopted (§4.2 #1, citing §4.2.2); a legacy ClientHello is `protocol_version` (#2) |
| 2 | Separate missing extensions, negotiation failure and malformed values | must-fix | Adopted: §4.2 rows 8–16 with `missing_extension`, `handshake_failure`, `decode_error`, `illegal_parameter` as proposed; share order not checked, stated |
| 3 | ServerHello order and version alerts | must-fix | Adopted (§4.3: random first, then `supported_versions` with the downgrade check, a wrong selected version `illegal_parameter`, `missing_extension` for an absent share); HRR refusal declared as the profile's |
| 4 | A common extension classifier | must-fix | Adopted (§4.1, with the recognised set and precedence; §4.0 puts structural checks before policy and providers) |
| 5 | ALPN and SNI dispositions | must-fix | Adopted (§4.2 #17–19, §4.4) |
| 6 | Certificate and CertificateVerify error rules | must-fix | Adopted (§4.5: empty list `decode_error`, shape and size `bad_certificate`, entry extensions via the classifier, a proposed `ValidationError` mapping marked open until B freezes its error kinds, CV length → `decrypt_error`) |
| 7 | Records, message order and closure | must-fix | Adopted (§4.6–§4.9: plaintext records, CCS dropped before deprotection and reassembly, end-of-record at each read-key change, main-handshake CertificateRequest, tickets only post-handshake, alerts by description, EOF in each phase, what is plaintext) |
| 8 | Reconcile extra profile restrictions with the deviations register | must-fix | Proposed as D-T4–D-T8 and a wording fix (§11), for the orchestrator to raise; rows marked provisional until approved |
| 9 | State the actual trace theorem over histories and actions | must-fix | Adopted (§5.1 table, induction over finite histories, actions as well as states) |
| 10 | Relate external outcomes to the actual calls; log and config ownership | must-fix | Adopted (§5.2, §2: per-step `Ctx`, `log_start`, append-only as a recorded dependency on F) |
| 11 | Totality and hybrid claims | must-fix | Adopted (§5.3, the outcome table in §4.2 #20 and §4.3 #11) |
| 12 | Transcript premises and the four checkpoints | should-fix | Adopted (§5.4) |
| 13 | Backpressure, terminal transitions, independent epochs | must-fix | Adopted (§5.5: sealing on exposure, so nothing sealed is discarded; all-or-nothing `AppSend` keeping the last seal; alert-or-close rule) |
| 14 | Reconcile N4a with the gates; an early OpenSSL checkpoint | must-fix | Adopted (§3, S1–S6, S5 before the bulk of the proofs) |
| 15 | N4b is a forward simulation | must-fix | Adopted (§5.6) |
| 16 | D1 supplies the cryptography; D2 owns the composition | note | Adopted (§6, with three small D1 lemma exports at S2) |
| 17 | The must-fail matrix needs peers and observation points | must-fix | Adopted (§7.1 table; wrong identity kept apart from SNI) |
| 18 | D1's OpenSSL chain is not profile-exact | must-fix | Adopted (§7.2) |
| 19 | One driver per repository; Python as transport only; requirements | must-fix | Adopted: `tlscli` extended (§7.3); `tests/requirements.txt` added |
| 20 | Three mandatory plants missing; the configured-group plant | must-fix | Adopted (§8, with the provenance construction and an honest *neither* if it fails) |
| 21 | Event-sequence and ownership tests | should-fix | Adopted (§7.4) |
| 22 | Freeze a shared transition specification before dividing roles | should-fix | Adopted (§10) |
| 23 | Budget proof complexity and memory | should-fix | Adopted (§9) |
| 24 | Crate naming (`tls_` prefix); evidence coordination | should-fix | Adopted (§2 names; §11 evidence items) |

## 5. D2 plan re-review, 20 December 2026

Astra, as before, on revision 2 (commit b7d1960), also
reading the programme's new Wave 0 revision 3 (W0-3). **Verdict: revise**, narrower: findings
1, 5, 11, 14, 17, 18, 19 of the first review resolved or substantially resolved; 2, 3, 4, 6, 7,
8, 10, 13 only partly; two RFC contradictions, competing processing orders and the queue
semantics remained. The first review's disposition table above (§4) overstated closure of
those findings; it is kept as the record of revision 2. Disposition, in revision 3:

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1 | ServerHello `legacy_version` must be `protocol_version` (§4.2.3) | must-fix | Fixed (§4.3 row 3, with the four-way version table) |
| 2 | MD5/SHA-1 certificate signatures are `bad_certificate` | must-fix | Fixed (§4.5 category 2, before the general unsupported case) |
| 3 | Competing first-error orders | must-fix | Fixed: §4.0 six dispatch stages (record; header with phase permission and size; framing; HRR and version dispatch; classifier then decoding; presence, negotiation, providers); rows carry their stage; classifier precedence over the whole block, then first offender in wire order |
| 4 | The PSK branch: §9.2's groups/shares pairing is unconditional; PSK-last; missing modes | must-fix | Fixed (§4.2 rows 6–9) |
| 5 | Classifier domain: types 1 and 18 from IANA; HRR cookie; decoded versus opaque bodies; SNI name types; ticket extensions | must-fix | Fixed (§4.1; §4.2 row 19; §4.7) |
| 6 | Phase and record dispatch: the server's first boundary follows ClientHello; a total permitted-message table; application-data admission; outer type 23; generated record versions; closure for both roles | must-fix | Fixed (§4.6 table, §4.8, §4.9) |
| 7 | Provider failures: `sign_tls_cv` errors; full-log verification; B's semantic categories | must-fix | Fixed (§4.2 row 22, §4.5: the flight is computed before any part is queued; the categories frozen with precedence and fallbacks) |
| 8 | Adopt W0-3's per-connection log | must-fix | Fixed (§2, §5.2; the 4,096/256 inconsistency noted for F) |
| 9 | `HandshakeFacts` sources; determinism conditional on state, configuration, time and outcomes; D2 admission versus D1 opening; the server key matches the leaf | must-fix | Fixed (§1, §5.1 tables) |
| 10 | Sealing on exposure breaks conservation and the budget | must-fix | Fixed: sealing on acceptance, all-or-nothing `AppSend` with the closure record and seal reserved, `consumed` reports acceptance (§5.5) |
| 11 | Failure cannot drain exposed application records | must-fix | Fixed: on failure everything not completed is discarded; an alert only if nothing generated was outstanding; keys dropped (§5.5) |
| 12 | Seven main-handshake messages; refinement details | should-fix | Fixed (§5.4, §5.6) |
| 13 | Cumulative gates; qualify the early checkpoint | should-fix | Fixed (§3 S4, S5) |
| 14 | Amend the deviation proposals; the procedure; schema v2 | must-fix | Fixed (§11: proposal W0-D2-1 with D-T1–D-T8 wording, operative-text edits, schema v2 items, the I2 log-framing request) |
| 15 | Plants and fixtures under W0-3 | should-fix | Fixed (§7.1, §8 item 3) |

## 6. D2 plan third review, 20 December 2026

Astra, as before, on revision 3 (commit 991cf3d), also
reading `rattle-http@8c65fc0` and B's plan (`rattle-pki@d97e058`). **Verdict: revise**, localised:
"I would accept S1 after findings 1–5 are corrected in the text", with D-T4–D-T8, B's mapping
and I2 log framing, the I3 admission reading and any further alert departure provisional. The
second review's findings 1, 2, 8 and the should-fixes are resolved; the rest partly.
Disposition, in revision 4:

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1 | Stage 5 membership check defeats §9.2's `missing_extension`; malformed `supported_versions`; legacy ServerHello framing | must-fix | Fixed (§4.2 rows 13a/13b, §4.0 stages 3–4) |
| 2 | Default opaque rule for every permitted ClientHello extension outside the decoded subset | must-fix | Fixed (§4.1) |
| 3 | Orderly closure could lose `close_notify` | must-fix | Fixed (§4.8: `Open → CloseQueued → CloseSent`, `Closed` only after the closure output completes; failure sends no alert once closure is queued or no seal is left) |
| 4 | The failure invariant and outstanding writes; §4.7.2's required alert | must-fix | Fixed (§5.5: `generated = completed ++ discarded`, exposure revoked by `Fail`/`Close` as an adapter obligation; D-T9 proposed) |
| 5 | The CV call may be in an earlier step; I3(3)'s "opened" versus admitted | must-fix | Fixed (§5.1 rows (1)(c) and (3); the admission reading added to W0-D2-1) |
| 6 | Align the validation mapping with B's plan; `unknown_ca` only for a missing trusted issuer | should-fix | Fixed (§4.5 table over B's ten kinds, provisional; a full log requested of B) |
| 7 | The proposal's scope and schema arithmetic; PROFILE.md's ticket line | should-fix | Fixed (§11: provisional items listed, 20 identifiers, the delta-table line) |

## 7. D2 plan confirmation review, 20 December 2026

Astra on revision 4 (commit 75cad82): **revise**, with
findings 1, 2, 5 and 7 of §6 resolved and 6 substantively; freeze §4 with §11's provisional
items once four points are corrected. Disposition, in revision 5:

| # | Finding | Disposition |
|---|---|---|
| 1 | A peer `close_notify` before completion had no orderly path; no output after `CloseQueued` | Fixed (§4.8: our `close_notify` queued and drained, no `HandshakeComplete`; nothing generated once the write side leaves `Open`) |
| 2 | A fatal alert could take the seal PROFILE.md reserves for `close_notify` | Fixed (§5.5: a fatal alert needs two seals left; D-T9 covers the boundary) |
| 3 | Draining the fatal alert after failure was inconsistent | Fixed (§5.5: revocation only when output is discarded, in which case no alert; otherwise the alert is the only item and drains with partial writes) |
| 4 | SHA-1 is recommended, not required, to be `bad_certificate` | Fixed (§4.5) |

## 8. D2 plan second confirmation, 20 December 2026

Astra on revision 5 (commit 189c6c7): **revise**; §7's
findings 2 and 4 resolved; two remain. Disposition, in revision 6: (1) after a peer
`close_notify` all later inbound data is ignored and a later transport EOF is not a failure, so
our queued `close_notify` drains (§4.8); (2) completions after `Failed` are ignored only when no
alert was actually queued; when one was, it drains with partial writes and completions count
toward it alone (§5.5).

## 9. D2 plan approved, 20 December 2026

Astra on revision 6 (commit cd6bdc1): **approve** — "Freeze
§4 as D2's first deliverable, retaining §11's provisional items. No remaining findings." The
acceptance matrix (PLAN-D2 §4) is frozen as of cd6bdc1, with these provisional until the
programme decides proposal W0-D2-1 and B and F agree: the rows citing D-T4–D-T9, §4.5's
`validate_server` mapping and I2's error-path log framing, the I3(3) admission reading, and the
alert-transmission policy of §5.5. No D2 code is written yet; D2 executes in Wave 3 behind the
gates of PLAN-D2 §3.

## 10. Programme decisions acknowledged (D2 execution)

- **W0-D2-1 approved and applied** (rattle-http bf56157, about 15:12 UTC): PROFILE.md revision 4
  (D-T1–D-T9 with identifiers), I3 client (3) "admitted", I2's error-path log framing with
  `LogFull` (built by B), schema v2 to F. PLAN-D2 §11 marked approved; its provisional rows are
  final. Later rulings CR-1–CR-3 (WORKSTREAMS.md) acknowledged; PROFILE.md revision 5 adds no TLS
  identifiers.
- **W0-3** (per-connection `CryptoLog`, owned by move, `LOG_LIMIT` 256) and the I1 gate's
  spellings (F-I1-GATE: `LogIds::take`, keys as bytes in entries, wrappers `#[partial]`) are
  followed by `tls_hscrypto` and `tls_engine`.
- D2's I3 TLS spellings as built are recorded for F as a D-note in WORKSTREAMS.md (no frozen
  change).

## 11. Independent D2 conformance review, 20 December 2026

Reviewer: Astra (gpt-6.3-astra, high), headless and read-only, on commit bce83b1 (question,
events and verdict kept outside this repository). The reviewer found most of the frozen
matrix faithfully implemented, the provider calls and the server key binding substantially
correct, and no prohibited proof escape; it reproduced two defects on the driver (the queue
bound, and partial-write behaviour the old helper could not show).

**Verdict: revise.** Fixes landed in 57d9877 (code, driver, tests) and the documentation
commit after it.

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1 | The required I3 theorems (refinement of `step`, histories) are outstanding | must-fix | **Open.** Not provable by the 00:30 time box; the README states the I3 theorems as open and a programme decision on D2's exit criterion (proved I3 contracts) is requested in the D2 report |
| 2 | The client and server invariants are weaker than claimed (no single ordered decomposition, CV encoding, provider provenance, queue correspondence) | must-fix | **Partly fixed, rest open.** `CertEnd` and `CvEncodes` added to `CvOk`/`DoneOk`; I3 (4)'s epoch invariant (`EngOk`, `AppOk`) proved. The README classifies full I3 (1)(a)–(d), (2), (4) and the server mirror as open, with the narrower invariants as proved subclaims, and names what is missing |
| 3 | Pending-output limit 131,072 instead of PROFILE's 49,920 | must-fix | **Fixed** in code and twin; boundary KATs (49,808 accepted, 49,809 refused on an empty queue); `engine_events.py` checks the boundary on the driver |
| 4 | Log identity and provenance missing | must-fix | **Fixed as invariants**: `log_id`, `log_start`, `ident`, `fresh` and a runtime guard (a non-empty log fails with 80). "Only this connection's calls append" rests on ownership by move, not a history theorem (stated) |
| 5 | Failure retains secret state | must-fix | **Fixed**: `Engine::retire` and `ensures retired` (`Scrubbed`) on both `step`s — unreachability, not wiping |
| 6 | Early-data precedence conflicts with PROFILE and §9.2 | must-fix | **Fixed**: row 8 after row 9 in twin and code; KATs and `matrix.py` rows for both orders; PLAN-D2 §4.2 corrected |
| 7 | Negative tests do not establish the observations | must-fix | **Fixed**: every must-fail row asserts the ordered history, the alert record written, the peer's observation (`SSL alert number`, `-msg` KeyUpdate, the Rattle peer's received alert) and prior completion where required |
| 8 | The transport helper acknowledges writes it did not make and loses held input and duplicates | must-fix | **Fixed**: `tests/peers.py` rewritten (exposure model, real socket counts, held input in the session, ordered steps, `check_history`) |
| 9 | Interop and matrix coverage incomplete | must-fix | **Fixed for what the scripts can reach**: Rattle↔Rattle over loopback TCP; session-id echo, CCS, flight records, `-showcerts`, signature type, `close_notify`; deterministic segmentation and header splits; partial and zero-progress writes; CCS placements; closure before completion; the discriminating row 17; §4.6 at both plaintext key changes. Protected-epoch boundaries remain KAT- and proof-level (stated) |
| 10 | Mandatory plants missing or misclassified | must-fix | **See the README's plant table**: different key, another operation's / pre-existing / replaced log, the CCS sequence plant and the group plant run on the fixed revision and recorded as proof / test / *neither* |
| 11 | `server_auth`'s failure contract loses I1's distinction | should-fix | **Fixed**: exact `full` and `failed` clauses; a capacity off-by-one plant is now refused (the old contract accepted it) |
| 12 | Facts provenance (SNI spelling, hard-coded schemes) and `ClientEntropy: Copy` | should-fix | **Fixed**: canonical SNI; facts read back from the messages sent or accepted (by construction, not proved); `ClientEntropy` consumed by move |
| 13 | Whole-record consumption vs terminal discard | should-fix | **Fixed**: only processed records are consumed; after `Fail`, `Close` or `AppEof` later input is not consumed and the driver drops it; a transport EOF after our queued `close_notify` before completion drains it |
| 14 | Driver reachability; stale README references | should-fix | **Fixed**: `hs-header`, `parse-extensions`, `parse-finished`, `hybrid-alert`, `reassemble` in the driver, with hand-written cases in `protocol.py`; README references updated |
| 15–17 | Matrix faithful; providers and key binding correct; no proof escape | note | — |

## 12. D2 re-review, 20 December 2026

Astra (gpt-6.3-astra, high), the same session resumed, read-only, on 9768abb.
It confirmed the driver and verdict hashes, ran
`protocol.py`, `matrix.py` and `engine_events.py` and extra queue, closure and consumption checks,
and found no further engine implementation defect; findings 3, 6 and 11 above are fixed, the
others fixed or partly fixed as recorded, and no prohibited proof escape.

**Verdict: accept with changes, for a conditional engineering handoff**; full phase-1 acceptance
waits on the I3 theorems (finding 1 above), which need an explicit programme decision.

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1 | `tests/peers.py` kept revoked output after `Fail` (reproduced: 29 stale bytes written after resuming) | must-fix | **Fixed**: the exposure is revoked at `Fail` and `Close`, nothing is written after `Close`; `engine_events.py` resumes the transport after a failure with pending output and asserts nothing more is written; the old helper fails that case (`docs/plants/D2-lead.md`, the test helper) |
| 2 | `check_history` flattened steps (a completion and `Fail` in one step passed); some scenarios checked one session | must-fix | **Fixed**: step-level checks (completion and failure in one step, the failure drain, one `AppEof`/`Close`); tested on 8 invalid and 2 valid synthetic histories; every scenario checks each session that took part |
| 3 | The flight measurement counted later records | must-fix | **Fixed**: the server stream is cut at the record that completed the handshake; the `s_server` pairing is checked too; CCS contents are checked; `s_server`'s unconditional CCS is recorded as its choice |
| 4 | PLAN-D2 §4.8 still failed EOF after our own queued `close_notify` | must-fix | **Fixed**: §4.8's row amended (D-note 2); `engine_events.py` adds the stalled close / EOF / drain case |
| 5 | Plant descriptions: `cv_index − 1` is the same log; removing the guards is not a pre-existing-entry acceptance; the CCS test column was a prediction | must-fix | **Fixed** in the README: relabelled; the literal other-operation and pre-existing-entry plants recorded as not run (open); the CCS test column says "not run"; the workers' diagnostics collected in a log kept outside this repository |
| 6 | Narrow `complete_client`, the server mirror, `open_record` and `message` claims | should-fix | **Adopted** in the README rows |
| 7 | Qualify the log-provenance inference and the retirement wording | should-fix | **Adopted** |
| 8 | The server's ALPN fact from a constant; uncalled public functions | should-fix | ALPN: see H4's facts work below; the driver gains `msg-finished` and `msg-alert` and prints the facts' peer leaf (checked against the fixture); the remaining scope is stated |
| 9 | Record §7's uncovered cases precisely; harness hygiene | should-fix | **Adopted**: the README lists each uncovered case with what covers it; OpenSSL temporary directories are removed at exit and every `accept()` has a timeout |

## 13. D2 confirmation review, 20 December 2026

Astra, the same session resumed, read-only, on edae29d:
**accept for conditional engineering handoff** — the five must-fix findings of §12 resolved, no new
engine defect, no proof escape; full phase-1 exit still pending the programme decision on the I3
theorems. It reproduced the revocation, partial alert drain, flight boundary and EOF drain
independently.

| # | Finding | Class | Disposition |
|---|---|---|---|
| 1–8 | §12's findings 1–8 | note | accepted; finding 6's emitter wording now names the constrained facts (role, version, suite, group, CV index) |
| 9 | The uncovered-case list overstated KATs: no D2 KAT at one or two seals left or on receive exhaustion; the closure KATs have no phase or reassembler; protected CCS is exercised by D1's `records.py` | should-fix | **Fixed** in the README list; the two engine boundary KATs recorded as **open** |
| 10 | `check_history` let a no-alert failure `Close` in a later step | should-fix | **Fixed**: with no alert, `Close` must follow in the failing step; a ninth synthetic invalid history added |
| 11 | KeyUpdate-from-server row did not reject data; "tickets discarded" was printed, not asserted; rattle-pki moved to ef67e27 | should-fix | **Fixed**: the row rejects data; the `s_server` pairing asserts at least four protected records after completion with only the echo delivered; README and SOURCES record ef67e27 (its change is in `pki/`, which D2 does not use) |

## 14. After the confirmation review (20 December 2026)

Beyond the review's scope, merged after 7a488f0: the server negotiation-field invariants proved
(`negotiated`, `SignOk`'s scheme, `complete_server`'s precondition; the ALPN fact read back from
the EncryptedExtensions sent — §12's finding 8), relational handshake-secret invariants for both
roles (part of §11's finding 2: a hybrid-twin success on the accepted share, with existential
exchange inputs; historical identity open), the stale consumption comment fixed, the
seal-budget boundary KATs (7a488f0; this supersedes §13's "open" for them), and two §8.3
wrong-operation plants (another operation's log: refused at proof level; verification skipped
reusing an existing same-connection entry: refused; a matching entry predating the connection
is excluded by the fresh-log rule and the log's API, not demonstrated as a mutation). `HandshakeFacts.group` is now refused for the server (facts and state) and stays
*neither* for the client. A race in `handshakes.py` (closing `s_server`'s stdin before it reported
the received alert) was fixed by a bounded wait for the report.

## 15. D2 delta review, 20 December 2026

Astra, the same session resumed, on 4ffe8ce: **accept for
conditional engineering handoff** — no new implementation defect; the ALPN read-back preserves the
handshake; the budget KATs are correct and independently specified; the history-check and OpenSSL
wait changes are sound. Its should-fix findings were wording: the handshake-secret invariants are
relational with existential exchange inputs (1), the server facts are tied to independently
decomposed transcript parts and `complete_server` checks equality with its arguments (2), the two
§8.3 experiments differ (6), the ALPN/CV-scheme state plants are "accepted, value-equal, not run"
(7), and ticket receipt is indirect (8). All adopted in the README, DESIGN-D2 and §14; the
handshakes output now says the post-completion records were consistent with ticket discard.

## 16. Programme ruling CR-6 and the client history (20 December 2026)

CR-6 (rattle-http WORKSTREAMS.md): D2 hands off to F on the conditional basis; phase-1 exit does
not wait for the I3 history theorems; whatever is proved by the final review is claimed and the
rest reported open; PLAN-D2 §4's two corrections (row 8 after row 9; EOF drains our queued
`close_notify`) are acknowledged. Afterwards: the scripted protected-epoch tests and the fresh-log
driver commands (8cba54d, 188f669), and H4's client history over runs (`d2-history`, merged at
19097f5). No further Astra round (the coordinator's final programme review covers D2).

## 17. Programme ruling CR-8 (20 December 2026)

CR-8 (rattle-http WORKSTREAMS.md, eb733b2) approved F-CR7 — the D lead implements server
configuration reuse with the smaller proof delta, `ConfigOk` preserved and proved, fresh entropy
and an empty log per connection, every D2 proof and suite green — and F-CR9 in part (additive
projections of state already proved; no new history theorems). Done as form (b),
`Server::retire(self) -> ServerConfig`, with `CfgIs`, `IsServer` and `server-config-run`, and the
projections `log_id`, `log_start`, `write_side`, `read_side`, `status`, `complete`,
`validation_error` and the facts accessors' model ensures (H4, `d2-crs`; plants P1–P10
refused). Open under F-CR9: the `ValidationError`–`Fail` link at `Client::step`, a general
failure-stage category, and counts or accessors for admitted `AppData` and accepted sends. No
further Astra round (the coordinator's final programme review covers D2).

## 18. CR-8 follow-up: a contract for `Client::new` and exported run lemmas (20 December 2026)

For F's concrete fold (rattle-cat `ClientTls`, 2d314aa): `Client::new` now ensures the client
machine is under `cfg` (`CCfgIs`), `complete ≡ false`, and the log's id and starting length as
given — so `client-no-early-appdata`'s premise is discharged from `new` with a fresh log. The run
lemmas F re-proved (`pm-grow`, `extends-refl` and their dependencies, with the history, counting
and configuration theorems) are exported in `lemmas/Run.antt` as
`Rattle.tls_engine.specs.Lemmas.Run`, copied with their proofs so that `proofs/` is untouched.
Additive; the driver is unchanged (138830c9…6da6). Plants: `complete ≡ true` in `new`'s
ensures and a wrong `client-no-early-appdata` conclusion, each refused.

## 19. The final library review (Astra, CR-9), 20 December 2026

Astra's final review of the programme's libraries
found one blocking and five should-fix items in rattle-tls. Dispositions, under the
coordinator's CR-9 rulings:

| # | Finding | Class | Disposition |
|---|---|---|---|
| 2 | 19 of the 105 D1 known answers (`//rfc9846/record/kats:rfc9846recordkats`) are outside `tlscli`'s dependency closure | blocking | **Fixed**: `tlscli` depends on the KATs' crate directly (visible to `//cli` only), so the driver's verdict covers all 105; the new driver hash is in the README |
| 5 | The headline claims I3 (1)(a)–(d) and (2) where `CFacts` is proved | should-fix | **Fixed**: the headline and the table name `CFacts`; the CV scheme, certificate scheme, ALPN and SNI provenance, one transcript decomposition for `ValOk` and `DoneOk`, a non-existential validation time and the wire-input link are listed **open** under CR-6 |
| 6 | Public step and log contracts do not export the buffer and provenance guarantees | should-fix | **Listed open**: `consumed` against the event, `output()`/`log()` projections, `Server::new`'s starting log id and length, and the server `Extends` beyond configuration; the 49,808-byte `AppSend` bound now states its premises (running, connected, write side open, a protected write epoch, five seals left) |
| 13 | Plant evidence relies on hand-back reports; the nonce-offset executable run used a surrogate | should-fix | **Partly fixed** (Astra's re-review, L13): D2 worker records are reproduced verbatim as prose; exact diffs were not retained. The D1 records are exact: the D1 plants re-run with exact replacements by `tools/plants.py` in a disposable worktree (`docs/plants/D1.md`, diagnostics included); the D2 workers' records reproduced verbatim (`docs/plants/D2-records.md`) and the lead's (`docs/plants/D2-lead.md`); the README separates the historical executable experiments, naming the IV-byte surrogate |
| 14 | Reproduction and status records | should-fix | **Fixed**: both differential seeds' commands; `tools/b` uses the sibling `../rattle-http/tools/slice-lock`; the D1 section's stale protocol count corrected; historical driver hashes labelled as such |
| 15 | Donor register incomplete | should-fix | **Fixed**: NOTICE reproduces Verilith's MIT notice and lists RFC 6066 and RFC 7301 under the IETF Trust's terms; SOURCES gives the upstream Git blob IDs of every copied file (Verilith, Wycheproof, The Illustrated TLS 1.3, rattle-pki), each equal to the local file's |

## 20. Roadmap item 6 (M6): what the adapter needs, 21 December 2026

Roadmap item 6 (the programme's roadmap of 21 December 2026, not published) asked for F-CR9's remainder and finding 6
of §19. Done additively, with no change to `Step`, `Fail`'s payload or any existing public
signature (no review round; the programme's next independent review covers it):

- **The failure's origin** (PLAN-D2 §11's "deciding endpoint and refusal category"; rattle-cat
  HANDOFF item 9): `Client::failure` and `Server::failure` return `Failure { origin, alert }`;
  `step`'s `failed` ensures (`Acct (EventFailure ev)`) says that the step recording it emits exactly
  that one `Fail` and no other step emits any (`failure-run` over runs). The origin names our
  refusal's stage (record, handshake content, or a message with the phase it arrived in), the
  peer's alert, the transport's EOF, or a local failure. The split of a message's refusal into its
  framing, version, extension and negotiation stages is not exported: the acceptance matrix
  returns only the alert.
- **F-CR9 (1)**, the validation link at `Client::step`: `failed` includes `VLink`, so the step that
  records `validation_error() ≡ Some e` records `validation_failure e` and emits
  `Fail(validation_alert e)`; `vstate-step` keeps it over later steps.
- **F-CR9 (3)**, counts: `app_received`, `app_sent` (modulo 2^64) with `received` and `sent` ensures.
  That the counted `AppData` bytes are the admitted plaintexts of records opened under the
  application key is I3 (3), still tested only.
- **Finding 6**: `consumed` (`Consumes`), `output()` and `log()` projections, `Server::new`'s `start`
  and `fresh`, and the server's `Extends` widened to the client's (log id, log and transcript
  appended). `Server::step` also exports `once` and `order`, so the run lemmas give the server's
  at most one completion and no early `AppData` over runs.
- Hygiene: `rattle_sha2` at the programme's pin 917a2f2 (adds SHA-256 only); SOURCES says
  `git_override`; PROFILE revision 7 cited; `tools/test-all`.

Plants (`tools/plants.py`, ids `M6-*`, in a disposable worktree): see
[plants/README.md](plants/README.md).

## 21. Roadmap item 9 (HIST): the client's history, I3 (3) and (4), 21 December 2026

Roadmap item 9 asked for R-TLS-HIST and the rest of R-APP (rattle-http THEOREM.md, "Open
implementation refinements"). Done additively on top of `roadmap-m6` (no review round):

- **One transcript decomposition** for the client (`CHist`, a `ClientState` invariant; `CFacts2`
  in `Pm`), with every completion fact's provenance, the secrets of exactly that transcript, the
  log exactly validation's entries and the CertificateVerify's, and the named validation time
  (`VTime`, `validated-run`). Failure paths that grew the transcript or log now leave the
  handshake phases (`AwaitClientHello`), and a ServerHello to a client without a ClientHello is
  refused (80); neither is observable on the wire.
- **No completion in a failing step** (`clean`), both roles.
- **I3 (4)**: the read epoch's key (`ReadOk`), fresh at the completion (`FreshRead`), and an
  accepted `AppSend` sealed in order under the write epoch (`Sealed`).
- **I3 (3)**: per step (`Admits`, `EvAdmits`) and over runs (`admits-run`), the delivered stream
  is the admitted plaintexts of the records consumed after the completion, read in turn from the
  read epoch.
- **The server mirror** over one decomposition (`SHist`, `SFacts2` in `Pm`, `Server::step`'s
  `history`): its one signature entry over the transcript through its Certificate, its flight,
  the client Finished verified. Server failure paths that grew the transcript or log leave the
  handshake phases (`AwaitServerHello`).
- Still open: the functional step twin; the wire link for the handshake messages; the flights'
  queue correspondence (CLAIMS.md).

## 22. Roadmap item 9 (HIST), handshake input, 23 December 2026

This change builds on §21. It has had no independent review yet.

- Both constructors export `wire_start`. Both public steps export `wire` (`EvWire`).
  The return that completes the handshake and the loop that continues reading records use
  the same `wire-dispatch` proof. A successful record accounted for here was opened outside
  `Connected`. An epoch installed at a record boundary can use the peer's handshake or
  application secrets. The `nohs` and `noapp` invariants help show that subsequent handshake
  messages preserve previously established secrets.
- The reassembly loop relates its prefix to the transcript using `step-bytes` from
  `tls/rec/spec/lemmas/Stream.antt`. The held bytes after one step are the held bytes before
  the next. `wire-run` combines the read histories and transcript extensions for a prefix
  through completion while the connection stays running with the write side open.
- Open work includes identifying the segments in that byte equation with the individual
  fields of the completion witnesses, the flight queue correspondence and the exact step
  twin. [CLAIMS.md](CLAIMS.md) gives the limits of the record and transcript relations.

## CR-13 acknowledgement, 23 December 2026

CAT at `7a95078` uses this library at `5427985`. The
[I5 evidence update](https://github.com/mikekelly/rattle-http/blob/935ce40cd5472c8e1a3879c0a9a06ccf738dc525/docs/INTERFACES.md)
records the four checked HTTPS observations and the mapping of `failure()` to
existing v3 values. The observation can identify the endpoint even when the
category remains unknown. Handshake segment identity and the output flights
remain open. No TLS code or schema changed for this acknowledgement.

## 23. Roadmap item 9 (HIST), completion witnesses, 23 December 2026

This change builds on §22. It has had no independent review yet.

- The public `wire` and `history` contracts and the `wire-run` theorem remain available.
  Both roles now also export `trace`. Its `Growth` pairs the previous `Grow` witness with
  `Advance`, which extends a prefix tracked by phase and gives `Matched` for the step's
  completions. The message proof extends a specific decomposition from the preceding
  phase. It does not assume that equal transcripts have unique decompositions.
- `drained` accounts for the empty reassembler when the completion flag first becomes
  true. `handshake-run` combines both facts over a prefix of steps, starting from the
  phase, empty buffer and plaintext epoch given by `new`. The prefix ends at completion
  with the write side still open. `SFacts2` also fixes the role of each server completion.
- The record flags, split and key reset choices in `HsReads` remain existential. The
  exact functional step twin and correspondence of the outbound flights with the queue
  remain open. No twin or executable code changed.

## 24. Roadmap item 9 (HIST), outbound handshake flights, 23 December 2026

This extension of §23 awaits independent review.

- Both constructors and both public steps export `outbound`. `Tracking` pairs the
  phase's existing transcript witness with the records and write epoch for that
  witness. The client starts with its actual queued ClientHello. The server starts
  with an empty queue. The client tracks its handshake write epoch from ServerHello.
  The server tracks its generated flight while waiting for the client Finished.
- `FlightAdvance` accepts any already acknowledged byte prefix. `flight-join` passes
  the prefix acknowledged so far to the next stretch of the run. At completion,
  `SentMatch` uses the very same `Matched` witness for the input segments and the
  framed and sealed output. `flight-trace` recovers the previous input contract
  without requiring an output history. The public steps also export `wmono`, so
  an open write side on return from a running step implies it was open on entry.
  The `ack` clause bounds a successful acknowledgement by both the exposure
  and queue length on entry.
- `flight-history` carries the same completion witness into the final transcript
  and log across later steps using only `extends` and `once`. The output queue
  in this result is the one at completion, before any later data or alerts.
- `flight-run` covers running prefixes through completion with an open write side.
  It leaves the receiver's record flags, split and reset choices existential, as
  before. It does not assert transport delivery, characterize abandoned handshakes
  or give an exact functional twin of `step`. The component twins are unchanged.
