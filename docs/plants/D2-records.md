# D2 planted bugs: the workers' records

The plant sections of the D2 workers' hand-back reports, reproduced verbatim (Astra's final
library review, finding 13). Each plant was applied alone in a disposable copy or worktree, the
named target built, the file restored and checked identical. **These are records as the workers
wrote them: many give the mutation in prose (a description or a code fragment) and the refusal as
a goal name, not an exact replacement and the full diagnostic; the exact diffs were not retained**,
so the D2 plant evidence is only partly reproducible from this file (Astra's re-review, L13). The D1
plants, by contrast, were re-run with exact replacements by `tools/plants.py`, with their
diagnostics (`docs/plants/D1.md`). Further D2 plants made by the
lead (the test-harness plant, the budget KAT plant, the Client::new and Run.antt plants) are in
`docs/plants/D2-lead.md`.

## H1 (tls_msg), 20 December, before the review

## 5. Planted bugs (each reverted and rebuilt green)
- Envelope length off by one, in the code (`push16(out, body.len() + 1)` in `push_ext`) → `push_ext` goal `returns`: `⟦out.new ≡ out.old ++ m.ext t body.now⟧`.
- Classifier letting a duplicate through (`if exts.len() > 2 && duplicated(exts)`) → `classify` goals `returns-then-unsolicited` and `returns`: `⟦result ≡ m.classify kind exts.now offered.now⟧`.
- `signature_algorithms_cert` written as 0x0905 (`push_ext(&mut out, 50, &[0, 2, 9, 5])`) → `ch_extensions` goal `returns`: `⟦result ≡ m.ch_extensions share.now name.now⟧`.
- In the twin, `ext` with `length b + 1` → seven failures: `kat-our-client_hello` (expected `client_hello_out RND SHARE NAME ≡ Some OUR_CH`), `kat-our-server_hello`, the EncryptedExtensions KATs, and RoundTrip.antt lines 49, 54 and 212.
- In the twin, the classifier with no duplicate step → `kat-classify-dup` ("differ only where one has `Err 47`").
- Earlier sanity check: `n < s.len() - 2` in `vec16` → `vec16` goal `returns` fails.

## H2 (tls_rec), 20 December, before the review

**5. Planted bugs** (each reverted, then rebuilt green)
- CCS dropped outside the window (code: `ccs_window &&` removed) → `classify_plaintext` goal `returns-then-body-eq1` refused.
- AppData admitted while partial (code: `if connected`) → `classify_inner` goal `returns-then-connected` refused.
- Body cap checked after buffering (code: cap check moved after the partial-buffer branch) → `push_one` goals `invariant_of-self-then-flen-end` (storage invariant) and `returns-then-flen-end` (twin equality) refused.
- Twin, CCS outside the window (`ccs_drops = dummy_ccs body`) → `kat-plain-ccs-outside` and `kat-outer-ccs-outside` refused.
- Twin, cap after buffering (checks reordered) → `kat-cap-over`, `kat-cap-over-split` and `kat-cap-huge` refused, and so is the `step-held` lemma (storage bound).

## H3 (tls_accept), 20 December, before the review

**5. Planted bugs**
Each was planted on its own, then reverted and rebuilt green.

| Plant | Where | Result |
|---|---|---|
| 0x1303 accepted (`suite != 0x1302 && suite != 0x1303`) | code | `sh_negotiate` goal `returns` (line 601) unproved |
| 0x1303 accepted | twin | `kat-sh-row5-1303` fails (Err 47 expected) |
| `signature_algorithms_cert` fallback inverted (`Some(_) => mem16_opt(0x0906, sigs)`) | code | `cert_scheme_ok` goal `returns` unproved |
| fallback inverted | twin | `kat-ch-accept`, `kat-ch-row17-explicit`, `kat-ch-row17-explicit-accept` and `kat-ch-row18-absent` fail |
| SNI mismatch ignored (row 20 check removed) | code | `server_negotiate` goal `returns` (Ok path) unproved |
| SNI mismatch ignored (`name_ok` without the comparison) | twin | `kat-ch-row20` fails |
| classical group accepted (row 12 also accepts 0x001D) | code | 5 `server_negotiate` goals unproved, e.g. `returns-then-not-shares_ok_opt` |
| classical group, row 12 variant | twin | originally caught by no KAT, because row 14 masks it. I added `kat-ch-row12-before-row13b`, which now fails (40 vs 47). |
| classical group, row 14 variant (an x25519 share found) | twin | `kat-ch-row14` fails |

## H3 (tls_accept), after the review (findings 6, 12)

**Planted bugs** (each planted alone, then reverted and rebuilt green):
- **early_data back before row 9, in the code:** build fails. `server_negotiate` goal `returns-then-has_extension-2` (line 334) is left unproved.
- **early_data back before row 9, in the twin:** `kat-ch-row9-before-row8` fails ("differ only where one has `109` (expected) and the other has `47` (found)", Kats.antt:315).
- **SNI wire spelling kept, in the code** (`Some(v) => copy(v)` in `lowered_or_empty`): `lowered_or_empty` goal `returns` (line 283) is left unproved.
- **SNI wire spelling kept, in the twin** (`or_empty sni`): `kat-ch-row20-case` fails (expected `Ok ([], share, cat, true)`, Kats.antt:492).

## H5 (tls_hscrypto), 20 December, before the review

### 5. Planted bugs (each reverted, build green again)
1. **CV verified over the transcript through CertificateVerify** (absorbed before `digest`): `verify_server_cv` `returns-then-ok-clause-room` and `returns-clause-room` fail; also `absorbed` and `kept`.
2. **CV verdict replaced by `true`:** `returns-then-ok-clause-room` and `returns-then-ok-clause-full` fail.
3. **Finished verification skipped:** `verify_finished_message` `returns-clause-accepted` and `returns-clause-decrypt` fail.
4. **Finished compared over 47 bytes** (`&message[4..51]`): `returns-then-not-verify_finished-clause-accepted` and `returns-clause-accepted` fail.
5. **Extra: server signs over the transcript through EE only:** `server_auth` `returns-clause-signed` and `returns-in-Err-clause-failed` fail.
6. **Extra: server Finished under the client's finished key:** `server_auth` `returns-clause-finished` fails.
7. **Twin plant: `finished_header` length byte set to 47:** `kat-server_finished`, `kat-client_finished` and `finished-serialized` fail.
8. **Sanity check: `absorb` skipping the hash update:** the `Transcript` invariant goal `invariant_of-self` fails.

## H5 (tls_hscrypto), after the review (finding 11)

Re-plants, each reverted, with the file confirmed identical afterwards:
- **R1, new bug:** an off-by-one capacity pre-check, `if cv_index >= 255 { return Err(80); }`, which refuses at 255 entries without calling `sign_tls_cv`.
  - Against the new contract it is refused: goal `returns-then-cv_index-ge255-clause-failed` (`server_auth`, line 543).
  - Against the OLD contract it passed ("passes its trial, given --only server_auth"). This is the gap finding 11 named.
- **R2, earlier plant P5 re-run:** signing over the transcript through EncryptedExtensions only. It is refused: `returns-in-Err-clause-failed` and `returns-clause-signed`.

For the README (review line 275): the server's signing failure is `internal_error` (80) in all three cases above. Only a signing error below the limit leaves a new `ok = false` entry.

## H4 (tls_engine), 20 December, before the review

## 5. Planted bugs (each applied alone, then reverted; green after)
1. **Client enters Connected before the server Finished verifies** → refused: `client_message` goal `invariant_of-c-in-Err-3` (`done` needs DoneOk on the verify-failure path).
   - 1b. AppData gate removed → refused: `impl-Engine-input` goal `deliver-requires ⟦(phase ≡ acc.Connected) × (complete ≡ true)⟧`.
2. **Dummy CCS consumed by the read direction** (`p.open` on a protected CCS) → *neither*. The record input path has no twin contract, and the Rattle↔Rattle selftest sends no CCS. Your s_client positive run should catch it (it sends a CCS into the protected epoch).
3. **End-of-record check at a read-key change removed** → refused: `client_message` goal `set_read-in-AwaitFinished-requires ⟦at_end ≡ true⟧`.
   - 3b. `at_end` computed wrongly (`let at_end = true`) → *neither*. How `at_end` is computed in `handshake()` has no contract.
4. **`HandshakeFacts.group` from the configuration (0x11EC)** → *neither*, the honest result. The provenance invariant ties group to the received ServerHello's key_share, and H3's row 8 makes that provably 0x11EC on every accepted ServerHello, so the proof accepts it. A control plant with group 0x001D is refused (proofs/Lib.antt:67).

I also ran sanity plants (cv_index 0, a missing SPKI check, a wrong server cv_index, a wrong session id, our session id [1]); each was refused.

## H4 (tls_engine), after the review

### Plants, each applied alone and reverted (green afterwards)
- **3b** `let at_end = true` → refused: `impl-Engine-handshake` goal `message-requires ⟦at_end ≡ true → (length f.now ≤ end) × (ra.is_empty self.old.reasm ≡ true)⟧`.
- **2** `p.open` on a protected dummy CCS → refused: `open_record` goal `returns ⟦(read.new, result) ≡ specs.open_record …⟧`.
- **I3 (4)** client writing under the server application key → refused: `client_message` goal `returns-in-AwaitFinished-clause-epoch`.
- **Log guard** (`log_start != 0` check) removed → refused: the `fresh` proof no longer checks (`no field if-log_start-ne0`).
- **Retire skipped** for the client → refused: `impl-Engine-retire` goal `returns ⟦(sp.running self.new.conn ≡ false) × specs.Scrubbed self.new.m⟧`.

## H4 (tls_engine), the mandatory plants of finding 10

| Plant | Mutation (file:line, diff) | Built | Outcome |
|---|---|---|---|
| P3a, verify under another key | tls/hscrypto/src/lib.rt:378 `- let pk: &Public65 = peer.leaf_public();` `+ let fixture = Public65::from_bytes([0u8; 1952]); let pk: &Public65 = &fixture;` (a fixed fixture key) | //tls/hscrypto:tls_hscrypto | **Proof.** `verify_server_cv` goals `returns-then-ok-clause-room` (line 383) and `returns-clause-room` (line 389): the appended entry must be under `peer.now.2`. |
| P3b(i), CV decision from another operation's entry | tls/engine/src/lib.rt:1065 `- c.cv_index = index;` `+ c.cv_index = if index > 0 { index - 1 } else { 0 };` (B's e1 entry) | //tls/engine:tls_engine | **Proof.** `client_message-invariant_of-c-in-AwaitCertificateVerify` fails at tls/engine/proofs/Lib.antt:229. That is CvOk's `get_elem? log.entries cv_index ≡ Some (entry Verify TlsServerCv …)`. |
| P3b(ii), prior log entry with the guard bypassed | tls/engine/src/lib.rt:963 `- if c.log_start != 0 {` `+ if false && c.log_start != 0 {`; and in `Client::new` `- if log_start != 0 {` `+ if false && log_start != 0 {` (no fail-closed) | //tls/engine:tls_engine | **Proof.** The `fresh` invariant can no longer be established: the proofs lose `if-log_start-ne0` at proofs/Lib.antt:92/123/170. With those answers replaced by a hole, the residual obligation is `known.args.c.old.log_start ≡ 0`, which nothing provides. |
| P3b(iii), log replaced mid-handshake | tls/engine/src/lib.rt, Certificate branch after `validate_peer` and `c.th.absorb(msg)`: `+ match rattle_http_shared::sig::LogIds::take() { Some(mut ids) => c.log = rattle_http_shared::sig::new_log(&mut ids), None => {} }` | //tls/engine:tls_engine | **Proof.** The Certificate-branch invariant fails at proofs/Lib.antt:169, `ident: log.id ≡ log_id`. ValOk's log-prefix component also fails (:173), and the CV-branch proof breaks too (:221). |
| P10 (code), dummy CCS changes the read state | tls/engine/src/lib.rt:317 `- Outer::DropCcs => Item::Nothing,` `+ Outer::DropCcs => { p.close(); Item::Nothing }` | //tls/engine:tls_engine | **Proof.** `open_record` goal `returns` (line 337): `(read.new, result) ≡ specs.open_record read.old …`. |
| P10 (twin) | tls/engine/specs/Lib.antt:202 `- OuterDropCcs ↦ (Some p, RNothing)` `+ OuterDropCcs ↦ (Some (advance p), RNothing)`, plus `advance` imported | //tls/engine:tls_engine | **Proof.** The same `open_record` `returns` goal: the code no longer equals the planted twin. |
| P11, server group from a constant | tls/engine/src/lib.rt:1265 `- group: s.group,` `+ group: 0x11EC,` | //tls/engine:tls_engine and //cli:tlscli (driver sha256 e2bfb01d…) | **Neither.** The build is green; tests/handshakes.py 12/12 and tests/matrix.py 35/35 pass on the planted driver. |
| P11, client group from a constant | tls/engine/src/lib.rt:997 `- c.group = group;` `+ c.group = 0x11EC;` | same (driver 20e7e21d…) | **Neither.** Green; 12/12 and 35/35 pass. ShOk's `sh_selection m ≡ Ok (version, group)` still proves, because H3's row 8 makes every accepted ServerHello's group 0x11EC. My earlier control plant with 0x001D was refused. |
| Plant 4 (optional), end-of-record flag | tls/engine/src/lib.rt:712 `- let at_end = i == f.len() && self.reasm.at_record_end_is_empty();` `+ let at_end = true;` | //tls/engine:tls_engine | **Proof.** `impl-Engine-handshake` goal `message-requires` (line 713): `at_end ≡ true → (length f.now ≤ end) × (ra.is_empty self.old.reasm ≡ true)`. I did not run the new tests/matrix.py §4.6 rows on this plant, since the proof already refuses it. |

## H4 (tls_engine), facts provenance and handshake secrets

### Plants (each alone, reverted byte-identically)
| Plant | Mutation | Target | Outcome |
|---|---|---|---|
| P11-server, facts | lib.rt `- group: s.group,` `+ group: 0x11EC,` | //tls/engine:tls_engine | **Refused:** `server_message` goal `complete_server-requires` (`… × (f.group ≡ group) × …`) |
| P11-server, state | `- s.group = group;` `+ s.group = 0x11EC;` | same | **Refused:** the `negotiated` component of `server_message-invariant_of-s-in-AwaitClientHello` fails (proofs/Lib.antt:407 at that revision) |
| CV scheme constant | `- s.cv_scheme = cv_scheme;` `+ s.cv_scheme = 0x0905;` | same | **Neither.** It is provably equal: `SignOk`'s `cvm` is `handshake_message 15 (cv_body s)`, whose decoded scheme computes to 0x0905. |
| ALPN, facts | `- alpn: copy(s.alpn.as_slice()),` `+ alpn: copy(&tls_accept::HTTP11),` | same | **Refused:** `complete_server-requires` |
| ALPN, state | `- s.alpn = protocol;` `+ s.alpn = copy(&tls_accept::HTTP11);` | same | **Neither.** It is provably equal: the EncryptedExtensions body is H1's fixed `ee_body`. |
| (b) client: wrong share | `- client_finish(&c.private, &share)` `+ client_finish(&c.private, &[0u8; 1120])` | same | **Refused:** the `derived` component of `client_message-invariant_of-c-in-AwaitServerHello` (proofs/Lib.antt:112, the `finish_result … ≡ Ok shared` link) |
| (b) client: secrets before the SH is absorbed | `handshake_secrets(&shared, &c.th)` moved before `c.th.absorb(msg)` | same | **Refused:** same proof, :110, `HsSecrets … known.borrow-absorb.new …` |
| (b) server: wrong client share | `server_hello(…, &sel.share, …)` → `server_hello(…, &[0u8; 1216], …)` | same | **Refused:** `server_message-invariant_of-s-in-AwaitClientHello`, :442 (`respond_result (server_respond …) ≡ Ok (ss, shared)` against `sel.1`) |
| §8.3-1, another operation's log | CV branch: `+ let mut other = match rattle_http_shared::sig::LogIds::take() { Some(mut ids) => rattle_http_shared::sig::new_log(&mut ids), None => return Handled::Fatal(80) };` and `verify_server_cv(&mut other, …)` in place of `&mut c.log`; its index becomes `cv_index` | same | **Refused.** The CV-branch answers no longer type-check (Lib.antt:205/:335: the provider's equations are about `other`). With those answers removed, the tactic leaves `client_message` goal `invariant_of-c-in-AwaitCertificateVerify` (`log = args.c.old.log`, so CvOk has no entry). |
| §8.3-2, pre-existing entry | `+ if c.log.len() > 0 { c.th.absorb(msg); (0, p.leaf_public().to_vec()) } else { <the verify_server_cv call> }`, freshness guards unchanged | same | **Refused.** Same goal, `invariant_of-c-in-AwaitCertificateVerify`; with the guards in place the log holds only B's two entries at that point. The literal "scan for a matching ok `Verify`/`TlsServerCv` entry" cannot be written: the shared crate's `CryptoLog` exposes only `id()` and `len()`, so this is the closest form. |

## H4 (tls_engine), the client history (CR-6)

PLANTS (each refused, then reverted with a cmp check):
- H1 plant (from the earlier stage) → `client_message` goal `returns-in-Ok-clause-hist`. With the Once stage in place it is also refused at `returns-in-Ok-clause-once`.
- H2 plant → `retire_client` goal `returns-clause-keeps`.
- Dropping `conn.complete = true` on Finished → `returns-in-AwaitFinished-clause-once`.
- AppData pushed in `start` instead of Fail(80) → `impl-Engine-start` goal `returns-then-report-clause-once` (line 538, apps result ≡ 0).
- AppData delivered in dispatch without the complete gate (`if is_connected(ph) { actions.push(TlsAction::AppData(d)); }`) → `impl-Engine-dispatch` goal `returns-then-is_connected-clause-order` (line 749, `specs.AppOrd self.old.conn.complete actions.old actions.new`).

## H4 (tls_engine), CR-8 (server configuration reuse, projections)

## Plants
Each was refused, then reverted with a cmp check; the tree is green.
- **P1, config changed in a step** (`s.cfg.cert_scheme = 0` in server_message before the server's facts): refused at `server_message` goal `returns-in-AwaitClientFinished-clause-ext`.
- **P2, retire returns another config** (cert_scheme changed before returning): refused at `impl-Server-retire` goal `returns-clause-config`.
- **P3, closure accessor returns the wrong field** (`complete()` returns `self.e.report`): refused at `impl-Client-complete` goal `returns`.
- **P4, Server invariant removed:** refused at `impl-Server-retire` goal `unreachable!abort-allowed`, so the invariant is load-bearing.
- **P5, facts accessor wrong** (`suite()` returns `self.group`): refused at `impl-HandshakeFacts-suite` goal `returns`.
- **P6, log_id wrong** (server arm returns `s.log_start as u64`): refused at `impl-Engine-log_id` goal `returns`.
- **P7, status() returns Status::Running:** refused at `impl-Client-status` goal `returns`.
- **P8, validation error recorded from the wrong branch** (the Ok arm sets `Some(ValidationError::Expired)`): refused at `client_message` goal `returns-in-AwaitCertificate-clause-refused`.
- **P9, error recorded but alert 42 returned instead of `validation_alert(e)`:** refused at `client_message` goal `returns-in-Err-10-clause-refused`.
- **P10, validation_error returns None for the client:** refused at `impl-Client-validation_error` goal `returns`.

