# Planted bugs

Bugs planted one at a time, in the code or in a twin, to show that the proofs (and, separately, the
tests) refuse them. The tables were moved here unchanged from the README; the records behind them
are [D1.md](D1.md) (the D1 re-run, exact replacements and diagnostics),
[D2-records.md](D2-records.md) (the D2 workers' records) and [D2-lead.md](D2-lead.md) (the D2
lead's). The claims are in [../CLAIMS.md](../CLAIMS.md) and the test suites named below in
[../TESTING.md](../TESTING.md).

- [D1: proof plants](#d1-proof-plants)
- [D1: executable experiments](#d1-executable-experiments)
- [D2](#d2)
- [M6 (roadmap item 6)](#m6-roadmap-item-6)
- [HIST (roadmap item 9)](#hist-roadmap-item-9)
- [HIST handshake input](#hist-handshake-input)

## D1: proof plants

Planted bugs, one at a time in the code or the twin, each refused by the proofs or the kernel's
known answers, then reverted. Their exact replacements are in [`tools/plants.py`](../../tools/plants.py); they were re-run
on 20 December 2026 after the final library review, in a disposable worktree, and
[D1.md](D1.md) records each replacement verbatim with the build's refusal diagnostic: all
23 refused (the first D1 run, by the D1 workers, recorded them in prose):

| Plant (`tools/plants.py` id) | Refused by the proofs in (as first recorded; the re-run's exact diagnostic is in [D1.md](D1.md)) |
|---|---|
| AES-256's extra SubWord at i mod 8 = 4 dropped (`D1-aes-subword`) | `key_temp`'s goal (`aes/src/lib.rt`) |
| One S-box table byte, SBOX[0x53] 0xed → 0xee (`D1-aes-sbox`) | `sbox-returns` (`aes/proofs/Lib.antt`), by computation |
| ShiftRows of row 3 rotated by 1 (`D1-aes-shiftrows`) | `shift_rows`'s goal |
| XTIMES's reduction 0x1b → 0x1a (`D1-aes-xtimes`) | `xtimes`'s goal |
| In the twin, the affine constant 0x63 → 0x62 (`D1-fips197-affine`) | the AES KATs and `table_agrees-256` |
| The GHASH reduction constant R 0xe1 → 0xe0 (`D1-gcm-r`) | `gf_mul` |
| The data counter starting at J0 instead of J0 + 1 (`D1-gcm-counter`) | `seal`'s goals |
| Only 15 tag bytes compared (`D1-gcm-tag15`) | `open`'s loop |
| The guarded decryption called before the tag comparison (`D1-gcm-early-decrypt`) | `decrypt_verified`'s `requires` at the early call |
| len(A) and len(C) swapped in the length block (`D1-gcm-lengths`) | `compute_tag` |
| In the twin, R = 0xe0 · 2^120 (`D1-sp80038d-r`) | the GHASH and GCM KATs |
| "tls13" without its space in HkdfLabel, 0x20 → 0x00 (`D1-keys-tls13space`) | `label_input`'s goal |
| `derive_secret` always returning false (`D1-keys-derive-false`) | `derive_secret`'s `accepts` clause |
| Expand's counter byte 0 instead of 1 (`D1-keys-counter0`) | `label_input`'s goal |
| `verify_finished` comparing 47 bytes (`D1-keys-finished47`) | `verify_finished`'s ↔ clause |
| In the twin, the label "derived" misspelt (`D1-rfc9846keys-derived`) | the key-schedule KATs |
| A successful open not incrementing the sequence number (`D1-record-seq`) | `open`'s goal |
| The sequence number XORed into IV bytes 0–7 instead of 4–11 (`D1-record-nonce-offset`) | `nonce-returns` |
| The padding scan from the front (`D1-record-unpad-front`) | `unpad`'s goals |
| The padding scan's content off by one, the type byte kept (`D1-record-unpad-content`) | `unpad`'s goal |
| The padding scan stopping one byte early, byte 0 never examined (`D1-record-unpad-early`) | `unpad`'s goal |
| `>=` for `>` at 2^14 + 256 in `open` (`D1-record-overflow-ge`) | `open`'s goal |
| In the twin, the padded sequence number with its zeros last (`D1-rfc9846record-padded-seq`) | the nonce KATs and `nonce-elems` |

## D1: executable experiments

Executable experiments, separate from the proof plants (historical, D1, 20 December: run once on
an executable built without proofs, a temporary `proved = False` driver in a disposable worktree,
not kept, with differential at 300 rounds of seed 1, to show that the tests bite independently of
the proofs; the mutations were the plants above except where stated):

| Mutation | Executable tests that failed |
|---|---|
| AES-256's SubWord at i mod 8 = 4 dropped | all seven (AES KATs 0 of 407 agree) |
| The GHASH constant R 0xe1 → 0xe0 | CAVP GCM (215 of 750 agree), Wycheproof, illustrated, records, differential; AES KATs and protocol passed |
| The data counter starting at J0 | CAVP GCM (450 of 750), Wycheproof, illustrated, records, differential |
| Only 15 tag bytes compared | Wycheproof (4 modified tags accepted), records (1), differential (2); CAVP GCM passed (its FAIL cases differ in more than the last byte) and so did illustrated |
| "tls13" without its space | illustrated (8 of 15), differential; the AEAD and record suites passed |
| `derive_secret` always returning false | differential only (illustrated passes: the driver's `schedule` uses the named-secret functions) |
| A successful open not incrementing the sequence number | illustrated, records, differential |
| **A surrogate, not the nonce-offset plant:** IV byte 0 flipped in the nonce | illustrated, records, differential |
| The padding scan's content off by one | records (163 of 181), illustrated (11 of 15), differential |
| The padding scan stopping one byte early | none: an all-zero inner plaintext then yields type 0, refused with the same `unexpected_message`, so `open`'s results are unchanged and only `unpad`'s own contract sees it |
| `>=` for `>` at 2^14 + 256 | records only: the body of exactly 16,640 unauthenticated bytes gave `record_overflow` instead of `bad_record_mac` |

The other plants were not run on an executable; for the guarded decryption before the comparison,
no functional test can see it (the function's results are unchanged).

## D2

Planted bugs in D2, each alone in a disposable copy and then reverted; "proofs" means the
crate's build refused it ([D2-records.md](D2-records.md) reproduces the workers' plant records
verbatim — as prose where they wrote prose; exact diffs were not retained — and
[D2-lead.md](D2-lead.md) has the lead's, with exact replacements and diagnostics),
"tests" means a D2 suite failing on a build of the planted driver, and *neither* means
neither refused it:

| Bug | Proofs | Tests |
|---|---|---|
| Extension envelope length off by one; classifier letting a duplicate through; `signature_algorithms_cert` written as 0x0905 (tls_msg); and two in its twin | refused | — |
| CCS dropped outside the window; application data admitted while a handshake message is partial; the body cap checked after buffering (tls_rec); and two in its twin | refused | the first: `matrix.py` (a CCS before the ClientHello) |
| SNI mismatch ignored | refused (`server_negotiate`) | `handshakes.py` (wrong SNI) and `matrix.py` (row 20) |
| 0x1303 accepted by the server | refused | `handshakes.py` and `matrix.py` (row 11) |
| A classical group accepted by the server | refused | `matrix.py` (row 12) |
| 0x1303 accepted by the client | refused (`sh_negotiate`) | none (OpenSSL cannot be made to choose a suite not offered) |
| `signature_algorithms_cert` fallback inverted | refused | — |
| early_data (row 8) back before row 9: in the code; in the twin | refused (`server_negotiate`); the twin by `kat-ch-row9-before-row8` | `matrix.py` (row 9 before row 8) |
| The SNI fact kept in its wire spelling: in the code; in the twin | refused (`lowered_or_empty`); the twin by `kat-ch-row20-case` | — |
| CertificateVerify verified over the transcript through CertificateVerify instead of Certificate | refused (`verify_server_cv`) | — |
| CertificateVerify verdict replaced by `true` | refused | none (no available peer signs wrongly) |
| CertificateVerify verified under another key (a fixed fixture key instead of the validated leaf's) | refused (`verify_server_cv`: the appended entry must be under the peer's key) | — |
| The CertificateVerify decision taken from another entry of the same log (`cv_index − 1`: B's validation entry, a wrong-purpose entry) | refused (`client_message`: `CvOk`'s entry at `cv_index`) | — |
| The freshness guards removed (in `new` and at the first message), so a role may start from a non-empty log | refused (the `fresh` invariant has nothing to establish `log_start ≡ 0`) | — |
| PLAN-D2 §8.3's wrong operation: the CertificateVerify verified into **another operation's log** (a fresh `CryptoLog`, its index taken as `cv_index`; proof-level only — the linked driver's `LogIds` allocator is already taken); and verification **skipped, reusing an existing entry** (if the log is non-empty, take index 0 — with the freshness guards in place that is a validation entry of this same connection, not one predating it) | both refused (`client_message`, `invariant_of-c-in-AwaitCertificateVerify`: `CvOk` has no such entry in this connection's log) | — |
| Accepting a matching successful CertificateVerify entry that predates the connection | not demonstrated as a mutation: excluded by the fresh-log rule (`fresh`), and `CryptoLog` exposes only `id()` and `len()`, so a scan for a matching entry cannot be written | — |
| The log replaced by a fresh `CryptoLog` after validation, before the CertificateVerify | refused (`ident: log.id ≡ log_id`, and `ValOk`'s log prefix) | — |
| A dropped dummy CCS changing the read state: in the code (the read `Protection` closed; D1 has no call that only advances the sequence number); in the twin (the sequence number advanced) | refused (`open_record` equals its twin) | not run on a planted driver (a closed or advanced read state would fail the later records of `engine_events.py`'s CCS placements; that is a prediction) |
| CR-8's ensures and invariant (H4's P1–P10): the configuration changed in a step; `retire` returning another configuration; the `IsServer` invariant removed; closure and log accessors returning the wrong field; the validation error recorded from the wrong branch | all refused ([D2-records.md](D2-records.md), CR-8) | — |
| The client history ensures and run theorems (`history`, `extends`, `once`, `order`; `client-history`, `client-at-most-once`, `client-no-early-appdata`): five plants | all refused ([D2-records.md](D2-records.md), the client history) | — |
| `HandshakeFacts.group` from a constant (0x11EC) instead of the ServerHello: in the server's facts; in the server's state; in the client | the server's two: refused (`complete_server`'s precondition; the `negotiated` invariant); the client's: ***neither*** — provably the received group under the singleton profile (row 8 accepts only 0x11EC); a control plant with 0x001D was refused | the client's: ***neither*** (`handshakes.py` 12/12, `matrix.py` 35/35 on the planted driver) |
| The server's ALPN fact from the constant `HTTP11`; its state's ALPN from the constant; its state's CertificateVerify scheme from the constant 0x0905 | the facts' ALPN: refused (`complete_server`'s precondition); the state's ALPN and CV scheme: accepted — provably equal values under the fixed serializers, so ***neither*** at proof level (these are value equalities; they cannot enforce the origin of an equal singleton value) | not run |
| The handshake secrets from the wrong share: the client finishing with a zero share instead of the ServerHello's; the client deriving before absorbing the ServerHello; the server responding to a zero share instead of the ClientHello's | refused (the `derived` invariants: `finish_result … ≡ Ok shared`, `HsSecrets` over the transcript through the ServerHello, `respond_result … ≡ Ok (ss, shared)`) | — |
| Finished verification skipped; Finished compared over 47 bytes | refused (`verify_finished_message`) | the skip: none against honest peers; with a fixture server whose Finished uses the client's key, the intact client refuses it (51) and the planted client accepts it |
| The server signing over the transcript through EncryptedExtensions only; its Finished under the client's key (tls_hscrypto); and one in its twin | refused | the second: `handshakes.py` (both Rattle↔Rattle and `s_client` refuse) |
| The server's signing capacity check off by one (refusing at 255 entries without signing) | refused by the exact failure contract (`server_auth`); the earlier contract accepted it (review finding 11) | — |
| The client entering `Connected` before the server Finished verifies; the `AppData` gate removed | refused (`client_message`, `deliver`'s `requires`) | — |
| The client writing application data under the server's application key | refused (`client_message`, I3 (4)'s epoch clause) | — |
| The `log_start` guard removed | refused (the `fresh` invariant) | — |
| The client's secrets kept when it stops running (`retire` skipped) | refused (`retire`'s `Scrubbed` ensures) | — |
| The end-of-record check at a read-key change removed | refused (`set_read`'s `requires`) | — |
| The end-of-record flag computed as `true` | refused (`message`'s `requires`; it was not refused before the review) | — |
| A protected dummy CCS passed to `open` | refused (`open_record` equals its twin; it was not refused before the review) | `handshakes.py`: both OpenSSL pairings and both KeyUpdate rows fail (OpenSSL sends a dummy CCS in the protected epoch, which the planted engine opens: `bad_record_mac`) |

## M6 (roadmap item 6)

Planted with `tools/plants.py` (ids `M6-*`) in a disposable worktree at 5bc643d, one at a time,
each file restored byte for byte; [M6.md](M6.md) has each exact replacement and the build's
diagnostic. All eight refused (`//tls/engine:tls_engine`):

| Plant (`tools/plants.py` id) | Refused by |
|---|---|
| Transport EOF recorded as a local failure (`M6-eof-origin`) | `eof`'s `acct` (`EofFailure`) |
| The peer's fatal alert recorded as our refusal of the record (`M6-peer-origin`) | `alert`'s `acct` (`AlertFailure`) |
| A refused message recorded with the phase `Connected` instead of the phase it arrived in (`M6-message-phase`) | `on_message`'s `acct`: its `VLink` needs the validation failure's phase, `AwaitCertificate` (the diagnostic is the explicit answer's type mismatch at that term; no answer exists, since a refusal recorded in `Connected` is not `validation_failure e`) |
| A failure not recorded: `Fail` emitted, the failure left `None` (`M6-unrecorded`) | `Engine::fail`'s `acct` and `records` |
| The delivered count one more than the `AppData` bytes (`M6-rx-off`) | `step`'s `received` |
| The accepted count advanced by every event's consumption (`M6-tx-any`) | `step`'s `sent` |
| `AppSend` reporting half of what it consumed (`M6-send-half`) | `send`'s `consumed` |
| The server's transcript dropped when it retires (`M6-server-th`) | `retire_server`'s `keeps` (the widened server `Extends`) |

Not planted: an origin swapped between two kinds that one site's contract allows together
(`input` and `dispatch` record any `InputFailure`; a refusal recorded as `RefusedRecord` where the
code's site is stage 2 inside `handshake` is refused by `handshake`'s `HandshakeFailure`, but the
stage-1 sites in `input` and `dispatch` are bound only by `InputFailure`).

## HIST (roadmap item 9)

Planted with `tools/plants.py` (ids `HIST-*`) in a disposable worktree at 910a738 (the client)
and at 0f8db10 (the server mirror, [HIST-server.md](HIST-server.md)), one at a time,
each file restored byte for byte; [HIST.md](HIST.md) has each exact replacement and the build's
diagnostic. Target `//tls/engine:tls_engine`.

| Plant (`tools/plants.py` id) | Outcome |
|---|---|
| The validation time recorded as 0 instead of the validating step's `now` (`HIST-validated-at`) | refused (`client_message`'s `vtime`; `CHist`'s validation at `validated_at`) |
| The certificate scheme taken from ML-DSA-65 instead of the validated leaf (`HIST-cert-scheme`) | refused (`CHist`'s `W3`: `cert_scheme_spec` of the peer's leaf) |
| The transcript started with our random instead of our ClientHello (`HIST-ch-transcript`) | refused (`Client::new`'s invariant: `CHist` at `AwaitServerHello`) |
| The ClientHello's share all zeros instead of the kept private state's (`HIST-share-zero`) | refused (`ChSent`: the share and the private state are one key pair's) |
| One-byte application records admitted but not delivered (`HIST-deliver-omit`) | refused (`dispatch`'s `app`: the delivered stream grows by exactly the admitted plaintext) |
| The client reading application data under its own application key (`HIST-read-key`) | refused (`reads`, `ReadC`; `fresh`) |
| A step that completes and then fails (`HIST-complete-fail`) | refused (`handshake`'s `clean`) |
| D2's ***neither*** plant: the client's group from the constant 0x11EC instead of the ServerHello (`HIST-client-group-const`) | **accepted**: still ***neither***. `CFacts2` holds of the planted code, since the ServerHello the client accepts selects 0x11EC (row 8 of §4.3 admits no other group); the value is provably equal, as the D2 record says, and no theorem about values can tell them apart |
| The server's CertificateVerify index 1 instead of its log entry's (`HIST-server-cv-index`) | refused (`SHist`: the index is 0, the log exactly its one entry) |
| The server facts' SNI from the configured name instead of the accepted ClientHello's (`HIST-server-sni-config`) | refused by the build, but only by proof search: §4.2 row 20 accepts only when the lowered SNI is the configured name (`name_ok`: `same (lowered sni) name`), so the two values are equal and this is not a semantic catch |
| D2's ***neither*** plants: the server state's ALPN from the constant `http/1.1`, and its CertificateVerify scheme from the constant 0x0905 (`HIST-server-alpn-const`, `HIST-server-cvscheme-const`) | **accepted**: still ***neither***. `SFlight` reads them back from the messages we sent (`sent_alpn`, `sent_cv_scheme`), and our serializers send exactly those constants, so the values are provably equal |

## HIST handshake input

At ced2592, [WIRE.md](WIRE.md) records the exact replacements and diagnostics for three
focused Rattle trials. Each trial rejected its mutation. The intact tree passed the full
build and all fourteen test commands. We did not run the executable tests on mutants.

| Plant | First refusal |
|---|---|
| `WIRE-run` counts all offered input, including a partial record the engine left unread | `wire-extend` needs the consumed prefix at the run boundary |
| `WIRE-start` claims the client already holds a byte at construction | `impl-Client-new-returns-clause-wire_start` |
| `WIRE-held` clears the reassembler after every step | `impl-Engine-step-returns-clause-wire` cannot rewrite the final held bytes to the event's buffer |
