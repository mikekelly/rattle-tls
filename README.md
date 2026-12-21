# rattle-tls

TLS 1.3 ([RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html)) for one post-quantum
profile, in [Rattle](https://github.com/anthropics/rattle): `TLS_AES_256_GCM_SHA384`,
X25519MLKEM768, ML-DSA-65 CertificateVerify and ML-DSA-87 issuers, with no PSK, resumption,
early data or HelloRetryRequest. It is workstream D of the rattle-cat / rattle-http programme
(an ephemeral ACME CA issues a post-quantum certificate over this profile, and a second HTTPS
server uses it).

This first part, **D1**, is the cryptographic substrate, proved in AnTT, Rattle's proof
assistant, against twins written from the standards:

- **AES-256** (FIPS 197) and **AES-256-GCM** (NIST SP 800-38D), portable scalar code;
- the **TLS 1.3 key schedule over SHA-384** (RFC 9846 §7, RFC 5869), over
  [rattle-sha2](https://github.com/mikekelly/rattle-sha2)'s proved HMAC-SHA-384 and SHA-384;
- **record protection** (RFC 9846 §5): per-record nonces, the inner plaintext and its padding,
  sequence numbers, limits, every refusal, framing and fragmentation.

**D2**, the narrow client and server, is built on top of D1 as sans-IO engines (the
programme's interface I3): see "D2: the client and server" below, and
[docs/PLAN-D2.md](docs/PLAN-D2.md) (its frozen acceptance matrix) and
[docs/DESIGN-D2.md](docs/DESIGN-D2.md).

```rust
// aes256
pub fn expand_key(key: &[u8; 32], rk: &mut [u8; 240])
pub fn encrypt_block(rk: &[u8; 240], input: &[u8; 16], out: &mut [u8; 16])
// aesgcm
pub fn seal(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>>
pub fn open(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>>
// tls13keys
pub fn hkdf_extract(salt: &[u8], ikm: &[u8], out: &mut [u8; 48])
pub fn expand_label(secret: &[u8; 48], label: &[u8], context: &[u8], out: &mut [u8]) -> bool
pub fn derive_secret(secret: &[u8; 48], label: &[u8], transcript_hash: &[u8; 48], out: &mut [u8; 48]) -> bool
pub fn early_secret(out: &mut [u8; 48])
pub fn handshake_secret(shared: &[u8], out: &mut [u8; 48])
pub fn main_secret(handshake_secret: &[u8; 48], out: &mut [u8; 48])
pub fn client_handshake_traffic_secret(handshake_secret: &[u8; 48], transcript_hash: &[u8; 48], out: &mut [u8; 48])
//   and server_handshake_…, client_application_…, server_application_…, exporter_secret
pub fn traffic_key(secret: &[u8; 48], out: &mut [u8; 32])
pub fn traffic_iv(secret: &[u8; 48], out: &mut [u8; 12])
pub fn next_traffic_secret(secret: &[u8; 48], out: &mut [u8; 48])
pub fn finished_key(base_key: &[u8; 48], out: &mut [u8; 48])
pub fn verify_data(finished_key: &[u8; 48], transcript_hash: &[u8; 48], out: &mut [u8; 48])
pub fn verify_finished(finished_key: &[u8; 48], transcript_hash: &[u8; 48], received: &[u8]) -> bool
// tls13record
impl Protection {                       // one direction: key, IV, sequence number, terminal flag
    pub fn new(key: &[u8; 32], iv: &[u8; 12]) -> Protection
    pub fn seal(&mut self, content_type: u8, content: &[u8], padding: usize) -> Result<Vec<u8>, SealError>
    pub fn open(&mut self, header: &[u8; 5], body: &[u8]) -> Result<(u8, Vec<u8>), OpenError>
    pub fn sequence(&self) -> u64
    pub fn seals_left(&self) -> u64
    pub fn close(&mut self)
}
pub enum SealError { Closed, InvalidRecord, KeyLimit }
pub enum OpenError { Alert(Alert), Closed, Exhausted }
pub enum Alert { UnexpectedMessage, BadRecordMac, RecordOverflow, DecodeError }   // code(): 10, 20, 22, 50
pub fn split_record(buffer: &[u8], protected: bool) -> Framing          // NeedMore | Record(n) | Overflow
pub fn fragment(stream: &[u8], max: usize) -> Option<Vec<Vec<u8>>>
```

No public function has a precondition. A refusal is a return value: `seal` returns `None`
beyond SP 800-38D's length limits; `expand_label` and `derive_secret` return false, leaving the
output, for a label outside 1–249 bytes, a context over 255 bytes or an output over 48 bytes
(Expand is deliberately one HMAC block, which every derivation of this profile fits, KeyUpdate
included); a `Protection` refuses what RFC 9846 §5 forbids. A direction's transitions are:

| Event | Sequence number | State | Result |
|---|---|---|---|
| successful seal / open | + 1 | active | the record / (type, content) |
| invalid seal request: type not 21, 22 or 23; empty handshake; alert not exactly 2 bytes; inner plaintext over 2^14 + 1 | unchanged | unchanged | `InvalidRecord` |
| send budget spent (2^24 seals under one key, below §5.5's 2^24.5) | unchanged | unchanged | `KeyLimit` |
| receive failure, checked in this order: outer type not 23 (`unexpected_message`); length field not the body's (`decode_error`); body over 2^14 + 256 (`record_overflow`, before decryption); AEAD failure (`bad_record_mac`); inner plaintext over 2^14 + 1 (`record_overflow`); no non-zero byte, unknown inner type, empty handshake or alert (`unexpected_message`); alert of 1 or over 2 bytes (`decode_error`) | unchanged | terminal | `Alert(..)` |
| receive at sequence number 2^64 − 1, once the header checks above have passed (checked before decryption) | unchanged | unchanged | `Exhausted` |
| anything on a terminal direction | unchanged | terminal | `Closed` |

`seals_left()` lets the caller close (the phase-1 profile has no KeyUpdate) while one record
is still allowed. These are the rules of one direction's record protection, not the whole of
RFC 9846's record layer; the handshake layer (D2) owns the rest:

- the budget and the sequence number belong to one `Protection`; a new one with the same key
  and IV starts again at 0, so uniqueness across instances and key epochs is the caller's, as
  is IV uniqueness for the stateless `aesgcm`;
- a well-formed 2-byte alert is delivered like any record (the sequence number advances); the
  caller interprets it (`close_notify`, `user_canceled`, fatal alerts);
- a terminal direction does not by itself end the connection: the caller must close both
  directions after an `Alert`, and dispose of the keys, which the terminal state keeps;
- `split_record` frames and classifies lengths only; `Overflow` is connection-fatal for the
  caller; the CCS window, the ban on interleaving inside a fragmented handshake message and
  record boundaries at key changes are the handshake layer's.

## What is proved, and what is only tested

Each crate below passes Rattle's proof check and declares no axioms. In Rattle, contracts are
proved of MIR. Some checks run only on a whole program, so a library's contracts count once a
proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/tlscli`, is such a program. It calls every public function, and its
verdict links the libraries (and rattle-sha2's) into a whole program whose MIR has no undefined
behavior for any input, and whose executable refines that MIR, by Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md),
under Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md):
every fair run of the executable corresponds to a fair run of its MIR, unless the process is
killed; aborts for lack of a resource are allowed, including a stack overflow at any call.
That executable is the one the tests run. The driver's own behavior, from request to response,
has no functional contract; the tests check it.

The contracts, in each crate's `src/lib.rt`, name the twins: `fips197` (`fips197/specs/Aes.antt`),
`sp` (`sp80038d/specs/Gcm.antt`), `rfc` and `hkdf` (`rfc9846/keys/specs/`), `rec` and `prot`
(`rfc9846/record/specs/`):

```
encrypt_block    ensures { out.new ≡ fips197.cipher_expanded rk.now input.now }
expand_key       ensures { rk.new ≡ fips197.expanded key.now }
aesgcm::seal     ensures { result ≡ sp.seal key.now iv.now aad.now plaintext.now }
aesgcm::open     ensures { result ≡ sp.open key.now iv.now aad.now sealed.now }
hkdf_extract     ensures { out.new ≡ hkdf.hkdf_extract salt.now ikm.now }
expand_label     ensures accepts { (result ≡ true) ↔ ((1 ≤ length label.now) × (length label.now ≤ 249)
                                       × (length context.now ≤ 255) × (length out.old ≤ 48)) }
                 ensures derives { result ≡ true → out.new ≡ rfc.expand_label secret.now label.now context.now (length out.old) }
                 ensures keeps { result ≡ false → out.new ≡ out.old }
derive_secret    the same, with success ↔ 1 ≤ |label| ≤ 249 and out.new ≡ rfc.expand_label secret label transcript_hash 48
handshake_secret ensures { out.new ≡ rfc.handshake_secret shared.now }     (and each named secret, key, IV, …)
verify_finished  ensures { (result ≡ true) ↔ (received.now ≡ rfc.verify_data_h finished_key.now transcript_hash.now) }
Protection::new  ensures { result ≡ rec.fresh key.now iv.now }
Protection::seal ensures { (self.new, result) ≡ prot.seal_step self.old content_type content.now padding }
Protection::open ensures { (self.new, result) ≡ prot.open_step self.old header.now body.now }
split_record     ensures { result ≡ rec.split buffer.now protected }
fragment         ensures { result ≡ rec.fragments stream.now max }
```

| Claim | Status | Where |
|---|---|---|
| `expand_key` computes FIPS 197's KEYEXPANSION (Algorithm 2, Nk = 8) and `encrypt_block` its CIPHER (Algorithm 1, Nr = 14) over the given schedule; each step (SubBytes with the table, ShiftRows, MixColumns with XTIMES, AddRoundKey, RotWord, SubWord, Rcon) equals the twin's | **Proved** | `aes/src/lib.rt`, `aes/proofs/` |
| The code's S-box table is FIPS 197's Table 4, and Table 4 is §5.1.1's definition (inverse b^254, then the affine map with {63}) for all 256 bytes; the inverse is checked for every byte | **Proved**, by computation in the kernel | `fips197/lemmas/Sbox.antt`, `aes/proofs/Lib.antt` |
| `aesgcm::seal` and `open` compute SP 800-38D's GCM-AE and GCM-AD exactly, refusals included: GF(2^128) multiplication is Algorithm 1 on `u128`, GHASH Algorithm 2, GCTR Algorithm 3 with inc32 (M2a–M2c) | **Proved** | `gcm/src/lib.rt`, `gcm/proofs/` |
| Every call of `open`'s decrypting helper has an established tag equal to the twin's tag of exactly this key, IV, AAD and ciphertext (its `requires`) | **Proved** | `gcm/src/lib.rt` (`decrypt_verified`) |
| No other path of `open` computes plaintext before the tag check | **Reviewed** in the source; a precondition is a logical obligation, not a theorem about the order of computation | `gcm/src/lib.rt` |
| On the twin: `open k iv a (seal k iv a p) = Some p` within the limits; GCTR is its own inverse and preserves length; blocks convert both ways; padding and the length block are exact; the last permitted block uses counter 0xffffffff (M2d) | **Proved** | `sp80038d/lemmas/RoundTrip.antt`, `Facts.antt` |
| `tls13keys` computes the twin exactly: HKDF-Extract; Expand-Label and Derive-Secret with their refusals (output unchanged); every secret of the 1-RTT schedule without PSK (no binder, early-traffic or resumption secrets: the profile has no PSK or resumption); traffic keys and IVs; finished_key, verify_data and `verify_finished` (↔ an exact 48-byte match); `traffic upd` (M3) | **Proved** | `keys/src/lib.rt`, `keys/proofs/` |
| One-block Expand equals RFC 5869's general Expand for L ≤ 48; a transcript hash equal to SHA-384 of the messages gives Derive-Secret and verify_data over those messages (the corollary the handshake uses) | **Proved** (lemmas on the twin) | `rfc9846/keys/lemmas/Expand.antt` |
| `Protection`, `split_record` and `fragment` compute the twin of RFC 9846 §5 exactly, every refusal and transition of the table above included; the effect of each kind of outcome on the state (advance, unchanged, terminal) holds as theorems of the twin, while which error each input gets comes from the step definitions and the code's equalities with them; `split` ignores bytes after its first frame (M4) | **Proved** | `record/src/lib.rt`, `record/proofs/`, `rfc9846/record/lemmas/Machine.antt` |
| On the twin: an active direction that seals a record, and an active direction with the same key, IV and sequence number that opens it, give back its type and content (M4); a stream cut by `fragments … 2^14`, sealed as handshake records in sequence and opened in sequence with the budget left, gives back its pieces, whose concatenation is the stream (M5) | **Proved**, with no hypothesis on the AEAD (from M2d) | `rfc9846/record/lemmas/RoundTrip.antt`, `Flight.antt`, `Facts.antt` |
| All of `aes256`, `aesgcm`, `tls13keys` and `tls13record` is `#[total]`: no panic, every index in bounds, no arithmetic overflow, every loop terminates. Every precondition is on a private function and proved at every call | **Proved** | `*/src/` |
| 105 known-answer and boundary checks, proved by kernel computation, including published vectors and independently generated examples: FIPS 197 (2001) C.3 and the A.3 expanded key, 4 AESAVS entries; McGrew–Viega GCM cases 13–16 (seal and open), 2 Wycheproof vectors, GHASH intermediates and a GF(2^128) identity; the SHA-384 key schedule and both Finished values of a real session (The Illustrated TLS 1.3 Connection; the server handshake key and IV only, the other three pairs being tested on the executable), a 100-byte HKDF-Expand (all of T(1) and T(2) and 4 bytes of T(3), against `cryptography`) and `traffic upd` (against an independent Python model, since the session has no KeyUpdate); 50 record-layer checks (nonces, padding scans, framing, fragmentation, refusals of each kind, worked by hand) and 19 record-level AES-GCM checks (trace records opened and resealed byte for byte; authenticated malformed records sealed by `cryptography`). Not every refusal has a kernel check (an authenticated oversized inner plaintext, for one, is tested on the executable only) | **Proved**, by `refl`: AnTT's kernel runs the twin; all 105 are in the proved driver's dependency closure (`tlscli` depends on the record KATs' crate `//rfc9846/record/kats:rfc9846recordkats` directly since the final library review) | `*/lemmas/Kats.antt`, `rfc9846/record/kats/lemmas/Records.antt` |
| The twins say what FIPS 197, SP 800-38D, RFC 5869 and RFC 9846 say | **Reviewed** definition by definition | [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) |
| The test driver, linked with the libraries, is a whole program whose MIR has no undefined behavior for any input, and whose executable refines that MIR, up to the aborts for lack of a resource that the backend theorem allows | **Proved**: the driver's verdict | `cli/` |
| The driver parses requests, prints answers, exits 2 at a malformed request and 1 at input that is not UTF-8 | **Tested only** | `tests/protocol.py` |
| A live OpenSSL 3.5.5 session in the profile (X25519MLKEM768, ML-DSA-65/87 chain, 17.9 KB server flight in 4 records) is opened record by record from its keylog, and both Finished values recomputed | **Tested only**; exercises no Rattle peer, and the keylog does not include the hybrid secret | `tests/openssl_session.py` |
| SHA-384 and HMAC-SHA-384 compute rattle-sha2's AnTT twin (whose agreement with HACL*'s F* specification, on its stated domain, is reviewed there) | **Proved in rattle-sha2** (c8a2f37), and linked here | rattle-sha2's README and `docs/SPEC-REVIEW.md` |
| The code runs in constant time | **Not claimed.** The source-level shape is in [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md#source-level-shape): in short, AES's S-box lookups, in every AES call (key expansion, each block, GCTR's and the tag's), are indexed by secret bytes, a cache-timing channel on shared hardware; GF(2^128) multiplication is branch-free and GHASH's and GCTR's own control flow uses public lengths; `open`'s tag and `verify_finished`'s MAC are compared in full (OR of XORs) with one branch on the result, after `verify_finished` returns early on a length other than 48; and, after authentication, `Protection::open` branches on the decrypted inner content type (which record protection otherwise conceals) and its padding scan and content copy take time that depends on the (authenticated) padding and content lengths; `seal` branches on the type it is given. Rattle makes no claim about timing, nothing here checks the machine code, and no timing theorem follows from executable refinement | [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md#source-level-shape) |
| Secrets are wiped | **Not done.** Round keys, the hash subkey, HKDF intermediates and record keys are left in memory | |

The tests are (each runs as `python3 -I tests/NAME.py bazel-bin/cli/tlscli`; counts as of the
last run):

- `tests/aes_kat.py`: FIPS 197 (2001) C.3; every ENCRYPT record of NIST AESAVS's ECBGFSbox256,
  ECBKeySbox256, ECBVarKey256 and ECBVarTxt256 (5 + 16 + 256 + 128 = 405; the 405 DECRYPT
  records test the inverse cipher, which this library does not have, and are skipped); the 100
  checkpoints of the ECB Monte Carlo test (ECBMCT256, 100,000 encryptions). All agree.
- `tests/gcm_cavp.py`: NIST CAVP GCM, `gcmEncryptExtIV256.rsp` and `gcmDecrypt256.rsp`, the
  records with 96-bit IVs and 128-bit tags: 375 seals (C ‖ T exact) and 375 opens (184 give the
  plaintext, 191 FAIL); 7,500 records of other IV and tag lengths per file skipped. All agree.
- `tests/wycheproof.py`: Wycheproof `aes_gcm_test.json` (cb2308fa), the 66 tests with 256-bit
  keys, 96-bit IVs and 128-bit tags: 39 valid, sealed and opened; 27 invalid (modified tags),
  refused; 250 others skipped. All agree.
- `tests/illustrated.py`: The Illustrated TLS 1.3 Connection, a real TLS_AES_256_GCM_SHA384
  session (classical X25519): from its shared secret and transcript, the driver's schedule gives
  the published handshake secret and the keylog's five traffic and exporter secrets; its four
  traffic keys and IVs are the published ones; all 9 protected records (both tickets before the
  server's data included) open in sequence to the published plaintexts and reseal byte for
  byte; both Finished values are recomputed. 15 requests agree.
- `tests/records.py`: RFC 9846 §5 against an independent Python model (`tests/model.py`) over
  `cryptography`: seal refusals and limits (each followed by the sequence number and budget);
  every receive failure followed by a valid record that must then be `closed`; bodies of 0–15
  bytes, 16 (an empty authenticated inner plaintext), 17, 16,401 (the largest valid), 16,402
  and 16,640 (authenticated, then over the inner limit), 16,640 unauthenticated
  (`bad_record_mac`, not `record_overflow`) and 16,641; flipped header and tag bits; authenticated
  malformed inner plaintexts (all zeros, types 0, 20 and 24, empty handshake and alert, alerts
  of 1 and 3 bytes); a valid record with legacy version 0x0301 accepted; `close`; framing of
  every header split, of two records and part of a third, of headers declaring 2^14, 2^14 + 1,
  2^14 + 256, 2^14 + 257 and 65,535 bytes, protected and not; fragmentation of streams of 0 to
  40,000 bytes at representative maxima, and flights of up to 40,000 bytes fragmented, sealed,
  opened and joined; a failure after progress (a forged third record after two good ones, then the real third, refused as `closed`); and two flights of 17,107 and 40,000 bytes composed on the executable alone, each request fed the driver's previous answer. 187 requests agree.
- `tests/differential.py`: random requests against `cryptography` 46.0.5 (OpenSSL 3.5.5) and
  `tests/model.py`: AES-GCM seals and opens with AAD of 0–300 bytes and texts of 0–600 bytes
  clustered at block boundaries, and of 16,385 bytes; each opened again with one bit of the
  body, AAD or IV flipped (must fail); Extract, Expand-Label (labels of 1–249 bytes, contexts
  of 0–255, outputs of 0–48, and refusals for an empty label, a 250-byte label, a 256-byte
  context and outputs over 48), Derive-Secret, traffic keys, Finished, `verify_finished` (right,
  flipped and short MACs), `traffic upd`, the full schedule with 64-byte and other shared
  secrets, record sessions, a 49-byte Finished with the right 48-byte prefix (refused) and `derive` with 249- and 250-byte labels. Seeds 1 and 2 with 2,000 rounds each: 38,049 and 38,131
  requests, all agree.
- `tests/openssl_session.py`: the live session above. It prints and checks the negotiated suite
  (0x1302), group (0x11EC), CertificateVerify scheme (0x0905) and the chain's signature
  algorithms (ML-DSA-87 for leaf and intermediate, an ML-DSA-65 leaf key), and the versions of
  Python's `ssl` and of `cryptography`'s OpenSSL, and requires every server handshake record's
  inner type to be 22. It checks the profile's cryptographic algorithms and record layer, not
  the whole programme profile (ALPN, SNI and the extension policy are D2's); the four records
  and 17.9 KB are one run's observations, the test requiring over 17,000 bytes in at least two
  records. 10 checks pass.
- `tests/protocol.py`: malformed requests each stop the driver with status 2 after it has
  answered the request before; 5 lines that are not UTF-8 stop it with status 1; empty lines,
  upper-case hex, `-` fields, refusals and a missing final newline are answered. At D1, 60
  malformed and 80 cases in all; with D2's commands, 90 malformed, 5 not UTF-8 and 51 accepted:
  146 cases.

What no test reaches: the 2^24-record send budget and the sequence number 2^64 − 1; lengths
near SP 800-38D's limits (a text of 2^36 − 32 bytes, AAD of 2^61 − 1); and that a refused
`expand_label` or `derive_secret` leaves its output unchanged (the driver passes a fresh
buffer, so nothing can observe it). The proofs cover them.

Planted bugs, one at a time in the code or the twin, each refused by the proofs or the kernel's
known answers, then reverted. Their exact replacements are in `tools/plants.py`; they were re-run
on 20 December 2026 after the final library review, in a disposable worktree, and
`docs/plants/D1.md` records each replacement verbatim with the build's refusal diagnostic: all
23 refused (the first D1 run, by the D1 workers, recorded them in prose):

| Plant (`tools/plants.py` id) | Refused by the proofs in (as first recorded; the re-run's exact diagnostic is in `docs/plants/D1.md`) |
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

## D2: the client and server

The engines run the profile's full handshake: TLS 1.3, `TLS_AES_256_GCM_SHA384`,
X25519MLKEM768 (RFC 10024, rattle-x25519mlkem768), ML-DSA-65 CertificateVerify and ML-DSA-87
issuers through the programme's shared crate (I1: `sign_tls_cv`/`verify_tls_cv` with each
connection's own `CryptoLog`), the server chain validated by rattle-pki's `validate_server` (I2),
ALPN `http/1.1`, SNI, no PSK, tickets, early data, HelloRetryRequest or KeyUpdate (the profile's
deviations D-T1–D-T9, PROFILE.md revision 5).

| Crate | What it computes |
|---|---|
| `tls_msg` (`tls/msg`) | RFC 9846 §4 handshake-message parsers, extension decoders, the extension classifier (PLAN-D2 §4.1), our serializers |
| `tls_rec` (`tls/rec`) | Plaintext and protected record dispatch with the CCS window; inner-type dispatch; reassembly with the permitted-type and size checks before buffering |
| `tls_accept` (`tls/accept`) | The frozen acceptance matrix (PLAN-D2 §4.2–§4.7), row by row in stage order; validation errors and hybrid outcomes to alerts |
| `tls_hscrypto` (`tls/hscrypto`) | The transcript, the key schedule at the four checkpoints, the hybrid exchange, peer validation and CertificateVerify with the connection's log, the server flight, Finished |
| `tls_engine` (`tls/engine`) | The I3 client and server engines |

What is proved about D2, and what is not. Every D2 crate passes Rattle's proof check and
declares no axioms; the driver `tlscli` links all of them, so its verdict covers the engines.
Steps that reach a provider (rattle-mldsa through I1, the hybrid exchange, `validate_server`)
are `#[partial]`: their contracts hold **if they return**, and termination is not claimed.
**The I3 theorems are partly proved** (programme ruling CR-6: D2 hands off on this basis).
What is proved over abstract runs whose step relation is `Client::step`'s contract is `CFacts`
for every completion the client emits (the role, `ShOk` for the facts' version, suite and group,
`EeOk`, and `PeerFacts`: `ValOk`, the peer's key, `ClientHsOk` and `DoneOk`), at most one
completion, and no `AppData` before it. That is narrower than I3 client (1)(a)–(d) and (2), which
stay **open** under CR-6 in what `CFacts` does not say: the provenance of the facts' CV scheme,
certificate scheme, ALPN and SNI (`CFacts` leaves them unconstrained); one transcript
decomposition common to `ValOk` and `DoneOk` (each has its own); a validation time that is not
existential; and the link from the transcript to the consumed input bytes. An exact step twin
over concrete traces, the server mirror over runs and the outbound-queue correspondence are open
too.
The rest below are state invariants and component equalities, stated as they are. The independent D2
review at bce83b1 (Astra 6.3 high, `docs/REVIEWS.md` §11) found the earlier wording of this
table overclaimed; the rows below follow its dispositions.

| Claim | Status | Where |
|---|---|---|
| The handshake-message parsers and extension decoders compute the RFC 9846 §4 twin exactly (total; `decode_error` for malformed input), and so does the extension classifier (PLAN-D2 §4.1: duplicates and misplaced types 47, unsolicited 110) | **Proved** | `tls/msg/src/lib.rt`; twin `tls/msg/spec/specs/Msg.antt` |
| Parses consume exactly and keep the received bytes; our serializers' output parses back to the message meant, for the covered structures at the profile's lengths (a discarded ticket's parser returns unit) | **Proved** on the twin | `tls/msg/spec/lemmas/{Inverse,RoundTrip,Fuel}.antt` |
| The message twin agrees with The Illustrated TLS 1.3 Connection and a pinned live OpenSSL 3.5.5 X25519MLKEM768/ML-DSA session, message by message (88 checks, synthetic and negative cases included) | **Proved**, by `refl` | `tls/msg/spec/lemmas/Kats.antt` |
| Record dispatch (plaintext records; the dummy CCS dropped only inside its window and before any deprotection; outer and inner types; application data only when connected and no handshake message is partial) computes the twin of RFC 9846 §5–§5.1, §6 and PLAN-D2 §4.8; and the engine's record input (`open_record`) equals the twin `open_record` built from those classifiers and D1's `open`, so a dropped CCS leaves the supplied read state, sequence number included, unchanged. The window, connected and partial flags and the record framing passed to it are computed outside that equality | **Proved** (component functions; the engine's computation of their inputs is not); 30 record checks by `refl` | `tls/rec/src/lib.rt`, twin `tls/rec/spec/specs/Records.antt`; `open_record` in `tls/engine/src/lib.rt` |
| Reassembly checks the permitted type and the 32,772-byte body limit when a header completes, before buffering; refusals change nothing; at most 32,775 bytes are held (a type invariant); emitted messages followed by the held bytes are the pushed fragments (for one permitted set) | **Proved** (the last on the twin); 31 checks by `refl` | `tls/rec/src/lib.rt` (`Reassembler`), `tls/rec/spec/lemmas/Stream.antt` |
| The acceptance matrix — PLAN-D2 §4.2 rows 1–20 (stage-6 order 5, 6, 7, 9, 8, 10, …, as PROFILE.md and RFC 9846 §9.2 require), §4.3 rows 1–9, §4.4, §4.5's Certificate and CertificateVerify rows, `ValidationError` and hybrid outcomes to alerts, §4.6's permitted types — is computed exactly, rows in §4.0's stage order; the server's accepted name is the canonical `dns_name_from_wire` result | **Proved** against the acceptance twin; 125 hand-written checks by `refl`, one or more per row with the precedence cases | `tls/accept/src/lib.rt`; twin `tls/accept/spec/specs/Accept.antt` |
| The matrix twin says what PLAN-D2 §4 says (six plan reviews before it was frozen; row 8's place corrected after the D2 review) | **Reviewed** | `docs/PLAN-D2.md` §4, `docs/REVIEWS.md` §4–§11 |
| Every traffic secret, key, IV and finished key is rfc9846keys' Derive-Secret or Expand-Label over the transcript messages supplied, at the four checkpoints; the transcript digest is SHA-384 of exactly the absorbed messages | **Proved** for supplied inputs; that the checkpoints see the connection's actual messages is part of the open I3 (1) | `tls/hscrypto/src/lib.rt`; twin and checks `tls/hscrypto/spec/` |
| CertificateVerify checking carries I1's exact log equations with the given `CryptoLog`: an `ok` entry at the returned index over `tls_cv` of the transcript through Certificate under the validated leaf's key; `decrypt_error` with an `ok = false` entry; `internal_error` with the log unchanged. Signing (`server_auth`): success is one `ok` entry at `cv_index` under the configured key, signed before anything is returned; every failure is `internal_error` (80), with the log unchanged if a serializer refused or the log was full, and with exactly one new `ok = false` entry for any other signing error. That the primitive is ML-DSA is rattle-mldsa's (H-MLDSA-*), behind the shared crate's reviewed bridges (H-WRAP-*) | **Proved** (O1, O2 above the wrapper) | `tls/hscrypto/src/lib.rt` (`verify_server_cv`, `server_auth`) |
| Finished: accepted exactly when the body is verify_data over the transcript before it (50 for a length other than 48, 51 otherwise); ours is under our finished key | **Proved** for supplied keys, messages and transcripts | `verify_finished_message`, `finished_message`, `server_auth` |
| The engine's output queue (49,920 bytes, PROFILE.md), closure states, failure rule (an alert only when nothing generated is outstanding, the write side is open and two seals are left; otherwise none) and all-or-nothing `AppSend` (the last seal and a 24-byte closure record reserved: on an empty queue of a running, connected connection whose write side is open under a protected write epoch with at least five seals left, 49,808 bytes are accepted and 49,809 refused; the accepting side is the `fits` and `app_send` twin's arithmetic, not a kernel-evaluated seal) equal the PLAN-D2 §5.5 component twin, new state and actions | **Proved**; 27 checks by `refl`, the queue boundaries among them, and 6 seal-budget boundary checks (`Budget.antt`) | `tls/engine/src/conn.rt`; twin `tls/engine/spec/specs/Conn.antt` |
| The connection's log: each role state records the log's id and its length at construction (`log_id`, `log_start`, from `log.id()` and `log.len()`); the log keeps that id through every provider call (`ident`, from the providers' `id` ensures), and a role past its first phase has `log_start ≡ 0` (`fresh`; a non-empty log fails at the first step with 80). That every entry, `cv_index` and B's two among them, was appended during this connection further relies on that initialization, the recorded values never changing, the log being owned by move and the providers' append-only contracts; the state predicates do not quantify over an initial state | **Proved** as state invariants (not a history theorem) | `ClientState`, `ServerState` in `tls/engine/src/lib.rt` |
| Client state invariants, each over its own decomposition of the held transcript: ServerHello and EncryptedExtensions bodies (after their 4 header bytes) in it passed §4.3–§4.4 (`ShOk`, `EeOk`); the peer is the `Ok` of `validate_server` on a Certificate-shaped part of it with the configured anchor and name, its two entries in the log (`ValOk`); the prefix through Certificate ends with a part whose body parses and passes certificate acceptance (`CertEnd`; not shown to be `ValOk`'s chain); the entry at `cv_index` is an `ok` `Verify, TlsServerCv` under the peer's key over `tls_cv` of that prefix, and the CertificateVerify-shaped part that follows parses, with scheme 0x0905, to exactly the logged signature (`CvOk`, `CvEncodes`); in `Connected` the server Finished verified and our Finished is ours (`DoneOk`). `complete_client` directly requires the phase, the facts' role, version, suite, group and CV index equal to the state's, the peer-key relation and `ValOk`; the others hold as the state's invariants there | **Proved** as state invariants and that precondition. One ordered decomposition (CH ‖ SH ‖ EE ‖ Cert ‖ CV ‖ sFin ‖ cFin) with headers tied to the received messages and the outbound queue's correspondence are not proved; the handshake secrets' derivation is the next row | `tls/engine/src/lib.rt` (`ClientState`, `complete_client`), `tls/engine/specs/Lib.antt` |
| Server state invariants: the log's entry at `cv_index` is an `ok` `sign_tls_cv` entry with the configured key (whose public key is the leaf's: `ConfigOk`, a `ServerConfig` invariant) over `tls_cv` of a prefix of the held transcript, followed in it by the CertificateVerify message, header included, carrying that signature, whose scheme decodes to the state's `cv_scheme` (`SignOk`; the prefix is not shown to end with the Certificate); from the flight on, a ServerHello-shaped and an EncryptedExtensions-shaped part of the transcript (each in its own decomposition, the 4 header bytes skipped, not shown to be the generated messages or `ServerHsOk`'s ServerHello) decode back to the state's version, suite, group and ALPN (`negotiated`: `SentSh`, `SentEe`, through H1's parsers); the ClientHello was accepted by §4.2; in `Connected` the held transcript ends with a message whose body (after 4 header bytes) is verify_data under the client finished key over the hash of everything before it (`ClientFinOk`). `complete_server` requires `Connected`, the server role, and the facts' CV index, version, suite, group, CertificateVerify scheme and ALPN equal to the state's (not `SentSh`, `SentEe` or `SignOk` themselves, nor the certificate scheme or SNI) | **Proved** as state invariants and that precondition; that the prefix is `TH_cert` and that the held messages are the flight actually queued and sent are not | `ServerState`, `ServerConfig`, `complete_server` |
| Handshake secrets: the client's `hs` satisfies H5's `HsSecrets` (Handshake Secret, both handshake traffic secrets, keys, IVs and finished keys) for a success of the X25519MLKEM768 twin's `client_finish` on the state's retained private input and the share of a ServerHello-shaped part of the transcript that `client_accept_sh` accepted, over the transcript through that part (`ClientHsOk`); the server's `secrets` satisfy `HsSecrets` for a success of `server_respond` on an accepted ClientHello-shaped part's share, over the transcript through an encoded ServerHello that follows it and carries the response share (`ServerHsOk`). The ML-KEM acceptance bit, ciphertext and contribution, the server's X25519 input and the ServerHello's random and session id are existential (not tied to `ServerEntropy` or the selection's session id), and the outputs' length equations are not restated; the proofs construct these witnesses from the actual calls | **Proved** as relational state invariants (`derived`); the historical identity of every exchange input and output — the client's private state as the source of its ClientHello's share, the server's inputs as its entropy, an empty transcript before the ClientHello — is **open** | `tls/engine/specs/Lib.antt` (`ClientHsOk`, `ServerHsOk`), `ClientState`, `ServerState` |
| `CFacts` over runs (the proved part of I3 client (1)(a)–(d) and (2); the rest is the open row below): `Client::step` ensures `history` — every `HandshakeComplete(f)` among the step's actions satisfies `CFacts` against the new state's configuration, log and transcript: the client role, `ShOk` for the facts' version, suite and group, `EeOk`, and `PeerFacts` (`ValOk` for the configured anchor and name at some validation time `t`, the peer's key, `ClientHsOk`, and `DoneOk` over a prefix of the transcript and of the log, with `cv_index`) — and `extends` (the same configuration and log id; log and transcript only appended to). `client-history`: in any finite run whose consecutive states are related by those ensures (`StepsOk`), every completion emitted satisfies `CFacts` against the run's final configuration, log and transcript | **Proved, over abstract runs whose step relation is `Client::step`'s contract** (`client-history`, `tls/engine/proofs/Lib.antt`; the step ensures in `tls/engine/src/lib.rt`) | `tls/engine/specs/Lib.antt` (`CFacts`, `Pm`, `Extends`, `StepsOk`) |
| At most one completion in any client run (`client-at-most-once`, from the step's `once` ensures); no `AppData` before the completion in any client run (`client-no-early-appdata`, from its `order` ensures) | **Proved, over abstract runs whose step relation is `Client::step`'s contract** | `tls/engine/proofs/Lib.antt` |
| A run from `new` (CR-8 follow-up): `Client::new` ensures the machine is a client under `cfg` (`CCfgIs`), `complete ≡ false`, and the log's id and starting length as given (`mlog_start ≡ length log.entries`, so 0 for a fresh `new_log`) — the premises `client-history`, `client-at-most-once` and `client-no-early-appdata` need of a concrete fold over `new` and `step`. The run lemmas are exported as `Rattle.tls_engine.specs.Lemmas.Run` (`tls/engine/lemmas/Run.antt`: the transcript- and log-growth lemmas, `pm-grow`, `alldone-ext`, `extends-refl`, `extends-trans`, `run-extends`, `client-history`, the completion counting with `client-at-most-once` and `client-no-early-appdata`, and `server-config-run`), copied with their proofs; the crate's `proofs/` keep their own, unchanged | **Proved** (a wrong `new` ensures and a wrong exported conclusion are each refused) | `Client::new`; `tls/engine/lemmas/Run.antt` |
| Still open for the client history under CR-6 (I3 client (1)(a)–(d) and (2) beyond `CFacts`): the provenance of the completion facts' CV scheme, certificate scheme, ALPN and SNI, which `CFacts` leaves unconstrained; one transcript decomposition common to `ValOk` and `DoneOk`; and, as H4 states them: (1) there is no exact functional step twin — the step postconditions are relational; (2) nothing links the transcript to the consumed input bytes; (3) "no completion in a failing step" is not proved; (4) in (1)(b) the validation time is an existential `t`; (5) the theorems are over abstract runs whose step relation is `Client::step`'s ensures, not over a concrete fold of `new` and `step` | **Open** | — |
| The server mirror as stated in INTERFACES.md, over runs; the outbound queue's correspondence | **Open** (the server state invariants above are the proved parts) | — |
| Server configuration reuse (F-CR7, CR-8): `Server::new(cfg, log, e)` ensures the state's configuration is `cfg` (`CfgIs`); `Server::step` ensures `Extends`, whose server case is now configuration equality; `Server::retire(self) -> ServerConfig`, in any state (after a failure included), ensures it returns the state's configuration; `server-config-run`: the configuration given to `new` is the one `retire` returns after any run of steps. A `Server` invariant (`IsServer`) makes `retire`'s client arm unreachable (proved, and load-bearing: removing it is refused). `ConfigOk` (the leaf's SPKI key is the key's public key) is `ServerConfig`'s type invariant. Each connection takes fresh `ServerEntropy` and a log that must be empty; `retire` consumes the server, so none of the connection's secrets, entropy, transcript or log stays reachable | **Proved** | `Server::new`, `Server::step`, `Server::retire`; `tls/engine/specs/Lib.antt` (`CfgIs`, `IsServer`), `tls/engine/proofs/Lib.antt` (`cfgis-ext`, `isserver-ext`, `server-config-run`) |
| Public observations (F-CR9, in part, CR-8): `HandshakeFacts`' accessors equal their fields; on both roles `log_id` and `log_start` equal the state's recorded log id and starting length (with `ident`/`fresh` above), and `write_side`, `read_side`, `status` and `complete` equal the §5.5 twin's `wside`, `rside`, `status` and `complete`; the client's `validation_error()` is the `ValidationError` recorded when `validate_server` refused the chain (`mrefused`), a category finer than the alert (several refusals share `bad_certificate`) | **Proved** (projections: each `ensures` equality with the model) | `tls/engine/src/lib.rt` |
| F-CR9's remaining requests: (1) the link from `validation_error() ≡ Some e` to "this connection emitted `Fail(validation_alert e)`" is proved in `client_message`, not at `Client::step`; (2) there is no general failure-stage category; (3) admitted `AppData` and accepted sends have no count or accessor beyond the `AppOrd` ordering | **Open** | — |
| Public guarantees not exported (Astra's final library review, finding 6): neither public `step` constrains `consumed` against the event (it is the internal queue and record equations that do); `output()` and `log()` have no projection postconditions; `Server::new` states no starting log identity or length (unlike `Client::new`); and the server's `Extends` preserves only the configuration, not the log and transcript as the client's does | **Open** | — |
| I3 (4): in `Connected` a running client writes under the client application key and IV of its `AppSecrets`, and the server under its server application key from its flight on (`EngOk`); those secrets are H5's `ApSecrets` of the handshake secret over a prefix of the held transcript (`AppOk`); sealing advances only the sequence number | **Proved** as an engine invariant; which prefix (through the server Finished) is not stated, and the handshake secret's derivation (the `derived` row above) has its stated gaps, so full I3 (4) is **open** | `Engine`'s `epochs` invariant, `tls/engine/spec/lemmas/Keys.antt` |
| No `AppData` before `HandshakeComplete`: the only emitter requires `Connected` and the completion flag | **Proved** for `deliver`; for the client over runs, see `client-no-early-appdata` above; for the server over runs **open** | `deliver` |
| After a step that leaves the connection not running, no established connection secrets remain in the role state: no hybrid private state (zeroed), handshake or application secrets, peer or unused entropy (RFC 9846 §6; the §5.5 twin's failure transition also drops both record epochs); the log, transcript and configuration stay as evidence — the configuration keeps the server's long-term `TlsLeafKey`, and an engine built with a non-empty log holds its private state or entropy until its first step. This is unreachability, not wiping | **Proved** (`ensures retired` on both `step`s) | `Client::step`, `Server::step`, `Engine::retire` |
| Every read-key change requires the end-of-record flag (`set_read`), and `message` requires `at_end ≡ true → (length f ≤ end) × (the reassembler is empty)`: with the flag set, no byte of the record lies beyond `end` | **Proved** as preconditions; that `end` is the handled message's actual end comes from the loop's arithmetic over `push_one`'s count, with no loop invariant tying them | `set_read`, `message` |
| I3 (3): the delivered application stream is the admitted plaintexts, in order | **Tested only** | `tests/handshakes.py`, `tests/engine_events.py` |
| No duplicate completion; no completion in a step that fails; nothing after `Close` | **Tested only** for both roles (every scenario checks each participating session's ordered steps with `check_history`, itself tested on 9 invalid and 2 valid histories); the client's at-most-once is also proved over runs (above) | `tests/peers.py`, the suites |
| The I3 theorems against an exact twin of `step` over concrete traces from `new` (PLAN-D2 §5.1, §5.6) | **Open** for both roles: the client's history is proved over abstract runs (above); no functional step twin exists | — |
| The driver, linked with every D1 and D2 crate, is a whole program whose MIR has no undefined behavior for any input, and whose executable refines that MIR | **Proved**: the driver's verdict | `cli/` |
| The handshakes, refusals and event sequences of `tests/handshakes.py`, `tests/matrix.py` and `tests/engine_events.py` | **Tested only** | below |

The tests (each `python3 -I tests/NAME.py bazel-bin/cli/tlscli`; `tests/requirements.txt` pins
`cryptography`; the OpenSSL peers are OpenSSL 3.5.5 on 127.0.0.1 with ephemeral ports). The
helper `tests/peers.py` is transport only: it writes only what the transport takes of each
exposure and reports exactly that with `write-completed`; it revokes the exposure at `Fail` (the
engine discards its queue; a `NetWrite` after `Fail` in that step exposes the alert alone) and
writes nothing after `Close`; it keeps unconsumed input across calls and every step's actions in
order. `check_history` works on the ordered steps: it rejects a completion count other than the
expected one, `AppData` before completion, completion and `Fail` in one step, anything after
`Fail` in its step but the alert's write (or `Close` when no alert is written), anything in
later steps but that one `Close`, more than one `AppEof` or `Close`, anything after `Close`, and
an exposure that drops outstanding bytes; `engine_events.py` tests it on 9 invalid and 2 valid
histories, and a copy of the helper without the revocation fails the pending-output case.
Every scenario checks the history of each session that took part.

- `tests/handshakes.py`: the three positive pairings — Rattle client ↔ Rattle server over
  loopback TCP, Rattle client → `openssl s_server`, `openssl s_client` → Rattle server — with
  rattle-pki's chain (ML-DSA-87 root and intermediate, ML-DSA-65 leaf for `example.test`, made
  through I1), application bytes both ways and `close_notify` both ways. Each checks the
  negotiated facts (0x0304, 0x1302, 0x11EC, 0x0905, 0x0906, `http/1.1`, `example.test`, and the
  client's validated peer leaf is the fixture's), and from
  the wire: the ClientHello's record version 0x0301 and session id, the ServerHello's echo, the
  server's dummy CCS records (each exactly `14 03 03 00 01 01`; from our server none for our
  empty session id and exactly one, right after the ServerHello, for `s_client`'s; `s_server`
  sends one regardless, which the RFC permits), and the server's flight measured up to the
  record that completed the handshake (several protected records, more than 2^14 bytes in all,
  each ≤ 2^14 + 17 from our server and ≤ 2^14 + 256 from OpenSSL). From OpenSSL: `Verification: OK`, the group, the suite, `Peer
  signature type: mldsa65`, ALPN, and two certificates (`-showcerts`). The must-fail rows each
  check the deciding endpoint's ordered actions (`Fail(a)`, the alert written, `Close`, no
  completion unless the row needs one first, no data) and the alert record on the wire
  (plaintext `15 03 03 00 02 02 a` before keys; a 24-byte protected record after), and what
  the peer observed: OpenSSL's `SSL alert number a`, with `-msg` showing the KeyUpdate sent; or
  the Rattle peer failing on the received alert without sending one. The rows: a classical-only
  group (40), a 0x1303-only suite (40), no 0x0906 through the `signature_algorithms` fallback
  (40), a wrong SNI (112), KeyUpdate from `s_client` (10) and from `s_server` (10), a wrong
  anchor with another subject (48) and with the same subject but another key (42), and a wrong
  certificate identity (42). 12 of 12.
- `tests/matrix.py`: PLAN-D2 §4.2's ClientHello rows on the executable — our own ClientHello
  edited row by row, with the alert written by hand from the frozen matrix and the server's
  plaintext alert record checked byte for byte — including the discriminating row-17 case
  (explicit cert list without 0x0906, ordinary list with it), row 9 before row 8 and row 8 after
  it, a ClientHello over two records, a CCS before the ClientHello, and §4.6's rule at both
  plaintext key changes (a complete and a partial message after the ClientHello, and after the
  ServerHello, in the same record: 10). 35 of 35.
- `tests/engine_events.py`, both engines from fixed test entropy so that runs compare byte for
  byte: 8 random segmentations, every record header cut at 1–4 bytes and every plaintext
  handshake header at 1–3, partial writes and zero progress, all giving identical bytes, facts,
  streams and closure; dummy CCS records before the ServerHello, between its two fragments,
  between protected records and before the client Finished dropped (the later records still
  open); a CCS of value 02 and a CCS after the peer's Finished on either side refused (10);
  the 49,920-byte queue's AppSend boundary; failure with pending output (no alert) and without
  (the protected alert); closure before completion (the client before any key, whose plaintext
  `close_notify` the server refuses (10) with no alert while its flight is outstanding; the
  client after the ServerHello, which the server abandons in order; the server before the
  ClientHello); a queued `close_notify` before completion that survives a transport EOF and
  drains; EOF mid-flight (no alert, no completion, later input not consumed); after a failure
  with pending output, a resumed transport writes nothing more. 32 of 32.
- `tests/protocol.py` drives the D2 commands `hs-header`, `parse-extensions`, `parse-finished`,
  `hybrid-alert`, `reassemble`, `msg-finished` and `msg-alert` with answers written by hand from
  the functions' documented contracts, `client-new-used`/`server-new-used`, `server-config`, `server-from`,
  `server-retire` and `state` (146 of 146 cases with D1's). The driver reaches those
  public functions directly, and the engines' public API and every public function the engines
  call through its engine sessions; the facts' `peer` is printed (the validated leaf), and
  `handshakes.py` checks it is the fixture leaf. Public functions of the D2 crates that neither
  the engines nor a driver command call are not driven; no list of them has been audited.

- `tests/scripted.py`, a scripted peer with its own keys: the client runs from fixed test
  entropy, and the script derives the handshake keys itself (ML-KEM-768 decapsulation by
  OpenSSL from the client's seed, its public key checked against the ClientHello; X25519 by
  `cryptography`; RFC 9846 §7 over SHA-384 written in the test; AES-256-GCM records), opens and
  reseals protected records, and checks (control: the resealed flight completes): a complete
  and a partial message after the server Finished in its record (client: 10) and after the
  client Finished (server: 10); a protected record of inner type 20 to either engine (10); a
  protected `close_notify` between the Certificate's fragments (client: 10), and the client's
  own `AppClose` while the Certificate is partly held (`close_notify`, `Close`); closure in each
  client protected handshake phase (after EncryptedExtensions, Certificate, CertificateVerify:
  our `AppClose` gives a protected `close_notify` and `Close`; the server's protected
  `close_notify` makes the client abandon in order, with no failure) and the server's
  `AppClose` after its flight; a changed
  CertificateVerify signature (client: 51, the failed verification logged as the third entry);
  the hybrid refusals — a ServerHello share with a zero X25519 part (client: 47), a ClientHello
  share with an invalid ML-KEM key or a zero X25519 part (server: 47, plaintext alert); and the
  fresh-log rule through `client-new-used`/`server-new-used` (each fails at once with 80,
  nothing written, the log holding only the prior entry). 21 of 21.
- `tests/reuse.py` (F-CR7): one `ServerConfig` (`server-config`) serves five sequential
  connections — `openssl s_client` over loopback TCP (`Verification: OK`), a Rattle client
  over loopback TCP, a ClientHello refused for its SNI (112, the failure path), and two Rattle
  clients in memory — each made by `server-from` with fresh entropy and a fresh log and ended
  by `server-retire`, which returns the configuration. Every handshake verifies on both sides;
  each server log ends with its own one signing entry (none after the refusal) under a new log
  id; a second `server-from` while the configuration is held, and a second retire, are
  refused; `state` shows each connection's closure and log identity. 6 of 6.
- `handshakes.py`'s client refusals also check `state`'s `validation:` kind: `WrongAnchor` (48),
  `BadSignature` (42) and `WrongName` (42), the last two sharing their alert.

Not exercised by any executable test, with what covers them instead:
- receive exhaustion and the last-seal reservation: D1's proved `Protection` transitions and
  KATs (`rfc9846/record/lemmas/Kats.antt`: the key limit, receive exhaustion), the §5.5 twin's
  proved budget conditions, and the twin's boundary KATs (`tls/engine/spec/lemmas/Budget.antt`,
  by `refl`): with two seals left there is alert room and with one none; at one seal left a
  fatal failure sends no alert and a one-byte `AppSend` is refused whole; at two left a
  two-record `AppSend` is refused; receive exhaustion's silent verdict fails with 80 and no
  alert. The accepting sides seal (AES), which the kernel does not evaluate, and no live run
  reaches these states;
- a full `CryptoLog`: unreachable through an engine (the log must start empty, and a handshake
  appends three entries under `LOG_LIMIT` 256); `tls_hscrypto`'s exact `full` clauses (proved);
- a signing failure in the server (`internal_error`): the fixture key always signs;
  `server_auth`'s exact failure contract (proved).

Planted bugs in D2, each alone in a disposable copy and then reverted; "proofs" means the
crate's build refused it (`docs/plants/D2-records.md` reproduces the workers' plant records
verbatim — as prose where they wrote prose; exact diffs were not retained — and
`docs/plants/D2-lead.md` has the lead's, with exact replacements and diagnostics),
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
| CR-8's ensures and invariant (H4's P1–P10): the configuration changed in a step; `retire` returning another configuration; the `IsServer` invariant removed; closure and log accessors returning the wrong field; the validation error recorded from the wrong branch | all refused (`docs/plants/D2-records.md`, CR-8) | — |
| The client history ensures and run theorems (`history`, `extends`, `once`, `order`; `client-history`, `client-at-most-once`, `client-no-early-appdata`): five plants | all refused (`docs/plants/D2-records.md`, the client history) | — |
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

## Layout

| Path | Contents |
|---|---|
| `fips197/` | The AES-256 twin (`specs/Aes.antt`), its S-box and step lemmas, KATs |
| `sp80038d/` | The GCM twin (`specs/Gcm.antt`), facts and the round trip, KATs |
| `rfc9846/keys/` | The HKDF and key-schedule twin, the one-block and transcript lemmas, KATs |
| `rfc9846/record/` | The record-protection twin (`specs/Record.antt`, `Protect.antt`), the transition table, round trip and flight theorems, KATs; `kats/` holds the record-level AES-GCM KATs in a crate of their own, so that checking dependents' contracts does not run them |
| `aes/`, `gcm/`, `keys/`, `record/` | The code (`src/lib.rt`) and its proofs (`proofs/`): crates `aes256`, `aesgcm`, `tls13keys`, `tls13record` |
| `cli/` | The test driver `tlscli`, a proved whole program. Its line protocol is at the top of `cli/src/main.rt` |
| `tests/` | The tests above, the independent model `model.py`, and `driver.py` |
| `testdata/` | NIST's CAVP vectors, Wycheproof's, and the Illustrated TLS 1.3 session, pinned ([SOURCES.md](SOURCES.md)) |
| `third_party/` | The pinned RFCs, the Verilith files the twins' decomposition follows, licences |
| `tools/` | The CAVP reader and the KAT generators (`rfc9846keys_*`, `fips197_model.py`) |
| `docs/` | [PLAN.md](docs/PLAN.md) (the workstream plan and D1's design), [PLAN-D2.md](docs/PLAN-D2.md) (D2's plan and frozen acceptance matrix), [DESIGN-D2.md](docs/DESIGN-D2.md) (how D2 was built), [REVIEWS.md](docs/REVIEWS.md) (the reviews and their disposition), [SPEC-REVIEW.md](docs/SPEC-REVIEW.md) (the twins against the standards, and the source-level shape), [PORTING.md](docs/PORTING.md) (what came from donors) |

## Building and testing

Rattle publishes no binaries, so build its compiler from source: clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md).
`../rattle/rattle/build/rattle` should have SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches rattle-sha2
(c8a2f37) and, for D2, rattle-x25519mlkem768 (0d2f618), rattle-mldsa (f36032f), rattle-mlkem,
rattle-x25519 and rattle-sha3 (74185fa), and the programme's rattle-http shared crate and rattle-pki,
at the commits pinned in `MODULE.bazel`. `tools/b` is the programme's build-host wrapper (it takes
rattle-http's `tools/slice-lock`); elsewhere use `bazel` directly as below. Paths under
`/home/ubuntu/code` in these documents refer to that build host and are not published.

```sh
bazel build //...      # exit 0: every proof checks, and the driver has its verdict
python3 -I tests/aes_kat.py bazel-bin/cli/tlscli
python3 -I tests/gcm_cavp.py bazel-bin/cli/tlscli
python3 -I tests/wycheproof.py bazel-bin/cli/tlscli
python3 -I tests/illustrated.py bazel-bin/cli/tlscli
python3 -I tests/records.py bazel-bin/cli/tlscli
python3 -I tests/differential.py bazel-bin/cli/tlscli 2000 1   # count, seed: 38,049 requests
python3 -I tests/differential.py bazel-bin/cli/tlscli 2000 2   # the second seed: 38,131 requests
python3 -I tests/openssl_session.py bazel-bin/cli/tlscli      # needs the openssl command, 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/tlscli
python3 -I tests/handshakes.py bazel-bin/cli/tlscli          # D2; needs openssl 3.5 or later
python3 -I tests/matrix.py bazel-bin/cli/tlscli
python3 -I tests/engine_events.py bazel-bin/cli/tlscli
python3 -I tests/scripted.py bazel-bin/cli/tlscli            # needs openssl 3.5 (ML-KEM decapsulation)
python3 -I tests/reuse.py bazel-bin/cli/tlscli
```

From a clean output tree, `bazel build //...` took 2 min 48 s on 8 cores of a shared machine
(under `nice`) at D1, most of it checking Rattle's standard library. D1's verdict driver had
SHA-256 `23692bd1df3193828d86e689484e8d3bf025b5fd83e0fb75a782b3e779d86bd1` (historical). The final
D2 driver, which links every D1 and D2 crate and depends on the record KATs' crate, has SHA-256
`138830c9c938a102c1419911d8cb352948140f1c4eaad7391701820ce1f65da6` (its `tlscli.verdict` too; adding
the ghost-only KATs' crate to its dependencies left the executable unchanged and put the 19
record-level answers under its verdict), built against rattle-http's shared crate
at fbe939b and rattle-pki at d582498 (the `local_path_override`s in `MODULE.bazel`; builds
from 19:24 UTC on 20 December saw rattle-pki's working tree at ef67e27, whose change is
confined to its `pki/` package and documents, which D2 does not use: `decode`, `spec` and
`validate` are identical to d582498's; from 22:59 UTC its tree is at 4f8c976, B's B-R4 round,
whose changes are again outside `decode`, `spec` and `validate`). The tests
need Python 3 with `cryptography` (46.0.5 here, over OpenSSL 3.5.5). Settings for one machine, such
as `--jobs`, go in an untracked `user.bazelrc`.

## What to trust

To believe the proved claims, read the contracts in each crate's `src/lib.rt` and the twins
they name (`fips197/specs/Aes.antt`, `sp80038d/specs/Gcm.antt`, `rfc9846/keys/specs/`,
`rfc9846/record/specs/`) against the standards ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) is our
reading); and, for SHA-384 and HMAC, rattle-sha2's twin. Nothing else in `specs/`, `lemmas/` or
`proofs/` needs reading, since AnTT checks it. AnTT runs with its built-in `nat` extension,
which computes on natural numbers natively; that is part of what you trust, especially for the
KATs and the S-box table. Beyond that, the claims rest on Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md).
Rattle is a research preview.

## Licences

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence; [NOTICE](NOTICE) lists the sources and
[SOURCES.md](SOURCES.md) pins them. `MODULE.bazel` and `.bazelrc` copy some of Rattle's
settings and keep its Apache-2.0 licence, as their headers say. The Wycheproof vectors are under
the Apache License 2.0, the Illustrated TLS 1.3 captures under the MIT License, and NIST's
vectors carry NIST's statement ([third_party/nist/NOTICE.txt](third_party/nist/NOTICE.txt)). No
source from ratgnix or rattle-web is in this repository.
