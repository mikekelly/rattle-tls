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

The handshake (D2: a narrow client and server) is not built yet; [docs/PLAN.md](docs/PLAN.md)
§9 outlines it. Nothing here is a TLS implementation that can talk to a peer on its own.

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
| 105 known-answer and boundary checks, proved by kernel computation, including published vectors and independently generated examples: FIPS 197 (2001) C.3 and the A.3 expanded key, 4 AESAVS entries; McGrew–Viega GCM cases 13–16 (seal and open), 2 Wycheproof vectors, GHASH intermediates and a GF(2^128) identity; the SHA-384 key schedule and both Finished values of a real session (The Illustrated TLS 1.3 Connection; the server handshake key and IV only, the other three pairs being tested on the executable), a 100-byte HKDF-Expand (all of T(1) and T(2) and 4 bytes of T(3), against `cryptography`) and `traffic upd` (against an independent Python model, since the session has no KeyUpdate); 50 record-layer checks (nonces, padding scans, framing, fragmentation, refusals of each kind, worked by hand) and 19 record-level AES-GCM checks (trace records opened and resealed byte for byte; authenticated malformed records sealed by `cryptography`). Not every refusal has a kernel check (an authenticated oversized inner plaintext, for one, is tested on the executable only) | **Proved**, by `refl`: AnTT's kernel runs the twin | `*/lemmas/Kats.antt`, `rfc9846/record/kats/lemmas/Records.antt` |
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
- `tests/protocol.py`: 60 malformed requests each stop the driver with status 2 after it has
  answered the request before; 5 lines that are not UTF-8 stop it with status 1; empty lines,
  upper-case hex, `-` fields, refusals and a missing final newline are answered. 80 cases.

What no test reaches: the 2^24-record send budget and the sequence number 2^64 − 1; lengths
near SP 800-38D's limits (a text of 2^36 − 32 bytes, AAD of 2^61 − 1); and that a refused
`expand_label` or `derive_secret` leaves its output unchanged (the driver passes a fresh
buffer, so nothing can observe it). The proofs cover them.

Planted bugs, by hand, one at a time in the code or the twin (the patches are not in this
repository), each refused by the proofs or the kernel's known answers, then reverted. For the
first nine code bugs, the tests were also run on an executable built without proofs (a
temporary `proved = False` driver in a disposable worktree, not kept; differential with 300
rounds of seed 1), to show that the tests bite independently of the proofs:

| Bug | Refused by the proofs in | Executable tests that failed |
|---|---|---|
| AES-256's extra SubWord at i mod 8 = 4 dropped | `key_temp`'s goal (`aes/src/lib.rt`) | all seven (AES KATs 0 of 407 agree) |
| One S-box table byte (SBOX[0x53] 0xed → 0xee) | `sbox-returns` (`aes/proofs/Lib.antt`), by computation | not run |
| ShiftRows of row 3 rotated by 1 | `shift_rows`'s goal | not run |
| XTIMES's reduction 0x1b → 0x1a | `xtimes`'s goal | not run |
| In the twin, the affine constant 0x63 → 0x62 | all 6 AES KATs and `table_agrees-256` | — |
| The GHASH reduction constant R changed (0xe1 → 0xe0) | `gf_mul`'s loop invariant (`loop-i-preserved`) | CAVP GCM (215 of 750 agree), Wycheproof, illustrated, records, differential; AES KATs and protocol passed |
| The data counter starting at J0 instead of J0 + 1 | `seal`'s goals | CAVP GCM (450 of 750), Wycheproof, illustrated, records, differential |
| Only 15 tag bytes compared | `open`'s loop | Wycheproof (4 modified tags accepted), records (1), differential (2); CAVP GCM passed (its FAIL cases differ in more than the last byte) and so did illustrated |
| The guarded decryption called before the tag comparison | `decrypt_verified`'s `requires` at the early call | not run: the function's results are unchanged, so no functional test can see it |
| len(A) and len(C) swapped in the length block | `compute_tag` | not run |
| In the twin, R = 0xe0 · 2^120 | the GHASH and GCM KATs | — |
| "tls13" without its space in HkdfLabel (0x20 → 0x00 in the code) | `label_input`'s goal | illustrated (8 of 15), differential; the AEAD and record suites passed |
| `derive_secret` always returning false | `derive_secret`'s `accepts` clause | differential only (illustrated passes: the driver's `schedule` uses the named-secret functions) |
| Expand's counter byte 0 instead of 1 | `label_input`'s goal | not run |
| `verify_finished` comparing 47 bytes | `verify_finished`'s ↔ clause | not run |
| In the twin, the label "derived" misspelt | 3 key-schedule KATs | — |
| A successful open not incrementing the sequence number | `open`'s goal | illustrated, records, differential |
| The sequence number XORed into IV bytes 0–7 instead of 4–11 (the nonce at the wrong offset; for the executable run, IV byte 0 flipped) | `nonce-returns` | illustrated, records, differential |
| The padding scan from the front | `unpad`'s goals | not run |
| The padding scan's content off by one (the type byte kept in the content) | `unpad`'s goal | records (163 of 181), illustrated (11 of 15), differential |
| The padding scan stopping one byte early (byte 0 never examined) | `unpad`'s goal | none: an all-zero inner plaintext then yields type 0, refused with the same `unexpected_message`, so `open`'s results are unchanged and only `unpad`'s own contract sees it |
| `>=` for `>` at 2^14 + 256 | `open`'s goal | records only: the body of exactly 16,640 unauthenticated bytes gave `record_overflow` instead of `bad_record_mac` |
| In the twin, the padded sequence number with its zeros last | 3 nonce KATs (at sequence numbers 1, 3 and 0x0102030405060708; at 0 both encodings are twelve zero bytes) and the lemma `nonce-elems` | — |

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
| `docs/` | [PLAN.md](docs/PLAN.md) (the workstream plan and D1's design), [PLAN-D2.md](docs/PLAN-D2.md) (D2's plan, not yet executed), [REVIEWS.md](docs/REVIEWS.md) (the reviews and their disposition), [SPEC-REVIEW.md](docs/SPEC-REVIEW.md) (the twins against the standards, and the source-level shape), [PORTING.md](docs/PORTING.md) (what came from donors) |

## Building and testing

Rattle publishes no binaries, so build its compiler from source: clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md).
`../rattle/rattle/build/rattle` should have SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches rattle-sha2
(c8a2f37) and, for D2, rattle-x25519mlkem768 (0d2f618), rattle-mldsa (f36032f), rattle-mlkem,
rattle-x25519 and rattle-sha3 (74185fa) at the commits pinned in `MODULE.bazel`.

```sh
bazel build //...      # exit 0: every proof checks, and the driver has its verdict
python3 -I tests/aes_kat.py bazel-bin/cli/tlscli
python3 -I tests/gcm_cavp.py bazel-bin/cli/tlscli
python3 -I tests/wycheproof.py bazel-bin/cli/tlscli
python3 -I tests/illustrated.py bazel-bin/cli/tlscli
python3 -I tests/records.py bazel-bin/cli/tlscli
python3 -I tests/differential.py bazel-bin/cli/tlscli 2000 1   # count, seed
python3 -I tests/openssl_session.py bazel-bin/cli/tlscli      # needs the openssl command, 3.5 or later
python3 -I tests/protocol.py bazel-bin/cli/tlscli
```

From a clean output tree, `bazel build //...` took 2 min 48 s on 8 cores of a shared machine
(under `nice`), most of it checking Rattle's standard library; the driver's executable had
SHA-256 `23692bd1df3193828d86e689484e8d3bf025b5fd83e0fb75a782b3e779d86bd1` (after the review's
changes to the driver; the first verdict build's was `73e1061c…6e0b`). The tests need
Python 3 with `cryptography` (46.0.5 here, over OpenSSL 3.5.5). Settings for one machine, such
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
