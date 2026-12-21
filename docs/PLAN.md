# Workstream D: plan

20 December 2026. Workstream D of the rattle-cat / rattle-http programme: TLS 1.3 for one
post-quantum profile, in Rattle. D1 is the cryptographic substrate (AES-256-GCM, the key
schedule over SHA-384, record protection) and is executed now. D2 is the narrow client and
server, outlined here and planned in detail once the programme's `INTERFACES.md` exists.

Inputs: the programme plan, stage 4; Astra's programme review
(its verdict, kept outside this repository: §1.5 profile, §1.6 fragmentation and limits,
§1.11(a)/(b) donors, §4 workstreams D1/D2); the programme's overview.

Nothing in this plan is claimed as built. The claims table (now `docs/CLAIMS.md`) is the record of what is.
Status (20 December, 14:50 UTC): D1 executed; M1–M5 proved and the driver verdict linked (see
the README), reviewed (docs/REVIEWS.md §2). D2 is planned in docs/PLAN-D2.md.

## 1. The profile, and what D1 owes it

| Parameter | Value | D1's part |
|---|---|---|
| Version | TLS 1.3, RFC 9846 normative (delta from RFC 8446 kept in `docs/SPEC-REVIEW.md`) | the key schedule and record layer of §5 and §7 |
| Cipher suite | `TLS_AES_256_GCM_SHA384` (0x1302) | AES-256-GCM, HKDF and HMAC over SHA-384 |
| Group | `X25519MLKEM768` (0x11EC), from rattle-x25519mlkem768 | the key schedule takes its 64-byte shared secret as IKM; D1 takes any length |
| CertificateVerify / issuer | ML-DSA-65 (0x0905) / ML-DSA-87 (0x0906), from rattle-mldsa | none (D2) |
| PSK, resumption, early data, HRR | absent | the schedule's early secret is HKDF-Extract(0, 0); no binder, early traffic, resumption secret or tickets |
| Fragmentation | mandatory: the server's flight is over 17 KB | record-layer fragmentation and framing, tested with a full-size flight |

RFC 9846's changes that touch D1 (from a word diff of §5 and §7 against RFC 8446, kept in
`docs/SPEC-REVIEW.md`): the key-usage limit is now a **MUST** (close or update keys before
2^24.5 full-size AES-GCM records under one set of keys), receivers **SHOULD NOT** enforce it;
"master" secrets are renamed "main" but the labels keep the string `master`; the zero-length
`application_data` case is spelled out; the KeyUpdate section is now §4.7.3 and Finished §4.5.3.

## 2. Repository and build

`rattle-tls`, MIT (Mike Kelly 2026), the layout and house style of rattle-sha2 and
rattle-x25519mlkem768: twins in AnTT in their own crates, implementations in others, a proved
whole-program test driver, Python tests that run the driver's executable, pinned vectors.

Rattle 3237c1496 by `local_path_override` (`../rattle/rattle`, compiler SHA-256
f33002fbf311…). Published dependencies by `git_override` at the root, for the whole graph:
rattle-sha2 c8a2f37, rattle-x25519mlkem768 0d2f618, rattle-mldsa f36032f, rattle-sha3 74185fa,
and their own dependencies rattle-mlkem da3d2c7 and rattle-x25519 4999802 (as ratgnix
reconciles them). D1 uses only `@rattle_sha2//sha2` and `@rattle_sha2//fips180`.

| Package | Crate | Contents | Owner |
|---|---|---|---|
| `fips197/` | `fips197` | Twin: FIPS 197 AES-256 (Nk = 8, Nr = 14) in AnTT; `lemmas/Kats.antt` | W1 |
| `sp80038d/` | `sp80038d` | Twin: SP 800-38D GCM over it, 96-bit IV, 128-bit tag; `lemmas/Kats.antt` | W2 |
| `rfc9846/keys/` | `rfc9846keys` | Twin: HKDF (RFC 5869) over `fips180`'s HMAC-SHA-384 and the §7 key schedule; `lemmas/Kats.antt` (depends on `fips180` only) | W3 |
| `rfc9846/record/` | `rfc9846record` | Twin: §5 record protection, framing, fragmentation (depends on `sp80038d`) | W4 |
| `aes/` | `aes256` | AES-256 key expansion and block encryption | W1 |
| `gcm/` | `aesgcm` | GHASH, GCTR, seal, open | W2 |
| `keys/` | `tls13keys` | HKDF-SHA-384, Expand-Label, Derive-Secret, the schedule, traffic keys, Finished, KeyUpdate secret | W3 |
| `record/` | `tls13record` | Nonces, inner plaintext, seal/open of a record with sequence accounting and limits, record framing, fragmentation | W4 |
| `cli/` | binary `tlscli` | The proved test driver, calling every public function | lead |
| `tests/`, `testdata/`, `tools/` | | Python tests, pinned vectors, KAT generators | lead |

Crate names avoid those of the dependency graph (`sha2`, `fips180`, `fips202`–`fips204`,
`kats`, `mlkem`, `mldsa`, `x25519`, …): Rattle identifies a crate by its name alone.

Rattle compiles a dependent against its dependencies' interfaces and contracts, not their
proofs, so the crates can be developed in parallel once each one's public signatures exist.
Contract processing does read a twin crate's `specs/` and `lemmas/`, so the twins are split by
dependency (W3's schedule twin never waits for the GCM chain), no two workers edit one crate,
and expensive KATs move to a separate crate if they slow contract checking. Twin dependency
chain: `fips197` → `sp80038d` → `rfc9846record`; `fips180` → `rfc9846keys`.

## 3. Twins

Each twin is a set of total AnTT functions on `ℕ` and `List ℕ`, written from the standard,
readable without the code, each definition citing the section it transcribes. The donor for
structure is Verilith at 8dd0ab8 (MIT OR Apache-2.0): `crates/aes/src/spec.rs` and the round
transformations of `crates/simd/src/aes.rs` (both copied unchanged to `third_party/verilith/`
with its licences, and recorded per file in `NOTICE` and `SOURCES.md`). Verilith's spec is
Verus over `u128`/`Seq<u8>`; the twin transliterates its decomposition, not its text, and is
reviewed against FIPS 197 and SP 800-38D line by line in `docs/SPEC-REVIEW.md`. No Verilith
SIMD, instruction model, dispatch, `external_body` or `ct.rs` is imported.

**`fips197`** (FIPS 197, 2001 updated 2023):
- `xtimes` (§4.2), GF(2^8) multiplication and the multiplicative inverse (§4.4, 0 ↦ 0);
- `sbox` from its definition (§5.1.1: the inverse of eq. 5.2, then the affine map of eq. 5.3
  bit by bit);
  Table 4 as a 256-entry list, and a lemma, by computation, that the list is the definition
  (the code's table is then shown equal to the list by computation);
- `sub_bytes`, `shift_rows` (§5.1.2, s'[r,c] = s[r,(c+r) mod 4] on column-major bytes),
  `mix_columns` (§5.1.3, eq. 5.7), `add_round_key` (§5.1.4);
- `key_expansion` (§5.2, Algorithm 2) for Nk = 8: 60 words, `RotWord`, `SubWord`, `Rcon`,
  the extra `SubWord` at i mod 8 = 4, built word by word so the kernel evaluates it in linear
  time; `round_key r`;
- `cipher_expanded rk input` (§5.1, Algorithm 1, Nr = 14, over the 240-byte schedule) and
  `cipher key input = cipher_expanded (expanded key) input`. AES words are kept as four bytes
  (Verilith packs them little-endian into `u32`, and its GCM blocks big-endian into `u128`;
  the twin needs neither).

**`sp80038d`** (SP 800-38D, 2007):
- blocks as numbers below 2^128, bit 0 the most significant (§6.1), `be128` and its inverse;
- `gf_mul` as Algorithm 1 (§6.3), 128 steps of Z, V with R = 11100001 ‖ 0^120;
- `ghash` (§6.4, Algorithm 2), `inc32` (§6.2), `gctr` (§6.5, Algorithm 3), the J0 of a 96-bit
  IV (§7.1 step 2), `pad`/length block (§7.1 step 5);
- `seal key iv aad p : Option (List ℕ)` = GCM-AE (§7.1) as C ‖ T with t = 128, `None` beyond
  §5.2.1.1's limits, in bytes: plaintext at most 2^36 − 32, AAD at most 2^61 − 1 (Verilith's
  `gcm_seal` leaves the limits to a separate `gcm_ok`; the twin puts them in the outcome);
- `open key iv aad ct : Option (List ℕ)` = GCM-AD (§7.2) on C ‖ T: `None` (FAIL) if shorter
  than a tag, beyond the limits (sealed input at most 2^36 − 16 bytes, AAD at most 2^61 − 1),
  or T ≠ T';
- lemmas: `be128` and its inverse agree on 16-byte blocks; GCTR preserves length, partial last
  block included; AAD and ciphertext are padded separately, with no extra block when aligned;
  the length block is exact on accepted inputs; the last permitted block uses counter
  0xffffffff; and `open k iv a (seal k iv a p) = Some p` within the limits (M2d).

**`rfc9846`** (RFC 9846, RFC 5869):
- `hkdf_extract salt ikm = hmac_sha384 salt ikm`, `hkdf_expand prk info l` (RFC 5869 §2.3,
  general: T(1) ‖ T(2) ‖ … truncated, l ≤ 255 · 48), over `fips180`'s `hmac_sha384` and
  `sha384`, the twin that rattle-sha2's contracts already cite;
- `hkdf_label`, `expand_label`, `derive_secret secret label messages` (§7.1; Derive-Secret
  hashes the messages with `sha384`);
- the 1-RTT schedule without PSK (§7.1): early, handshake and main secrets, the `derived`
  steps, `c hs traffic`, `s hs traffic`, `c ap traffic`, `s ap traffic`, `exp master`;
  `traffic upd` (§7.2); write key and IV (§7.3, 32 and 12 bytes); `finished_key` and
  `verify_data` (§4.5.3);
- record protection (§5.1–§5.5): `nonce iv seq` (§5.3), `inner content type zeros` and its
  parse (scan from the end for the first non-zero byte, §5.4), the header/AAD (§5.2), the
  sealed record, and the per-direction state machine: `seal_step` and `open_step` on
  `(key, iv, seq, closed)`, with every refusal of §5 (below) and sequence accounting;
- fragmentation (§5.1): a stream cut into records of 1 to 2^14 bytes; record framing (a header
  and at most 2^14 + 256 bytes of body).

Known answers by `refl` (`lemmas/Kats.antt`), so that a twin mistake shows up before any proof
cites it: the AES-256 example of FIPS 197 (2001) Appendix C.3 (the 2023 update points to NIST's
example files instead); the expanded key of Appendix A.3, which localizes key-expansion
mistakes; the S-box table; AESAVS GFSbox/KeySbox entries; McGrew and Viega's GCM test cases
13–16 (the AES-256 cases of "The Galois/Counter Mode of Operation", as Verilith's
`tests/vectors.rs` gives them); two Wycheproof `aes_gcm` vectors (one valid, one
with a modified tag); the SHA-384 key schedule of the Illustrated TLS 1.3 trace (below):
early secret, handshake secret from its shared secret, both handshake traffic secrets from its
hello hash, their keys and IVs, and both Finished values. If evaluating AES in the kernel is
too slow for a whole record, the record-level KATs are run by the tests instead, and the claims
table says so.

## 4. Contracts (frozen for parallel work; revised after the plan review, docs/REVIEWS.md)

Public functions have no `requires`. Borrowed arguments appear in clauses as `.now`. A local
refusal (a bad argument, the send budget spent) changes nothing; a receive failure is a
transition to a terminal state (below).

```rust
// aes256 (fips197 = the twin, in two layers: cipher key input = cipher_expanded (expanded key) input)
pub fn expand_key(key: &[u8; 32], rk: &mut [u8; 240])
    ensures { rk.new ≡ fips197.expanded key.now }            // the 60 words as 240 bytes
pub fn encrypt_block(rk: &[u8; 240], input: &[u8; 16], out: &mut [u8; 16])
    ensures { out.new ≡ fips197.cipher_expanded rk.now input.now }

// aesgcm (sp = sp80038d)
pub fn seal(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>>
    ensures { result ≡ sp.seal key.now iv.now aad.now plaintext.now }
pub fn open(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>>
    ensures { result ≡ sp.open key.now iv.now aad.now sealed.now }
// The caller owns IV uniqueness: the stateless AEAD cannot know which (key, IV) pairs were used.

// tls13keys (rfc = rfc9846keys, fips = fips180's Sha2). Expand is deliberately restricted to
// one HMAC block (l ≤ 48), which covers every derivation of this profile, KeyUpdate included;
// RFC 5869 allows up to 255 · 48 bytes, and the twin's hkdf_expand is the general one.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8], out: &mut [u8; 48])
    ensures { out.new ≡ rfc.hkdf_extract salt.now ikm.now }
pub fn expand_label(secret: &[u8; 48], label: &[u8], context: &[u8], out: &mut [u8]) -> bool
    ensures { result ≡ true ↔ (1 ≤ length label.now ≤ 249, length context.now ≤ 255, length out.old ≤ 48) }
    ensures { result ≡ true → out.new ≡ rfc.expand_label secret.now label.now context.now (length out.old) }
    ensures { result ≡ false → out.new ≡ out.old }
pub fn derive_secret(secret: &[u8; 48], label: &[u8], transcript_hash: &[u8; 48], out: &mut [u8; 48]) -> bool
    ensures { result ≡ true ↔ 1 ≤ length label.now ≤ 249 }
    ensures { result ≡ true → out.new ≡ rfc.expand_label secret.now label.now transcript_hash.now 48 }
    ensures { result ≡ false → out.new ≡ out.old }
    // corollary (a lemma on the twin): if transcript_hash ≡ sha384 m, that is rfc.derive_secret secret label m
// and, each with an ensures naming the twin's value: early_secret, handshake_secret(shared: &[u8]),
// main_secret, traffic_key (32 bytes), traffic_iv (12), finished_key, verify_data(finished_key,
// transcript_hash), verify_finished(finished_key, transcript_hash, received: &[u8]) -> bool
// (↔ received is exactly the 48-byte verify_data; full comparison, one branch on the result),
// next_traffic_secret.

// tls13record (rec = rfc9846record)
pub struct Protection { /* private: key, iv, seq, closed */ }  // not Copy; Model: rec.State
pub fn new(key: &[u8; 32], iv: &[u8; 12]) -> Protection
    ensures { model result ≡ rec.fresh key.now iv.now }           // seq 0, active
pub fn seal(&mut self, content_type: u8, content: &[u8], padding: usize) -> Result<Vec<u8>, SealError>
    ensures { (model self.new, result) ≡ rec.seal_step (model self.old) content_type content.now padding }
pub fn open(&mut self, header: &[u8; 5], body: &[u8]) -> Result<(u8, Vec<u8>), OpenError>
    ensures { (model self.new, result) ≡ rec.open_step (model self.old) header.now body.now }
pub fn sequence(&self) -> u64        ensures { result ≡ seq of the model }
pub fn seals_left(&self) -> u64      ensures { result ≡ SEAL_LIMIT − seq, or 0 when closed }
pub fn close(&mut self)              ensures { the model is terminal, seq unchanged }
pub enum SealError { Closed, InvalidRecord, KeyLimit }
pub enum OpenError { Alert(Alert), Closed, Exhausted }       // Alert: UnexpectedMessage (10),
                                                             // BadRecordMac (20), RecordOverflow (22), DecodeError (50)
pub fn split_record(buffer: &[u8], protected: bool) -> Framing   // exactly rec.split; NeedMore | Record(total) | Overflow
pub fn fragment(stream: &[u8], max: usize) -> Option<Vec<Vec<u8>>>  // exactly rec.fragments
```

**Transitions of a direction** (the twin's `seal_step` and `open_step`; the code's contracts
are equalities with them):

| Event | Sequence | State | Result |
|---|---|---|---|
| successful seal / open | + 1 | active | the record / (type, content) |
| invalid local seal request | unchanged | unchanged | `InvalidRecord` |
| send budget spent (seq ≥ 2^24) | unchanged | unchanged | `KeyLimit` |
| receive failure | unchanged | terminal | `Alert(..)` |
| receive at seq 2^64 − 1 | unchanged | unchanged | `Exhausted` (local; no peer alert is prescribed) |
| any operation on a terminal direction | unchanged | terminal | `Closed` |

A terminal direction does not by itself terminate the connection: D2 must close both
directions (after its fatal alert) on any `Alert`.

**seal** (in order): terminal → `Closed`; type ∉ {21, 22, 23} → `InvalidRecord`; handshake with
empty content → `InvalidRecord` (§5.1, §5.4); alert whose content is not exactly 2 bytes →
`InvalidRecord` (§5.1: one complete Alert per record; §6: an Alert is 2 bytes);
|content| + 1 + padding > 2^14 + 1 → `InvalidRecord` (§5.4); seq ≥ 2^24 → `KeyLimit` (§5.5:
at most 2^24 seals per key, below 2^24.5; D2 must start a KeyUpdate or closure while
`seals_left() ≥ 1`, so the final record under the old key fits). Else the record
`header(L) ‖ sp.seal key (nonce iv seq) header(L) inner`, L = |inner| + 16, and seq + 1.

**open** (in order): terminal → `Closed`; outer type ≠ 23 → `unexpected_message`; header
length ≠ |body| → `decode_error` (a defensive API check: framing is the caller's, via
`split_record`); length > 2^14 + 256 → `record_overflow`, before decryption (§5.2); seq =
2^64 − 1 → `Exhausted` (§5.3: never wrap); `sp.open` fails → `bad_record_mac` (the AAD is the
five header bytes as received; Appendix E allows ignoring the encrypted record's legacy
version, which is authenticated); inner plaintext > 2^14 + 1 → `record_overflow` (§5.4); no
non-zero byte → `unexpected_message`; inner type ∉ {21, 22, 23} → `unexpected_message` (§5);
handshake or alert with empty content → `unexpected_message` (§5.4); alert content of 1 or
more than 2 bytes → `decode_error` (§5.1, §6). Else (type, content) and seq + 1. Boundaries:
a body of 0–15 bytes fails the AEAD (`bad_record_mac`); 16 with a valid tag over an empty
inner plaintext → `unexpected_message`; 17 with empty application data is accepted; 16,401
is the largest valid record of this suite; 16,402–16,640 authenticate and then fail the inner
limit; above 16,640, `record_overflow` before decryption.

**split_record** (in order): fewer than 5 bytes → `NeedMore`; declared length > limit (2^14 +
256 when `protected`, 2^14 otherwise, §5.1/§5.2) → `Overflow`, from the header alone; fewer
than 5 + length bytes → `NeedMore`; else `Record(5 + length)`, the total bytes consumed, which
no byte after them influences (a twin lemma). EOF inside a record is D2's truncation outcome.

**fragment**: `None` exactly when max = 0 or max > 2^14; otherwise `Some` of the twin's
chunking: empty stream → no pieces; every piece but the last has max bytes; the last has 1 to
max; the concatenation is the stream. D2 chooses which streams may be fragmented together.

**Transcript checkpoints** (§7.1, §4.5.3), for W3's twin, KATs and D2:

| Derivation | Context |
|---|---|
| absent PSK, and the IKM of the last Extract | 48 zero bytes |
| both `derived` steps | SHA-384 of the empty string |
| `c hs traffic`, `s hs traffic` | ClientHello … ServerHello |
| `c ap traffic`, `s ap traffic`, `exp master` | ClientHello … server Finished |
| server Finished MAC | ClientHello … server CertificateVerify |
| client Finished MAC (no client authentication) | ClientHello … server Finished |
| `key`, `iv`, `finished`, `traffic upd` | the empty string |

## 5. Proof targets (each a separate milestone, so an unfinished AEAD proof cannot hide behind the state machine)

| # | Milestone | Proved (against the twin) | Source-level shape |
|---|---|---|---|
| M1 | AES-256 block cipher | `expand_key` is Algorithm 2; `encrypt_block` is Algorithm 1 over the given schedule; each step equals the twin's (S-box table = twin's by computation; ShiftRows; MixColumns with `xtimes`; AddRoundKey); all `#[total]` | byte arrays; a 256-byte S-box table indexed by state bytes (secret-indexed loads); branch-free `xtimes` with an explicitly truncated shift or a widened intermediate |
| M2a | GF(2^128), GHASH | `gf_mul` is Algorithm 1 (u128, 128 steps, branch-free: `z ^= v * bit`, `v = (v >> 1) ^ R * (v & 1)`); block conversion; GHASH over the padded A, C and length block | no branch or index on secrets |
| M2b | GCTR, tag, seal | GCTR with inc32 from J0 + 1, length-preserving; the tag; `seal` = GCM-AE with its limits | GCTR's loop bounds and indices are public; its AES calls keep the S-box's secret-indexed lookups |
| M2c | Authenticated open | `open` = GCM-AD exactly, refusals included; the private decrypting helper has a `requires` that the given tag equals the twin's tag of exactly this key, IV, AAD and ciphertext, discharged at its one call | the tag is computed and compared in full (OR of XORs, one branch on the result) before the helper is called |
| M2d | AEAD round trip (twin) | `open k iv a (seal k iv a p) = Some p` within the limits | — |
| M3 | Key schedule | HKDF-Extract = HMAC; one-block Expand = the twin's general Expand for l ≤ 48; HkdfLabel; `expand_label` and `derive_secret` exactly (refusals included); the messages corollary; every named secret, key, IV, Finished key, verify_data, `verify_finished`, `traffic upd` | calls `sha2::hmac_sha384` / `sha384`, whose contracts rattle-sha2 proves against HACL*'s spec |
| M4 | Record protection | `new`, `seal_step`, `open_step` exactly, every refusal and transition of §4; `split_record` and `fragment` exactly; the single-record round trip (twin): an active direction that seals an admissible record with budget left, and an active direction with the same key, IV and seq that opens it, return the type and content | open's padding scan runs only on the cleartext the AEAD returned (§5.4) |
| M5 | Fragmented flight (stretch; the executable test is mandatory regardless) | for matching active states with budget, a flight cut by `fragments … 2^14`, sealed as handshake in sequence and opened in sequence, gives back the pieces, whose concatenation is the flight | — |
| M6 | Driver `tlscli` | whole-program verdict: no UB for any input, executable refines MIR | `#![total]`, with only the IO loop and `main` `#[partial] #[unconfined]` |

Three claims about opening are kept apart in the README: `open` returns the plaintext exactly
on successful authenticated decryption (functional contract, proved); every call of the
decrypting helper has an established matching tag (its `requires`, proved); and no other path
computes plaintext before verification (source review: a precondition is a logical obligation,
not a theorem about the order of computation in MIR or machine code).

Each crate is `#[total]` and declares no axioms. No `proved = False`, `unproved`, axioms,
raised limits or weakened contracts in the tree. Constant time is **not claimed**; the README
states the source-level shape per milestone (above): the S-box lookups, inside every AES call
including GCTR's and the tag's, are indexed by secret bytes; GHASH has no secret branch or
index; the tag and Finished comparisons end in one branch on equality; the padding scan's
length depends on the (authenticated) padding; nothing is wiped. No timing theorem follows from
executable refinement.

## 6. Tests and evidence

All tests run the driver's proved executable (`python3 -I tests/NAME.py bazel-bin/cli/tlscli`,
from the output base that ran the verdict build). Each harness asserts its selected and skipped
counts. The plan review recounted them independently (docs/REVIEWS.md).

| Test | Source (pinned in `SOURCES.md`) | Count |
|---|---|---|
| `aes_kat.py` | FIPS 197 (2001) C.3; NIST AESAVS `KAT_AES.zip` ECB GFSbox/KeySbox/VarKey/VarTxt 256 (5 + 16 + 256 + 128 encrypt); `aesmct.zip` ECBMCT256 (encrypt) | 405 KATs, 100 MCT checkpoints |
| `gcm_cavp.py` | NIST CAVP `gcmtestvectors.zip`: `gcmEncryptExtIV256.rsp`, `gcmDecrypt256.rsp`, IVlen 96, Taglen 128 (7,500 others per file skipped and counted) | 375 seal, 375 open (191 FAIL) |
| `wycheproof.py` | C2SP Wycheproof cb2308fa `aes_gcm_test.json`, keySize 256, ivSize 96, tagSize 128 (250 others skipped, counted) | 66 (39 valid, 27 invalid) |
| `illustrated.py` | Illustrated TLS 1.3 (syncsynchalt/illustrated-tls13 67adca0, MIT): a real TLS_AES_256_GCM_SHA384 session, deterministic patched OpenSSL with classical X25519; its shared secret and transcript hashes pinned from the published page with provenance | the whole schedule; 4 traffic keys/IVs; every protected record (both tickets before server data) opened in sequence and resealed byte for byte; both Finished values |
| `records.py` | an independent Python model of §5 (`tests/model.py`) over `cryptography`'s AESGCM | authenticated malformed inner plaintexts (empty, all-zero, unsupported type, alerts of 0/1/3 bytes, 2^14 + 2); every boundary of §4 (bodies of 0–15, 16, 17, 16,401, 16,402, 16,640 unauthenticated → `bad_record_mac`, 16,641 → `record_overflow`); a valid record with legacy version 0x0301 accepted, then a modified version refused; repeated operations after failure; sequence unchanged on failure; independent directions; header-only overflow, all five header splits, two complete records and part of a third; fragmentation at representative maxima (1, 2, 7, 16, 17, 1000, 16383, 16384, and random) of 0–40 KB streams; a 17–40 KB flight fragmented, sealed, opened and reassembled |
| `differential.py` | `cryptography` 46.0.5 `AESGCM`, `HMAC`, `HKDFExpand` (its OpenSSL version reported) and `tests/model.py` | per seed: random keys/IVs, AAD 0–300 B, texts 0–600 B and at block boundaries and 16 KiB + 1; one flipped bit of body, AAD or IV (must fail); Expand-Label label lengths 0/1/249/250, context 255/256, output 0/48/49 with a sentinel output unchanged on refusal; the full schedule with 64-byte and other shared secrets; record sessions; seeds 1 and 2 |
| `protocol.py` | the driver's line protocol | malformed requests exit 2, non-UTF-8 exit 1 |
| `openssl_session.py` (time-boxed; first to defer) | a live loopback TLS 1.3 session, Python `ssl` over memory BIOs, OpenSSL 3.5.5, an ML-DSA-87/ML-DSA-65 chain generated per run, keylog | must show the negotiated suite, group (X25519MLKEM768), CertificateVerify scheme and chain signatures; every record opened from the keylog's secrets; the >17 KB server flight in several records, reassembled. It exercises no Rattle peer, and the keylog alone does not establish the hybrid secret's Extract. |

Unreachable counter boundaries (2^24 seals, 2^64 − 1 opens) are covered by the proofs and by
the twin's own lemmas, not by a sequence setter in the API.

**Planted bugs** (each by hand, one at a time, reverted; never committed; recorded as proof
rejection, failed KAT, failed executable test, or behaviourally invisible). The first batch:
1. AES-256's extra `SubWord` at i mod 8 = 4 dropped;
2. the GHASH reduction constant changed;
3. the data counter starting at J0;
4. only 15 tag bytes compared;
5. the guarded decryption called before the tag check (the `requires` must fail; the
   functional tests may still pass);
6. "tls13" without its space;
7. a successful open not incrementing the sequence;
8. `derive_secret` always returning false.
Then as time allows: an S-box byte; ShiftRows of row 3; len(A)/len(C) swapped; the sequence
XORed into the first IV bytes; the padding scan from the front; `>=` for `>` at 2^14 + 256
(the test at exactly 16,640 must see `bad_record_mac`, not `record_overflow`); in the twins,
the affine constant 0x63 → 0x62 and a misspelt `derived` label, each caught by a KAT.

## 7. Risks

1. **Proof effort under the time box** (D1 ends 18:30 UTC). Mitigation: code that mirrors the
   twin function by function (no tables beyond the S-box, no aggregated GHASH, stateless AEAD);
   four parallel Senior workers on separate crates; milestones in priority order M1/M2 → M3 →
   M4 → M5. What is not proved by the time box is committed as-is only if it builds green;
   open work is reported, never papered over.
2. **Kernel evaluation of AES** for KATs (S-box by inversion). Mitigation: the twin's S-box
   table, proved once equal to the definition; KATs evaluate over it.
3. **Bit-level reasoning** (u128 XOR and shifts against `bit_xor`, `/ 2`, `% 2`). Mitigation:
   the twin states GF(2^128) on numbers below 2^128 with the same operations as the code.
4. **Step limits** on long functions (14 AES rounds, MixColumns). Mitigation: small functions
   with named clauses, loops with invariants, lemmas that cite no goal.
5. **Twin errors.** Mitigation: KATs by `refl` before proofs cite the twin; independent
   vectors and differential tests on the executable; line-by-line review in
   `docs/SPEC-REVIEW.md`; planted twin bugs.
6. **Interface drift with D2 and the programme's I1–I5.** D1's contracts are below I1 (which
   covers signatures and KEM) and are consumed by D2 only. D2 waits for `INTERFACES.md`.
7. **Host contention.** A fixed share of a shared build machine, at low priority, `--jobs=8`; two output bases at most (main,
   and one for the second pair of workers), expunged at the end.

## 8. Delegation

Senior workers (Opus 5.5, high), each briefed with role (Implementing, Senior), intent, the
frozen contracts above, invariants, stop lines and rules (no contract weakening, no axioms or
`proved = False` in the tree, no `//...` verdict builds, no edits outside their packages, no
commits; the lead commits). The briefs were kept outside this repository.

| Worker | Packages | First 30–45 minutes | Completion target |
|---|---|---|---|
| W1 | `fips197/`, `aes/` | AES twin with both layers, the 240-byte schedule interface, one block KAT | M1; then helps W2 with block-conversion lemmas |
| W2 | `sp80038d/`, `gcm/` | the complete GCM outcome twin (`seal`, `open`) and the public contracts, compiling (W4 cites them) | M2a–M2c (M2d if time) |
| W3 | `rfc9846/keys/`, `keys/` | the schedule twin, exact labels and checkpoints, the trace constants as KATs | M3 |
| W4 | `rfc9846/record/`, `record/` | nonce, inner plaintext, framing, fragmentation semantics | M4 (M5 if time) |
| Lead | root files, `cli/`, `tests/`, `testdata/`, `tools/`, docs | package graph, driver protocol, vector extraction, harnesses | linked verdict, independent evidence, claims table |

W1/W2 share the default output base and W3/W4 a second one, each with `--jobs=4` so the two
streams together stay within that share (`--jobs=8` in all). The last 45 minutes before 18:30 are
reserved for integration: the verdict build, the suites, selected mutations and the claims
table. At the hard stop the last independently checked milestone is what is claimed; an
unfinished M2c stays conspicuous even if M3 and M4 are green.

## 9. D2 in outline (planned after `INTERFACES.md`)

A narrow sans-IO TLS 1.3 client and server for the profile above, with Verilith's TLS crate
(`crates/tls`) as design and proof donor for transcript, negotiation and state machines, and
RFC 9846 as the normative twin. Scope future conformance claims to this restricted profile and
the implemented sections (the general mandatory algorithms of §9.1 are deliberately absent).

- Negotiation: the strict client advertises `signature_algorithms = [0x0905]` and
  `signature_algorithms_cert = [0x0906]` separately; both peers select only 0x1302, 0x11EC,
  0x0905/0x0906, while ignoring unrecognised offered parameters (extra choices in a ClientHello
  must not make an acceptable one fail); a classical-only peer fails.
- Handshake layer obligations that D1 leaves to D2: drop only the permitted unencrypted `01`
  compatibility CCS in its window, before deprotection and without consuming a sequence number;
  no other records inside a fragmented handshake message; ClientHello, ServerHello, Finished
  and KeyUpdate aligned with record boundaries; no handshake message across a key change;
  independent read/write key transitions and sequence resets; a KeyUpdate authenticated under
  the old key before its successor is installed, with requested responses (phase 1, per the
  programme's PROFILE.md: no KeyUpdate at all; a received KeyUpdate is `unexpected_message`, a
  declared deviation, and the sender closes with `close_notify` while `seals_left() ≥ 1`); a
  sending-epoch count below 2^48 − 1 that receivers do not enforce (§4.7.3, phase 2); fatal
  closure of both directions after any record `Alert`, directional
  `close_notify`, orderly closure distinguished from transport EOF; NewSessionTicket ignored
  (§4.7.1); IV uniqueness across reconstructed protection states.
- Handshake-message reassembly across records and many messages per record, with the size
  limits the programme freezes (32 KiB certificate list); the transcript with the streaming
  SHA-384 and its `Absorbed` contract, connected to D1's derivations by D1's hash-input lemmas;
  CertificateVerify content (64 spaces ‖ context ‖ 0 ‖ hash) through I1 with an empty FIPS 204
  context; the peer through I2's `ValidatedPeer`; Finished (`verify_finished`, failure →
  `decrypt_error`) before application data.
- OpenSSL 3.5.5 as the interim peer in both directions; checked Rattle peers for stage 5.
