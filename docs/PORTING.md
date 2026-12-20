# Porting notes

D1 ports no code. Every implementation crate (`aes256`, `aesgcm`, `tls13keys`, `tls13record`)
was written for Rattle against its twin, which was written from the standard. What came from
elsewhere, and how it was used:

| Source | What was taken | What was not |
|---|---|---|
| Verilith 8dd0ab8, `crates/aes/src/spec.rs` and `crates/simd/src/aes.rs` (MIT OR Apache-2.0; copies in `third_party/verilith/`) | The decomposition of the twins: the state as 16 bytes and the round steps; the key schedule built one word at a time; the state after n rounds; GF(2^128) by Algorithm 1's steps; `ghash_from`, `pad_blocks`, `len_block`, `hash_key`, `counter_block`, `gctr`, `gcm_tag`, `gcm_seal`, `gcm_open`; Table 4's values | Its Verus text; its SIMD kernels, instruction wrappers and CPU dispatch (`TRUST.md`'s trusted base), aggregated GHASH, `ct.rs`, AES-128 and the u32/u128 packings. Where Verilith reads the S-box from Table 4, the twin defines it from §5.1.1 and proves Table 4 equal to it; where Verilith's `gcm_seal` leaves the length limits to a separate `gcm_ok`, the twin puts them in the outcome |
| Verilith `crates/aes/tests/vectors.rs` | McGrew and Viega's GCM test cases 13–16, typed into `sp80038d/lemmas/Kats.antt` | — |
| rattle-sha2 and rattle-x25519mlkem768 `cli/src/main.rt` (MIT, Mike Kelly) | The driver's `text` module, serving loop and `unhex` invariant | — |
| rattle-composite-mldsa `combiner::append` (MIT, Mike Kelly) | The loop and proof of `tls13keys`' private `append` | — |
| ratgnix, rattle-web | Nothing (no licence; read for engineering ideas only, per the programme's licence boundary) | everything |

Shape choices made for the proofs, not taken from any donor: byte arrays for AES with a
256-byte S-box table and branch-free XTIMES; `u128` bit-serial GF(2^128) multiplication with
masks by multiplication; a stateless AEAD that expands the key per call; verification before
decryption through a private helper with a `requires`; the record direction as a `Model`ed
struct whose operations equal the twin's step functions.
