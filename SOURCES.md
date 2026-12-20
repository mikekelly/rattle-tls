# Sources

Fetched on 20 December 2026, pinned to these commits. SHA-256 of each file follows.

- `third_party/verilith/`: Verilith, https://github.com/verilith/verilith, commit
  8dd0ab8ec4098521861274190834c40ecb160417, MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`,
  copied from its root). Copied unchanged for provenance: `crates/aes/src/spec.rs` (as
  `aes-spec.rs`), `crates/simd/src/aes.rs` (as `simd-aes.rs`) and `crates/aes/tests/vectors.rs`
  (as `aes-tests-vectors.rs`). Nothing of them is compiled. The twins `fips197/specs/Aes.antt` and
  `sp80038d/specs/Gcm.antt` take their decomposition (the names their headers list), not their
  Verus text; `fips197/specs/Aes.antt`'s Table 4 literal has the values of `simd-aes.rs`'s
  `SBOX`, which is FIPS 197's Table 4 and is checked against §5.1.1's definition in
  `fips197/lemmas/Sbox.antt`. The GCM test cases 13–16 in `sp80038d/lemmas/Kats.antt` are
  typed from `aes-tests-vectors.rs`, which gives them from McGrew and Viega, "The
  Galois/Counter Mode of Operation (GCM)". Verilith's `TRUST.md` and `THIRD-PARTY.md` were read:
  none of the files above is among its third-party exceptions, and none of its SIMD, instruction
  wrappers, CPU dispatch, `external_body` items or `ct.rs` is used.
- `third_party/ietf/`: RFC 9846, RFC 5869, RFC 8446, RFC 10024 and RFC 8448, the plain-text
  RFCs from https://www.rfc-editor.org/rfc/rfcNNNN.txt, the normative texts of the twins (RFC
  9846 obsoletes RFC 8446; RFC 8446 is kept for the delta in docs/SPEC-REVIEW.md). IETF Trust
  licence terms (BCP 78) apply to the RFC text.
- `testdata/cavp/`: NIST CAVP, https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip,
  .../aes/KAT_AES.zip and .../aes/aesmct.zip. From the National Institute of Standards and
  Technology; NIST's distribution statement for such data is quoted in
  `third_party/nist/NOTICE.txt`.
- `testdata/wycheproof/`: C2SP Wycheproof, https://github.com/C2SP/wycheproof, commit
  cb2308fa39a7451e03405ef4796d62dc9924d82d, `testvectors_v1/aes_gcm_test.json` and its `LICENSE`.
  Apache License 2.0.
- `testdata/illustrated-tls13/`: The Illustrated TLS 1.3 Connection, Michael Driscoll,
  https://github.com/syncsynchalt/illustrated-tls13, commit 67adca03a49ece2e4252ec5142094eff3950bb90,
  MIT (`LICENSE`, its `LICENSE.txt`): `captures/keylog.txt` and `captures/caps/*` (the session's
  records and decrypted messages), unchanged, without the folder's Makefile. The shared secret,
  the two transcript hashes, the handshake secret and the four keys and IVs are typed into
  `tests/illustrated.py` (and the KAT generator `tools/rfc9846keys_values.txt`) from its
  published page, site/index.html at the same commit, as the test's comments say. It is a
  deterministic session of a patched OpenSSL with classical X25519.
- Read and cited, not copied: FIPS 197 (November 2001, updated May 2023),
  https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf (SHA-256 62c86eb5…becd1), and
  the AES-256 example of the 2001 edition's Appendix C.3; NIST SP 800-38D (November 2007),
  https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf (SHA-256
  d99f3921…7bba). Public-domain works of the US government.

```
a203b16c9246b2ebae31dee5de21a606be80cf78ceabaca37150236fa098eb60  testdata/cavp/KAT_AES.zip
6a2a72c00b1daacb9a7d20ab92617d322fa1c5dee493968660990e3f4571426b  testdata/cavp/aesmct.zip
f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023  testdata/cavp/gcmtestvectors.zip
421deccac257d154717c2378874d57a9a7747e24ec22cba8383c26bc38563bd9  testdata/illustrated-tls13/LICENSE
d1774c31f81e6a3d13089a34305b3663334ac79cbf358c7572a5fe5f47e36c1c  testdata/illustrated-tls13/caps/clientccs
4d4f1d42ab8eecf3228e556d39c2201edc4f01a72fa3c764e7a4722e4c8f8dec  testdata/illustrated-tls13/caps/clientdata
8fe13e233c7d10c95ce8ca1d9c5e06af4c12d3fefd737e7c187cdb892a1e8377  testdata/illustrated-tls13/caps/clientencdata
514140ea0f54b48643e7018926d35edfad0fc64fd01ee8ce36fbacd5e4c1c73a  testdata/illustrated-tls13/caps/clientencfinished
1683985692aec0e4151eb6b6cceaebb0658bf91f18369b59b140d85ab9e95fd2  testdata/illustrated-tls13/caps/clientfinished
e07f4686546d20f2d8aae7bc709ff0f24142c569deb4a4baa5917b4f52181d22  testdata/illustrated-tls13/caps/clienthello
d1774c31f81e6a3d13089a34305b3663334ac79cbf358c7572a5fe5f47e36c1c  testdata/illustrated-tls13/caps/serverccs
0db7c5cfe430260f3411a75a2adc653ee3c2cd6e389749abd8e12b65651e943e  testdata/illustrated-tls13/caps/servercert
016bbd8b33adadf79b5abd0c8b4a6e9b8a1ccf3f6ae8a4cb1d355e0a87d86546  testdata/illustrated-tls13/caps/servercertverify
9c278a57da33d2253b02e4127d3b44c2226dc87fa3365413f2e97c8cfabd93a9  testdata/illustrated-tls13/caps/serverdata
2137a1355ee07eb6f0236470aa912d9bf4aa21a3c5aefa67a96500ff4ed4d56b  testdata/illustrated-tls13/caps/serverenccert
1a443025d06386a6865742fe5a746454dfe34cd7cd848251ec84e7f49ee3d2dc  testdata/illustrated-tls13/caps/serverenccertverify
52e12942b2922854b8be1ad37207e3e4fa33503676cda3b5864bf4d4034942b4  testdata/illustrated-tls13/caps/serverencdata
5a3b3b972a147de8126ce17ba20ced11976d1888ec2770d3b54b33c7b36e0bcf  testdata/illustrated-tls13/caps/serverencextensions
9fba57af38871dbe767ec9ab008984bb0b1455a7f7623b8f6559b0257f03e4f7  testdata/illustrated-tls13/caps/serverencfinished
2c65f2189369360eaeb410d30c60719f7dbcb6d798ad3832c4414bcab78c3f05  testdata/illustrated-tls13/caps/serverencticket1
c2de67b18b994bae3106a480c224fca5b3a20f8de6aec884ea0d74a99f609f02  testdata/illustrated-tls13/caps/serverencticket2
fc5ea4c8b61021148316301a71eba106b060a11a1577b12aa84c83f85b4ab201  testdata/illustrated-tls13/caps/serverextensions
b88f536a0cc873a7649af792fd549e88114239648d0bf0c802c4c71e97cab3c9  testdata/illustrated-tls13/caps/serverfinished
acf0ec4151b548b617a89b2a200a8b2ba57f96ff0336be06d6b1b6ccae8df5d9  testdata/illustrated-tls13/caps/serverhello
973680c44353e1dd14e06776ed8e8c20f9e06cf4d6e07a5458cca1a1cc373988  testdata/illustrated-tls13/caps/serverticket1
f04a458afc8606332ad35371cdb76a443676bb029c5bccb46a5a8e5e86ec1b1b  testdata/illustrated-tls13/caps/serverticket2
8a72348bd89087b712f6362a40e952a100dc3cc1f04d22038e7df475abc501fa  testdata/illustrated-tls13/keylog.txt
58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd  testdata/wycheproof/LICENSE
985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7  testdata/wycheproof/aes_gcm_test.json
5efcfacef53549ec4ff57450dfec28085b34cf3f34d829c541c0ddbe19230dfe  third_party/ietf/rfc10024.txt
7a40eb3835b35fc947eb12a2ed614db079d43b26e50dbc537c31fba16397089c  third_party/ietf/rfc5869.txt
47871bc8820a2c3b6ea89f061055577058862cf543686b82d10131239702b3bd  third_party/ietf/rfc8446.txt
6564d1376d1ec744fc7a9993da15ebc1b9be361908b166091f47ef605c537fba  third_party/ietf/rfc8448.txt
b1bee06a814f92ca4677c85b97519be53869b2bf8edc79ade955fb51c0402b17  third_party/ietf/rfc9846.txt
8ada45cd9f843acf64e4722ae262c622a2b3b3007c7310ef36ac1061a30f6adb  third_party/verilith/LICENSE-APACHE
e8f8f74aafe7a2073afac9b89af1f5da64e6e1efa645600e2f40be74976d224f  third_party/verilith/LICENSE-MIT
4413e44f615d76ece241be033600a7daf7f4d4246b884cda9d8ba35f9caaffc9  third_party/verilith/aes-spec.rs
fd9060c16815f684c38c077728bd88bfa640ce26df987fc64d53fc108f62f3f0  third_party/verilith/aes-tests-vectors.rs
8b5e17c9c8ace36a8ee33acd35597c2b968a1348330a6dca2849203a4d6e3b37  third_party/verilith/simd-aes.rs
```
