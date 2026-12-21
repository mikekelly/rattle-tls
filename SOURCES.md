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

## D2 (20 December 2026)

- `third_party/ietf/rfc6066.txt` (server_name, §3) and `rfc7301.txt` (ALPN, §3.1), from
  https://www.rfc-editor.org/rfc/rfcNNNN.txt, read by `tls/msg/spec/specs/Msg.antt`.
- `testdata/pki/`: rattle-pki's fixtures at rattle-pki `d582498` (MIT, Mike Kelly), copied
  unchanged: `chain2/` (B's ML-DSA-87/87/65 chain for `example.test` made through I1, with keys
  from the public fixture seeds `FixtureEntropy("rattle-pki fixture {root,int,leaf,boot}")`) and
  `chain1/` (OpenSSL-signed chains from the same project); `SOURCES-rattle-pki.md` is rattle-pki's
  own provenance note for them. The Rattle server rebuilds the `example.test` leaf key from its
  public seed with the shared crate's `generate_tls_leaf`, and the OpenSSL peers with
  `openssl genpkey -pkeyopt hexseed:` (tests/peers.py); both give the leaf's SPKI key.
- `tls/msg/spec/testdata/openssl-pq.hex`: a live OpenSSL 3.5.5 X25519MLKEM768 / ML-DSA session
  captured by `capture_openssl.py` (in memory, no socket), the source of `tls_msg_spec`'s PQ KATs.
- The siblings come from GitHub by `git_override` in `MODULE.bazel` (since publication,
  `0bb89a1`): rattle-http's `shared/` at `bfbd2d4` and rattle-pki at `3806e5d`. D2 was first
  built against them as unpublished siblings by `local_path_override`, at rattle-http `fbe939b`
  (F-I1-GATE `e8a359b` plus the additive F-R1 fixes) and rattle-pki `d582498`; `shared/` at
  `bfbd2d4` differs from `fbe939b` only in its README, and rattle-pki's `decode`, `spec` and
  `validate` (the packages D2 uses) are identical at `d582498` and `3806e5d`.

```
    61d14d150a64ba60cdd462fe8bc309bcebf273b9d49f680b01b0fa582b6581f6  testdata/pki/chain1/boot.der
    5007083c4ca8c5552fce76123b83500eab44db976d80f28c28962ed5d6784a2b  testdata/pki/chain1/csr.der
    b3240a6133660ea18bf0eebbf1b77612cff4e73ed2aafed50ab810553f3633a7  testdata/pki/chain1/int.der
    b633770c6574c312ea5dc2cd2090d610ca4a60fd204b2c4dd5dfed3393ae028d  testdata/pki/chain1/leaf.der
    51f9765da72700cf65b87fc74133b14139c4eacb137c46337c3dbd98ffcb8ed3  testdata/pki/chain1/o-csr.der
    f8463c3d71b38b411fff17bc1dfc8b26b3088b8bd108e7483526ff6b2e5b69f8  testdata/pki/chain1/o-int.der
    b060dba12502a2ef367f7ea6455a39df4069685a7e3967194f95261457b124c0  testdata/pki/chain1/o-leaf.der
    b6e1bb935b0a33474dbdfe5e2735a7be62400eeeb4da95865f264f1b9ce7edc7  testdata/pki/chain1/o-root.der
    3f9549e2a9a7127d3cd6c56f446df86338ed1b80c0b74fafcc79f11a7ed1f639  testdata/pki/chain1/root.der
    a82f094ed3de85ca6cc017038c70c56181d1d9b347191067f5855e0fd85dc0c1  testdata/pki/chain2/boot.der
    868d7013cf6e15e2cb1a8f79857d274ce22ad9680f1d631d6aa82ac48e6b3983  testdata/pki/chain2/csr.der
    547eda9537d9870b0e06e19938c9a5c5023b740520b9c62ca25813dbaccf6a83  testdata/pki/chain2/int.der
    319ad761809beabc714276ac6b1c0500964bce3bdbc879c9f7483f9a92fd2f89  testdata/pki/chain2/leaf.der
    055ed0b6206989c76692124c8f6ad57d5651e59b1cdbffe154df263f9f8bdb3d  testdata/pki/chain2/root.der
    ea7fe2162948e238ba5bdacfe4e1d1a8eb3e01cf6b7df02e7eb2126e3ccfcc8d  tls/msg/spec/testdata/openssl-pq.hex
    6a33cceaa5e1b6518923d9d04ffaa738bad0417806b3c94a995484e140f5cbc0  third_party/ietf/rfc6066.txt
    ba122aee58871c604c9e98e2c9f81d5042e4056bd497cd41e23ad80fe3123222  third_party/ietf/rfc7301.txt
```

## Upstream Git blob IDs

For every file copied unchanged from a Git repository, the blob ID at the pinned commit (`git
rev-parse COMMIT:PATH` upstream) and the local file's `git hash-object`, which are equal. Verilith's,
Wycheproof's and The Illustrated TLS 1.3's were read from GitHub's API at the pinned commits on 20
December 2026; rattle-pki's from its local checkout at `d582498`.

```
# Verilith 8dd0ab8ec4098521861274190834c40ecb160417
6758fac44dab6d7ad74ee619ef8e9d77c85457e0  crates/aes/src/spec.rs  ->  third_party/verilith/aes-spec.rs
370dfdd2bf65a110a9c0ba6bd0e062b3fb2ee38a  crates/simd/src/aes.rs  ->  third_party/verilith/simd-aes.rs
91b3c419b2ce338b95e96ca889158ce857d1661c  crates/aes/tests/vectors.rs  ->  third_party/verilith/aes-tests-vectors.rs
40463626e64fd016094ba8c9076e9f49e1964ea9  LICENSE-MIT  ->  third_party/verilith/LICENSE-MIT
c98d27d4f32d56e56f13de73a08ab44b2947ccf5  LICENSE-APACHE  ->  third_party/verilith/LICENSE-APACHE
# C2SP Wycheproof cb2308fa39a7451e03405ef4796d62dc9924d82d
223f53cad33d78013ed635d94889836c036e1d58  testvectors_v1/aes_gcm_test.json  ->  testdata/wycheproof/aes_gcm_test.json
7a4a3ea2424c09fbe48d455aed1eaa94d9124835  LICENSE  ->  testdata/wycheproof/LICENSE
# The Illustrated TLS 1.3 67adca03a49ece2e4252ec5142094eff3950bb90
e16aef501d8c4477d9955cf6720b006919269558  LICENSE.txt  ->  testdata/illustrated-tls13/LICENSE
15d1fb4487defdec1ed93606d67ac87b5706487c  captures/keylog.txt  ->  testdata/illustrated-tls13/keylog.txt
8f87187b807b854f8edab91c9fd6f43da2bd74bc  captures/caps/clientccs  ->  testdata/illustrated-tls13/caps/clientccs
d458f0b213baee8b7099d6b0fc38e5e2bed31c48  captures/caps/clientdata  ->  testdata/illustrated-tls13/caps/clientdata
179980edb3bd8a5b5c74cc2ce9a6f213ce9a4b28  captures/caps/clientencdata  ->  testdata/illustrated-tls13/caps/clientencdata
8f6e3c1b2f69c259da318ee8f48b1f03e3766c43  captures/caps/clientencfinished  ->  testdata/illustrated-tls13/caps/clientencfinished
4e94535cd9120b4e3f8aeb094bed842dd736cd03  captures/caps/clientfinished  ->  testdata/illustrated-tls13/caps/clientfinished
dae6d676159d4a4aff14c522ff02fbcd4f5a5db0  captures/caps/clienthello  ->  testdata/illustrated-tls13/caps/clienthello
8f87187b807b854f8edab91c9fd6f43da2bd74bc  captures/caps/serverccs  ->  testdata/illustrated-tls13/caps/serverccs
a29d9697ed14d33bf208ddcee3417443fae8700e  captures/caps/servercert  ->  testdata/illustrated-tls13/caps/servercert
7d15d4cc10d0b4163aa7f70605a5a4833392a41b  captures/caps/servercertverify  ->  testdata/illustrated-tls13/caps/servercertverify
12efbc650586e79bc64fe2da059d5183d51997ae  captures/caps/serverdata  ->  testdata/illustrated-tls13/caps/serverdata
55358cc0b4b4cbe5862414f4f2a62c9701f77bb8  captures/caps/serverenccert  ->  testdata/illustrated-tls13/caps/serverenccert
42a5a2311d23794f91e045eedf7c09ce27ed6f1f  captures/caps/serverenccertverify  ->  testdata/illustrated-tls13/caps/serverenccertverify
22bab3c9ad2f36beaf0ca376ce27ad11685f32c5  captures/caps/serverencdata  ->  testdata/illustrated-tls13/caps/serverencdata
c0ae12ac8bfbf61e9b14c9f8556d992387ecec56  captures/caps/serverencextensions  ->  testdata/illustrated-tls13/caps/serverencextensions
f889afc1455ac7f138e48543c6e67492f4202e9c  captures/caps/serverencfinished  ->  testdata/illustrated-tls13/caps/serverencfinished
ab750039dc66511a0c78f9345f38a44ba5f36a22  captures/caps/serverencticket1  ->  testdata/illustrated-tls13/caps/serverencticket1
aa9dd32d4d840e92c349bd2f276fd0c3ed81c1c7  captures/caps/serverencticket2  ->  testdata/illustrated-tls13/caps/serverencticket2
4db86525903a7f9cc2cd6f2adbba3a2814d8f655  captures/caps/serverextensions  ->  testdata/illustrated-tls13/caps/serverextensions
172a44127a7356fcc69b50120dcb134679b9cae9  captures/caps/serverfinished  ->  testdata/illustrated-tls13/caps/serverfinished
a1e4edf2ba425256cf6e371c0a439531c7d17827  captures/caps/serverhello  ->  testdata/illustrated-tls13/caps/serverhello
36946b63d1808d7d0a654f199d5090b18f491702  captures/caps/serverticket1  ->  testdata/illustrated-tls13/caps/serverticket1
4bc05494e7e35154f1e5b5129cfbf1887edda6ab  captures/caps/serverticket2  ->  testdata/illustrated-tls13/caps/serverticket2
# rattle-pki d582498
a1ddc944aa106d140e48d3ef914436da3c656c9f  testdata/chain1/boot.der  ->  testdata/pki/chain1/boot.der
0e0fc1554e7fa41f51018c4188e7316647afee90  testdata/chain1/csr.der  ->  testdata/pki/chain1/csr.der
6a9c8548dea8e63ead89e76e3be87e95f2d9adf1  testdata/chain1/int.der  ->  testdata/pki/chain1/int.der
967e4c331be7fddc1b52b5fb5b951c4452b1d0b8  testdata/chain1/leaf.der  ->  testdata/pki/chain1/leaf.der
590b08cbd4d4d25893fb0f5ef4643390601c2f96  testdata/chain1/o-csr.der  ->  testdata/pki/chain1/o-csr.der
1923b25e0fcb8a8427fd00c053d60198421d7699  testdata/chain1/o-int.der  ->  testdata/pki/chain1/o-int.der
76d8d485125db9a0213cc305de24b6ba12563135  testdata/chain1/o-leaf.der  ->  testdata/pki/chain1/o-leaf.der
f4eea68ca276ac78d2ea6625fc551c62ff5ed153  testdata/chain1/o-root.der  ->  testdata/pki/chain1/o-root.der
9ef5b28edcaa186d60e795a0ddebf74dc414c7d5  testdata/chain1/root.der  ->  testdata/pki/chain1/root.der
b7b3de68ba1d4659cc1cee615f8082861c7ad136  testdata/chain2/boot.der  ->  testdata/pki/chain2/boot.der
aac5c2b49c727397e9f6cf6606e59bd110813e03  testdata/chain2/csr.der  ->  testdata/pki/chain2/csr.der
f7ccd3c6b475455d0f29b9facce5206b844b6bf6  testdata/chain2/int.der  ->  testdata/pki/chain2/int.der
8d416aed0f46a62c2f1504411b108721492eaafe  testdata/chain2/leaf.der  ->  testdata/pki/chain2/leaf.der
8c1ac497491f5db187172463e653781c5c3a48ec  testdata/chain2/root.der  ->  testdata/pki/chain2/root.der
```

The RFCs in `third_party/ietf/` come from the RFC Editor's site, not a Git repository; their
SHA-256 values above identify them.
