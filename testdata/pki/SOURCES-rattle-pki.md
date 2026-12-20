# Test data sources

## `chain1/` (generated here, 20 Dec 2026, by `tests/offline_chain.py --keep`)

Written by rattle-pki's proved driver (`bazel-bin/cli/pkicli` at rattle-pki `404648c`, regenerated identically since)
and OpenSSL 3.5.5 (`OpenSSL 3.5.5 27 Jan 2026`) on this host. Keys are ML-DSA key pairs from
the **public** fixture seeds `SHAKE-256("rattle-pki fixture " ‖ role)[0:32]` for the roles
`root`, `int` (ML-DSA-87), `leaf`, `boot` (ML-DSA-65); signatures are OpenSSL's deterministic
ML-DSA (`-pkeyopt deterministic:1`, empty context) over the exact TBS/CRI octets the driver
wrote (pre-I1 external signer). Run-id `0123456789abcdef`, t0 = 2026-12-20T12:00:00Z.

| File | What |
|---|---|
| `root.der`, `int.der`, `leaf.der`, `boot.der` | B's root, intermediate, `example.test` leaf (serial 2), `cat.test` bootstrap leaf (serial 1) |
| `csr.der` | B's CSR for `example.test` (critical SAN), signed by the `leaf` key |
| `o-root.der`, `o-int.der`, `o-leaf.der` | OpenSSL's own certificates from a configuration matching docs/PLAN.md §3; their TBS octets equal B's |
| `o-csr.der` | OpenSSL's own CSR (`-subj /`, `subjectAltName=critical,DNS:example.test`); its CRI equals B's |

## `chain2/` (generated here, 20 Dec 2026, by `tests/i1_chain.py --keep`)

Made entirely by rattle-pki's proved driver (`pkicli` at rattle-pki `913f659`, `chain 1797768000 0123456789abcdef
example.test`; byte-identical from `c99a468` on, which uses `bootstrap_prepare`) through I1: keys by the shared crate's `generate_root`, `generate_intermediate`,
`generate_tls_leaf` from `FixtureEntropy` named `rattle-pki fixture {root,int,leaf,boot}` (public
seeds), signatures by `sign_tbs_root`, `sign_tbs_intermediate` and `sign_csr` with randomness from
`FixtureEntropy("rattle-pki fixture rnd")`, TBS and CRI by pki_x509, assembly by pki_api. OpenSSL
3.5.5 verifies the chain and the CSR.

| File | What |
|---|---|
| `root.der`, `int.der` | root (serial 1) and intermediate (serial 2), ML-DSA-87 |
| `boot.der`, `leaf.der` | `cat.test` (serial 1) and `example.test` (serial 2) leaves, ML-DSA-65 keys |
| `csr.der` | the `example.test` key's CSR |
