# rattle-tls

A sans-IO TLS 1.3 client and server ([RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html))
for **one fixed post-quantum profile**, written in
[Rattle](https://github.com/anthropics/rattle), a Rust dialect whose programs carry
machine-checked proofs, checked by its proof assistant AnTT.

The profile is `TLS_AES_256_GCM_SHA384`, the hybrid key exchange X25519MLKEM768, ML-DSA-65
CertificateVerify and ML-DSA-87 issuers, ALPN `http/1.1` and SNI. Nothing else is supported: no
other suite, group or signature scheme, and no PSK, resumption, tickets, early data,
HelloRetryRequest or KeyUpdate. It is not a general-purpose TLS library.

The code was written for Rattle against specifications ("twins") written in AnTT from the
standards: FIPS 197, NIST SP 800-38D, RFC 5869 and RFC 9846. D1 ports no code; the decomposition
of its AES and GCM twins follows Verilith ([docs/PORTING.md](docs/PORTING.md)), and a few helpers
come from sibling Rattle repositories ([NOTICE](NOTICE)).
It is workstream D of the rattle-cat / [rattle-http](https://github.com/mikekelly/rattle-http)
programme, in which an ephemeral ACME CA issues a post-quantum certificate over this profile and
a second HTTPS server uses it.

**Status: research code. Not audited. Constant time is not claimed, and secrets are not wiped.
Several history theorems about the handshake engines are Open. Read
[docs/CLAIMS.md](docs/CLAIMS.md) before relying on anything here.**

## At a glance

The repository has two parts.

**D1** is the cryptographic substrate, proved against twins written from the standards:

- AES-256 (FIPS 197) and AES-256-GCM (NIST SP 800-38D), portable scalar code;
- the TLS 1.3 key schedule over SHA-384 (RFC 9846 §7, RFC 5869), over
  [rattle-sha2](https://github.com/mikekelly/rattle-sha2)'s proved HMAC-SHA-384 and SHA-384;
- record protection (RFC 9846 §5): per-record nonces, the inner plaintext and its padding,
  sequence numbers, limits, every refusal, framing and fragmentation.

**D2**, the narrow client and server, is built on top of D1 as sans-IO engines (the programme's
interface I3): message codecs, record dispatch, the frozen acceptance matrix and the two engines.

The status words below are those of the [claims tables](docs/CLAIMS.md), which carry every
qualification.

- **Proved (D1).** `aes256`, `aesgcm`, `tls13keys` and `tls13record` compute their twins of
  FIPS 197, SP 800-38D and RFC 9846 §5 and §7 exactly, refusals included, and are `#[total]`
  (no panic, no out-of-bounds index, no overflow, every loop terminates). 105 known-answer and
  boundary checks are proved by kernel computation. No crate declares an axiom.
- **Proved (D2), as component equalities.** The handshake-message parsers and extension
  decoders, record dispatch and reassembly, the frozen acceptance matrix
  ([docs/PLAN-D2.md](docs/PLAN-D2.md) §4), and the engine's queue, closure and failure rules equal
  their twins. Steps that reach a provider (ML-DSA, the hybrid exchange, certificate validation)
  are `#[partial]`: their contracts hold if they return, and termination is not claimed.
- **Proved, over abstract runs whose step relation is `Client::step`'s contract.** Every
  completion the client emits carries the facts `CFacts`; there is at most one completion; and
  no `AppData` comes before it (for the server too, from `Server::step`'s contract). The client
  and server state predicates are **Proved** as state invariants, not as history theorems.
- **Proved, public observations.** Who decided a failure (`failure()`: our refusal at a named
  stage or message, the peer's alert, the transport's EOF, or a local failure) and that the
  step recording it emits exactly that one `Fail`; the client's validation refusal and the
  failure it reports; what a step consumes of its event; the application byte counts.
- **Proved, the client's history (HIST).** Every completion's facts over one transcript
  decomposition, ClientHello through client Finished, and one exact log (`CFacts2`): each field's
  provenance, the handshake and application secrets as those of exactly that transcript, the
  validation at the `now` of the step that validated; no step both completes and fails. The read
  and write epochs' keys; the delivered stream as the admitted plaintexts of the records
  consumed, read in turn from the read epoch, per step and over runs (I3 (3)); an accepted
  `AppSend` sealed in order under the write epoch (I3 (4)). Over runs whose step relation is
  `step`'s contract.
- **Proved, the server mirror (HIST).** Every server completion's facts over one decomposition of
  its transcript, its one signature entry over the transcript through its Certificate, its
  flight and the client Finished verified; over runs.
- **Proved, handshake input (HIST).** Before completion, each step that leaves the engine
  running with its write side open accounts for the consumed record bytes. Their handshake
  content, together with the bytes already held, equals the received part of the transcript
  extension followed by the bytes still held. `wire-run` gives one such equation over the
  whole prefix through the completing step. With the actions included, `handshake-run`
  identifies each segment with a message in the completion's own transcript decomposition.
  The client's received bytes run from ServerHello through server Finished. The server
  receives ClientHello and client Finished. Neither role holds partial bytes at completion.
- **Proved, handshake output (HIST).** For the same kind of prefix, `flight-run` gives
  both the input result and the exact records generated from that completion witness.
  The bytes acknowledged by `NetWriteCompleted`, followed by the remaining queue, are
  the framed ClientHello and protected client Finished, or the framed ServerHello,
  conditional CCS and four protected server messages. Each role finishes with its own
  fresh application write epoch. Delivery to the peer is outside this result.
- **Open.** An exact functional twin of `step`.
- **Reviewed.** That the twins say what the standards say
  ([docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md)), and that the matrix twin says what the plan says.
  Independent reviews by Astra 6.3 (GPT-6.3) and their dispositions are in
  [docs/REVIEWS.md](docs/REVIEWS.md).
- **Tested only.** The handshakes, refusals and event sequences on the executable, including
  interoperation with OpenSSL 3.5.5 in both directions (`openssl s_client` and `s_server`;
  `tests/handshakes.py` has three positive pairings and nine must-fail rows, 12 of 12),
  and the test driver's own request handling.
- **Not claimed / Not done.** Constant time (AES's S-box lookups are indexed by secret bytes),
  and wiping of secrets.

The test driver `cli/tlscli` links every crate into a whole program. Its verdict is **Proved**:
its MIR has no undefined behavior for any input, and its executable refines that MIR, under
Rattle's threat model. The driver's own behavior, from request to response, has no functional
contract; the tests check it.

## Quick start

Rattle publishes no binaries, so build its compiler from source first.

1. Clone [anthropics/rattle](https://github.com/anthropics/rattle) next to this repository as
   `../rattle`, check out commit `3237c1496`, and follow its
   [README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md).
   `../rattle/rattle/build/rattle` should have SHA-256
   `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.
2. Build. Bazel fetches the other dependencies from GitHub at the commits pinned in
   `MODULE.bazel`: rattle-sha2 (917a2f2) and, for D2, rattle-x25519mlkem768 (0d2f618),
   rattle-mldsa (f36032f), rattle-mlkem, rattle-x25519 and rattle-sha3 (74185fa), and the
   programme's rattle-http shared crate and rattle-pki.

   ```sh
   bazel build //...      # exit 0: every proof checks, and the driver has its verdict
   ```

3. Run the tests against the built driver. They need Python 3 with `cryptography`
   (`tests/requirements.txt` pins 46.0.5), and the OpenSSL ones need the `openssl` command, 3.5
   or later.

   ```sh
   python3 -I tests/aes_kat.py bazel-bin/cli/tlscli
   python3 -I tests/records.py bazel-bin/cli/tlscli
   python3 -I tests/handshakes.py bazel-bin/cli/tlscli     # Rattle and OpenSSL peers, 12 rows
   python3 -I tests/matrix.py bazel-bin/cli/tlscli
   ```

`tools/test-all` runs all fourteen test commands of [docs/TESTING.md](docs/TESTING.md) against the
built driver and fails if any fails or a prerequisite is missing. A successful build exits 0 and leaves the driver `bazel-bin/cli/tlscli`. A passing test exits 0;
`handshakes.py`, for example, ends with `handshakes: 12 of 12 rows as expected`, and `matrix.py`
with `matrix: 35 of 35 rows as expected`. The counts recorded for every suite are in
[docs/TESTING.md](docs/TESTING.md), with all fourteen test commands, the build record and the
driver hashes.

Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`. `tools/b` is an
optional helper: it checks the compiler's digest, then runs `bazel` directly, or pinned to the
CPUs listed in the environment variable `RATTLE_CPUS` if that is set.

## Using it

The engines are sans-IO: the caller owns the sockets and the clock, feeds events to `step`, and
carries out the actions it returns. From `tls/engine/src/lib.rt`:

```rust
impl Client {
    pub fn new(cfg: ClientConfig, log: CryptoLog, e: ClientEntropy) -> Client
    pub fn step(&mut self, ev: TlsEvent, now: u64) -> Step     // bytes consumed, and actions in order
    pub fn output(&self) -> &[u8]                              // generated bytes not yet written
    pub fn failure(&self) -> Option<Failure>                   // who decided the failure, and its alert
    pub fn app_received(&self) -> u64                          // application bytes delivered, mod 2^64
    pub fn app_sent(&self) -> u64                              // application bytes accepted, mod 2^64
}
impl Server {
    pub fn new(cfg: ServerConfig, log: CryptoLog, e: ServerEntropy) -> Server
    pub fn step(&mut self, ev: TlsEvent, now: u64) -> Step
    pub fn retire(self) -> ServerConfig                        // the configuration, for the next connection
}
```

The header of that file describes the events (`NetInput`, `NetEof`, `NetWriteCompleted`,
`AppSend`, `AppClose`) and the actions (`NeedInput`, `NetWrite`, `HandshakeComplete`, `AppData`,
`AppEof`, `Close`, `Fail`). The D1 crates
can be used on their own:

```rust
// aesgcm
pub fn seal(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>>
pub fn open(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>>
// tls13record: one direction's key, IV, sequence number and terminal flag
impl Protection {
    pub fn new(key: &[u8; 32], iv: &[u8; 12]) -> Protection
    pub fn seal(&mut self, content_type: u8, content: &[u8], padding: usize) -> Result<Vec<u8>, SealError>
    pub fn open(&mut self, header: &[u8; 5], body: &[u8]) -> Result<(u8, Vec<u8>), OpenError>
}
```

No public D1 function has a precondition; a refusal is a return value. The full D1 API, the
transition table of a record direction and what it leaves to its caller are in
[docs/API.md](docs/API.md).

The driver speaks a line protocol on standard input and output, described at the top of
`cli/src/main.rt`: one request per line, bytes in hex. For example, `seal KEY IV AAD PT` answers
with the sealed bytes or `refused`.

## Documentation

| Document | Contents |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | The full claims tables for [D1](docs/CLAIMS.md#d1-the-cryptographic-substrate) and [D2](docs/CLAIMS.md#d2-the-client-and-server): each claim, its status and where it is proved; the contracts; the open items. Other documents that cite "the README's claims table" mean this file |
| [docs/API.md](docs/API.md) | The D1 API, its refusals, a record direction's transitions and the caller's obligations |
| [docs/TESTING.md](docs/TESTING.md) | Every test suite with its counts, what no test reaches and what covers it, the build record and driver hashes |
| [docs/plants/README.md](docs/plants/README.md) | The planted-bug tables (D1, D1's executable experiments, D2), with the records [D1.md](docs/plants/D1.md), [D2-records.md](docs/plants/D2-records.md) and [D2-lead.md](docs/plants/D2-lead.md) |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | The twins read against the standards, and the [source-level shape](docs/SPEC-REVIEW.md#source-level-shape) relevant to timing |
| [docs/REVIEWS.md](docs/REVIEWS.md) | The plan and code reviews, their verdicts and the disposition of each finding |
| [docs/PLAN.md](docs/PLAN.md) | The workstream plan and D1's design |
| [docs/PLAN-D2.md](docs/PLAN-D2.md) | D2's plan and its frozen acceptance matrix (§4) |
| [docs/DESIGN-D2.md](docs/DESIGN-D2.md) | How D2 was built: crates, interfaces and the decisions taken during execution |
| [docs/PORTING.md](docs/PORTING.md) | What came from donor projects, and what did not |
| [SOURCES.md](SOURCES.md), [NOTICE](NOTICE) | Pinned sources with URLs, commits and hashes; third-party notices |

The programme's profile (`PROFILE.md`), interfaces (`INTERFACES.md`, of which this repository
implements I3) and change rulings (CR-6 and the others cited in the claims) are in
[rattle-http's `docs/`](https://github.com/mikekelly/rattle-http/tree/main/docs).

## Layout

| Path | Contents |
|---|---|
| `fips197/` | The AES-256 twin (`specs/Aes.antt`), its S-box and step lemmas, KATs |
| `sp80038d/` | The GCM twin (`specs/Gcm.antt`), facts and the round trip, KATs |
| `rfc9846/keys/` | The HKDF and key-schedule twin, the one-block and transcript lemmas, KATs |
| `rfc9846/record/` | The record-protection twin (`specs/Record.antt`, `Protect.antt`), the transition table, round trip and flight theorems, KATs; `kats/` holds the record-level AES-GCM KATs in a crate of their own, so that checking dependents' contracts does not run them |
| `aes/`, `gcm/`, `keys/`, `record/` | The code (`src/lib.rt`) and its proofs (`proofs/`): crates `aes256`, `aesgcm`, `tls13keys`, `tls13record` |
| `tls/` | D2: `msg`, `rec`, `accept`, `hscrypto` and `engine`, each with its twin in `spec/` ([docs/DESIGN-D2.md](docs/DESIGN-D2.md)) |
| `cli/` | The test driver `tlscli`, a proved whole program. Its line protocol is at the top of `cli/src/main.rt` |
| `tests/` | The tests above, the independent model `model.py`, and `driver.py` |
| `testdata/` | NIST's CAVP vectors, Wycheproof's, and the Illustrated TLS 1.3 session, pinned ([SOURCES.md](SOURCES.md)) |
| `third_party/` | The pinned RFCs, the Verilith files the twins' decomposition follows, licences |
| `tools/` | The CAVP reader, the KAT generators (`rfc9846keys_*`, `fips197_model.py`), the plant script `plants.py` and the optional build helper `b` |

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

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of the Rattle
  cryptography repositories.
- [rattle-http](https://github.com/mikekelly/rattle-http): the hub of the rattle-cat programme,
  with its frozen design documents and the shared crate (`rattle_http_shared`: DNS names,
  role-typed ML-DSA keys and the `CryptoLog`) that the handshake uses.
- [rattle-pki](https://github.com/mikekelly/rattle-pki): certificate validation
  (`validate_server`) and the test chains.
- Libraries this one builds on: [rattle-sha2](https://github.com/mikekelly/rattle-sha2)
  (SHA-384, HMAC), [rattle-x25519mlkem768](https://github.com/mikekelly/rattle-x25519mlkem768)
  (the hybrid key exchange), [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa),
  [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem),
  [rattle-x25519](https://github.com/mikekelly/rattle-x25519) and
  [rattle-sha3](https://github.com/mikekelly/rattle-sha3).
- The rest of the programme: [rattle-http1](https://github.com/mikekelly/rattle-http1),
  [rattle-jose](https://github.com/mikekelly/rattle-jose) and
  [rattle-cat](https://github.com/mikekelly/rattle-cat).

## License

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence; [NOTICE](NOTICE) lists the sources and
[SOURCES.md](SOURCES.md) pins them. `MODULE.bazel` and `.bazelrc` copy some of Rattle's
settings and keep its Apache-2.0 licence, as their headers say. The Wycheproof vectors are under
the Apache License 2.0, the Illustrated TLS 1.3 captures under the MIT License, and NIST's
vectors carry NIST's statement ([third_party/nist/NOTICE.txt](third_party/nist/NOTICE.txt)). No
source from ratgnix or rattle-web is in this repository.
