# Building, testing and reproducing

The test suites with their counts, what no test reaches, and the build record (timing, driver
hashes and the dependency revisions they were built against), moved here unchanged from the README.
The prerequisites are in the README's [quick start](../README.md#quick-start).

- [Commands](#commands)
- [Build record and driver hashes](#build-record-and-driver-hashes)
- [D1 tests](#d1-tests)
- [D2 tests](#d2-tests)

## Commands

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

`tools/test-all [DRIVER]` runs the fourteen commands above, in that order, against the built
driver (default `bazel-bin/cli/tlscli`; it does not build), prints each suite's last line, and
exits 0 only if all fourteen pass; a missing `openssl` (3.5 or later) or `cryptography` is a
failure, not a skip.

`tools/b` is an optional helper that checks the compiler's digest before running Bazel, and pins
Bazel to the CPUs listed in `RATTLE_CPUS` when that variable is set (through the sibling checkout's
`../rattle-http/tools/slice-lock`, if present); with the variable unset it runs `bazel` directly.

## Build record and driver hashes

From a clean output tree, `bazel build //...` took 2 min 48 s with `--jobs=8` on a shared machine
(at low priority) at D1, most of it checking Rattle's standard library. D1's verdict driver had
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

Since that record was written, `MODULE.bazel` fetches both from GitHub by `git_override` instead:
rattle-http's `shared/` at bfbd2d4 (unchanged since fbe939b, as `MODULE.bazel` notes) and rattle-pki
at 3806e5d (whose `decode`, `spec` and `validate` are unchanged since d582498, as it notes). The
driver hash above was re-measured with those GitHub pins on 21 December 2026, at publication
(`0bb89a1`) and again from a fresh GitHub clone: `tlscli` was `138830c9…` both times, and every
suite passed.

At roadmap item 6 (M6, tag `roadmap-m6`, 21 December 2026) `MODULE.bazel` moved `rattle_sha2`
to the programme's pin 917a2f2 (it adds SHA-256 to c8a2f37; SHA-384, HMAC-SHA-384 and their
contracts are as they were), and the engines gained M6's accessors and contracts. `bazel build
//...` passes, with no axiom printed by the verdict, and the driver `tlscli` (and its
`tlscli.verdict`) has SHA-256 `f53db1c2d6b0dcbc612454cc41bc2bc7f93c59fdf4bf7138a5d9adfcd805fd45`;
`tools/test-all` passes all fourteen commands with the counts below (OpenSSL 3.5.5,
`cryptography` 46.0.5). Rattle's `core` and `std` came from the programme's shared disk cache.

After roadmap item 9 (HIST, tags `roadmap-hist-client` and `roadmap-hist-server`, 21 December
2026), `bazel build //...` passes with no axiom, the driver `tlscli` (and `tlscli.verdict`) has
SHA-256 `27b1d5de99821206dcbf661e0399f6e4e3294048b9659a1b3c0c0a45bde292db`, and `tools/test-all`
passes all fourteen commands with the counts below. The engines' observable behaviour is
unchanged: HIST added contracts, invariants and three guards on paths no test or peer reaches
(a ServerHello to a client with no ClientHello is refused with 80; failure paths after the
transcript or log grew leave the handshake phases, which the end of the step does anyway).

The HIST handshake input proof (23 December 2026) builds with the same `MODULE.bazel`
pins as d92678e and compiler SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.
`bazel build --jobs=1 //...` passed all 40 targets in batch mode. The driver and
`tlscli.verdict` still have SHA-256
`27b1d5de99821206dcbf661e0399f6e4e3294048b9659a1b3c0c0a45bde292db`,
with no axiom printed by the verdict. `tools/test-all` passed all fourteen commands under
OpenSSL 3.5.5, including all 33 event cases. The new case holds the first two bytes of each
Hello in the reassembler while the transport keeps three bytes of the next record header.
An early `AppSend` consumes nothing. The client Finished and first application record arrive
in one delivery, and the server's completing step consumes through the Finished only. The
facts match the uninterrupted handshake.

The completion witness proof (23 December 2026) uses the unchanged pins from
`1033828` and the compiler digest above. `tools/b build //...` passed all 40 targets
in batch mode with one job. The verdict printed no axioms. The driver and
`tlscli.verdict` both retained SHA-256
`27b1d5de99821206dcbf661e0399f6e4e3294048b9659a1b3c0c0a45bde292db`.
`tools/test-all` passed all 14 commands with OpenSSL 3.5.5 and `cryptography` 46.0.5.
The differential runs agreed on 38,049 and 38,131 requests. The D2 suites passed
12 handshakes, 35 matrix cases, 33 event cases, 21 scripted cases and 6 reuse
cases. The D1 skips documented below were unchanged. The focused checker
rejected all four [completion witness mutations](plants/MATCH.md).

The outbound handshake proof at `c80d9e9` (23 December 2026) keeps the dependency
pins and compiler of `b00c13d`. `tools/b build //...` passed all 40 targets in batch
mode with one job. The verdict printed no axioms. The driver and `tlscli.verdict`
retained SHA-256 `27b1d5de99821206dcbf661e0399f6e4e3294048b9659a1b3c0c0a45bde292db`.
`tools/test-all` passed all fourteen commands under OpenSSL 3.5.5 and `cryptography`
46.0.5. The differential runs agreed on 38,049 and 38,131 requests. The D2 suites
passed 146 protocol cases, 12 handshakes, 35 matrix cases, 33 event cases, 21 scripted
cases and 6 reuse cases. The D1 skips were unchanged. The focused checker
rejected five [outbound handshake mutations](plants/FLIGHT.md). Two further
exploratory trials hit existing tactic limits and are excluded from that count.

## D1 tests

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
- `tests/openssl_session.py`: the live session of the [claims table](CLAIMS.md#d1-the-cryptographic-substrate). It prints and checks the negotiated suite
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

## D2 tests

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
  with pending output, a resumed transport writes nothing more. With the split Hellos and completion boundary
  case above, 33 of 33.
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
- Since M6, `state` also prints `failure:-|ORIGIN:ALERT rx:N tx:N`, and the suites check it:
  `handshakes.py`'s client refusals (`message-AwaitCertificate:A` at the client, `peer:A` at the
  Rattle server that received the alert), its server refusals (`message-AwaitClientHello:A`) and
  both KeyUpdate rows (`handshake:10`, refused at stage 2), and the Rattle pairing's counts (no
  failure, `rx` and `tx` the request's and response's lengths, crosswise); `engine_events.py`'s
  plaintext `close_notify` in the server's protected epoch (`record:10`) and EOF mid-flight
  (`eof:0`); `reuse.py`'s SNI refusal (`message-AwaitClientHello:112`).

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
