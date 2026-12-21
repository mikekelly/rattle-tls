# D2 as built: crates, interfaces and the decisions taken during execution

D2 executes `docs/PLAN-D2.md` (revision 6, approved by Astra at cd6bdc1, §4 frozen). This note
records how the code is divided and every decision taken while building it that the plan did
not fix. The claims are in `docs/CLAIMS.md`.

## Crates

| Package | Crates | What | Twin written from |
|---|---|---|---|
| `tls/msg/` | `tls_msg_spec` (`tls/msg/spec`), `tls_msg` | Handshake-message parsers, extension decoders, the §4.1 classifier, our serializers | RFC 9846 §4, RFC 6066 §3, RFC 7301 §3.1, RFC 10024 §4, PLAN-D2 §4.1, §4.9 |
| `tls/rec/` | `tls_rec_spec`, `tls_rec` | Plaintext and protected record dispatch (the CCS window), inner-type dispatch, reassembly | RFC 9846 §5, §5.1, §6; PLAN-D2 §4.6, §4.8 |
| `tls/accept/` | `tls_accept_spec`, `tls_accept` | The acceptance matrix, row by row in stage order; B's `ValidationError` and the hybrid outcomes mapped to alerts; the permitted-message table | PLAN-D2 §4.2–§4.7, RFC 9846 |
| `tls/hscrypto/` | `tls_hscrypto_spec`, `tls_hscrypto` | The transcript, the schedule at the four checkpoints, the hybrid exchange, `validate_server` and `verify_tls_cv`/`sign_tls_cv` with the connection's own `CryptoLog`, the server flight (signed before anything is returned), Finished | RFC 9846 §4.5.3, §7; the providers' contracts |
| `tls/engine/` | `tls_engine_spec`, `tls_engine` | The I3 client and server engines: events and actions, the output queue, epochs, closure and failure, the role state machines | PLAN-D2 §4.6–§4.9, §5 |
| `cli/` | `tlscli` | The repository's one proved driver, with D1's commands and D2's engine sessions | — |

The engine reaches the providers through `tls_hscrypto` and `tls_accept`, never directly, except
for B's `anchor_from_root`/`TrustAnchor` and the shared crate's key and log types in its
configuration.

## Decisions taken during execution

1. **Reassembly one message at a time** (H2). The frozen `push(fragment, permitted)` cannot serve
   a coalesced server flight, whose permitted type changes after each message; `push_one`
   completes at most one message per call and the engine passes each message's own permitted
   set. `push` stays as frozen.
2. **Alert while a handshake message is partial** is refused by the engine (10), not by
   `tls_rec` (H2 left the check to the caller, who knows the phase).
3. **The transcript keeps its bytes** (H5). Rattle cannot hold ghost data in a struct, so
   `Transcript` is a real `Vec<u8>` of the absorbed messages plus rattle-sha2's streaming
   `Sha384`, with `Absorbed` as the type invariant; at most about 230 KB per connection.
4. **Stage order inside tables without a stage column** (H3, PLAN-D2 §4.4 and §4.5
   Certificate): the classifier, then rows that decode (`decode_error`), then the remaining rows
   in table order; e.g. an empty certificate list (50) is refused before a non-empty context
   (47). Pinned by KATs in `tls/accept/spec/lemmas/Kats.antt`.
5. **API spellings** (H3): `permitted` returns `Vec<u8>`; `client_accept_cv` takes H1's parsed
   `(scheme, signature)`; `Selection` has no ALPN field (always "http/1.1").
6. **Parser shapes** (H1): `parse_finished` checks the 48-byte length itself; `server_name`
   returns host names only (any other name type is already `decode_error`).
7. **Engine stepping** (H4): a `NetInput` step that emits `HandshakeComplete` stops after that
   record without `NeedInput`, so that no step both completes and fails; the driver steps again
   at once with the unconsumed rest.
8. **Configurations by value** (H4, as design.md froze them): `TlsLeafKey` is not `Clone`, so a
   driver builds one `ServerConfig` per connection, regenerating the fixture key.
9. **Entropy** is raw bytes in `ClientEntropy`/`ServerEntropy` (I3), supplied by the caller;
   only the CertificateVerify randomness is the shared crate's `Rnd32`. The test driver takes
   the bytes from the harness and the signing randomness from a named fixture seed: it is a
   test driver, never a live endpoint.
10. **Fixtures**: B's chain2 (`testdata/pki`), its leaf key rebuilt from the public seed by the
    shared crate for Rattle and by `openssl genpkey -pkeyopt hexseed:` for OpenSSL. Tests fix
    `now` at 2026-12-20T13:00:00Z (OpenSSL with `-attime`).
11. **After the D2 review** (bce83b1, `docs/REVIEWS.md` §11):
    - **Consumption** (H4, finding 13): `NetInput` counts only the whole records it processed,
      including the one that failed or closed the read side; after `Fail`, `Close` or `AppEof`
      later input returns 0 and the driver drops the unconsumed suffix itself.
    - **Fresh logs** (H4, finding 4): a role records its log's id and length at construction;
      a non-empty log fails the first step with 80 (no ClientHello is queued).
    - **Retirement** (H4, finding 5): when a step leaves the connection not running, the role's
      private exchange state, handshake and application secrets, peer and unused entropy are
      dropped (`Engine::retire`); the log, transcript and configuration stay as evidence.
    - **Entropy by move** (H4, finding 12): `ClientEntropy` is `Drop` only, not `Clone`/`Copy`.
    - **Facts** (H4/H3, finding 12): the client's certificate scheme is the validated leaf's
      outer algorithm; the server's version, suite and group are read back from the
      ServerHello sent, its CertificateVerify scheme from the CertificateVerify sent; the SNI
      fact is the canonical `dns_name_from_wire` name. After the confirmation review, the server's
      ALPN fact is also read back (from the EncryptedExtensions sent), and the server's version,
      suite, group, CertificateVerify scheme and ALPN are proved equal to what ServerHello-,
      EncryptedExtensions- and CertificateVerify-shaped parts of the transcript decode to
      (`negotiated`, `SignOk`'s scheme), and `complete_server` requires the facts to equal them
      (the server negotiation-field invariants; not complete facts provenance).
    - **Handshake secrets** (H4, finding 2): both roles carry, as relational invariants, that
      their handshake secrets satisfy the schedule for a hybrid-twin success on the accepted
      transcript share — with the client's retained private input, or existential server
      exchange inputs — over the transcript through a ServerHello-shaped part (`ClientHsOk`,
      `ServerHsOk`); the proofs build the witnesses from the actual calls, but the historical
      identity of the exchange inputs is not stated. `tls_engine` depends on
      rattle-x25519mlkem768's twin for this.
    - **The queue** is PROFILE.md's 49,920 bytes (finding 3).
    - **The test helper** (`tests/peers.py`, findings 7–9) models the exposure exactly: it
      writes only what the transport accepts, reports exactly that, keeps unconsumed input in
      the session, and keeps every action in order. Tests that compare runs use fixed test
      entropy (`peers.fixed_entropy`), never used by the interop rows.
12. **Client history** (H4, programme ruling CR-6, merged at 19097f5): `Client::step` gains the
    `history`, `extends`, `once` and `order` ensures, and `tls/engine/proofs/Lib.antt` lifts them to
    any finite run (`client-history`, `client-at-most-once`, `client-no-early-appdata`). To carry
    them, the engine's step is factored, with no change in behaviour, into `start`/`event`/
    `finish`/`end`, `dispatch` and `on_message`, and the server's flight queueing into
    `accept_ccs_if` and `accept_flight`.
13. **Server configuration reuse and public observations** (programme ruling CR-8, F-CR7 and
    F-CR9 in part; H4): form (b), an additive `Server::retire(self) -> ServerConfig`, was the
    smaller proof delta — borrowing the configuration in `Server::new` would have needed a
    lifetime on `Server` and every role-state proof to follow it. The server's `Extends` case
    became configuration equality, `Server::step` ensures it, and an `IsServer` invariant lets
    `retire` project the configuration. The client records `validate_peer`'s `ValidationError`
    (`refused`). The driver keeps reusable configurations in slots (`server-config`,
    `server-from`, `server-retire`) and prints the projections (`state`).
