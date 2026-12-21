# Workstream D2: plan (revision 6)

20 December 2026. **Status: approved by Astra at cd6bdc1; §4 frozen as D2's first deliverable, with
§11's provisional items.** The narrow TLS 1.3 client and server of rattle-tls for the phase-1 profile,
as sans-IO engines (I3) over D1's substrate. Revision 2 acted on Astra's plan review
(`docs/REVIEWS.md` §4, 24 findings); revision 3 on its re-review (§5 there, 15 findings) and
on the programme's W0-3 (per-connection `CryptoLog`); revision 4 on the third review (§6 there,
7 findings), which recommended freezing §4 once its findings 1–5 were fixed; revision 5 on the
confirmation review (§7 there, 4 findings); revision 6 on its follow-up (§8 there, 2 findings). It conforms to the programme's frozen Wave 0 package, revision 2, in
[rattle-http](https://github.com/mikekelly/rattle-http)'s `docs/` (`PROFILE.md`, `INTERFACES.md` I0–I3 and I5, `THEOREM.md`,
`CONVENTIONS.md`, `WORKSTREAMS.md` with W0-1 to W0-3; revision 3 of the package for I1). Where they differ from this plan they
win, except where §11 proposes a change through the programme's procedure. Nothing here is built.

The acceptance matrix (§4) is D2's first deliverable (W0-2 item 5): it is frozen when this
revision's review accepts it, and no D2 code is written before then.

## 1. What D2 must establish

- **Proved** (§5): the I3 client contract (1)(a)–(d), (2), (3), (4) and the mirrored server
  contract, as theorems over every finite event history of one connection, and the acceptance
  matrix (§4) as an exact, deterministic function of the role, the connection's state, the
  fixed configuration, the received bytes, the sampled time and the actual provider outcomes.
- **Handshakes that must work**, on 127.0.0.1 with ephemeral ports, a profile-exact chain
  (§7.2), the server flight fragmented, application bytes in both directions and orderly
  closure: Rattle client ↔ Rattle server; Rattle client → `openssl s_server`; `openssl
  s_client` → Rattle server.
- **Handshakes that must fail**, each with its deciding endpoint and alert observed (§7.1).
- The mandatory plants (§8) recorded; plan review (this) and a conformance review of a fixed
  revision before handoff.

Brief traps: the CertificateVerify context string is inside the signed message and the FIPS
204 context is empty (I1 builds the message; the empty context is the reviewed H-WRAP bridge,
not a D2 theorem, finding 12); OpenSSL clients send a CCS and a 32-byte session id and no
`signature_algorithms_cert`; a handshake message must not span a key change.

## 2. Architecture (findings 10, 19, 24)

```text
 rattle_http_shared (F): DnsName, role keys, CryptoLog, sign_tls_cv / verify_tls_cv
 rattle_pki (B): validate_server → ValidatedPeer
 rattle_x25519mlkem768: client_share, server_respond, client_finish, alert
        │ (through a statically dispatched `Providers` interface, §5.6)
        ▼
 tls_engine: Client and Server (each owns its connection's CryptoLog), step(&mut self, ev, now) -> Step (I3)
        │ uses tls_hs (codecs, extension classifier, negotiation, reassembly, transcript)
        │ uses D1: tls13keys, tls13record (Protection, split_record, fragment)
        ▼
 cli/tlscli (the repository's one proved driver, extended with engine sessions)
        ▲ line protocol on stdin/stdout
 tests/*.py: the socket relay on 127.0.0.1 (transport only), OpenSSL peers, scripted peers
```

| Package | Crate | Contents |
|---|---|---|
| `tls/spec/` | `tls_hs_spec` | Twin: message and extension encodings of the profile (RFC 9846 §4, RFC 10024 §4, RFC 6066 §3, RFC 7301 §3), total parsers with original byte spans, the extension classifier, the acceptance matrix, reassembly and record-boundary rules, the transcript checkpoints, the role state machines and their observable transitions, the I3 theorems |
| `tls/hs/` | `tls_hs` | Codecs, classifier, negotiation, reassembler, transcript accumulation over `sha2::Sha384` |
| `tls/engine/` | `tls_engine` | `Client`, `Server`, `HandshakeFacts` (private constructor), the output queue, the `Providers` interface and its real instance |
| `cli/` | `tlscli` | **The same driver as D1** (CONVENTIONS.md: one proved driver per repository), extended with persistent engine sessions and line-framed events (§7.3); no second binary |

Crate names take the `tls_` prefix (CONVENTIONS.md "Crate names"); D1's registered names stay.

**Log, configuration and time** (W0-3). Each connection owns a fresh `CryptoLog` by move,
created by the caller with `new_log` and recorded by id at construction (§5.2); the
configuration is fixed at construction; the sampled time arrives with the event that uses it.
The signature is `step(&mut self, ev: TlsEvent, now: UnixTime) -> Step`.

## 3. Milestones and gates (findings 14, 18)

Following WORKSTREAMS.md (twins after D1 M4; implementation after B's `validate_server`
signature exists; nothing against I1 before F's demonstrator passes):

| Step | Work | Gate |
|---|---|---|
| S1 | This matrix frozen and reviewed | none (now) |
| S2 | The twins (`tls_hs_spec`): messages, classifier, matrix, reassembly, role state machines, observable transitions, provider-call relation, theorem statements; provider-independent lemmas; fixture and harness design | D1 M4 (done) |
| S3 | `tls_hs`: codecs, classifier, negotiation, reassembly, transcript; their exactness proofs | B's `validate_server` signature compiles (for the error type in §4.5's categories) |
| S4 | `tls_engine` provider-facing steps over the `Providers` interface; the real instance over `rattle_http_shared`, `rattle_pki` and the hybrid library | S3, and F's strengthened (W0-3) I1 demonstrator passes |
| S5 | **Early OpenSSL checkpoint**: the earliest executable fixed-profile handshake against OpenSSL 3.5.5 `s_server` and `s_client`, both directions, the mixed ML-DSA-87/65 profile chain, measured peer limitations recorded; built with proofs incomplete by a temporary unproved driver target in a disposable worktree, never committed and outside every claim; it needs B's executable validation path, not B's or D2's finished proofs | S4 compiles; B's `validate_server` runs |
| S6 | Engine proofs (the I3 theorems, the refinement of §5.6), closure, the driver verdict, the matrix tests, the plants, the conformance review | — |

## 4. The acceptance matrix (findings 1–8)

### 4.0 Dispatch stages and precedence

Every received byte goes through these stages in order; the first failure decides the alert;
no provider is called before every earlier stage and every cheap check of that message has
passed. Each message type's table below lists its checks **within** the stage that owns them.

1. **Record**: framing (D1's `split_record`), the plaintext-record rules and the CCS drop
   (§4.8), then deprotection (D1).
2. **Handshake header**: the 4-byte header; the type must be permitted in the current phase and
   role (§4.8's phase table; anything else, unknown types included, is `unexpected_message`
   before its body is buffered or parsed); then the size cap (32,772 bytes, `decode_error`,
   before buffering); reassembly; end-of-record at read-key changes.
3. **Message framing**: the fixed fields and the length-delimited structure that locates the
   variant and the extension envelope (types and lengths only). A ServerHello may end without
   an extensions vector (the legacy form), so that §4.3 rows 1–2 stay reachable. Malformed
   framing → `decode_error`.
4. **Variant and version dispatch**: ServerHello's `random` against the HelloRetryRequest value
   (→ `unexpected_message`); then the version checks of §4.2 rows 1–3 and §4.3 rows 1–3, which
   decode the first `supported_versions` body from the envelope (a malformed body →
   `decode_error` here, before its selection is interpreted).
5. **Extension envelope classification** (§4.1), then decoding the bodies that this
   implementation processes (malformed or trailing bytes → `decode_error`); the bodies it
   ignores stay opaque (RFC 9846 §4.3 exempts them).
6. **Presence, negotiation and provider calls**, in each table's order.

### 4.1 The extension classifier (common to every block)

Recognised types and the messages that may carry them: RFC 9846 §4.3's table, plus
`max_fragment_length` (1; ClientHello, EncryptedExtensions) and `signed_certificate_timestamp`
(18; ClientHello, CertificateRequest, Certificate) from the IANA TLS ExtensionType registry. The
classifier sees a whole block and decides, in this precedence:

| Step | Condition | Result |
|---|---|---|
| a | any type appears twice in the block (recognised or not) | `illegal_parameter` |
| b | else, the first extension in wire order that is recognised but not permitted in this message | `illegal_parameter` |
| c | else, in a response (ServerHello, EncryptedExtensions, CertificateEntry), the first extension in wire order that our ClientHello did not offer, recognised or not | `unsupported_extension` |
| d | else | accepted; unrecognised types in a ClientHello are ignored |

HelloRetryRequest never reaches the classifier (stage 4 refuses it), so its `cookie`
exception does not arise. Our client offers exactly `server_name`, `supported_groups`,
`signature_algorithms`, `application_layer_protocol_negotiation`, `supported_versions`,
`signature_algorithms_cert` and `key_share`.

In a ClientHello the server **decodes** `supported_versions`, `server_name`,
`supported_groups`, `key_share`, `signature_algorithms`, `signature_algorithms_cert`, ALPN, and
`pre_shared_key` and `psk_key_exchange_modes` only as far as §4.2 rows 6–7 need; it keeps
`status_request`, `max_fragment_length`, `signed_certificate_timestamp`, `padding`,
`record_size_limit`, `early_data`, `cookie`, `certificate_authorities`, `post_handshake_auth`
and unrecognised types **opaque** (accepted without decoding); by default, **every permitted
ClientHello extension outside the decoded subset** (for example `use_srtp`, `heartbeat`,
`compress_certificate`, `delegated_credential`, `encrypted_client_hello`) is opaque too, after
the envelope checks of §4.1 and the PSK rules of §4.2. A NewSessionTicket is parsed only
to its outer framing and then discarded; its extensions are not classified or decoded (§4.7).

### 4.2 Server, on ClientHello

| # | Stage | Check | Accepted | Otherwise |
|---|---|---|---|---|
| 1 | 4 | `legacy_version` | 0x0303 (RFC 9846 §4.2.2: "MUST abort the handshake with a protocol_version alert"; never used for negotiation) | `protocol_version` |
| 2 | 4 | an extensions block with `supported_versions` | present (a legacy ClientHello, with or without extensions, is not negotiated: no TLS ≤ 1.2) | `protocol_version` |
| 3 | 4 | `supported_versions` (first occurrence) | contains 0x0304 (unknown versions ignored) | `protocol_version` |
| 4 | 3 | `legacy_session_id` | 0–32 bytes, echoed; non-empty → one dummy CCS after ServerHello | `decode_error` |
| 5 | 6 | `legacy_compression_methods` | exactly [0] | `illegal_parameter` |
| — | 5 | classifier (§4.1) | — | as §4.1 |
| 6 | 6 | §9.2's unconditional pairing: `supported_groups` and `key_share` both present or both absent | yes | exactly one present → `missing_extension` |
| 7 | 6 | the PSK branch, if `pre_shared_key` is present: it is the last extension; `psk_key_exchange_modes` is present | yes; then the profile refuses the offer | not last → `illegal_parameter`; no modes → `missing_extension`; an otherwise valid PSK offer → `illegal_parameter` (deviation D-T4) |
| 8 | 6 (after row 9) | `early_data` present | — | `illegal_parameter` (deviation D-T5) |
| 9 | 6 | without PSK (§9.2): `signature_algorithms` and `supported_groups` present (so, by row 6, `key_share` too) | yes | `missing_extension` |
| 10 | 6 | `server_name` present | yes | `missing_extension` (profile) |
| 11 | 6 | `cipher_suites` | contains 0x1302 (others ignored) | `handshake_failure` |
| 12 | 6 | `supported_groups` | contains 0x11EC (others, and duplicates, ignored) | `handshake_failure` |
| 13a | 5 | `key_share` syntax | a well-formed vector; each `key_exchange` non-empty | `decode_error` |
| 13b | 6 (after row 9) | `key_share` groups | unique; each in `supported_groups` (order not checked: §4.3.8 lets servers check, and we do not) | `illegal_parameter` |
| 14 | 6 | a 0x11EC share | present | an empty `client_shares`, or no 0x11EC entry → `handshake_failure` (no HelloRetryRequest; deviation D-T1) |
| 15 | 6 | its length | exactly 1,216 bytes | `illegal_parameter` |
| 16 | 6 | `signature_algorithms` | contains 0x0905 | `handshake_failure` |
| 17 | 6 | certificate signatures | `signature_algorithms_cert` contains 0x0906; or, when it is absent, `signature_algorithms` does (§4.3.3; OpenSSL never sends the former) | `handshake_failure` (deviation D-T6) |
| 18 | 5/6 | ALPN | well-formed, contains "http/1.1" | malformed → `decode_error`; absent, or without "http/1.1" → `no_application_protocol` (PROFILE.md) |
| 19 | 5 | `server_name` body | one `ServerNameList` whose entries are all `host_name` (0), exactly one of them | malformed, or an entry of another name type (RFC 6066's `select` cannot decode it) → `decode_error`; two `host_name` entries → `illegal_parameter` |
| 20 | 6 | the name | `dns_name_from_wire` gives `Some n` and n is the configured name | `unrecognized_name` (a name refused by `dns_name_from_wire` included) |
| 21 | 6 | `server_respond` (hybrid) | `Success` | `InvalidEncapsulationKey` → `illegal_parameter`; `ZeroX25519Secret` → `illegal_parameter` |
| 22 | 6 | `sign_tls_cv` (§4.5's server rows) | `Ok` | `internal_error` |

Rows are applied in the order of their stage, then of their number (8 and 13b after row 9, so §9.2's `missing_extension` always comes first; the stage-6 order is 5, 6, 7, 9, 8, 10, 11, 12, 13b, 14–18, 20, as PROFILE.md and RFC 9846 §9.2 require — corrected after the D2 conformance review's finding 6, which found row 8 frozen before row 9). Row 20's accepted name is the canonical (lower-case) `dns_name_from_wire` result, and it is the name the server's facts carry.

### 4.3 Client, on ServerHello

| # | Stage | Check | Accepted | Otherwise |
|---|---|---|---|---|
| 1 | 4 | `random` | not the HelloRetryRequest value | `unexpected_message` (the profile refuses a first HRR outright, without RFC 9846 §4.2.4's processing: deviation D-T1) |
| 2 | 4 | `supported_versions` (first occurrence) | present, selecting 0x0304 | present selecting anything else → `illegal_parameter`; absent and `random`'s last 8 bytes are a §4.2.3 TLS 1.2 or TLS 1.1 marker → `illegal_parameter`; otherwise absent → `protocol_version` |
| 3 | 4 | `legacy_version` | 0x0303 | `protocol_version` (§4.2.3) |
| 4 | 6 | `legacy_session_id_echo` | equal to ours (empty) | `illegal_parameter` |
| 5 | 6 | `cipher_suite` | 0x1302 | `illegal_parameter` |
| 6 | 6 | `legacy_compression_method` | 0 | `illegal_parameter` |
| — | 5 | classifier (§4.1; `pre_shared_key` was not offered, so it is unsolicited) | — | as §4.1 |
| 7 | 6 | `key_share` present | yes | `missing_extension` |
| 8 | 6 | its group | 0x11EC | `illegal_parameter` |
| 9 | 6 | its length | exactly 1,120 bytes | `illegal_parameter` |
| 10 | 6 | `client_finish` (hybrid) | `Success` | `InvalidDecapsulationKey` → `internal_error`; `ZeroX25519Secret` → `illegal_parameter` |

No failed hybrid outcome reaches the key schedule; ML-KEM's implicit rejection gives no
separate alert (it shows up later as `bad_record_mac` or `decrypt_error`).

### 4.4 Client, on EncryptedExtensions

| # | Check | Accepted | Otherwise |
|---|---|---|---|
| 1 | classifier (§4.1): e.g. `key_share` here is misplaced; `early_data`, `record_size_limit`, `max_fragment_length` were not offered | — | as §4.1 |
| 2 | ALPN present | yes | `missing_extension` (profile: the client requires a selection; PROFILE.md "ALPN") |
| 3 | ALPN body | well-formed with exactly one protocol name | `decode_error` |
| 4 | the protocol | "http/1.1" | `illegal_parameter` (a protocol we did not offer) |
| 5 | `server_name` | absent, or present with an empty body | non-empty body → `decode_error` |
| — | `supported_groups` | ignore (§4.3.7) | — |

### 4.5 The authentication messages

**CertificateRequest** in the main handshake (client) → `unexpected_message` (no client
authentication; RFC 9846 requires a Certificate in answer, empty if no suitable certificate:
deviation D-T7).

**Certificate** (client):

| # | Check | Accepted | Otherwise |
|---|---|---|---|
| 1 | body ≤ 32,772 bytes (stage 2), `certificate_list` ≤ 32,768 | yes | `decode_error` |
| 2 | `certificate_request_context` | empty | `illegal_parameter` |
| 3 | the list | non-empty | `decode_error` (§4.5.1.3: an empty server Certificate) |
| 4 | each CertificateEntry's extensions | classifier (§4.1): `status_request` and `signed_certificate_timestamp` were not requested → `unsupported_extension`; so every block is empty | as §4.1 |
| 5 | entries | exactly two, each `cert_data` ≤ 8,192 bytes | `bad_certificate` (profile shape and size) |
| 6 | `validate_server(log, anchor, [leaf, intermediate], expected, now)` | `Ok p` | by the failure categories below |

**`validate_server`'s failures** (provisional until B and D agree the mapping and I2's
error-path log framing at gate S3; B's plan revision 1, `rattle-pki/docs/PLAN.md` §5, has
`ValidationError` = `Malformed`, `ChainShape`, `Algorithm`, `Extensions`, `CaConstraints`,
`Linkage`, `WrongAnchor`, `Expired`, `WrongName`, `BadSignature`):

| B's kind | Meaning (B's plan) | Alert |
|---|---|---|
| `Malformed`, `ChainShape` | not exact DER; not [leaf, intermediate] of the profile's shape or size | `bad_certificate` |
| `Algorithm` | an algorithm outside the profile; B does not single out MD5 (for which RFC 9846 §4.5.1.3 requires `bad_certificate`) or SHA-1 (for which it recommends it), so every `Algorithm` failure is | `bad_certificate` |
| `Extensions`, `CaConstraints` | an extension set, criticality or value outside PROFILE.md's exact sets | `unsupported_certificate` |
| `WrongAnchor` | the intermediate does not chain to the configured trust anchor (no trusted issuer matches) | `unknown_ca` |
| `Linkage` | an issuer name or AKI/SKI mismatch between certificates | `bad_certificate` |
| `BadSignature` | a signature that does not verify under an identified, matching issuer, at either link | `bad_certificate` |
| `Expired` | `now` outside a validity period | `certificate_expired` |
| `WrongName` | the leaf's identity is not exactly the expected name | `bad_certificate` |
| (requested of B) a full log | the connection's `CryptoLog` at `LOG_LIMIT` | `internal_error` |

If B orders its checks differently, the first failing kind in B's order decides; D2 maps it.

**CertificateVerify** (client): framing malformed → `decode_error`; scheme not 0x0905 →
`illegal_parameter`; a well-framed signature whose length is not 3,309 → `decrypt_error` (it
cannot verify; the typed `Sig65` conversion refuses it before I1); `verify_tls_cv` returning
false **with** a new `ok = false` entry → `decrypt_error`; returning false with the log
unchanged (full) → `internal_error`.

**CertificateVerify** (server): the whole server flight (ServerHello, the dummy CCS if any,
EncryptedExtensions, Certificate, CertificateVerify, Finished) is computed and signed before any
of it is queued; `sign_tls_cv` returning `Err` (`InvalidSigningKey`, `RejectionSampling`,
`ContextTooLong`, or `LogFull`) → `internal_error`, sent as a plaintext alert (nothing else has
been queued, so the peer reads it).

**Finished** (both roles): length not 48 → `decode_error`; `verify_finished` false →
`decrypt_error`.

### 4.6 Phases and permitted messages (stage 2)

| Role | Phase | Read epoch | Handshake types permitted | Other records |
|---|---|---|---|---|
| server | `AwaitClientHello` | plaintext | ClientHello | plaintext alert |
| server | `AwaitClientFinished` | client handshake | Finished | dummy CCS; protected alert |
| server | `Connected` | client application | none (every handshake message → `unexpected_message`) | application data; alert |
| client | `AwaitServerHello` | plaintext | ServerHello | dummy CCS; plaintext alert |
| client | `AwaitEncryptedExtensions` | server handshake | EncryptedExtensions | dummy CCS; protected alert |
| client | `AwaitCertificate` | server handshake | Certificate (CertificateRequest → D-T7's `unexpected_message`) | dummy CCS; protected alert |
| client | `AwaitCertificateVerify` | server handshake | CertificateVerify | dummy CCS; protected alert |
| client | `AwaitFinished` | server handshake | Finished | dummy CCS; protected alert |
| client | `Connected` | server application | NewSessionTicket (§4.7); KeyUpdate and CertificateRequest → `unexpected_message` | application data; alert |

Any other handshake type in a phase, unknown types included → `unexpected_message`. **Read-key
changes and record ends**: the server's first change follows ClientHello, so the record carrying
ClientHello must end with it; the client's follows ServerHello; the client's second follows the
server Finished; the server's second follows the client Finished. In each case any byte after
that message in its record, a complete or partial message → `unexpected_message`.

### 4.7 Post-handshake (client `Connected`)

| Received | Result |
|---|---|
| NewSessionTicket whose outer framing parses, body ≤ 32,772 | discarded silently, extensions unexamined, nothing absorbed (RFC 9846 §4.7.1 requires the discard without resumption) |
| NewSessionTicket with malformed outer framing | `decode_error` |
| NewSessionTicket over 32,772 | `decode_error` at stage 2 (deviation D-T8: the cap limits the mandatory discard) |
| KeyUpdate, whatever its body | `unexpected_message` at stage 2 (deviation D-T2, which also replaces the specified handling of an invalid `request_update`) |
| CertificateRequest (no `post_handshake_auth` offered) | `unexpected_message` (§4.7.2) |

### 4.8 Records, reassembly, alerts and closure

**Plaintext records** (in a plaintext read epoch): framing by `split_record(…, protected =
false)`; the received `legacy_record_version` is ignored; length > 2^14 → `record_overflow`;
type 22 with an empty fragment → `unexpected_message`; type 21 must be exactly 2 bytes, else
`decode_error`, and is handled as an alert below; type 23 → `unexpected_message`; type 20 → the
CCS rule; any other type → `unexpected_message`.

**CCS**: an unprotected record of type 20 whose fragment is exactly 0x01, received after the
first ClientHello and before the peer's Finished, is dropped at stage 1, **before any
`Protection::open` and before the reassembly check**, consumes no sequence number, and may
arrive repeatedly and between the fragments of a handshake message (W0-2). Any other CCS value,
a CCS outside the window, or a protected record of inner type 20 → `unexpected_message`.

**Protected records** (in a protected read epoch): framing by `split_record(…, protected =
true)`; outer type 20 → the CCS rule; outer type 23 → `Protection::open`; any other outer type
→ `unexpected_message` (D1 also refuses it). Then: `Ok (22, c)` → reassembly; `Ok (21, a)` → an
alert (D1 has enforced 2 bytes); `Ok (23, d)` → **admitted** only in `Connected` and only when
no handshake message is partly reassembled (application data cannot interleave with the
fragments of a post-handshake message), else `unexpected_message`; empty application records
are admitted and deliver nothing. `Err (Alert a)` → fail with `a`; `Err Closed` → already
failed; `Err Exhausted` → terminate without an alert (local; D1 leaves its state unchanged, so
D2 ends the connection). A plaintext handshake record in a protected epoch →
`unexpected_message`.

**Reassembly**: handshake messages may be coalesced or split over records of type 22 only; a
record of another type (other than a dropped CCS) between fragments of one message →
`unexpected_message`; storage ≤ 32,776 bytes.

**Alerts received**: `close_notify` → the peer's write side is closed (below); `user_canceled`
→ ignored (RFC 9846 §6.1); any other description, known or unknown, at any level → fatal: fail
without sending an alert.

**Closure, both roles.** The write side moves `Open → CloseQueued → CloseSent`; the read side
`Open → PeerClosed` (or `Eof`). `close_notify` uses the reserved final seal (§5.5) in a protected
epoch, or goes plaintext before any write key.

| Event | Before `HandshakeComplete` | After |
|---|---|---|
| peer `close_notify` | the handshake is abandoned in order (not an error): no `HandshakeComplete` is ever emitted; if our write side is `Open`, queue our `close_notify` after any queued output (nothing is discarded) → `CloseQueued`; then as below | read side `PeerClosed`; `AppEof { close_notify: true }`, exactly once; later inbound data ignored; our write side stays `Open` (half-closure) until `AppClose` |
| transport EOF | after a peer `close_notify`: the read side is already closed, so EOF changes nothing and our queued `close_notify` still drains; after our own `close_notify` was queued (write side `CloseQueued` or `CloseSent`): the read side becomes `Eof` and the queued output still drains, then `Close` (amended after the D2 conformance re-review, rattle-http WORKSTREAMS D-note 2; RFC 9846 §6.1 lets each side close its write side independently); otherwise fail, no alert | `AppEof { close_notify: false }` exactly once if no `close_notify` came; after one, nothing |
| `AppClose` | write side `Open` → queue `close_notify` after any queued handshake output (RFC 9846 §6.1: a party MUST send `close_notify` before closing its write side unless it has sent an error alert) → `CloseQueued` | the same; a repeated `AppClose` does nothing |
| the queued `close_notify` completes (`NetWriteCompleted` covers it) | `CloseSent` | `CloseSent` |
| `CloseSent` and the read side `PeerClosed` or `Eof`, or `CloseSent` before completion | `Close` | `Close` |

`Closed` is entered only after the closure output has completed, so a queued `close_notify` is
always drained first. Once the write side leaves `Open`, the engine generates no further
handshake or application output. Once the read side is `PeerClosed`, **all** later inbound data
is ignored (RFC 9846 §6.1), before or after the handshake completed, and a later transport EOF
is not a failure.

**Alerts sent**: errors at level fatal (2), `close_notify` at warning (1).

### 4.9 What our engines send

Plaintext records carry `legacy_record_version` 0x0301 for the initial ClientHello (as RFC
9846 §5.1 recommends) and 0x0303 for every other record. The client's ClientHello has exactly
PROFILE.md's client column (empty session
id; `supported_versions` [0x0304]; `supported_groups` [0x11EC]; one 1,216-byte share;
`signature_algorithms` [0x0905]; `signature_algorithms_cert` [0x0906]; ALPN ["http/1.1"]; one
SNI `host_name`). The server's ServerHello is plaintext, echoing the session id with the
1,120-byte share, followed by one plaintext dummy CCS iff the client's session id was
non-empty; then, protected under the server handshake key: EncryptedExtensions (ALPN
["http/1.1"], an empty `server_name`), Certificate [leaf, intermediate] with empty context and
entry extensions, CertificateVerify through `sign_tls_cv`, Finished. No NewSessionTicket and no
CertificateRequest. Protected records use padding 0 and fragments ≤ 2^14; ClientHello,
ServerHello and both Finished messages end on a record boundary; alerts before any key are
plaintext.

## 5. Proof shape (first review 9–13, 15; second review 8–12)

### 5.1 Observable transitions and histories

The twin gives, per role, `State`, `Event` (I3's `TlsEvent`, with the sampled time where a
transition uses it), and `step : Config → State → Event → Calls → State × Consumed × Actions`,
where `Calls` is the **ordered** list of provider calls made in that step with their inputs,
outcomes and log effects (§5.2). The code's `step` ensures that its new state, consumed length
and actions are the twin's step for the calls it actually made. Acceptance is therefore a
deterministic function of the role, the state, the fixed configuration, the received bytes, the
sampled time and the actual provider outcomes — not of the bytes alone.

The I3 contracts are theorems over every finite event history from the initial state: an
initial-state theorem, preservation by every step (`Failed` and `Closed` included), and an
action/history relation, so that they constrain emitted actions as well as states (no
completion on a step ending in `Failed`, no duplicate completion, no early `AppData`, no wrong
outbound Finished). The histories are twin objects; the relation covers the queue, reassembly,
both epochs, accepted sends, admitted application plaintexts, the log and the transcript's
provenance. The theorems are stated over the observable transition so that F can use them for
the adapter (I-1, I-2).

| I3 obligation | Theorem over histories |
|---|---|
| client (1)(a) | ServerHello and EncryptedExtensions are this connection's input bytes and passed §4.3–§4.4 |
| client (1)(b) | `f.peer` is the `Ok` of the `validate_server` call made on exactly the received DER spans, the configured anchor and expected name, and the time sampled for that call (kept in the history) |
| client (1)(c) | the history contains exactly one successful `verify_tls_cv` call of this connection (in whichever earlier step processed CertificateVerify); the retained index is the `ok = true` `Verify, TlsServerCv` entry it appended to this connection's own log (its recorded `LogId`), under `f.peer.leaf_public`, over `tls_cv(TH_cert)` with the received signature; later steps preserve the log prefix, so the index and its entry stay valid at `HandshakeComplete` |
| client (1)(d) | the received Finished equals `verify_data_h(fk_s, TH_cv)`, `fk_s = finished_key(s_hs)` |
| client (2) | the Finished queued is `verify_data_h(fk_c, TH_sfin)` |
| client (3) | the concatenated `AppData` payloads equal the concatenated **admitted** application plaintexts (I3(3) says "opened"; with D2's admission rule, application data interleaved inside a fragmented post-handshake message is opened by D1 but refused by D2, so the admitted reading is proposed for F's agreement in W0-D2-1) (§4.8: opened by D1 under the server application key derived from this transcript and this connection's `client_finish` secret, in `Connected`, with no handshake message partly reassembled); none before `HandshakeComplete` |
| client (4) | the accepted `AppSend` bytes equal, in order, the application plaintexts sealed under the client application key (sealing is on acceptance, §5.5), each after the client Finished was queued |
| server | the mirror: the sent CertificateVerify's signature is the `Ok` of this connection's `sign_tls_cv` call over `tls_cv(TH_cert)`, with the configured `TlsLeafKey`, whose public key is the SPKI key of the leaf actually serialized (a `Config` invariant, checked when the configuration is built and preserved); the server Finished; the client Finished verified before any `AppData`; application sealing under the server application key |

**Where each `HandshakeFacts` field comes from** (provenance by construction, so a field
cannot equal its value by coincidence):

| Field | Client source | Server source |
|---|---|---|
| role, version | the engine's role; ServerHello's `supported_versions` | role; the ClientHello's `supported_versions` and the ServerHello sent |
| suite, group | ServerHello's `cipher_suite` and `key_share.group` | the ServerHello sent (from the ClientHello's offer) |
| CertificateVerify scheme | the received CertificateVerify | the CertificateVerify sent |
| certificate signature scheme | `f.peer` (the validated chain) | the configured chain's issuer algorithm (a `Config` invariant) |
| ALPN | EncryptedExtensions | the ClientHello's offer and the EncryptedExtensions sent |
| SNI | the name the client sent | the `dns_name_from_wire` result of row 20 |
| peer, CV log index | the `validate_server` and `verify_tls_cv` calls | — (no client authentication); the `sign_tls_cv` entry's index |

### 5.2 The connection's log and provider calls (W0-3)

The connection **owns its `CryptoLog` by move**: the caller creates it with `new_log` and
passes it to the engine's constructor, which records its `LogId`; the log is never shared,
cloned or replaced, so every decision is against "an `ok` entry in this connection's own log,
whose id is the one recorded at the start" (I1). The configuration is fixed at construction and
borrowed for the connection's life; the sampled time enters as part of the event that needs it.
Each `Calls` entry is `(provider, inputs, outcome, log_before, log_after)`. The step relation
requires: the twin demands exactly those calls, in that order, on that branch, with exactly
those inputs; the next state uses **those** outcomes; consecutive calls chain
(`log_after` of one is `log_before` of the next, and of the next step); the id is unchanged;
`log_after` is I1's exact list equation for that outcome (an appended `ok = true` or
`ok = false` entry below `LOG_LIMIT` = 256, or the unchanged log at the limit); the CV index is
the one that call appended; I2's two entries are the ones `validate_server` appended — B's I2
contract must state its log framing on **every** return path, errors included (requested of B,
§11); and each failure has its §4 row. (Programme note for F: PROFILE.md "Size limits" and
INTERFACES.md's prose still mention 4,096 entries where I1 now freezes 256 per operation.)

### 5.3 Totality

Codecs, classifier, negotiation, reassembly, transcript accumulation and every pure transition
are `#[total]`. The three hybrid functions, rattle-mldsa's operations behind I1, and
`validate_server` are `#[partial]`; every engine step that can reach them carries a contract
that holds **if it returns**, and `#[never_panics]` only where the providers' own contracts and
the linked driver's verdict establish it. The hybrid contract does not prove that honest peers
agree; D2 proves only that the schedule uses the actual 64-byte secret returned for this
connection (through the saved 2,432-byte private state and the received share); agreement
stays under H-MLKEM.

### 5.4 Transcript

The engine absorbs into a `sha2::Sha384` the exact received or sent handshake encodings,
4-byte headers included, in order; reassembly, ignored or opaque extensions, extension order
and SNI case normalisation keep the original bytes; CCS, record headers, alerts, padding and
tickets add nothing. Every `update` succeeds: the main handshake has seven messages (six
through the server Finished) of at most 32,776 bytes each, far below 2^64. The four
checkpoints:

| Through | Used for |
|---|---|
| ServerHello | both handshake traffic secrets |
| Certificate | server CertificateVerify (sign and verify) |
| server CertificateVerify | server Finished |
| server Finished | client Finished and both application traffic secrets |

A named invariant per direction states `fk ≡ finished_key(base)`, which D1's
`verify_data-of-hash` needs.

### 5.5 Output, backpressure, epochs and failure

- **Epochs.** Read and write epochs switch independently (the server writes under its
  application key while still reading the client Finished under the client handshake key);
  each switch makes a fresh D1 `Protection` (sequence 0).
- **Sealing on acceptance.** Every output item is sealed (or, in a plaintext epoch, framed)
  when it is accepted into the queue, so the queue holds encoded bytes only, and theorem (4)
  holds after every history: accepted application bytes = sealed application plaintexts.
- **`AppSend(b)`** is all or nothing, and `consumed` reports it (|b| or 0). It is accepted iff
  the phase is `Connected`, the write side is open, the records b needs (`r`) fit the queue
  together with the **reserved closure record** (24 bytes: a 2-byte alert, its type byte, the
  tag and the header), and `seals_left() ≥ r + 1`, so one seal stays reserved for
  `close_notify`; otherwise nothing changes (input, queue, sequence). When `seals_left()` is 1
  every `AppSend` is refused and the caller must `AppClose`.
- **Writes.** `NetWrite(n)` exposes the queue's first n bytes; `NetWriteCompleted(k)` needs k ≤
  the exposed length and drops k. Conservation: the completed bytes are a prefix of the
  generated output, which is the concatenation of the accepted items in order; the rest is the
  retained queue. After `Failed`, completions are handled as the failure rules below say.
- **Failure.** On any error the history records `generated = completed ++ discarded`, where
  `discarded` is everything generated and not completed (exposed or not), application data
  included (I3); after failure, `generated` may grow only by the one fatal alert below. A fatal
  alert is queued, once, **only if** `discarded` is empty (every generated byte was completed,
  so the peer can be at the matching sequence number and epoch), the write side is still `Open`
  (no `close_notify` queued or sent), and at least two seals are left (the last one stays
  reserved for `close_notify` alone, PROFILE.md "Records"); it goes under the current write
  epoch, or plaintext before any write key. Otherwise the engine fails without sending
  an alert (RFC 9846 §6.2: "MUST send alert X if it sends any alert"), and where the RFC
  requires an alert to be sent regardless — the client's `unexpected_message` for an
  unsolicited post-handshake CertificateRequest (§4.7.2) — that is deviation D-T9 (§11). The
  engine then drops its `Protection` states, traffic secrets and keys (unreachable; not
  claimed wiped). `Failed` and `Closed` are absorbing: no `AppData`, completion or output
  beyond the one alert.
- **Outstanding writes at failure.** Two cases, decided by whether the failure rule above
  **actually queued** an alert:
  - *No alert queued* (because `discarded` was non-empty, or closure was already queued or sent,
    or fewer than two seals were left): the `Fail` action revokes every exposure; the adapter's
    obligation (I3's adapter, F) is to stop writing bytes it has not yet written and to report
    no further completion; the engine ignores every later `NetWriteCompleted`; the history is
    `generated = completed ++ discarded`; `Close` follows at once.
  - *An alert queued* (so `discarded` was empty and nothing was exposed): the alert is the
    queue's only item; `NetWrite(n)` exposes its bytes and `NetWriteCompleted(k)` counts toward
    it, partial writes allowed, and only toward it; the history is `generated = completed ++
    alert_pending`; `Close` follows when the alert has completed (I3: an already-queued fatal
    alert may still be drained).

  Events are processed one at a time, so a completion reported before the failing event counts
  toward the earlier output.

### 5.6 Providers and the refinement

A small, statically dispatched `Providers` trait whose methods carry ghost contracts textually
equal to I1's (W0-3 form), I2's and the hybrid library's; the twin's abstract predicates are
those contracts. The obligation is a **forward simulation**: the initial abstract and concrete
states are related; for related states and every admissible event, the concrete step's calls
account for the twin's whole ordered call list, each returning concrete call meets its abstract
contract with the same inputs, the corresponding output, the permitted log transition and
resource ownership (entropy moved once, the key identity, the log's id and capacity), failures
included; and each returning concrete step yields the corresponding consumed bytes, actions and
next state, preserving the configuration, the log identity and the resource relation. No
abstract instance with trivially true predicates is ever linked into a claim; the claims rest
on the final linked driver verdict over the real providers, with no axioms or unproved
stand-ins.

## 6. What D2 needs from D1 (finding 16)

D1 provides the derivations, Finished, `Protection` with exact transitions, framing,
fragmentation and the transcript corollaries; nothing cryptographic is missing. Small D1
improvements at S2 (D1 is D's own; no programme change): make `split-whole`, `split-fits` and
`split-size` (`Machine.antt`) public; generalise the private single-record seal-success lemma
of `Flight.antt` to alert and application records; expose the M5 final-state advancement.
D2 owns plaintext records, CCS, the full alert enumeration with a proved injection from D1's
four-constructor `Alert`, epoch switching and final-seal reservation, reassembly and boundary
checks, and the queue arithmetic. `OpenError::Exhausted` leaves the D1 direction unchanged, so
D2 terminates the connection itself.

## 7. Tests and evidence (findings 17–19, 21)

### 7.1 The must-fail table

Every negative fixture records the offered parameters, the deciding endpoint, the engine's
internal refusal (from the driver's event log), the alert sent (if any), what the peer
observed, and the absence of later `HandshakeComplete`, `AppData` or sends. A peer-side early
refusal or a process exit alone is not evidence.

| Scenario | Fixture | Expected |
|---|---|---|
| classical exchange only | `openssl s_client` with `Groups = X25519`, otherwise compatible | server `handshake_failure` (§4.2 #11) |
| 0x1303 only | `s_client` with `Ciphersuites = TLS_CHACHA20_POLY1305_SHA256` | server `handshake_failure` (#10) |
| no 0x0906, fallback branch | `s_client` with `SignatureAlgorithms = mldsa65` | server `handshake_failure` (#16) |
| explicit cert list without 0x0906, ordinary list with it | scripted ClientHello | server `handshake_failure` (#16) |
| explicit cert list with 0x0906, ordinary list with 0x0905 only | scripted ClientHello | server accepts; the fallback positive is also asserted in the `s_client` pairing |
| wrong anchor | Rattle client, valid profile chain under another root | `unknown_ca` (§4.5 mapping) |
| wrong certificate identity | Rattle client expecting `cat.test`, server configured for `cat.test` but holding the `example.test` chain | `bad_certificate` (mapping); kept apart from SNI so that I2 is reached |
| wrong SNI | `s_client -servername cat.test` to an `example.test` server | server `unrecognized_name` |
| KeyUpdate after completion, client side | `openssl s_client` in basic command mode (no `-quiet`, `-ign_eof`, `-adv` or `-nocommands`), `k` after completion, transmission confirmed by `-msg` | server `unexpected_message` |
| KeyUpdate, server side | scripted server (Python with its own fixture keys and records; the engine's live secrets never leave it) | client `unexpected_message` |
| each further wire-reachable §4 row | scripted peers with their own fixture keys, expected answers written by hand from this table (not generated by the twin) | the row's alert |
| local failures (provider errors, a full log, `Exhausted`, the seal budget) | not reachable from the wire: twin-level boundary states and KATs, and the proofs | the row's transition |

For positive OpenSSL client pairings, `s_client` runs with `-verify_return_error`, explicit
trust in the run's root and `-verify_hostname`.

### 7.2 Positive fixtures

D1's `tests/openssl_session.py` chain is not profile-exact (non-empty leaf subject, a
non-critical SAN, the intermediate's constraints), so it proves record and schedule
interoperability only. The final positives use B's `bootstrap` chain (or, before B lands, a
byte-exact profile fixture independently checked against PROFILE.md's tables, labelled as a
fixture), with the leaf key given to the serving peer through a fixture-only mechanism and
live runs keeping the entropy rules. Each positive checks the certificate count on the wire,
the leaf key and issuer schemes, ALPN, SNI, session-id echo and CCS, application bytes in both
directions, and orderly `close_notify` closure after the fragmented flight. The Illustrated
trace (classical) serves only codec syntax and negative negotiation fixtures.

### 7.3 Driver and harness

`tlscli` gains persistent engine sessions: `session-new ROLE CONFIG-FIXTURE`, `event ID
net-input HEX | net-eof | write-completed N | app-send HEX | app-close`, each answered with the
step's consumed length and actions on one line (hex, as now). Its framing and printing stay
tested only. The Python harness is transport only: it relays bytes between 127.0.0.1 sockets
(ephemeral ports, private temporary directories, bounded timeouts, cleanup) and the driver,
and reports completed writes; it never supplies acceptance decisions, facts or verdicts. Tests
run the verdict target with `python3 -I`; `tests/requirements.txt` pins `cryptography`. This
harness stays separate from F's direct-launch CAT acceptance runs.

### 7.4 Event-sequence tests (finding 21)

Every split of the 4-byte handshake header and the 5-byte record header; both sides of every
acceptance and generated-size bound, an oversized declaration refused before its body is
buffered; a complete and a partial extra message after a key-changing message in one record;
repeated CCS, CCS between fragments, protected and out-of-window CCS; partial writes, zero
progress, a full queue, refusal and retry, failure with pending output; the last-seal
reservation and receive exhaustion at twin-level boundary states; a full `CryptoLog`, each
provider failure, more input after failure, closure in each phase, late input after failure;
different segmentations of identical valid handshakes giving identical facts and application
streams. Parsers return the first message's exact length and accept a following message; "every
extra byte refused" applies to a complete, length-delimited structure.

## 8. Planted bugs (finding 20)

Mandatory (CONVENTIONS.md, D2 and "all crypto consumers"), each in the implementation and,
where meaningful, in the twin, in disposable worktrees, recorded as proof goal / test /
*neither*:

1. CertificateVerify verified over the transcript through CertificateVerify instead of Certificate;
2. the CertificateVerify verdict replaced by `true`;
3. verification under a different key (wrong input), and, separately, a decision accepted from
   another operation's log or after the recorded log is replaced (wrong operation, W0-3);
4. Finished verification skipped entirely; and, separately, compared over 47 bytes;
5. `AppData` delivered before the server Finished verifies;
6. SNI mismatch ignored;
7. 0x1303 accepted by the client; a classical group (0x001D) accepted by the server;
8. the `signature_algorithms_cert` fallback inverted;
9. a handshake message allowed across a key change;
10. a dummy CCS consuming a sequence number;
11. `HandshakeFacts.group` taken from the configuration: under the singleton profile it is
    observationally equal on every successful handshake, so tests cannot see it; the
    provenance construction of §5.1 makes the proof refuse it, and if it does not, the result
    is recorded as *neither*.

## 9. Risks and sizing (findings 22, 23)

1. **History induction and queue/epoch composition** will dominate the engine proofs. They are
   tracked separately from codec proofs, record-to-message refinement, provider composition
   and executable linking, and partitioned by proof dependency and measured checking time, not
   by line count.
2. **Gates outside D**: S3 and S4 wait on B and F; S2 and the harness proceed meanwhile.
3. **Memory**: the protected flight at the DER caps is about 19.8 KB before record overhead; the
   queue bound is proved over encoded record lengths; retained DER, temporaries and the 2,432-byte
   hybrid state are counted apart from the 32,776-byte reassembly limit, and coordinated with
   F's adapter buffers (16,645 wire bytes per maximal received record).
4. **OpenSSL quirks**: CCS, 32-byte session id, no `signature_algorithms_cert`, tickets, EE's
   `supported_groups`, coalesced records: each has a row and a pinned fixture.
5. **Verilith as donor**: its negotiation ignores PSK, allows absent ALPN, implements HRR, and
   answers CertificateRequest with an empty Certificate; the D2 twin is written against RFC
   9846 and the profile, using Verilith only for decomposition.

## 10. Delegation (finding 22)

Before any dispatch the lead freezes, in `tls_hs_spec`, the shared transition specification:
message representation with original byte spans, parser outcomes and error precedence (§4.0);
role phases and events with independent epochs; the reassembly interface with end-of-record
observations; provider-call descriptions, the log relation and failure outcomes; the queue and
history abstraction; and the I3 theorem statements. Then Senior workers: H1 codecs and
classifier (syntax only); H2 reassembly and record rules (after the epoch and CCS rules are
frozen); H3 negotiation (policy over H1's syntax); H4/H5 the client and server roles over
shared record/event machinery. Briefs were kept outside this repository; builds serialised through
`rattle-http/tools/slice-lock`; two output bases at most; plan review (this) and a fixed-revision
conformance review recorded separately in `docs/REVIEWS.md`.

## 11. Proposed changes to frozen documents (first review 8, 24; second review 14)

**Status: approved and applied** by the orchestrator at about 15:12 UTC (rattle-http bf56157):
PROFILE.md revision 4 holds D-T1–D-T9 with deviation identifiers; INTERFACES.md I3's client (3)
reads "admitted application_data plaintexts"; I2 states `validate_server`'s `CryptoLog` framing on
every path with a distinct `LogFull` (built by B, which agreed §4.5's alert map unchanged); schema
v2 is F's. The rows below that were provisional on it are therefore final. The proposal as filed:

**Proposal W0-D2-1**, for the orchestrator to file and decide through CONVENTIONS.md "Changing a
frozen document" (D2 does not edit `rattle-http`; the orchestrator edits the frozen documents
and the schema version, and D acknowledges in `docs/REVIEWS.md`). The orchestrator's current
decision on the declared test subset does not approve these. Affected: D2, F (evidence and the
I3 admission reading), B (the I2 mapping and error framing). **Provisional until decided**: the
§4 rows citing D-T4–D-T9, §4.5's `validate_server` mapping, the I3(3) admission reading (§5.1),
and the alert-transmission policy of §5.5.

**PROFILE.md "Deviations", TLS** — reword the existing entries and add five:

| ID | Wording |
|---|---|
| D-T1 | No HelloRetryRequest: the server refuses a ClientHello without an acceptable share (`handshake_failure`; an absent `key_share` is `missing_extension` under RFC 9846 §9.2, which is not a deviation); the client refuses a first HelloRetryRequest outright (`unexpected_message`) without §4.2.4's processing |
| D-T2 | No KeyUpdate: receiving one is `unexpected_message`, which also replaces §4.7.3's handling of an invalid `request_update` |
| D-T3 | One suite, one group and one scheme for each use (unchanged) |
| D-T4 | An otherwise valid PSK offer is refused (`illegal_parameter`), against §4.3.11's SHOULD to perform a non-PSK handshake when possible; the refusal applies after §9.2's structural and presence checks |
| D-T5 | An otherwise valid `early_data` offer is refused (`illegal_parameter`), against §4.3.10's MUST to take one of its three behaviours |
| D-T6 | A ClientHello whose effective certificate-signature list lacks 0x0906 is refused (`handshake_failure`), against §4.5.1.2's SHOULD to send a fallback chain |
| D-T7 | A main-handshake CertificateRequest is refused (`unexpected_message`), against the required Certificate response (empty when no suitable certificate exists) |
| D-T8 | The 32,772-byte handshake body cap can refuse an otherwise valid message; for NewSessionTicket it limits §4.7.1's mandatory silent discard |
| D-T9 | A fatal error found while earlier output is still outstanding (or after `close_notify` is queued, or when only the seal reserved for `close_notify` is left) closes the connection without an alert, also where RFC 9846 requires one to be sent (e.g. §4.7.2's `unexpected_message` for an unsolicited post-handshake CertificateRequest) |

Also in PROFILE.md: the "TLS 1.3" table's ticket row, the RFC 9846 delta table's ticket line
("The client discards NewSessionTicket") and "Size limits"' handshake-body row gain D-T8's
qualification; "the client ignores NewSessionTicket, which is permitted" becomes
"which RFC 9846 §4.7.1 requires without resumption support"; the PSK row says the refusal
follows the §9.2 checks (D-T4).

**I5 schema** — fold into W0-3's schema v2 work: the TLS deviation identifiers become
`D-T1` … `D-T9`, and the array is sized against the complete v2 registry (schema v1's
`maxItems` of 16 is too small once every current profile deviation has an identifier: nine
TLS, five ACME, two X.509, three HTTP and one PEM make 20); the connection-alert enumeration covers every alert of §4 (adding
`unsupported_extension`, `missing_extension`, `unrecognized_name`, `no_application_protocol`,
`unsupported_certificate`, `certificate_expired`, `unknown_ca`, `protocol_version`,
`internal_error` where missing) plus a value for a failure with no alert sent; failed
connections record the deciding endpoint and the refusal category.

**I2** (with B) — `validate_server`'s contract states its `CryptoLog` framing on every return
path, errors included (which entries it appended, in order), and a full log is a distinct
error; the alert mapping of §4.5 is agreed with B.

**I3** (with F) — client contract (3) reads "admitted application_data plaintexts" (§5.1).

**Evidence coordination with F** (no frozen change by itself): the server-side certificate
signature scheme and the proof that the signing key matches the certificate sent; boundary
observations B7, B9, B10; failed connections and identity-refusal categories; directional
`close_notify`; I2's SHA-384 anchor identifier against I5's SHA-256 anchor-SPKI observation;
`HandshakeFacts` covers successful handshakes only, so failures and closure get separate proved
observations; no transcript hash, secret or signature randomness reaches I5.
