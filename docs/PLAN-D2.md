# Workstream D2: plan (revision 2)

20 December 2026. The narrow TLS 1.3 client and server of rattle-tls for the phase-1 profile,
as sans-IO engines (I3) over D1's substrate. Revision 2 acts on Astra's plan review
(`docs/REVIEWS.md` §4: verdict *revise*, 24 findings); each section names the findings it
answers. It conforms to the programme's frozen Wave 0 package, revision 2, in
`~/code/rattle-http/docs/` (`PROFILE.md`, `INTERFACES.md` I0–I3 and I5, `THEOREM.md`,
`CONVENTIONS.md`, `WORKSTREAMS.md` with W0-1 and W0-2). Where they differ from this plan they
win, except where §11 proposes a change through the programme's procedure. Nothing here is built.

The acceptance matrix (§4) is D2's first deliverable (W0-2 item 5): it is frozen when this
revision's review accepts it, and no D2 code is written before then.

## 1. What D2 must establish

- **Proved** (§5): the I3 client contract (1)(a)–(d), (2), (3), (4) and the mirrored server
  contract, as theorems over every finite event history of one connection, and the acceptance
  matrix (§4) as an exact function of the received bytes.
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
 tls_engine: Client and Server, step(&mut self, ctx: &mut Ctx, ev: TlsEvent) -> Step     (I3)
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

**Context, log and configuration** (finding 10). `step` borrows a per-step `Ctx { log: &mut
CryptoLog, cfg: &Config, now: UnixTime }`; no engine holds the process log between steps, so F
can run other operations. Each connection records, at its first step, `log_start = length
log`, and every authentication fact it later relies on is an entry at an index ≥ `log_start`.

## 3. Milestones and gates (findings 14, 18)

Following WORKSTREAMS.md (twins after D1 M4; implementation after B's `validate_server`
signature exists; nothing against I1 before F's demonstrator passes):

| Step | Work | Gate |
|---|---|---|
| S1 | This matrix frozen and reviewed | none (now) |
| S2 | The twins (`tls_hs_spec`): messages, classifier, matrix, reassembly, role state machines, observable transitions, provider-call relation, theorem statements; provider-independent lemmas; fixture and harness design | D1 M4 (done) |
| S3 | `tls_hs`: codecs, classifier, negotiation, reassembly, transcript; their exactness proofs | B's `validate_server` signature compiles (for the error type in the mapping, §4.6) |
| S4 | `tls_engine` provider-facing steps over the `Providers` interface; the real instance over `rattle_http_shared`, `rattle_pki` and the hybrid library | F's I1 demonstrator passes |
| S5 | **Early OpenSSL checkpoint**: the earliest executable fixed-profile handshake (the engine built with proofs incomplete, by a temporary unproved driver target in a disposable worktree, never committed), run against `openssl s_server` and `s_client` in both directions, before the bulk of the engine proofs | S4 compiles |
| S6 | Engine proofs (the I3 theorems, the refinement of §5.6), closure, the driver verdict, the matrix tests, the plants, the conformance review | — |

## 4. The acceptance matrix (findings 1–8)

### 4.0 Processing order

For every received record and message, in this order; the first failure decides the alert,
and no provider is called before every cheap structural and policy check of that message has
passed:

1. record layer (§4.8): framing, plaintext-record rules, the CCS drop (before any
   `Protection::open`), deprotection (D1);
2. reassembly (§4.8), including record-boundary checks at key changes;
3. message structure (N1 parsers): malformed or trailing bytes inside any length-delimited
   structure that is processed → `decode_error`; a length beyond a limit → as in PROFILE.md
   "Size limits";
4. the extension classifier (§4.1) on every extension block, CertificateEntry blocks included;
5. mandatory-presence checks (`missing_extension`);
6. the message's own checks, in the order of its table;
7. provider calls (hybrid exchange, `validate_server`, `verify_tls_cv`, `sign_tls_cv`), each
   outcome with its row.

### 4.1 The extension classifier (common to every block)

Recognised types: `server_name` (0), `status_request` (5), `supported_groups` (10),
`signature_algorithms` (13), `application_layer_protocol_negotiation` (16),
`signed_certificate_timestamp` (18), `padding` (21), `record_size_limit` (28),
`pre_shared_key` (41), `early_data` (42), `supported_versions` (43), `cookie` (44),
`psk_key_exchange_modes` (45), `certificate_authorities` (47), `oid_filters` (48),
`post_handshake_auth` (49), `signature_algorithms_cert` (50), `key_share` (51); their permitted
messages are RFC 9846 §4.3's table (`max_fragment_length` (1) and the others of that table are
recognised too).

| Case, in order of precedence | Result |
|---|---|
| a type appears twice in one block (recognised or not) | `illegal_parameter` (§4.3: no two extensions of the same type in one block) |
| a recognised type not permitted in this message | `illegal_parameter` |
| in a response (ServerHello, EncryptedExtensions, CertificateEntry, HelloRetryRequest), a permitted type that our ClientHello did not offer, or an unrecognised type | `unsupported_extension` |
| an unrecognised type in a ClientHello or NewSessionTicket | ignore |
| a processed extension's body with a syntax error or trailing bytes | `decode_error` |

Our client offers exactly `server_name`, `supported_groups`, `signature_algorithms`,
`application_layer_protocol_negotiation`, `supported_versions`, `signature_algorithms_cert`
and `key_share`; any other response extension is unsolicited.

### 4.2 Server, on ClientHello

| # | Check | Accepted | Otherwise |
|---|---|---|---|
| 1 | `legacy_version` | 0x0303 (RFC 9846 §4.2.2: "MUST abort the handshake with a protocol_version alert"; never used for negotiation) | `protocol_version` |
| 2 | an extensions block exists and has `supported_versions` | yes (a legacy ClientHello, with or without extensions, is not negotiated: no TLS ≤ 1.2) | `protocol_version` |
| 3 | `legacy_session_id` | 0–32 bytes, echoed; non-empty → one dummy CCS after ServerHello | `decode_error` (syntax) |
| 4 | `legacy_compression_methods` | exactly [0] | `illegal_parameter` |
| 5 | classifier (§4.1) | — | as §4.1 |
| 6 | `supported_versions` | contains 0x0304 (unknown versions ignored) | `protocol_version` |
| 7 | `pre_shared_key` or `early_data` present | — | `illegal_parameter` (profile; deviation D-T4/D-T5, §11) |
| 8 | presence (§9.2, no PSK): `signature_algorithms`, `supported_groups`, `key_share` | all three present | `missing_extension` |
| 9 | `server_name` present | — | `missing_extension` (profile) |
| 10 | `cipher_suites` | contains 0x1302 (others ignored) | `handshake_failure` |
| 11 | `supported_groups` | contains 0x11EC (others, and duplicates, ignored) | `handshake_failure` |
| 12 | `key_share` entries | each `key_exchange` non-empty; groups unique; each group in `supported_groups` (order not checked: §4.3.8 lets servers check, and we do not) | malformed vector or empty `key_exchange` → `decode_error`; duplicate group or a group not advertised → `illegal_parameter` |
| 13 | a 0x11EC share | present | empty `client_shares`, or no 0x11EC entry → `handshake_failure` (no HelloRetryRequest; deviation D-T1) |
| 14 | its length | exactly 1,216 bytes | `illegal_parameter` |
| 15 | `signature_algorithms` | contains 0x0905 | `handshake_failure` |
| 16 | certificate signatures | `signature_algorithms_cert` contains 0x0906; or, when it is absent, `signature_algorithms` does (§4.3.3; OpenSSL never sends the former) | `handshake_failure` (profile: no fallback chain; deviation D-T6) |
| 17 | ALPN | well-formed, contains "http/1.1" (absent: the profile prescribes the same refusal) | malformed → `decode_error`; absent or without "http/1.1" → `no_application_protocol` |
| 18 | `server_name` | one `ServerNameList` with exactly one `host_name` entry | malformed → `decode_error`; two `host_name` entries → `illegal_parameter` |
| 19 | the name | `dns_name_from_wire` gives `Some n` and n is the configured name | `unrecognized_name` (a name refused by `dns_name_from_wire` included) |
| 20 | `server_respond` (hybrid) | `Success` | `InvalidEncapsulationKey` → `illegal_parameter`; `ZeroX25519Secret` → `illegal_parameter` |
| — | `psk_key_exchange_modes`, `cookie`, `padding`, `post_handshake_auth`, unknown types | ignore | — |

### 4.3 Client, on ServerHello

| # | Check | Accepted | Otherwise |
|---|---|---|---|
| 1 | `random` | not the HelloRetryRequest value | `unexpected_message` (the profile sends one share and refuses HRR outright: deviation D-T1; RFC §4.2.4's first-HRR processing is not implemented) |
| 2 | `supported_versions` | present, selecting 0x0304 | absent → `protocol_version`, after the downgrade check (random's last 8 bytes are a §4.2.3 TLS 1.2/1.1 marker → `illegal_parameter`); present selecting anything else → `illegal_parameter` |
| 3 | `legacy_version` | 0x0303 | `illegal_parameter` |
| 4 | `legacy_session_id_echo` | equal to ours (empty) | `illegal_parameter` |
| 5 | `cipher_suite` | 0x1302 | `illegal_parameter` |
| 6 | `legacy_compression_method` | 0 | `illegal_parameter` |
| 7 | classifier (§4.1; `pre_shared_key` was not offered, so it is unsolicited) | — | as §4.1 |
| 8 | `key_share` present | yes | `missing_extension` |
| 9 | its group | 0x11EC | `illegal_parameter` |
| 10 | its length | exactly 1,120 bytes | `illegal_parameter` |
| 11 | `client_finish` (hybrid) | `Success` | `InvalidDecapsulationKey` → `internal_error`; `ZeroX25519Secret` → `illegal_parameter` |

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

### 4.5 Client, on the server's authentication messages

**CertificateRequest** in the main handshake → `unexpected_message` (no client
authentication; RFC 9846 requires an answer with an empty Certificate: deviation D-T7).

**Certificate**:

| # | Check | Accepted | Otherwise |
|---|---|---|---|
| 1 | body ≤ 32,772 bytes, `certificate_list` ≤ 32,768 | yes | `decode_error` |
| 2 | `certificate_request_context` | empty | `illegal_parameter` |
| 3 | the list | non-empty | `decode_error` (§4.5.1.3: an empty server Certificate) |
| 4 | each CertificateEntry's extensions | classifier (§4.1): `status_request` and `signed_certificate_timestamp` were not requested → `unsupported_extension`; then empty | as §4.1 |
| 5 | entries | exactly two, each `cert_data` ≤ 8,192 bytes | `bad_certificate` (profile shape and size) |
| 6 | `validate_server(log, anchor, [leaf, intermediate], expected, now)` | `Ok p` | by the error mapping below |

**The `ValidationError` mapping** (proposed now; B's error kinds are not yet frozen in I2,
which specifies success exactly but not failure, so this table is an open item agreed with B at
gate S3 and recorded in both plans):

| B's failure | Alert |
|---|---|
| malformed DER, a wrong shape, a size over 8,192 | `bad_certificate` |
| an algorithm, extension or criticality outside PROFILE.md's exact sets | `unsupported_certificate` |
| the intermediate not issued by the configured anchor (name or signature) | `unknown_ca` |
| the leaf's signature by the intermediate invalid | `bad_certificate` |
| `now` outside a validity period | `certificate_expired` |
| the identity not exactly the expected name | `bad_certificate` |
| the `CryptoLog` full | `internal_error` |

(No MD5 or SHA-1 certificate signature can pass the profile's algorithm check, so RFC 9846
§4.5.1.3's MD5 rule is subsumed by `unsupported_certificate`.)

**CertificateVerify**: framing malformed → `decode_error`; scheme not 0x0905 →
`illegal_parameter`; a well-framed signature whose length is not 3,309 bytes → `decrypt_error`
(it cannot verify; the typed `Sig65` conversion refuses it before I1); `verify_tls_cv(log,
f.peer.leaf_public, TH_cert, sig)` false → `decrypt_error`; the log full → `internal_error`.

**Finished** (both roles): length not 48 → `decode_error`; `verify_finished` false →
`decrypt_error`.

### 4.6 Server, on the client's second flight

After ServerHello the server expects only (dummy CCS records, dropped, then) the client's
Finished under the client handshake key: `decode_error` / `decrypt_error` as above; a client
Certificate or CertificateVerify, or any other handshake message → `unexpected_message`.

### 4.7 Post-handshake

| Received | Client | Server |
|---|---|---|
| NewSessionTicket, well-formed, body ≤ 32,772 | ignore silently (RFC 9846 requires this without resumption support) | `unexpected_message` |
| NewSessionTicket malformed | `decode_error` | `unexpected_message` |
| NewSessionTicket over 32,772 | `decode_error` (deviation D-T8: the cap can refuse a valid large ticket) | `unexpected_message` |
| KeyUpdate (well-formed or not) | `unexpected_message` (deviation D-T2) | same |
| CertificateRequest (no `post_handshake_auth`) | `unexpected_message` (§4.7.2) | — |
| any other handshake message | `unexpected_message` | same |

Tickets are never absorbed into the transcript.

### 4.8 Records, reassembly, alerts and closure (finding 7)

**Plaintext records** (before the read epoch's keys are engaged): framing by D1's
`split_record(…, protected = false)`; the received `legacy_record_version` is ignored;
length > 2^14 → `record_overflow`; type 22 with an empty fragment → `unexpected_message`; type
21 (an unprotected alert, e.g. a peer's early refusal) must be exactly 2 bytes, else
`decode_error`, and is handled as below; type 23 unprotected → `unexpected_message`; type 20 →
the CCS rule; any other type → `unexpected_message`.

**CCS**: an unprotected record of type 20 whose fragment is exactly 0x01, received after the
first ClientHello and before the peer's Finished, is dropped **before any `Protection::open`
attempt and before the reassembly check**, consumes no sequence number, and may arrive
repeatedly and between the fragments of a handshake message (W0-2: every CCS in the window is
dropped). Any other CCS value, a CCS outside the window, or a protected record of inner type 20
→ `unexpected_message`.

**Protected records** (once keys are engaged on that read epoch): framing by
`split_record(…, protected = true)`; type 20 handled above; any other outer type is D1's
`unexpected_message`; then `Protection::open`; any `OpenError::Alert(a)` → fail with `a`;
`Closed` → already failed; `Exhausted` → terminate without an alert (local, §5.3). Plaintext
handshake records after the read keys are engaged → `unexpected_message`.

**Reassembly**: handshake messages may be coalesced or split over records of type 22 only; a
record of another type (other than a dropped CCS) between fragments of one message →
`unexpected_message`; storage ≤ 32,776 bytes; a declared body over 32,772 → `decode_error`
before the body is buffered. **At each read-key change** (after ServerHello for both roles;
after the server Finished for the client; after the client Finished for the server) the
message that precedes it must end exactly at the end of its record: any following byte in
that record, a complete message or part of one → `unexpected_message`.

**Alerts received** (protected or, before keys, plaintext; exactly 2 bytes, D1 enforces the
protected case): `close_notify` → that direction's orderly end, `AppEof { close_notify: true }`
for the client after the handshake, and any later inbound data is ignored; `user_canceled` →
ignore (RFC 9846 §6.1); any other description, known or unknown, at any level → fatal: fail
without sending an alert.

**Alerts sent**: errors at level fatal (2), `close_notify` at level warning (1).

**Transport EOF**: before the handshake completes → fail, no alert; after it, without a peer
`close_notify` → `AppEof { close_notify: false }`; after one → already ended.

### 4.9 What our engines send

The client's ClientHello is plaintext, with exactly PROFILE.md's client column (empty session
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

## 5. Proof shape (findings 9–13, 15)

### 5.1 Observable transitions and histories

The twin gives, per role, `State`, `Event` (I3's `TlsEvent`), and
`step : Config → State → Event → Calls → State × Consumed × Actions`, where `Calls` is the list of
provider calls made in that step with their inputs, outcomes and log effects (§5.2). The code's
`step` ensures that its new state, consumed length and actions are the twin's step **for the
calls it actually made** (the relation of §5.2 ties those calls to its arguments).

The I3 contracts are theorems over every finite event history `e₁ … eₙ` from the initial state,
proved by an initial-state theorem, preservation by every step (`Failed` and `Closed`
included), and an action/history relation — so they constrain emitted **actions**, not just
reachable states (no completion on a step ending in `Failed`, no duplicate completion, no early
`AppData`, no wrong outbound Finished):

| I3 obligation | Theorem over histories |
|---|---|
| client (1)(a) | the ServerHello and EncryptedExtensions bytes accepted are this connection's input and pass §4.3–§4.4; each `HandshakeFacts` field equals the value parsed from them (a provenance construction, so `f.group` is `sh.key_share.group` by definition, not by value equality) |
| client (1)(b) | `f.peer` is the `Ok` of `validate_server` on exactly the received DER spans, the configured anchor and expected name, and `ctx.now` |
| client (1)(c) | the retained index is a current-connection (≥ `log_start`) `Verify, TlsServerCv` entry with `ok = true`, under `f.peer.leaf_public`, over `tls_cv(TH_cert)` with the received signature |
| client (1)(d) | the received Finished equals `verify_data_h(fk_s, TH_cv)`, `fk_s = finished_key(s_hs)` |
| client (2) | the Finished queued is `verify_data_h(fk_c, TH_sfin)` |
| client (3) | the concatenated `AppData` payloads equal the ordered application_data plaintexts opened under the server application key derived from this transcript and this connection's `client_finish` secret; none before `HandshakeComplete` |
| client (4) | the application plaintexts sealed equal the accepted `AppSend` bytes, in order, under the client application key, each sealed after the client Finished is queued |
| server | the mirror: the actual `Sign, TlsServerCv` entry and the sent CertificateVerify; the server Finished; the client Finished verified before any `AppData`; application sealing under the server application key |

The histories are mathematical objects in the twin; the queue, reassembly state, both
directional epochs, the accepted sends, the opened plaintexts and the transcript's provenance
are in the relation. The theorems are stated over the observable transition so that F can use
them for the adapter (I-1, I-2).

### 5.2 Provider calls (finding 10)

Each `Calls` entry is `(provider, inputs, outcome, log_before, log_after)`. The step relation
requires: the twin demands exactly that call on that branch with exactly those inputs; the
engine's next state uses **that** outcome (an unrelated `ok` entry cannot stand in);
`log_after` extends `log_before` (append-only, from the shared crate's API contract: every
public mutator appends, which F's demonstrator must establish and D2 records as a dependency);
the CertificateVerify index lies in the range that call appended; I2's two entries lie in the
range `validate_server` appended and at ≥ `log_start`; and each failure (verification false,
`SignError`, `LogFull` with no entry appended, `ValidationError`) has its transition from §4.

### 5.3 Totality (finding 11)

Codecs, classifier, negotiation, reassembly, transcript accumulation and every pure transition
are `#[total]`. The three hybrid functions, rattle-mldsa's operations behind I1, and
`validate_server` (which verifies signatures) are `#[partial]`, so every engine step that can
reach them is `#[never_panics]` with its contract holding if it returns, and the claims say so
(H-MLDSA-*, H-MLKEM, THEOREM.md). The hybrid contract does not prove that honest peers agree on
the secret; D2 proves only that it derives the schedule from the actual 64-byte secret returned
for this connection (through the saved 2,432-byte private state and the received share);
agreement stays under H-MLKEM.

### 5.4 Transcript (finding 12)

The engine absorbs into a `sha2::Sha384` the exact received or sent handshake encodings,
4-byte headers included, in order; reassembly, ignored extensions, extension order and SNI case
normalisation keep the original bytes; CCS, record headers, alerts, padding and tickets add
nothing. Every `update` succeeds: the main handshake is at most 6 messages of at most 32,776
bytes, far below 2^64. The four checkpoints are frozen:

| Through | Used for |
|---|---|
| ServerHello | both handshake traffic secrets |
| Certificate | server CertificateVerify (sign and verify) |
| server CertificateVerify | server Finished |
| server Finished | client Finished and both application traffic secrets |

A named invariant per direction states `fk ≡ finished_key(base)`, which D1's
`verify_data-of-hash` needs.

### 5.5 Queue, backpressure, epochs and failure (finding 13)

- **Epochs.** Read and write epochs switch independently (the server writes under its
  application key while it still reads the client Finished under the client handshake key);
  each switch makes a fresh D1 `Protection` (sequence 0).
- **Sealing on exposure.** The queue holds plaintext items (handshake bytes and application
  data) and already-sealed bytes; a record is sealed only when `NetWrite(n)` exposes it, so
  nothing sealed is ever discarded and no sequence gap can arise.
- **`AppSend(b)`**: all or nothing. Accepted iff the queue has room for every record b needs
  (≤ 49,920 bytes in all, counted as encoded records: a 16,401-byte TLSCiphertext is 16,406
  bytes on the wire) and `seals_left() ≥ records(b) + 1`, keeping one seal for
  `close_notify`; otherwise refused with input, queue and sequence unchanged.
- **`NetWrite(n)`** exposes the queue's first n bytes; `NetWriteCompleted(k)` needs k ≤ the
  exposed length and drops k; conservation: bytes written = bytes sealed or plaintext-emitted,
  in order. Unconsumed input is presented unchanged next time (I3).
- **Failure.** On a detected error: unexposed plaintext items are discarded (I3: queued
  application data is discarded); a fatal alert is queued once, sealed under the current write
  epoch after any already-exposed record (which the adapter must complete first), unless the
  write direction is terminal, has no seal left, or the error is `Exhausted` or transport-level
  — then the engine closes without an alert (§6.2 allows it). `Closed` and `Failed` are
  absorbing; every event there gives no new `AppData` or completion.

### 5.6 Providers and the refinement (finding 15)

A small, statically dispatched `Providers` trait whose methods carry ghost contracts textually
equal to I1's, I2's and the hybrid library's; the twin's abstract predicates are those
contracts. The N4b obligation is a **forward simulation**: for related abstract and concrete
states and every admissible event, each returning concrete provider call meets the abstract
call contract with the same inputs, the corresponding output, the permitted log transition and
resource ownership (entropy moved once, the key identity, log capacity, append-only framing),
including every failure; so each returning concrete step yields the corresponding consumed
bytes, actions and next state. No abstract instance with trivially true predicates is ever
linked into a claim: the claims rest on the final linked driver verdict over the real
providers, with no axioms or unproved stand-ins.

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
| KeyUpdate, server side | scripted server (Python over D1's driver for records and the engine's keys) | client `unexpected_message` |
| each further §4 row | scripted peers, expected answers written by hand from this table (not generated by the twin) | the row's alert |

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
3. verification under a different key, or an earlier connection's log entry (index < `log_start`);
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
shared record/event machinery. Briefs in `rattle/logs/tls-d2/`; slice 16-23 through
`rattle-http/tools/slice-lock`; two output bases at most; plan review (this) and a fixed-revision
conformance review recorded separately in `docs/REVIEWS.md`.

## 11. Proposed changes to frozen documents (findings 8, 24)

To be raised by the orchestrator through CONVENTIONS.md "Changing a frozen document" (D2 does
not edit `rattle-http`); until approved, the rows above that depend on them are provisional.

- **PROFILE.md "Deviations", TLS** — add: D-T4 refusing an otherwise valid PSK offer
  (`illegal_parameter`) instead of the non-PSK fallback; D-T5 refusing any `early_data` offer
  instead of RFC §4.3.10's three behaviours; D-T6 requiring 0x0906 instead of §4.5.1.2's
  recommended fallback chain; D-T7 refusing a main-handshake CertificateRequest instead of
  answering with an empty Certificate; D-T8 the 32,772-byte body cap refusing a valid larger
  ClientHello or ticket; and correct "the client ignores NewSessionTicket, which is permitted"
  to "required". (D-T1 no HRR, D-T2 no KeyUpdate, D-T3 one suite/group/scheme are already
  there.)
- **I5 schema** — the TLS deviation enumeration (three values) gains D-T4–D-T8, and the
  connection-alert enumeration gains `unsupported_extension` (and every alert of §4).
- **Evidence coordination with F**: the server-side certificate signature scheme and the proof
  that the signing key matches the certificate sent; boundary observations B7, B9, B10; failed
  connections and identity-refusal categories; directional `close_notify`; I2's SHA-384 anchor
  identifier against I5's SHA-256 anchor-SPKI observation. `HandshakeFacts` covers successful
  handshakes only; failures and closure get separate proved observations. No transcript hash,
  secret or signature randomness reaches I5.
