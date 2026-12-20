# Workstream D2: plan

20 December 2026. The narrow TLS 1.3 client and server of rattle-tls, for the phase-1 profile,
as sans-IO engines (I3) over D1's substrate. Written after D1's exit (`README.md`), against the
programme's frozen Wave 0 package in `~/code/rattle-http/docs/` (revision 2): `PROFILE.md`
("TLS 1.3", "Records", "Size limits", "Deviations"), `INTERFACES.md` (I0, I1, I2, I3, I5),
`THEOREM.md`, `CONVENTIONS.md`, and `WORKSTREAMS.md` (D2's brief and change W0-1). Where this
plan and those documents differ, they win and this plan is corrected. Nothing here is built.

D2 runs in Wave 3. Its authentication steps wait for two gates outside D: F's I1 demonstrator
(`rattle_http_shared`, with `sign_tls_cv` / `verify_tls_cv` and the `CryptoLog`) and B's
`validate_server` contract compiling. Everything that needs neither (N1–N3, and the engines
against abstract stand-ins, N4a) can start before them.

## 1. What D2 must establish

From I3 and D2's brief, the **phase-1 exit criteria**:

- **Proved**: the I3 client contract (1)(a)–(d), (2), (3), (4), and the mirrored server
  contract; the acceptance matrix of §4 as an exact function of the received messages.
- **Handshakes that must work** (bound to 127.0.0.1, full-size ML-DSA-87/65 chain, the server
  flight fragmented over records): Rattle client ↔ Rattle server; Rattle client →
  `openssl s_server`; `openssl s_client` → Rattle server.
- **Handshakes that must fail, with the stated alert**: a classical-only peer, a 0x1303-only
  peer, a client without 0x0906 in `signature_algorithms_cert` (or, when that is absent, in
  `signature_algorithms`), a wrong anchor, a wrong DNS name, and a KeyUpdate.
- Mandatory planted bugs recorded; an independent Astra review.

Traps the brief names, each with a test and a theorem below: the CertificateVerify context
string is inside the signed message and the FIPS 204 context is empty (I1 builds it); OpenSSL
clients send a CCS and a 32-byte session id; a handshake message must not span a key change.

## 2. Architecture

```text
            ┌──────────── rattle_http_shared (F): DnsName, keys, CryptoLog, sign/verify_tls_cv
            │        ┌─── rattle-pki (B): validate_server → ValidatedPeer
rattle-x25519mlkem768│        │
   client_share,     │        │
   server_respond,   ▼        ▼
   client_finish ─► tls13engine (client and server step functions, I3)
                     │   uses tls13hs (codecs, negotiation, reassembly, transcript)
                     │   uses D1: tls13keys, tls13record (Protection, split_record, fragment)
                     ▼
                  tlspeer (proved driver: framed stdin/stdout; sockets stay in the Python harness)
```

| Package | Crate | Contents |
|---|---|---|
| `rfc9846/handshake/` | `rfc9846hs` | Twin: the profile's handshake messages and extensions (§4.1–§4.6, RFC 10024 §4, RFC 6066 §3, RFC 7301 §3.1), their encodings and total parsers, the acceptance matrix (§4 below), the reassembly (§5.1), the transcript, and the two role state machines |
| `handshake/` | `tls13hs` | Codecs (serialize, parse with exact consumption), negotiation, the reassembler, transcript accumulation over `sha2::Sha384` |
| `engine/` | `tls13engine` | `Client` and `Server` engines, `step(&mut self, TlsEvent) -> Step` (I3), `HandshakeFacts` with a private constructor |
| `cli/` (second binary) | `tlspeer` | A proved whole program running one engine over a framed protocol on stdin/stdout, with `OsEntropy` or a fixture seed |
| `tests/` | — | the interop harness (sockets on 127.0.0.1 relayed to `tlspeer`), the must-fail matrix, codec and reassembly KATs from real OpenSSL sessions |

Dependencies added to `MODULE.bazel`: `rattle_http_shared` and `rattle_pki` by
`local_path_override` (siblings, unpublished), pinned by commit in `SOURCES.md` at each build.
rattle-x25519mlkem768 (0d2f618) and rattle-mldsa (f36032f, through the shared crate only, never
called directly: W0-1 item 4) are already pinned.

**Totality.** rattle-mldsa's public functions are `#[partial]` (termination not proved), so any
engine step that reaches `sign_tls_cv` or `verify_tls_cv` cannot be `#[total]`. The plan:
codecs, negotiation, reassembly, transcript and every non-signature step are `#[total]`; the
steps that call I1 are `#[never_panics]` with their contracts holding *if they return*, and the
claims table says so (H-MLDSA-* in THEOREM.md).

## 3. Milestones (each separately claimed)

| # | Milestone | Proved | Gate |
|---|---|---|---|
| N1 | Wire codecs | For each message and extension of the profile: `parse (serialize m) ≡ Ok (m, |bytes|)`; `parse` is total, consumes exactly one message, rejects trailing bytes inside a length-delimited vector, and gives the twin's error (`decode_error` / `illegal_parameter`) otherwise; duplicate extensions detected. KATs: the Illustrated TLS 1.3 messages and a pinned OpenSSL 3.5.5 PQ session's messages (ClientHello with 32-byte session id and no `signature_algorithms_cert`, ServerHello with the 1,120-byte share, EncryptedExtensions, a 14.5 KB Certificate, CertificateVerify 0x0905, Finished) | none |
| N2 | Reassembly and record boundaries | The reassembler over record contents: messages are emitted exactly as the twin's split of the concatenated handshake stream; one record may hold several messages and one message may span records; a message body over 32,772 bytes is `decode_error` before buffering it; storage stays ≤ 32,776 bytes; at each key change the buffer is empty, else `unexpected_message` (§5.1); no other record type between fragments of one message (`unexpected_message`) | none |
| N3 | Negotiation | `server_select` (ClientHello → Selection or alert) and `client_accept_sh`, `client_accept_ee` are the twin's functions, which implement the acceptance matrix (§4) exactly; Selection carries only 0x0304, 0x1302, 0x11EC, 0x0905, 0x0906, "http/1.1" and the configured name | none |
| N4a | Engines against abstract providers | The client and server step functions, with I1 and I2 taken as parameters whose contracts are I1's and I2's (a trait with ghost clauses, or a module boundary): the I3 contracts proved over those contracts; transcript checkpoints (D1 PLAN §4 table) proved equal to SHA-384 of the actual messages; key schedule from D1; application data only after the peer's Finished verifies | none |
| N4b | Instantiation | The same engines over the real `rattle_http_shared` and `validate_server`; the refinement obligation discharged | I1 demonstrator; B's contract compiles |
| N5 | Closure and alerts | `close_notify` sent while `seals_left() ≥ 1` (KeyLimit never reached by a well-behaved peer); `AppEof { close_notify }` distinguishes the peer's `close_notify` from transport EOF; `user_canceled` ignored; any received fatal alert, or any record `Alert`, terminates both directions with at most one queued fatal alert; queued application data discarded on failure (I3) | none |
| N6 | Driver and interop | `tlspeer` verdict; the three working pairings and the must-fail matrix with recorded alerts; evidence observations for I5's `connections` record built from the actual messages | N4b |

## 4. The acceptance matrix (frozen here, as I3 requires)

Ordering: messages are parsed (N1), then each check below applies in the order listed; the
first failure decides the alert. "Ignore" means accepted and not acted on.

**Server, on ClientHello** (PROFILE.md "TLS 1.3"):

| Field / extension | Accepted | Otherwise |
|---|---|---|
| `legacy_version` | any: not used for version negotiation (RFC 9846 §4.2.1: "MUST NOT use the ClientHello.legacy_version value"); 0x0304 or later MAY abort, which we do not | — |
| `legacy_session_id` | 0–32 bytes, echoed; non-empty → one dummy CCS after ServerHello | `decode_error` (> 32) |
| `cipher_suites` | contains 0x1302 (others ignored) | `handshake_failure` |
| `legacy_compression_methods` | exactly [0] | `illegal_parameter` |
| any extension twice | — | `illegal_parameter` |
| `supported_versions` | present, contains 0x0304 | `protocol_version` |
| `supported_groups` | contains 0x11EC | `handshake_failure` |
| `key_share` | contains a 0x11EC entry whose share is exactly 1,216 bytes; entries' groups unique and in `supported_groups` | absent 0x11EC entry → `handshake_failure` (no HRR); wrong length or duplicate group → `illegal_parameter`; the hybrid library's `Outcome` → its `alert` (47 or 80) |
| `signature_algorithms` | contains 0x0905 | `handshake_failure` |
| certificate signatures | `signature_algorithms_cert` contains 0x0906, or, if it is absent, `signature_algorithms` does (RFC 9846 §4.3.3; OpenSSL never sends the former) | `handshake_failure` |
| `application_layer_protocol_negotiation` | contains "http/1.1" | `no_application_protocol` |
| `server_name` | exactly one `host_name`, equal after `dns_name_from_wire` to the configured name | absent → `missing_extension`; other name → `unrecognized_name`; malformed → `decode_error` |
| `pre_shared_key`, `early_data` | — | `illegal_parameter` |
| `psk_key_exchange_modes`, `cookie`, `padding`, unknown extensions | ignore | — |

**Client, on ServerHello**: `legacy_version` 0x0303 else `protocol_version`; the HRR random →
`unexpected_message` (no HRR); `legacy_session_id_echo` equal to ours (empty) else
`illegal_parameter`; suite 0x1302 else `illegal_parameter`; compression 0 else
`illegal_parameter`; `supported_versions` = 0x0304 else `protocol_version` (absent:
`protocol_version`); `key_share` 0x11EC with exactly 1,120 bytes else `illegal_parameter`;
the hybrid library's `Outcome` → its alert; any other extension → `unsupported_extension`;
duplicates → `illegal_parameter`.

**Client, on EncryptedExtensions**: ALPN exactly ["http/1.1"] else `no_application_protocol`
(absent included); `server_name` empty or absent; `supported_groups` ignored (RFC 9846 §4.2.7);
any other extension, or any extension we did not offer → `unsupported_extension`; duplicates →
`illegal_parameter`.

**Client, on Certificate**: empty `certificate_request_context` else `illegal_parameter`;
exactly two entries, each with empty extensions, else `bad_certificate`; list ≤ 32,768 bytes
else `decode_error`; then `validate_server(log, anchor, [leaf, intermediate], expected, now)`,
whose `ValidationError` maps to `bad_certificate`, `unknown_ca`, `certificate_expired` or
`unsupported_certificate` (the mapping is a table in the twin, with B's error kinds).

**Client, on CertificateVerify**: scheme 0x0905 else `illegal_parameter`; signature exactly
3,309 bytes else `decode_error`; `verify_tls_cv(log, f.peer.leaf_public, TH_cert, sig)` false
→ `decrypt_error`.

**Both, on Finished**: exactly 48 bytes else `decode_error`; `verify_finished` false →
`decrypt_error`.

**Both, after the handshake and between messages**: CCS 0x01 unprotected, after the first
ClientHello and before the peer's Finished → drop (no sequence number); any other CCS, or a
protected CCS → `unexpected_message`; KeyUpdate → `unexpected_message` (declared deviation);
NewSessionTicket → client ignores, server `unexpected_message`; Certificate/CertificateRequest
from the client or any message out of order → `unexpected_message`; alert `close_notify` →
orderly EOF of that direction; `user_canceled` → ignore; any other alert → fail without
sending one.

**What our engines send**: ClientHello exactly as PROFILE.md's client column (empty session
id, `supported_versions` [0x0304], `supported_groups` [0x11EC], one 1,216-byte share,
`signature_algorithms` [0x0905], `signature_algorithms_cert` [0x0906], ALPN ["http/1.1"], one
SNI); ServerHello echoing the session id with the 1,120-byte share; EncryptedExtensions with
ALPN and an empty `server_name`; Certificate [leaf, intermediate]; CertificateVerify through
`sign_tls_cv`; Finished; no NewSessionTicket, no CertificateRequest. Every record is sealed with
padding 0, fragments ≤ 2^14, and ClientHello, ServerHello and Finished end on a record boundary.

## 5. Proof shape

- **The twin** defines, for each role, `State` (the phase, the transcript so far as a byte
  list, the negotiated values, the secrets as D1's twin values, the record states as D1's
  `rec.State`) and `step : State → Event → Outcomes → State × Actions`, where `Outcomes` are the
  results of the external calls made in that step (the hybrid library's outcome and secret,
  I1's log entries, I2's result). The code's `step` ensures that its new state and actions are
  the twin's step **for the outcomes its calls actually returned**, and those calls' own
  contracts relate the outcomes to the inputs (I1's log entry for exactly `tls_cv(TH_cert)`;
  I2's `Valid` on exactly the received chain).
- **The I3 contracts** are then theorems about the twin's reachable states: e.g. client (1)(c)
  — every state in phase `Connected` holds a log index whose entry is `Verify, TlsServerCv,
  peer.leaf_public, tls_cv(sha384 transcript_through_certificate), received_sig, ok = true`,
  appended at or after the connection's start index. Proved as an invariant preserved by every
  step, so the emitted `HandshakeComplete(f)` carries it.
- **Transcript.** The engine keeps a `sha2::Sha384` stream; its ghost `Absorbed` message is the
  transcript byte list of the twin's state (rattle-sha2's contract). D1's
  `derive_secret-of-hash` and `verify_data-of-hash` turn each checkpoint's digest into the twin's
  Derive-Secret over messages.
- **Buffers.** I3's ownership rules: the adapter presents the whole unconsumed input; the engine
  consumes whole records only (via D1's `split_record`), never past the current record; the
  output queue is bounded at 49,920 bytes and `AppSend` is refused (not truncated) when full.
- **Entropy.** `ClientEntropy` / `ServerEntropy` are consumed by move, once; the twin takes them
  as parameters, so the contracts hold for every value.

## 6. Tests and evidence

| Test | What it shows |
|---|---|
| `hs_codecs.py` | parse/serialize KATs and round trips on messages from the Illustrated trace and from pinned OpenSSL PQ sessions (both roles); every truncation and every extra byte of each message refused with the twin's alert |
| `hs_reassembly.py` | the 17.9 KB flight split at every record boundary pattern in a sample (all splits of small fixtures, random partitions, one byte per record, several messages per record); a fragment interleaved with another type; a key change with a partial message |
| `matrix.py` | each row of §4 driven by a scripted peer (a Python model over `cryptography` and the D1 driver for records; ML-KEM through OpenSSL where Python lacks it), with the expected alert |
| `interop.py` | the three working pairings on 127.0.0.1 ports, `openssl s_server`/`s_client` 3.5.5 restricted by an OPENSSL_CONF to the profile, full-size chain from B's `bootstrap` (or `openssl` until B lands, labelled); `HandshakeFacts` compared with what OpenSSL reports (`-msg`/`-trace`); the must-fail matrix: classical-only (`Groups = X25519`), 0x1303-only, no 0x0906, wrong anchor, wrong DNS name, KeyUpdate (`s_client` command `k`) |
| `differential_engine.py` | random message orders and corruptions of a valid transcript against the twin run by the KATs' generator |
| `protocol.py` | the `tlspeer` framing |

Mandatory planted bugs (CONVENTIONS.md "Twins, mutation and planted bugs"), each against the
proofs and the executable tests: CertificateVerify verified over the transcript through
CertificateVerify instead of Certificate; application data delivered before the server Finished
verifies; Finished compared over 47 bytes; the client accepting a ServerHello with 0x1303;
`signature_algorithms_cert` fallback inverted; a handshake message allowed across the key
change; the dummy CCS consuming a sequence number; `HandshakeFacts.group` taken from the
configuration instead of the received ServerHello.

## 7. Risks

1. **Engine proof size** (two roles, ~15 phases each, many alerts). Mitigation: the twin's step
   is a composition of small total functions per message (N1–N3 lemmas carry the weight); one
   crate per role if a crate passes ~1,000 lines; a step per message type with its own contract.
2. **Gates outside D** (I1 demonstrator, B's `validate_server`). Mitigation: N1–N3, N4a and N5
   need neither; N4a states the providers' contracts verbatim so N4b is a substitution.
3. **OpenSSL interop quirks**: CCS, 32-byte session id, no `signature_algorithms_cert`,
   NewSessionTicket after the handshake, `supported_groups` in EE, record coalescing. Each has
   a matrix row and a fixture from a pinned OpenSSL session.
4. **Partial termination** through rattle-mldsa: stated in the claims, never hidden.
5. **Evidence**: `HandshakeFacts` must come from received bytes, and the I5 emitter is F's; D2
   provides the facts with a private constructor and a theorem tying each field to a message.

## 8. Delegation

Lead (Opus, xhigh) owns the twin's top level (states, events, the I3 theorems), the harness and
the interop; Senior workers: H1 codecs and their twin (N1); H2 reassembly and record-boundary
rules (N2); H3 negotiation and the matrix (N3); then H4 client and H5 server engines (N4a, N5).
Same rules as D1 (briefs in `rattle/logs/tls-d2/`), the slice through
`rattle-http/tools/slice-lock 16-23`, two output bases at most, an independent Astra review at
the end.
