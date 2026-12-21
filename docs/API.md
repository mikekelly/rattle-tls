# The D1 library API

The public functions of the four D1 crates (`aes256`, `aesgcm`, `tls13keys`, `tls13record`), their
refusals, and what one direction's record protection leaves to its caller. The contracts are in
[CLAIMS.md](CLAIMS.md); the engines' API (D2) is described at the top of
`tls/engine/src/lib.rt`, and the test driver's line protocol at the top of `cli/src/main.rt`.

```rust
// aes256
pub fn expand_key(key: &[u8; 32], rk: &mut [u8; 240])
pub fn encrypt_block(rk: &[u8; 240], input: &[u8; 16], out: &mut [u8; 16])
// aesgcm
pub fn seal(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>>
pub fn open(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>>
// tls13keys
pub fn hkdf_extract(salt: &[u8], ikm: &[u8], out: &mut [u8; 48])
pub fn expand_label(secret: &[u8; 48], label: &[u8], context: &[u8], out: &mut [u8]) -> bool
pub fn derive_secret(secret: &[u8; 48], label: &[u8], transcript_hash: &[u8; 48], out: &mut [u8; 48]) -> bool
pub fn early_secret(out: &mut [u8; 48])
pub fn handshake_secret(shared: &[u8], out: &mut [u8; 48])
pub fn main_secret(handshake_secret: &[u8; 48], out: &mut [u8; 48])
pub fn client_handshake_traffic_secret(handshake_secret: &[u8; 48], transcript_hash: &[u8; 48], out: &mut [u8; 48])
//   and server_handshake_…, client_application_…, server_application_…, exporter_secret
pub fn traffic_key(secret: &[u8; 48], out: &mut [u8; 32])
pub fn traffic_iv(secret: &[u8; 48], out: &mut [u8; 12])
pub fn next_traffic_secret(secret: &[u8; 48], out: &mut [u8; 48])
pub fn finished_key(base_key: &[u8; 48], out: &mut [u8; 48])
pub fn verify_data(finished_key: &[u8; 48], transcript_hash: &[u8; 48], out: &mut [u8; 48])
pub fn verify_finished(finished_key: &[u8; 48], transcript_hash: &[u8; 48], received: &[u8]) -> bool
// tls13record
impl Protection {                       // one direction: key, IV, sequence number, terminal flag
    pub fn new(key: &[u8; 32], iv: &[u8; 12]) -> Protection
    pub fn seal(&mut self, content_type: u8, content: &[u8], padding: usize) -> Result<Vec<u8>, SealError>
    pub fn open(&mut self, header: &[u8; 5], body: &[u8]) -> Result<(u8, Vec<u8>), OpenError>
    pub fn sequence(&self) -> u64
    pub fn seals_left(&self) -> u64
    pub fn close(&mut self)
}
pub enum SealError { Closed, InvalidRecord, KeyLimit }
pub enum OpenError { Alert(Alert), Closed, Exhausted }
pub enum Alert { UnexpectedMessage, BadRecordMac, RecordOverflow, DecodeError }   // code(): 10, 20, 22, 50
pub fn split_record(buffer: &[u8], protected: bool) -> Framing          // NeedMore | Record(n) | Overflow
pub fn fragment(stream: &[u8], max: usize) -> Option<Vec<Vec<u8>>>
```

No public function has a precondition. A refusal is a return value: `seal` returns `None`
beyond SP 800-38D's length limits; `expand_label` and `derive_secret` return false, leaving the
output, for a label outside 1–249 bytes, a context over 255 bytes or an output over 48 bytes
(Expand is deliberately one HMAC block, which every derivation of this profile fits, KeyUpdate
included); a `Protection` refuses what RFC 9846 §5 forbids. A direction's transitions are:

## One direction's transitions

| Event | Sequence number | State | Result |
|---|---|---|---|
| successful seal / open | + 1 | active | the record / (type, content) |
| invalid seal request: type not 21, 22 or 23; empty handshake; alert not exactly 2 bytes; inner plaintext over 2^14 + 1 | unchanged | unchanged | `InvalidRecord` |
| send budget spent (2^24 seals under one key, below §5.5's 2^24.5) | unchanged | unchanged | `KeyLimit` |
| receive failure, checked in this order: outer type not 23 (`unexpected_message`); length field not the body's (`decode_error`); body over 2^14 + 256 (`record_overflow`, before decryption); AEAD failure (`bad_record_mac`); inner plaintext over 2^14 + 1 (`record_overflow`); no non-zero byte, unknown inner type, empty handshake or alert (`unexpected_message`); alert of 1 or over 2 bytes (`decode_error`) | unchanged | terminal | `Alert(..)` |
| receive at sequence number 2^64 − 1, once the header checks above have passed (checked before decryption) | unchanged | unchanged | `Exhausted` |
| anything on a terminal direction | unchanged | terminal | `Closed` |

`seals_left()` lets the caller close (the phase-1 profile has no KeyUpdate) while one record
is still allowed. These are the rules of one direction's record protection, not the whole of
RFC 9846's record layer; the handshake layer (D2) owns the rest:

- the budget and the sequence number belong to one `Protection`; a new one with the same key
  and IV starts again at 0, so uniqueness across instances and key epochs is the caller's, as
  is IV uniqueness for the stateless `aesgcm`;
- a well-formed 2-byte alert is delivered like any record (the sequence number advances); the
  caller interprets it (`close_notify`, `user_canceled`, fatal alerts);
- a terminal direction does not by itself end the connection: the caller must close both
  directions after an `Alert`, and dispose of the keys, which the terminal state keeps;
- `split_record` frames and classifies lengths only; `Overflow` is connection-fatal for the
  caller; the CCS window, the ban on interleaving inside a fragmented handshake message and
  record boundaries at key changes are the handshake layer's.
