"""An independent model of RFC 9846's key schedule (§7) and record protection (§5) over
Python's `cryptography` (OpenSSL), written from the RFC for the tests. It shares no code with
the Rattle twin or the library.
"""

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.exceptions import InvalidTag
import hashlib

HASH_LEN = 48
ZERO = bytes(HASH_LEN)


def hmac384(key, data):
    h = hmac.HMAC(key, hashes.SHA384())
    h.update(data)
    return h.finalize()


def extract(salt, ikm):
    """RFC 5869 §2.2. (cryptography's HKDF does extract-and-expand; HMAC is the extract.)"""
    return hmac384(salt, ikm)


def expand(prk, info, length):
    return HKDFExpand(hashes.SHA384(), length, info).derive(prk)


def hkdf_label(length, label, context):
    full = b"tls13 " + label
    return length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context


def expand_label(secret, label, context, length):
    return expand(secret, hkdf_label(length, label, context), length)


def derive_secret(secret, label, transcript_hash):
    return expand_label(secret, label, transcript_hash, HASH_LEN)


def schedule(shared, hello_hash, fin_hash):
    """The 1-RTT schedule without PSK: early, handshake, c hs, s hs, main, c ap, s ap, exp."""
    empty = hashlib.sha384(b"").digest()
    early = extract(ZERO, ZERO)
    hs = extract(derive_secret(early, b"derived", empty), shared)
    c_hs = derive_secret(hs, b"c hs traffic", hello_hash)
    s_hs = derive_secret(hs, b"s hs traffic", hello_hash)
    main = extract(derive_secret(hs, b"derived", empty), ZERO)
    c_ap = derive_secret(main, b"c ap traffic", fin_hash)
    s_ap = derive_secret(main, b"s ap traffic", fin_hash)
    exp = derive_secret(main, b"exp master", fin_hash)
    return [early, hs, c_hs, s_hs, main, c_ap, s_ap, exp]


def traffic(secret):
    return expand_label(secret, b"key", b"", 32), expand_label(secret, b"iv", b"", 12)


def finished(base, transcript_hash):
    key = expand_label(base, b"finished", b"", HASH_LEN)
    return key, hmac384(key, transcript_hash)


def next_secret(secret):
    return expand_label(secret, b"traffic upd", b"", HASH_LEN)


# Record protection (§5), as PLAN §4 freezes it. Seal errors: "closed", "invalid_record",
# "key_limit". Open errors: "alert:unexpected_message" (10), "alert:bad_record_mac" (20),
# "alert:record_overflow" (22), "alert:decode_error" (50), "closed", "exhausted".
MAX_PLAIN = 2 ** 14
MAX_INNER = 2 ** 14 + 1
MAX_CIPHER = 2 ** 14 + 256
SEAL_LIMIT = 2 ** 24
SEQ_LAST = 2 ** 64 - 1


def nonce(iv, seq):
    pad = seq.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(iv, pad))


class Direction:
    def __init__(self, key, iv, seq=0):
        self.key, self.iv, self.seq, self.closed = key, iv, seq, False

    def seals_left(self):
        return 0 if self.closed else max(SEAL_LIMIT - self.seq, 0)

    def close(self):
        self.closed = True

    def seal(self, ctype, content, padding):
        """The record (bytes), or an error name; a refusal changes nothing."""
        if self.closed:
            return "closed"
        if ctype not in (21, 22, 23):
            return "invalid_record"
        if ctype == 22 and not content:
            return "invalid_record"
        if ctype == 21 and len(content) != 2:
            return "invalid_record"
        inner = content + bytes([ctype]) + bytes(padding)
        if len(inner) > MAX_INNER:
            return "invalid_record"
        if self.seq >= SEAL_LIMIT:
            return "key_limit"
        length = len(inner) + 16
        header = bytes([23, 3, 3]) + length.to_bytes(2, "big")
        body = AESGCM(self.key).encrypt(nonce(self.iv, self.seq), inner, header)
        self.seq += 1
        return header + body

    def open(self, record):
        """(type, content), or an error name."""
        if self.closed:
            return "closed"
        header, body = record[:5], record[5:]
        result = self._open(header, body)
        if result == "exhausted":
            return result
        if isinstance(result, tuple):
            self.seq += 1
        else:
            self.closed = True
        return result

    def _open(self, header, body):
        if header[0] != 23:
            return "alert:unexpected_message"
        length = int.from_bytes(header[3:5], "big")
        if length != len(body):
            return "alert:decode_error"
        if length > MAX_CIPHER:
            return "alert:record_overflow"
        if self.seq >= SEQ_LAST:
            return "exhausted"
        try:
            inner = AESGCM(self.key).decrypt(nonce(self.iv, self.seq), body, header)
        except InvalidTag:
            return "alert:bad_record_mac"
        if len(inner) > MAX_INNER:
            return "alert:record_overflow"
        end = len(inner)
        while end > 0 and inner[end - 1] == 0:
            end -= 1
        if end == 0:
            return "alert:unexpected_message"
        ctype, content = inner[end - 1], inner[:end - 1]
        if ctype not in (21, 22, 23):
            return "alert:unexpected_message"
        if ctype in (21, 22) and not content:
            return "alert:unexpected_message"
        if ctype == 21 and len(content) != 2:
            return "alert:decode_error"
        return (ctype, content)


def show(result):
    """A result in the driver's words."""
    if isinstance(result, bytes):
        return result.hex()
    if isinstance(result, tuple):
        return f"{result[0]}:{result[1].hex() if result[1] else '-'}"
    return result


def split(buffer, protected):
    """split_record: "need", "record N" or "overflow"."""
    if len(buffer) < 5:
        return "need"
    length = int.from_bytes(buffer[3:5], "big")
    if length > (MAX_CIPHER if protected else MAX_PLAIN):
        return "overflow"
    if len(buffer) < 5 + length:
        return "need"
    return f"record {5 + length}"


def fragments(stream, size):
    """The stream cut into pieces of `size` bytes, the last shorter; none for an empty stream;
    None for size 0 or above 2^14."""
    if size == 0 or size > MAX_PLAIN:
        return None
    return [stream[i:i + size] for i in range(0, len(stream), size)]
