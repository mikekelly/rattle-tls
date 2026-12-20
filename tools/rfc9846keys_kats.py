"""Writes rfc9846/keys/lemmas/Kats.antt from tools/rfc9846keys_values.txt:
    python3 -I tools/rfc9846keys_kats.py tools/rfc9846keys_values.txt > rfc9846/keys/lemmas/Kats.antt"""

import sys
V = {}
for line in open(sys.argv[1]):
    k, v = line.split()
    V[k] = bytes.fromhex(v)
V['shared'] = bytes.fromhex('df4a291baa1eb7cfa6934b29b474baad2697e29f1f920dcc77c8a0a088447624')
def L(b): return '[ ' + ', '.join(str(x) for x in b) + ' ]'
out = []
out.append('''-- Known answers for the twin, each proved by `refl`: AnTT's kernel computes the twin on the
-- values. Unless a comment says otherwise, every value comes from a real TLS_AES_256_GCM_SHA384
-- session, The Illustrated TLS 1.3 Connection (syncsynchalt/illustrated-tls13 67adca0, MIT;
-- deterministic patched OpenSSL, classical X25519), whose secrets were checked against its
-- keylog by an independent Python model; testdata/illustrated-tls13/ holds its captures and
-- keylog. The values are pinned in docs/PLAN.md and tests/illustrated.py.
--
-- The three contexts that a schedule most easily confuses are all pinned here: the `derived`
-- steps hash the empty string (kat-derived-early, kat-handshake_secret, kat-main_secret), the
-- last Extract takes 48 zero bytes (kat-main_secret), and `key`, `iv`, `finished` and
-- `traffic upd` take the empty context (kat-traffic_key, kat-traffic_iv, the Finished KATs,
-- kat-next_traffic_secret).
--
-- Transcript hashes (SHA-384 of the handshake messages without record headers, RFC 9846 §4.1),
-- from the captures: hello_hash = ClientHello ‖ ServerHello; handshake_hash = ClientHello …
-- server Finished; certificate_verify_hash = ClientHello … server CertificateVerify.

from native.List use replicate
from std.List use List, [], ◌∷◌
from std.Path use refl, ◌≡◌
from Rattle.rfc9846keys.specs.Hkdf use hkdf_expand, hkdf_extract
from Rattle.rfc9846keys.specs.KeySchedule use
    derive_secret_h, derived, early_secret, finished_key, handshake_secret, label_c_ap_traffic,
    label_c_hs_traffic, label_exp_master, label_s_ap_traffic, label_s_hs_traffic, main_secret,
    next_traffic_secret, traffic_iv, traffic_key, verify_data_h
''')
def const(name, key, comment):
    out.append(f'-- {comment}\nabbrev pub {name} : List ℕ\n{name} = {L(V[key])}\n')
out[-1] += 'from Prim.Native.Nat use ℕ\n'
const('shared_secret', 'shared', 'The X25519 shared secret.')
const('hello_hash', 'hello', 'SHA-384(ClientHello ‖ ServerHello).')
const('handshake_hash', 'hs_hash', 'SHA-384(ClientHello … server Finished).')
const('certificate_verify_hash', 'cv_hash', 'SHA-384(ClientHello … server CertificateVerify), computed from the captures.')
const('early', 'early', 'Early Secret.')
const('derived_early', 'derived', 'Derive-Secret(Early Secret, "derived", "").')
const('handshake', 'hs', 'Handshake Secret.')
const('server_hs_traffic', 'shs', 'server_handshake_traffic_secret.')
const('client_hs_traffic', 'chs', 'client_handshake_traffic_secret.')
const('main', 'main', 'Main Secret.')
const('server_ap_traffic', 'sap', 'server_application_traffic_secret_0.')
def kat(name, comment, stmt, val, unfold=True):
    u = '\nunfolding replicate'
    out.append(f'-- {comment}\npub {name} : {stmt} ≡ {L(val)}{u}\n{name} = refl\n')
kat('kat-early_secret', 'Early Secret = HKDF-Extract(0, 0) (§7.1).', 'early_secret', V['early'])
kat('kat-derived-early', 'Derive-Secret(Early Secret, "derived", ""): the context is SHA-384 of the empty string.', 'derived early', V['derived'])
kat('kat-extract-handshake', 'Handshake Secret = HKDF-Extract(derived, shared secret).', 'hkdf_extract derived_early shared_secret', V['hs'], False)
kat('kat-handshake_secret', 'The whole chain from the shared secret to the Handshake Secret.', 'handshake_secret shared_secret', V['hs'])
kat('kat-client_handshake_traffic_secret', 'Derive-Secret(Handshake Secret, "c hs traffic", ClientHello…ServerHello).', 'derive_secret_h handshake label_c_hs_traffic hello_hash', V['chs'], False)
kat('kat-server_handshake_traffic_secret', 'Derive-Secret(Handshake Secret, "s hs traffic", ClientHello…ServerHello).', 'derive_secret_h handshake label_s_hs_traffic hello_hash', V['shs'], False)
kat('kat-main_secret', 'Main Secret = HKDF-Extract(Derive-Secret(Handshake Secret, "derived", ""), 0).', 'main_secret handshake', V['main'])
kat('kat-client_application_traffic_secret', 'Derive-Secret(Main Secret, "c ap traffic", ClientHello…server Finished).', 'derive_secret_h main label_c_ap_traffic handshake_hash', V['cap'], False)
kat('kat-server_application_traffic_secret', 'Derive-Secret(Main Secret, "s ap traffic", ClientHello…server Finished).', 'derive_secret_h main label_s_ap_traffic handshake_hash', V['sap'], False)
kat('kat-exporter_secret', 'Derive-Secret(Main Secret, "exp master", ClientHello…server Finished).', 'derive_secret_h main label_exp_master handshake_hash', V['exp'], False)
kat('kat-traffic_key', 'The server handshake write key (§7.3), 32 bytes.', 'traffic_key server_hs_traffic', V['key'], False)
kat('kat-traffic_iv', 'The server handshake write IV (§7.3), 12 bytes.', 'traffic_iv server_hs_traffic', V['iv'], False)
kat('kat-server-finished', "The server Finished's verify_data (§4.5.3), BaseKey server_handshake_traffic_secret; the value is the body of the trace's server Finished.", 'verify_data_h (finished_key server_hs_traffic) certificate_verify_hash', V['vd'], False)
kat('kat-client-finished', "The client Finished's verify_data (§4.5.3), BaseKey client_handshake_traffic_secret, no client authentication; the value is the body of the trace's client Finished.", 'verify_data_h (finished_key client_hs_traffic) handshake_hash', V['client_vd'], False)
kat('kat-next_traffic_secret', 'server_application_traffic_secret_1 (§7.2). The trace has no KeyUpdate: this value is from an independent Python model (hashlib and hmac of the standard library), not from the trace.', 'next_traffic_secret server_ap_traffic', V['upd'], False)
info = V['info']
kat('kat-hkdf_expand-three-blocks', 'The general HKDF-Expand (RFC 5869 §2.3) over three blocks, L = 100, PRK the Early Secret and info the ASCII "rattle-tls hkdf_expand, three blocks"; the value is from `cryptography` 46.0.5 HKDFExpand(SHA384). It pins T(2) and T(3), which the code never computes.', f'hkdf_expand early {L(info)} 100', V['expand100'], False)
print('\n'.join(out), end='')
