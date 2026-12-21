"""An independent model of the RFC 9846 schedule over Python's stdlib hmac/hashlib, which
produced tools/rfc9846keys_values.txt (python3 -I tools/rfc9846keys_model.py > values)."""

import hashlib, hmac, os, sys
C=os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','testdata','illustrated-tls13','caps','')
r=lambda n: open(C+n,'rb').read()
H=lambda m: hashlib.sha384(m).digest()
def ext(prk, info): return hmac.new(prk, info+b'\x01', hashlib.sha384).digest()
def lab(l, label, ctx): 
    full=b'tls13 '+label
    return l.to_bytes(2,'big')+bytes([len(full)])+full+bytes([len(ctx)])+ctx
def el(s,label,ctx,l): return ext(s,lab(l,label,ctx))[:l]
def extract(salt,ikm): return hmac.new(salt,ikm,hashlib.sha384).digest()
z=bytes(48)
ch=r('clienthello')[5:]; sh=r('serverhello')[5:]
ee=r('serverextensions')[:-1]; cert=r('servercert')[:-1]; cv=r('servercertverify')[:-1]; sf=r('serverfinished')[:-1]
hello=H(ch+sh); hs_hash=H(ch+sh+ee+cert+cv+sf); cv_hash=H(ch+sh+ee+cert+cv)
shared=bytes.fromhex('df4a291baa1eb7cfa6934b29b474baad2697e29f1f920dcc77c8a0a088447624')
early=extract(z,z); derived=el(early,b'derived',H(b''),48)
hs=extract(derived,shared); chs=el(hs,b'c hs traffic',hello,48); shs=el(hs,b's hs traffic',hello,48)
d2=el(hs,b'derived',H(b''),48); main=extract(d2,z)
cap=el(main,b'c ap traffic',hs_hash,48); sap=el(main,b's ap traffic',hs_hash,48); exp=el(main,b'exp master',hs_hash,48)
key=el(shs,b'key',b'',32); iv=el(shs,b'iv',b'',12)
fk=el(shs,b'finished',b'',48); vd=hmac.new(fk,cv_hash,hashlib.sha384).digest()
upd=el(sap,b'traffic upd',b'',48)
for n,v in [('hello',hello),('hs_hash',hs_hash),('cv_hash',cv_hash),('empty',H(b'')),('early',early),('derived',derived),('hs',hs),('chs',chs),('shs',shs),('derived2',d2),('main',main),('cap',cap),('sap',sap),('exp',exp),('key',key),('iv',iv),('fk',fk),('vd',vd),('sf_body',sf[4:]),('upd',upd)]:
    print(n, v.hex())
cf=r('clientfinished')[:-1]
print('cf_body', cf.hex())
cvd=hmac.new(el(chs,b'finished',b'',48),hs_hash,hashlib.sha384).digest()
print('client_vd', cvd.hex())
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hashes
info=b'rattle-tls hkdf_expand, three blocks'
print('expand100', HKDFExpand(hashes.SHA384(), 100, info).derive(early).hex())
print('info', info.hex())
