"""The independent AES-256 model (stdlib only) that generated fips197/lemmas/Kats.antt's A.3
expanded-key words, kept for reproducibility. Checked against FIPS 197 C.3, AESAVS entries and
`cryptography` on random keys before use."""

def xt(b): return ((b<<1)^0x1b)&0xff if b&0x80 else b<<1
def gm(a,b):
    r=0
    for i in range(8):
        if b&1: r^=a
        a=xt(a); b>>=1
    return r
def inv(b):
    r=1
    for _ in range(254): r=gm(r,b)
    return r if b else 0
def sb(b):
    x=inv(b); o=0
    for i in range(8):
        bit=((x>>i)^(x>>((i+4)%8))^(x>>((i+5)%8))^(x>>((i+6)%8))^(x>>((i+7)%8))^(0x63>>i))&1
        o|=bit<<i
    return o
S=[sb(b) for b in range(256)]
RC=[1,2,4,8,0x10,0x20,0x40,0x80,0x1b,0x36]
def expand(key):
    w=[list(key[4*i:4*i+4]) for i in range(8)]
    for i in range(8,60):
        t=w[i-1][:]
        if i%8==0: t=[S[x] for x in t[1:]+t[:1]]; t[0]^=RC[i//8-1]
        elif i%8==4: t=[S[x] for x in t]
        w.append([a^b for a,b in zip(w[i-8],t)])
    return [b for x in w for b in x]
def enc(rk,p):
    s=[a^b for a,b in zip(p,rk[:16])]
    for r in range(1,15):
        s=[S[x] for x in s]
        s=[s[(i%4)+4*((i//4+i%4)%4)] for i in range(16)]
        if r<14:
            n=[]
            for c in range(4):
                a=s[4*c:4*c+4]
                n+= [xt(a[0])^xt(a[1])^a[1]^a[2]^a[3], a[0]^xt(a[1])^xt(a[2])^a[2]^a[3], a[0]^a[1]^xt(a[2])^xt(a[3])^a[3], xt(a[0])^a[0]^a[1]^a[2]^xt(a[3])]
            s=n
        s=[a^b for a,b in zip(s,rk[16*r:16*r+16])]
    return s
