"""
NCMR-Cipher — ENCRYPTION TOOL
==============================
Formula:  TCM_K(X) = K · X · Φ₄(K)⁻¹   over GL(4, GF(2⁸))
Mode:     CTR  (works on any message length)
Output:   hex string  →  save to  encrypted_output.txt

Usage:
    python3 ncmr_encrypt.py
"""

import os, struct, hashlib

# ── GF(2^8) arithmetic ─────────────────────────────────────────
POLY = 0x11B

def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi: a ^= 0x1B
        b >>= 1
    return p

def _gf_pow(a, n):
    r, base = 1, a
    while n > 0:
        if n & 1: r = _gf_mul(r, base)
        base = _gf_mul(base, base)
        n >>= 1
    return r

MUL = [[_gf_mul(a,b) for b in range(256)] for a in range(256)]
INV = [_gf_pow(a, 254) for a in range(256)]
INV[0] = 0
PHI4 = [_gf_pow(a, 16) for a in range(256)]

def gmul(a,b): return MUL[a][b]
def ginv(a):   return INV[a]
def phi4(a):   return PHI4[a]

# ── 4×4 matrix over GF(2^8) ────────────────────────────────────
def mzero():  return [0]*16
def mident(): m=mzero(); [m.__setitem__(5*i,1) for i in range(4)]; return m

def mmul(A,B):
    C=mzero()
    for i in range(4):
        for j in range(4):
            s=0
            for k in range(4): s^=gmul(A[4*i+k],B[4*k+j])
            C[4*i+j]=s
    return C

def madd(A,B): return [a^b for a,b in zip(A,B)]
def mphi4(M):  return [phi4(v) for v in M]
def mtrans(M):
    T=mzero()
    for i in range(4):
        for j in range(4): T[4*j+i]=M[4*i+j]
    return T

def minv(M):
    m,inv=list(M),mident()
    for col in range(4):
        pr=next((r for r in range(col,4) if m[4*r+col]),None)
        if pr is None: raise ValueError("Singular matrix")
        if pr!=col:
            for j in range(4):
                m[4*col+j],m[4*pr+j]=m[4*pr+j],m[4*col+j]
                inv[4*col+j],inv[4*pr+j]=inv[4*pr+j],inv[4*col+j]
        ip=ginv(m[4*col+col])
        for j in range(4):
            m[4*col+j]=gmul(ip,m[4*col+j])
            inv[4*col+j]=gmul(ip,inv[4*col+j])
        for row in range(4):
            if row!=col and m[4*row+col]:
                f=m[4*row+col]
                for j in range(4):
                    m[4*row+j]^=gmul(f,m[4*col+j])
                    inv[4*row+j]^=gmul(f,inv[4*col+j])
    return inv

def mdet(M):
    m=list(M); d=1
    for col in range(4):
        pr=next((r for r in range(col,4) if m[4*r+col]),None)
        if pr is None: return 0
        if pr!=col:
            for j in range(4): m[4*col+j],m[4*pr+j]=m[4*pr+j],m[4*col+j]
        d=gmul(d,m[4*col+col]); ip=ginv(m[4*col+col])
        for row in range(col+1,4):
            if m[4*row+col]:
                f=gmul(m[4*row+col],ip)
                for j in range(4): m[4*row+j]^=gmul(f,m[4*col+j])
    return d

def mfrombytes(b):
    m=mzero()
    for j in range(4):
        for i in range(4): m[4*i+j]=b[4*j+i]
    return m

def mtobytes(M):
    b=bytearray(16)
    for j in range(4):
        for i in range(4): b[4*j+i]=M[4*i+j]
    return bytes(b)

def mregularize(M):
    return madd(M,mident()) if mdet(M)==0 else list(M)

# ── AES S-Box ──────────────────────────────────────────────────
def _build_sbox():
    s=[0]*256
    for i in range(256):
        b=ginv(i); r=0
        for bit in range(8):
            x=(b>>bit)&1
            for sh in [4,5,6,7]: x^=(b>>((bit+sh)%8))&1
            x^=(0x63>>bit)&1; r|=(x<<bit)
        s[i]=r
    return s

SBOX=_build_sbox()
def msbox(M): return [SBOX[v] for v in M]

# ── MDS diffusion matrix (AES MixColumns) ─────────────────────
_LR=[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
LMAT=[_LR[i][j] for i in range(4) for j in range(4)]
LINV=minv(LMAT)
LINV_T=mtrans(LINV)

def mdiffuse(M):  return mmul(mmul(LMAT,M),mtrans(LMAT))

# ── Companion matrix Sigma ─────────────────────────────────────
SIGMA=list(LMAT); SIGMA_INV=minv(SIGMA)

# ── Round constants (SHA-3 derived) ───────────────────────────
def _rc(n):
    return [mfrombytes(hashlib.sha3_256(f"NCMR-Cipher-RC-{i}".encode()).digest()[:16])
            for i in range(n)]
RC=_rc(21)

# ── TCM: Twisted Conjugation Map ──────────────────────────────
def tcm(K, X, p4Ki):
    """TCM_K(X) = K · X · Φ₄(K)⁻¹"""
    return mmul(mmul(K, X), p4Ki)

# ── NCDS Key Schedule ──────────────────────────────────────────
def ncds_step(K, rc):
    mid=mmul(mmul(SIGMA, mtrans(mphi4(K))), SIGMA_INV)
    return mregularize(madd(mmul(K,mid), rc))

def expand_key(key_bytes):
    kl=len(key_bytes)
    if kl==16: rounds=12
    elif kl==32: rounds=16
    else: raise ValueError("Key must be 16 or 32 bytes.")
    K0=mregularize(mfrombytes(key_bytes[:16]))
    if kl==32: Kp=mregularize(mfrombytes(key_bytes[16:]))
    else: Kp=mregularize(mfrombytes(hashlib.sha3_256(key_bytes).digest()[:16]))
    Kc=mregularize(madd(K0,Kp))
    rk=[Kc]
    for i in range(rounds): Kc=ncds_step(Kc,RC[i]); rk.append(Kc)
    p4i=[minv(mphi4(K)) for K in rk]
    return {"rk":rk,"p4i":p4i,"rounds":rounds}

# ── Block encryption ───────────────────────────────────────────
def encrypt_block(plain16, ks):
    rk,p4i,R=ks["rk"],ks["p4i"],ks["rounds"]
    S=madd(mfrombytes(plain16), rk[0])
    for r in range(1,R+1):
        S=tcm(rk[r],S,p4i[r])
        S=msbox(S)
        if r<R: S=mdiffuse(S)
        S=madd(S,RC[r])
    S=madd(S,rk[R])
    return mtobytes(S)

# ── CTR-mode encryption ────────────────────────────────────────
def ctr_encrypt(plaintext: bytes, key: bytes, nonce: bytes=None) -> bytes:
    if nonce is None: nonce=os.urandom(12)
    ks=expand_key(key)
    ct=bytearray()
    for i,off in enumerate(range(0,len(plaintext),16)):
        kb=encrypt_block(nonce+struct.pack(">I",i&0xFFFFFFFF),ks)
        chunk=plaintext[off:off+16]
        ct+=bytes(a^b for a,b in zip(chunk,kb))
    return nonce+bytes(ct)

# ── Key derivation from password ──────────────────────────────
def derive_key(password: str, salt: bytes=None):
    if salt is None: salt=os.urandom(16)
    key=hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, dklen=32)
    return key, salt

# ══════════════════════════════════════════════════════════════
#  MAIN — Encryption Interface
# ══════════════════════════════════════════════════════════════
def main():
    banner = "=" * 60
    print(banner)
    print("  NCMR-CIPHER  ·  ENCRYPTION")
    print("  TCM_K(X) = K · X · Φ₄(K)⁻¹  over GL(4, GF(2⁸))")
    print(banner)

    # ── Get message ───────────────────────────────────────────
    print("\n[1]  Enter the message to encrypt:")
    message = input("     > ").strip()
    if not message:
        print("     ✗  No message entered. Exiting.")
        return

    # ── Get password ──────────────────────────────────────────
    print("\n[2]  Enter encryption password (min 8 characters):")
    password = input("     > ").strip()
    if len(password) < 8:
        print("     ✗  Password too short (minimum 8 characters). Exiting.")
        return

    # ── Derive key ────────────────────────────────────────────
    print("\n[*]  Deriving 256-bit key via PBKDF2-SHA256 (200,000 rounds)...")
    key, salt = derive_key(password)

    # ── Encrypt ───────────────────────────────────────────────
    print("[*]  Encrypting with NCMR-256 (16 rounds, TCM round function)...")
    plaintext_bytes = message.encode("utf-8")
    encrypted       = ctr_encrypt(plaintext_bytes, key)

    # ── Build output payload: salt || encrypted ───────────────
    # Format:  "NCMR1:" + hex(salt) + ":" + hex(nonce+ciphertext)
    payload = "NCMR1:" + salt.hex() + ":" + encrypted.hex()

    # ── Save to file ──────────────────────────────────────────
    out_file = "encrypted_output.txt"
    with open(out_file, "w") as f:
        f.write(payload + "\n")

    # ── Display results ───────────────────────────────────────
    print(banner)
    print("  ENCRYPTION SUCCESSFUL")
    print(banner)
    print(f"\n  Original message : {message!r}")
    print(f"  Message length   : {len(plaintext_bytes)} bytes")
    print(f"  Salt (hex)       : {salt.hex()}")
    print(f"  Nonce (hex)      : {encrypted[:12].hex()}")
    print(f"  Ciphertext (hex) : {encrypted[12:].hex()}")
    print(f"\n  Full payload saved to  →  {out_file}")
    print(f"\n  Payload preview:")
    print(f"    {payload[:80]}...")
    print(f"\n  ⚠  Keep your password safe — it cannot be recovered.")
    print(banner)

if __name__ == "__main__":
    main()
