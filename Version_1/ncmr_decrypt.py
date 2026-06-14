"""
NCMR-Cipher — DECRYPTION TOOL
==============================
Formula:  TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)   over GL(4, GF(2⁸))
Input:    reads  encrypted_output.txt  (produced by ncmr_encrypt.py)

Usage:
    python3 ncmr_decrypt.py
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

# ── AES S-Box (forward + inverse) ─────────────────────────────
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
INV_SBOX=[0]*256
for i,v in enumerate(SBOX): INV_SBOX[v]=i

def minvsbox(M): return [INV_SBOX[v] for v in M]

# ── MDS diffusion (inverse) ────────────────────────────────────
_LR=[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
LMAT=[_LR[i][j] for i in range(4) for j in range(4)]
LINV=minv(LMAT)
LINV_T=mtrans(LINV)

def minvdiffuse(M): return mmul(mmul(LINV,M),LINV_T)

# ── Companion matrix ───────────────────────────────────────────
SIGMA=list(LMAT); SIGMA_INV=minv(SIGMA)

# ── Round constants ────────────────────────────────────────────
def _rc(n):
    return [mfrombytes(hashlib.sha3_256(f"NCMR-Cipher-RC-{i}".encode()).digest()[:16])
            for i in range(n)]
RC=_rc(21)

# ── Inverse TCM ────────────────────────────────────────────────
def tcm_inv(K, Y, Ki, p4K):
    """TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)"""
    return mmul(mmul(Ki, Y), p4K)

# ── NCDS Key Schedule (same as encryption) ────────────────────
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
    p4  =[mphi4(K) for K in rk]
    Ki  =[minv(K)  for K in rk]
    return {"rk":rk,"p4":p4,"Ki":Ki,"rounds":rounds}

# ── Block decryption ───────────────────────────────────────────
def decrypt_block(cipher16, ks):
    rk,p4,Ki,R=ks["rk"],ks["p4"],ks["Ki"],ks["rounds"]
    S=madd(mfrombytes(cipher16), rk[R])
    for r in range(R,0,-1):
        S=madd(S,RC[r])
        if r<R: S=minvdiffuse(S)
        S=minvsbox(S)
        S=tcm_inv(rk[r],S,Ki[r],p4[r])
    S=madd(S,rk[0])
    return mtobytes(S)

# ── CTR-mode (encrypt block used as keystream) ─────────────────
def _enc_block_for_ctr(plain16, ks):
    """Forward block encryption — used to generate CTR keystream."""
    from ncmr_decrypt import decrypt_block  # same module, just re-use
    # CTR uses forward encryption for both enc and dec
    # We need encrypt_block here — replicate it inline
    rk,R=ks["rk"],ks["rounds"]
    p4i=[minv(p) for p in ks["p4"]]   # phi4(K)^{-1}
    S=madd(mfrombytes(plain16), rk[0])
    for r in range(1,R+1):
        # TCM forward
        S=mmul(mmul(rk[r],S),p4i[r])
        S=[SBOX[v] for v in S]
        if r<R: S=mmul(mmul(LMAT,S),mtrans(LMAT))
        S=madd(S,RC[r])
    S=madd(S,rk[R])
    return mtobytes(S)

def ctr_decrypt(data: bytes, key: bytes) -> bytes:
    """CTR-mode decryption (symmetric with encryption)."""
    nonce, ct = data[:12], data[12:]
    ks = expand_key(key)
    # Build phi4_inv for forward encryption (CTR keystream)
    p4i = [minv(mphi4(K)) for K in ks["rk"]]
    ks_fwd = {**ks, "p4i": p4i}   # augment with forward precomputation

    pt = bytearray()
    for i, off in enumerate(range(0, len(ct), 16)):
        ctr_block = nonce + struct.pack(">I", i & 0xFFFFFFFF)
        kb = _forward_encrypt_block(ctr_block, ks, p4i)
        chunk = ct[off:off+16]
        pt += bytes(a ^ b for a, b in zip(chunk, kb))
    return bytes(pt)

def _forward_encrypt_block(plain16, ks, p4i):
    rk, R = ks["rk"], ks["rounds"]
    S = madd(mfrombytes(plain16), rk[0])
    for r in range(1, R+1):
        S = mmul(mmul(rk[r], S), p4i[r])
        S = [SBOX[v] for v in S]
        if r < R:
            S = mmul(mmul(LMAT, S), mtrans(LMAT))
        S = madd(S, RC[r])
    S = madd(S, rk[R])
    return mtobytes(S)

# ── Key derivation (must match encrypt) ───────────────────────
def derive_key(password: str, salt: bytes):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, dklen=32)

# ── Parse payload ──────────────────────────────────────────────
def parse_payload(text: str):
    text = text.strip()
    if not text.startswith("NCMR1:"):
        raise ValueError("Unrecognised format. Expected file from ncmr_encrypt.py.")
    parts = text.split(":")
    if len(parts) != 3:
        raise ValueError("Malformed payload — expected NCMR1:<salt>:<data>.")
    salt = bytes.fromhex(parts[1])
    data = bytes.fromhex(parts[2])
    return salt, data

# ══════════════════════════════════════════════════════════════
#  MAIN — Decryption Interface
# ══════════════════════════════════════════════════════════════
def main():
    banner = "=" * 60
    print(banner)
    print("  NCMR-CIPHER  ·  DECRYPTION")
    print("  TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)  over GL(4, GF(2⁸))")
    print(banner)

    # ── Locate input file ─────────────────────────────────────
    default_file = "encrypted_output.txt"
    print(f"\n[1]  Input file  (press Enter to use '{default_file}'):")
    fname = input("     > ").strip() or default_file

    if not os.path.isfile(fname):
        print(f"     ✗  File not found: {fname}")
        return

    with open(fname, "r") as f:
        raw = f.read().strip()

    print(f"     ✓  Loaded: {fname}")

    # ── Parse payload ─────────────────────────────────────────
    try:
        salt, encrypted = parse_payload(raw)
    except ValueError as e:
        print(f"     ✗  {e}")
        return

    print(f"     Salt   : {salt.hex()}")
    print(f"     Nonce  : {encrypted[:12].hex()}")
    print(f"     Cipher : {encrypted[12:].hex()}")

    # ── Get password ──────────────────────────────────────────
    print("\n[2]  Enter decryption password:")
    password = input("     > ").strip()
    if not password:
        print("     ✗  No password entered. Exiting.")
        return

    # ── Derive key ────────────────────────────────────────────
    print("\n[*]  Deriving key via PBKDF2-SHA256 (200,000 rounds)...")
    key = derive_key(password, salt)

    # ── Decrypt ───────────────────────────────────────────────
    print("[*]  Decrypting with NCMR-256 inverse round function...")
    ks  = expand_key(key)
    p4i = [minv(mphi4(K)) for K in ks["rk"]]

    try:
        plaintext_bytes = ctr_decrypt(encrypted, key)
        message = plaintext_bytes.decode("utf-8")
    except (UnicodeDecodeError, Exception) as e:
        print(f"\n     ✗  Decryption failed — wrong password or corrupted file.")
        print(f"        ({type(e).__name__}: {e})")
        return

    # ── Display ───────────────────────────────────────────────
    print(banner)
    print("  DECRYPTION SUCCESSFUL")
    print(banner)
    print(f"\n  Recovered message:")
    print(f"\n      {message}\n")
    print(f"  Message length : {len(plaintext_bytes)} bytes")
    print(banner)

if __name__ == "__main__":
    main()
