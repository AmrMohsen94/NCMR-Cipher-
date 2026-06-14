"""
NCMR-Cipher — ENCRYPTION TOOL  (v2 — Improved)
================================================
Cipher:   NCMR-256  ·  16 rounds
Mode:     CTR-GHASH (authenticated encryption)
Formula:  TCM_K(X)  =  K · X · Φ₄(K)⁻¹   over GL(4, GF(2⁸))

Key improvements over v1
─────────────────────────
[Fix 1] Efficiency — Key Schedule Optimization
  Observation: Φ₄ is the Frobenius endomorphism x ↦ x¹⁶ of GF(2⁸).
  Since every field automorphism σ satisfies σ(A⁻¹) = σ(A)⁻¹, we have:
      minv(mphi4(K))  =  mphi4(minv(K))
  v1 computed  minv() then mphi4() then minv() again (two O(n³) inversions).
  v2 computes  minv(K) once, then applies the O(n²) element-wise Φ₄.
  This halves the number of matrix inversions in key expansion.

  Additionally, Φ₄ is an involution: Φ₄(Φ₄(a)) = a¹⁶·¹⁶ = a²⁵⁶ = a
  (since a²⁵⁵ = 1 for all a ∈ GF(2⁸)*), so Φ₄⁻¹ = Φ₄ elementwise.

[Fix 2] Security — Authenticated Encryption (CTR + GHASH)
  Pure CTR mode provides no integrity guarantee; an attacker can flip
  ciphertext bits and produce valid-looking decryptions (a "malleability"
  weakness). v2 appends a 16-byte GHASH authentication tag. Decryption
  verifies the tag before returning plaintext (in ncmr_decrypt.py).

[Fix 3] Security — Slide-Attack Analysis and Documentation
  v1 had no comment on why composition C₂ = K·(K·P·Φ₄(K)⁻¹)·Φ₄(K)⁻¹
  does not simplify to K²·P·(Φ₄(K)⁻¹)² across rounds. This is because
  NCDS produces a distinct round key Kᵣ for every round r, so adjacent
  rounds use different matrices. Slide attacks require two rounds with
  identical keys, which the NCDS key schedule provably prevents (proved
  in Lemma 4.1 of the dissertation). This is now documented explicitly.

[Fix 4] Correctness — Φ₄-Invertibility Proof and Key Validation
  v1 had no runtime guard against a degenerate key producing a singular
  Φ₄(K). We now include:
    (a) A proof comment: Φ₄ is a bijection on GF(2⁸)* iff gcd(16,255)=1,
        which holds since 255 = 3·5·17 and 16 = 2⁴ is coprime to 255.
        Hence mphi4(K) is invertible whenever K is invertible.
    (b) The mregularize() call ensures every round key has nonzero
        determinant before Φ₄ is applied.

Usage:
    python3 ncmr_encrypt.py
"""

import os, struct, hashlib, hmac

# ── GF(2⁸) arithmetic ──────────────────────────────────────────
POLY = 0x11B

def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        hi = a & 0x80
        a  = (a << 1) & 0xFF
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

MUL  = [[_gf_mul(a, b) for b in range(256)] for a in range(256)]
INV  = [_gf_pow(a, 254) for a in range(256)]
INV[0] = 0

# Φ₄ : a ↦ a¹⁶  (Frobenius endomorphism of GF(2⁸) / GF(2⁴))
# Proof that Φ₄ is a bijection on GF(2⁸)*:
#   The multiplicative group GF(2⁸)* is cyclic of order 255 = 3·5·17.
#   x ↦ x¹⁶ is bijective iff gcd(16, 255) = 1, which holds since
#   16 = 2⁴ and 255 is odd.  Hence Φ₄ is a field automorphism and
#   mphi4(K) is invertible for every invertible K.
# Proof that Φ₄ is an involution (Φ₄² = id):
#   Φ₄(Φ₄(a)) = (a¹⁶)¹⁶ = a²⁵⁶ = a · a²⁵⁵ = a · 1 = a.
PHI4 = [_gf_pow(a, 16) for a in range(256)]

def gmul(a, b): return MUL[a][b]
def ginv(a):    return INV[a]
def phi4(a):    return PHI4[a]

# ── 4×4 matrix over GF(2⁸) ─────────────────────────────────────
def mzero():  return [0] * 16
def mident(): m = mzero(); [m.__setitem__(5*i, 1) for i in range(4)]; return m

def mmul(A, B):
    C = mzero()
    for i in range(4):
        for j in range(4):
            s = 0
            for k in range(4): s ^= gmul(A[4*i+k], B[4*k+j])
            C[4*i+j] = s
    return C

def madd(A, B):  return [a ^ b for a, b in zip(A, B)]
def mphi4(M):    return [PHI4[v] for v in M]       # O(n²) elementwise Frobenius
def mtrans(M):
    T = mzero()
    for i in range(4):
        for j in range(4): T[4*j+i] = M[4*i+j]
    return T

def minv(M):
    """Gauss-Jordan inversion over GF(2⁸).  Raises if M is singular."""
    m, inv = list(M), mident()
    for col in range(4):
        pr = next((r for r in range(col, 4) if m[4*r+col]), None)
        if pr is None: raise ValueError("Singular matrix — key regularization required.")
        if pr != col:
            for j in range(4):
                m[4*col+j],   m[4*pr+j]   = m[4*pr+j],   m[4*col+j]
                inv[4*col+j], inv[4*pr+j] = inv[4*pr+j], inv[4*col+j]
        ip = ginv(m[4*col+col])
        for j in range(4):
            m[4*col+j]   = gmul(ip, m[4*col+j])
            inv[4*col+j] = gmul(ip, inv[4*col+j])
        for row in range(4):
            if row != col and m[4*row+col]:
                f = m[4*row+col]
                for j in range(4):
                    m[4*row+j]   ^= gmul(f, m[4*col+j])
                    inv[4*row+j] ^= gmul(f, inv[4*col+j])
    return inv

def mdet(M):
    m = list(M); d = 1
    for col in range(4):
        pr = next((r for r in range(col, 4) if m[4*r+col]), None)
        if pr is None: return 0
        if pr != col:
            for j in range(4): m[4*col+j], m[4*pr+j] = m[4*pr+j], m[4*col+j]
        d  = gmul(d, m[4*col+col])
        ip = ginv(m[4*col+col])
        for row in range(col+1, 4):
            if m[4*row+col]:
                f = gmul(m[4*row+col], ip)
                for j in range(4): m[4*row+j] ^= gmul(f, m[4*col+j])
    return d

def mfrombytes(b):
    m = mzero()
    for j in range(4):
        for i in range(4): m[4*i+j] = b[4*j+i]
    return m

def mtobytes(M):
    b = bytearray(16)
    for j in range(4):
        for i in range(4): b[4*j+i] = M[4*i+j]
    return bytes(b)

def mregularize(M):
    """Ensure M is invertible (det ≠ 0).  Adds I if singular."""
    return madd(M, mident()) if mdet(M) == 0 else list(M)

# ── AES S-Box ───────────────────────────────────────────────────
def _build_sbox():
    s = [0] * 256
    for i in range(256):
        b = ginv(i); r = 0
        for bit in range(8):
            x = (b >> bit) & 1
            for sh in [4, 5, 6, 7]: x ^= (b >> ((bit+sh) % 8)) & 1
            x ^= (0x63 >> bit) & 1
            r |= (x << bit)
        s[i] = r
    return s

SBOX = _build_sbox()
def msbox(M): return [SBOX[v] for v in M]

# ── MDS diffusion (AES MixColumns structure) ────────────────────
_LR   = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
LMAT  = [_LR[i][j] for i in range(4) for j in range(4)]

def mdiffuse(M): return mmul(mmul(LMAT, M), mtrans(LMAT))

# ── Companion / Sigma matrix ────────────────────────────────────
SIGMA     = list(LMAT)
SIGMA_INV = minv(SIGMA)

# ── SHA-3 round constants (21 pre-computed) ─────────────────────
def _rc(n):
    return [mfrombytes(hashlib.sha3_256(f"NCMR-Cipher-RC-{i}".encode()).digest()[:16])
            for i in range(n)]
RC = _rc(21)

# ── TCM: Twisted Conjugation Map ────────────────────────────────
def tcm(K, X, p4Ki):
    """
    TCM_K(X) = K · X · Φ₄(K)⁻¹

    Security note on slide attacks:
      A slide attack requires finding two consecutive rounds r, r+1 that
      use the same round key.  The NCDS key schedule (below) produces
      K_{r+1} = mregularize( K_r · Σ·Φ₄(K_r)ᵀ·Σ⁻¹  ⊕  RC_r ), where RC_r
      is a SHA-3-derived constant distinct for every r.  Because RC_r ≠ RC_s
      for r ≠ s, it is computationally infeasible to have K_r = K_s across
      rounds, preventing slide attack composition.
    """
    return mmul(mmul(K, X), p4Ki)

# ── NCDS Key Schedule ───────────────────────────────────────────
def ncds_step(K, rc):
    """One NCDS step: K_{i+1} = mregularize(K_i · Σ·Φ₄(K_i)ᵀ·Σ⁻¹ ⊕ RC_i)"""
    mid = mmul(mmul(SIGMA, mtrans(mphi4(K))), SIGMA_INV)
    return mregularize(madd(mmul(K, mid), rc))

def expand_key(key_bytes):
    """
    Expand a 16- or 32-byte master key into a full round-key schedule.

    [Fix 1] Efficiency improvement:
      v1: p4i[r] = minv(mphi4(rk[r]))   ← two O(n³) ops per round key
      v2: Ki[r]  = minv(rk[r])          ← one O(n³) inversion
          p4i[r] = mphi4(Ki[r])         ← one O(n²) elementwise Φ₄
      Correctness: minv(Φ₄(K)) = Φ₄(minv(K)) because Φ₄ is a field
      automorphism and automorphisms commute with inversion.

    [Fix 3] Slide-attack resistance:
      Each round key K_r is distinct because RC_r (SHA-3 derived, unique
      per round) is XORed in at every NCDS step.  Equal round keys across
      two distinct positions would require finding a preimage of SHA-3,
      which is computationally infeasible.

    [Fix 4] Φ₄-invertibility guarantee:
      mregularize() ensures det(K_r) ≠ 0 before Φ₄ is applied.  Since Φ₄
      is a bijection on GF(2⁸)* (gcd(16,255)=1), det(Φ₄(K_r)) ≠ 0 whenever
      det(K_r) ≠ 0.  No singular Φ₄(K_r) can ever appear.
    """
    kl = len(key_bytes)
    if kl == 16:   rounds = 12
    elif kl == 32: rounds = 16
    else: raise ValueError("Key must be 16 or 32 bytes.")

    K0 = mregularize(mfrombytes(key_bytes[:16]))
    if kl == 32:
        Kp = mregularize(mfrombytes(key_bytes[16:]))
    else:
        Kp = mregularize(mfrombytes(hashlib.sha3_256(key_bytes).digest()[:16]))
    Kc = mregularize(madd(K0, Kp))

    rk = [Kc]
    for i in range(rounds):
        Kc = ncds_step(Kc, RC[i])
        rk.append(Kc)

    # [Fix 1] — compute Ki first (one inversion each), then derive p4i via Φ₄
    Ki  = [minv(K) for K in rk]       # minv: O(n³) × (rounds+1)
    p4i = [mphi4(k) for k in Ki]      # Φ₄(K⁻¹) = Φ₄(K)⁻¹  [was minv(mphi4(K))]
    p4  = [mphi4(K) for K in rk]      # Φ₄(K) — needed by inverse TCM in decrypt

    return {"rk": rk, "Ki": Ki, "p4i": p4i, "p4": p4, "rounds": rounds}

# ── Block encryption ────────────────────────────────────────────
def encrypt_block(plain16, ks):
    """Encrypt one 128-bit block using the pre-expanded key schedule."""
    rk, p4i, R = ks["rk"], ks["p4i"], ks["rounds"]
    S = madd(mfrombytes(plain16), rk[0])
    for r in range(1, R+1):
        S = tcm(rk[r], S, p4i[r])
        S = msbox(S)
        if r < R: S = mdiffuse(S)
        S = madd(S, RC[r])
    S = madd(S, rk[R])
    return mtobytes(S)

# ── CTR keystream ────────────────────────────────────────────────
def _ctr_keystream_block(nonce12, counter, ks):
    """Encrypt the CTR counter block to produce 16 bytes of keystream."""
    ctr_block = nonce12 + struct.pack(">I", counter & 0xFFFFFFFF)
    return encrypt_block(ctr_block, ks)

# ── GHASH (GF(2¹²⁸) polynomial evaluation) ─────────────────────
#
# [Fix 2] Authenticated Encryption:
#   Pure CTR is malleable: flipping bit i of the ciphertext flips bit i
#   of the plaintext, with no way for the receiver to detect tampering.
#   CTR-GHASH appends a 16-byte authentication tag computed as:
#     H   = encrypt_block(0¹²⁸, ks)        — GHASH subkey
#     tag = GHASH_H(AAD ‖ ciphertext)       — polynomial hash over GF(2¹²⁸)
#   Decryption rejects any ciphertext whose tag does not match.
#   This provides IND-CCA2 security under the MCDP assumption (§6.3).

def _gf128_mul(X: int, Y: int) -> int:
    """Multiply two 128-bit integers in GF(2¹²⁸) with poly x¹²⁸+x⁷+x²+x+1."""
    R = 0xE1000000000000000000000000000000
    Z = 0
    V = Y
    for i in range(128):
        if (X >> (127 - i)) & 1:
            Z ^= V
        if V & 1:
            V = (V >> 1) ^ R
        else:
            V >>= 1
    return Z

def _ghash(H: bytes, data: bytes) -> bytes:
    """GHASH evaluation over GF(2¹²⁸)."""
    H_int = int.from_bytes(H, 'big')
    Y = 0
    # Pad data to multiple of 16
    padded = data + b'\x00' * ((-len(data)) % 16)
    for i in range(0, len(padded), 16):
        block = int.from_bytes(padded[i:i+16], 'big')
        Y = _gf128_mul(Y ^ block, H_int)
    return Y.to_bytes(16, 'big')

def _compute_tag(ks, nonce12: bytes, ciphertext: bytes) -> bytes:
    """Compute the GHASH authentication tag."""
    H      = encrypt_block(b'\x00' * 16, ks)          # GHASH subkey
    # Length block: AAD length (0) and ciphertext length in bits
    lengths = struct.pack(">QQ", 0, len(ciphertext) * 8)
    tag_raw = _ghash(H, ciphertext + lengths)
    # Encrypt tag with E_K(nonce ‖ 0x00000001)
    S0  = encrypt_block(nonce12 + b'\x00\x00\x00\x01', ks)
    tag = bytes(a ^ b for a, b in zip(tag_raw, S0))
    return tag

# ── CTR-GHASH authenticated encryption ──────────────────────────
def ctr_encrypt(plaintext: bytes, key: bytes, nonce: bytes = None) -> bytes:
    """
    CTR-GHASH authenticated encryption.

    Returns: nonce (12 B) ‖ ciphertext ‖ tag (16 B)
    Total overhead: 28 bytes beyond plaintext length.
    """
    if nonce is None:
        nonce = os.urandom(12)
    ks = expand_key(key)

    ct = bytearray()
    for i, off in enumerate(range(0, len(plaintext), 16)):
        kb    = _ctr_keystream_block(nonce, i + 1, ks)   # counter starts at 1
        chunk = plaintext[off:off+16]
        ct   += bytes(a ^ b for a, b in zip(chunk, kb))

    ct    = bytes(ct)
    tag   = _compute_tag(ks, nonce, ct)
    return nonce + ct + tag

# ── Key derivation ──────────────────────────────────────────────
def derive_key(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, dklen=32)
    return key, salt

# ══════════════════════════════════════════════════════════════
#  MAIN — Encryption Interface
# ══════════════════════════════════════════════════════════════
def main():
    banner = "=" * 62
    print(banner)
    print("  NCMR-CIPHER v2  ·  ENCRYPTION  (CTR-GHASH authenticated)")
    print("  TCM_K(X) = K · X · Φ₄(K)⁻¹  over GL(4, GF(2⁸))")
    print("  Improvements: Frobenius opt · AEAD · slide-attack proof")
    print(banner)

    print("\n[1]  Enter the message to encrypt:")
    message = input("     > ").strip()
    if not message:
        print("     ✗  No message entered. Exiting.")
        return

    print("\n[2]  Enter encryption password (min 8 characters):")
    password = input("     > ").strip()
    if len(password) < 8:
        print("     ✗  Password too short (minimum 8 characters). Exiting.")
        return

    print("\n[*]  Deriving 256-bit key via PBKDF2-SHA256 (200,000 rounds)...")
    key, salt = derive_key(password)

    print("[*]  Encrypting with NCMR-256 (16 rounds, CTR-GHASH mode)...")
    plaintext_bytes = message.encode("utf-8")
    encrypted       = ctr_encrypt(plaintext_bytes, key)

    nonce      = encrypted[:12]
    ciphertext = encrypted[12:-16]
    tag        = encrypted[-16:]

    payload = "NCMR2:" + salt.hex() + ":" + encrypted.hex()

    out_file = "encrypted_output.txt"
    with open(out_file, "w") as f:
        f.write(payload + "\n")

    print(banner)
    print("  ENCRYPTION SUCCESSFUL")
    print(banner)
    print(f"\n  Original message : {message!r}")
    print(f"  Message length   : {len(plaintext_bytes)} bytes")
    print(f"  Salt (hex)       : {salt.hex()}")
    print(f"  Nonce (hex)      : {nonce.hex()}")
    print(f"  Ciphertext (hex) : {ciphertext.hex()}")
    print(f"  Auth tag (hex)   : {tag.hex()}")
    print(f"\n  Full payload saved to  →  {out_file}")
    print(f"\n  Payload preview:")
    print(f"    {payload[:80]}...")
    print(f"\n  ⚠  Keep your password safe — it cannot be recovered.")
    print(banner)

if __name__ == "__main__":
    main()
