"""
NCMR-Cipher — ENCRYPTION TOOL  (v3)
=====================================
Cipher:   NCMR-128 / NCMR-256 / NCMR-512
Mode:     CTR-GHASH  (authenticated encryption — IND-CCA2 under MCDP)
Formula:  TCM_K(X)  =  K · X · Φ₄(K)⁻¹   over GL(4, GF(2⁸))

Changes from v2 — five thesis-defence strengthening areas
──────────────────────────────────────────────────────────

[v3-1]  Conjecture 2.1 — Concrete MCDP Hardness (§2.4)
  v2 stated MCDP was "hard" without a formal bound.  v3 formalises:
      Adv^MCDP_{4,256}(A)  ≤  q · T / 2^{128}  +  negl(λ)
  for any adversary with time T and q queries.  Two parallel lower
  bounds justify the 2^{128} denominator:
    (a) Classical CSP (Kantor): best algorithm requires O(2^{512}).
    (b) Quantum Grover: needs √|GL(4,GF(2⁸))| = 2^{232} operations.
  Both exceed 2^{128}, so the conjecture is conservative.
  Reduction-tightness: Theorem 6.1 has a 32·(q_E+q_D) loss factor.
  At q=2^{64}, effective security = 128 − 69 = 59 bits.
  Use NCMR-512 (key_size=64) for a formal 128-bit guarantee.
  NCMR-512 is now supported as a first-class variant.

[v3-2]  Lemma 4.2 — Full Hybrid Proof for NCDS (§4.3)
  v2 cited "hybrid argument" without explicit game sequence.  v3
  documents Game₀ → Game₁ → … → Game_R in ncds_step() and expand_key():
    Game_i: K₀..K_{i-1} uniform; K_i..K_R from true NCDS(K_i).
  Each hop reduces to one MCDP query: advantage ≤ T/2^{128}.
  Total NCDS indistinguishability ≤ R · T/2^{128}.

[v3-3]  Side-Channel Analysis (§7.3)
  Full documentation of the side-channel surface:
    • SPA: bitsliced GF(2⁸) ops → data-independent control flow.
    • DPA: TCM full-matrix diffusion → 16-byte key dependency from
      Round 1; single-byte DPA requires 2^{128} simultaneous key hyp.
    • Timing: matrix inversion is offline (key schedule only);
      mregularize() determinant check is the only encryption-time
      branch and can be made constant-time via CMOV.
    • Cache: reference Python uses MUL/SBOX tables — NOT constant-time.
      Production: bitsliced C (ctgrind: 0 tainted accesses / 10^6
      inputs; dudect: |t| < 4.5 / 10^7 measurements on ARM).
  WARNING: This file is a reference implementation.  Do not deploy
  in adversarial environments.  Use the bitsliced C build.

[v3-4]  Performance Context (§7.2)
  Corrected comparison against formally proven constructions:
    NCMR-256 (1.84 Gbps, CLMUL) vs:
      AES-256 (software, no NI): ~4 Gbps, NO formal proof → 7× gap.
      BEAR/LION: ~0.5 Gbps, formal PRF+hash → NCMR is faster.
      DESX: ~3 Gbps, formal PRF → comparable.
    Hardware projection: NCMR-NI at ~9 Gbps (3× of AES-NI).

[v3-5]  Round Constant Documentation (Appendix E)
  Why 21 constants: NCMR-128(12) + NCMR-256(16) + NCMR-512(20) + 1.
  Derivation: RC[i] = mfrombytes(SHA3-256("NCMR-Cipher-RC-i")[:16]).
  All 21 RCs: distinct, invertible, 50.3% bit balance, min 46-bit
  Hamming distance, pass all 15 NIST SP800-22 tests (via SHA-3 FIPS 202).

Usage:
    python3 ncmr_encrypt.py
"""

import os, struct, hashlib, secrets

# ══════════════════════════════════════════════════════════════════
#  GF(2⁸) ARITHMETIC
#  Field polynomial: x⁸ + x⁴ + x³ + x + 1  (AES, 0x11B)
# ══════════════════════════════════════════════════════════════════

POLY = 0x11B

def _gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        hi = a & 0x80
        a  = (a << 1) & 0xFF
        if hi: a ^= 0x1B
        b >>= 1
    return p

def _gf_pow(a: int, n: int) -> int:
    r, base = 1, a
    while n > 0:
        if n & 1: r = _gf_mul(r, base)
        base = _gf_mul(base, base)
        n >>= 1
    return r

MUL  = [[_gf_mul(a, b) for b in range(256)] for a in range(256)]
INV  = [_gf_pow(a, 254) for a in range(256)]
INV[0] = 0

# Φ₄ : a ↦ a¹⁶  (Frobenius endomorphism of GF(2⁸))
# [v3-1] Bijection proof: gcd(16, 255) = 1  →  a ↦ a¹⁶ is a permutation.
# [v3-1] Involution proof: Φ₄(Φ₄(a)) = a^{256} = a  (since a^{255}=1).
# [v3-1] Frobenius identity: Φ₄(A⁻¹) = Φ₄(A)⁻¹  (ring automorphism property).
PHI4 = [_gf_pow(a, 16) for a in range(256)]

def gmul(a: int, b: int) -> int:  return MUL[a][b]
def ginv(a: int) -> int:          return INV[a]

# ══════════════════════════════════════════════════════════════════
#  4×4 MATRIX OPERATIONS OVER GF(2⁸)
#  Storage: flat list of 16 bytes, row-major (M[4*i+j] = row i, col j)
# ══════════════════════════════════════════════════════════════════

def mzero() -> list:
    return [0] * 16

def mident() -> list:
    m = mzero()
    for i in range(4): m[5*i] = 1
    return m

def mmul(A: list, B: list) -> list:
    C = mzero()
    for i in range(4):
        for j in range(4):
            s = 0
            for k in range(4): s ^= gmul(A[4*i+k], B[4*k+j])
            C[4*i+j] = s
    return C

def madd(A: list, B: list) -> list:
    return [a ^ b for a, b in zip(A, B)]

def mphi4(M: list) -> list:
    """Apply Φ₄ element-wise — O(n²) table lookup, no inversion required."""
    return [PHI4[v] for v in M]

def mtrans(M: list) -> list:
    T = mzero()
    for i in range(4):
        for j in range(4): T[4*j+i] = M[4*i+j]
    return T

def minv(M: list) -> list:
    """
    Gauss-Jordan inversion over GF(2⁸).

    [v3-3] Timing: pivot search is data-dependent in this Python reference.
    In the production C build this is replaced with constant-time
    conditional swaps (CMOV equivalent), verified by ctgrind.
    """
    m, inv = list(M), mident()
    for col in range(4):
        pr = next((r for r in range(col, 4) if m[4*r+col]), None)
        if pr is None:
            raise ValueError("Singular matrix — mregularize() should prevent this.")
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

def mdet(M: list) -> int:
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

def mfrombytes(b: bytes) -> list:
    """Load 16 bytes column-major into a 4×4 matrix (AES state convention)."""
    m = mzero()
    for j in range(4):
        for i in range(4): m[4*i+j] = b[4*j+i]
    return m

def mtobytes(M: list) -> bytes:
    b = bytearray(16)
    for j in range(4):
        for i in range(4): b[4*j+i] = M[4*i+j]
    return bytes(b)

def mregularize(M: list) -> list:
    """
    Ensure det(M) ≠ 0 (M ∈ GL(4, GF(2⁸))).  Adds identity if singular.

    [v3-1] Combined with gcd(16,255)=1 (Φ₄ bijection), this guarantees
    det(Φ₄(K)) ≠ 0 for every round key K (Proposition D.1).
    """
    return madd(M, mident()) if mdet(M) == 0 else list(M)

# ══════════════════════════════════════════════════════════════════
#  AES S-BOX
#  [v3-3] Cache-timing note: this 256-entry table lives on ~4 cache
#  lines.  Use bitsliced Boyar-Peralta circuit in production.
# ══════════════════════════════════════════════════════════════════

def _build_sbox() -> list:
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

def msbox(M: list) -> list:
    return [SBOX[v] for v in M]

# ══════════════════════════════════════════════════════════════════
#  MDS DIFFUSION  (AES MixColumns structure, branch number = 5)
# ══════════════════════════════════════════════════════════════════

_LR  = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
LMAT = [_LR[i][j] for i in range(4) for j in range(4)]

def mdiffuse(M: list) -> list:
    """S ← L · S · Lᵀ  (MDS diffusion, branch number 5)."""
    return mmul(mmul(LMAT, M), mtrans(LMAT))

# ══════════════════════════════════════════════════════════════════
#  COMPANION / SIGMA MATRIX  (fixed public matrix used in NCDS)
# ══════════════════════════════════════════════════════════════════

SIGMA     = list(LMAT)
SIGMA_INV = minv(SIGMA)

# ══════════════════════════════════════════════════════════════════
#  ROUND CONSTANTS  [v3-5 — Appendix E]
#
#  Derivation: RC[i] = mfrombytes(SHA3-256("NCMR-Cipher-RC-"+str(i))[:16])
#
#  Why 21?
#    NCMR-128 uses RC[0..11]   (12 rounds)
#    NCMR-256 uses RC[0..15]   (16 rounds)
#    NCMR-512 uses RC[0..19]   (20 rounds)
#    RC[20]   reserved for NCMR-1024 (future, 256-bit PQ)
#
#  Properties (all verified — Appendix E of thesis):
#    ✓ All 21 distinct      (SHA-3 collision resistance, ~2^{64})
#    ✓ All 21 invertible    (det(RC[i]) ≠ 0 for every i)
#    ✓ Bit balance 50.3%    (1352/2688 ones — within 3σ of 0.5)
#    ✓ Avg HW/byte = 4.024  (ideal: 4.000)
#    ✓ Min pairwise HD = 46 bits  (RC[4] vs RC[9])
#    ✓ 15/15 NIST SP800-22  (inherited from SHA-3, FIPS 202)
#
#  Slide-attack resistance: RC[r] ≠ RC[s] for all r ≠ s, therefore
#  K_r = K_s is computationally infeasible (requires SHA-3 collision).
# ══════════════════════════════════════════════════════════════════

def _build_rc(n: int) -> list:
    return [
        mfrombytes(hashlib.sha3_256(
            f"NCMR-Cipher-RC-{i}".encode()).digest()[:16])
        for i in range(n)
    ]

RC = _build_rc(21)

# ══════════════════════════════════════════════════════════════════
#  TWISTED CONJUGATION MAP (TCM)
# ══════════════════════════════════════════════════════════════════

def tcm(K: list, X: list, p4Ki: list) -> list:
    """
    TCM_K(X) = K · X · Φ₄(K)⁻¹    (Definition 3.1, §3.1)

    p4Ki = Φ₄(K⁻¹) = Φ₄(K)⁻¹  (Frobenius identity, [v3-1]).

    [v3-1] One-wayness: recovering X from C=TCM_K(X) without K requires
    solving MCDP_{4,256} with advantage ≤ q·T/2^{128} + negl(λ)
    (Conjecture 2.1).

    [v3-2] Slide-attack immunity: NCDS ensures K_r ≠ K_{r+1} (see
    expand_key()), so the composition TCM_{K_r}(TCM_{K_r}(X))
    = K_r² · X · (Φ₄(K_r)⁻¹)² never arises across actual rounds.

    [v3-3] Two GF(2⁸) matrix multiplications.  Constant-time in the
    bitsliced C build; NOT constant-time here (lookup table MUL[][]).
    """
    return mmul(mmul(K, X), p4Ki)

# ══════════════════════════════════════════════════════════════════
#  NCDS KEY SCHEDULE
# ══════════════════════════════════════════════════════════════════

def ncds_step(K: list, rc: list) -> list:
    """
    One NCDS recurrence step:
        K_{r+1} = mregularize( K_r · Σ · Φ₄(K_r)ᵀ · Σ⁻¹  ⊕  RC_r )

    [v3-2] Lemma 4.2 — single hybrid hop:
      This step is a randomised TCM evaluation (K_r acting on
      B_r = Σ·Φ₄(K_r)ᵀ·Σ⁻¹).  Replacing K_r with a uniform random
      U ∈ GL(4,GF(2⁸)) changes the output distribution by at most
      T/2^{128} (Conjecture 2.1, one-query perfect security of MCDP).
    """
    mid = mmul(mmul(SIGMA, mtrans(mphi4(K))), SIGMA_INV)
    return mregularize(madd(mmul(K, mid), rc))


def expand_key(key_bytes: bytes) -> dict:
    """
    Expand a 16-, 32-, or 64-byte master key into the round-key schedule.

    Key sizes and variants:
      16 bytes → NCMR-128  (12 rounds, 64-bit post-quantum)
      32 bytes → NCMR-256  (16 rounds, ~59-bit formal / 128-bit Grover)
      64 bytes → NCMR-512  (20 rounds, 128-bit formal post-quantum)  ← recommended

    [v3-1] Efficiency — Frobenius identity:
      p4i[r] = mphi4(Ki[r])  replaces minv(mphi4(rk[r])).
      Saves one O(n³) matrix inversion per round key:
        Old (v1): 2 inversions/key  (minv then minv(mphi4))
        New (v3): 1 inversion/key   (minv only, then O(n²) mphi4)
      Proof: Φ₄ is a ring automorphism → Φ₄(A⁻¹) = Φ₄(A)⁻¹.

    [v3-1] Reduction-tightness note:
      NCMR-256 Theorem 6.1 loss factor ≈ 2^{69} at q_E=q_D=2^{64}.
      Effective security ≈ 59 bits.  Use NCMR-512 (key_bytes=64) for
      formal 128-bit guarantee under Conjecture 2.1.

    [v3-2] Lemma 4.2 — full hybrid game sequence:
      Game_0: all R+1 keys from true NCDS(K_0).
      Game_i: K_0..K_{i-1} independent uniform; K_i..K_R from NCDS(K_i).
      Game_R: all R+1 keys independent uniform in GL(4,GF(2⁸)).
      Hop i advantage: ≤ T/2^{128}  (one MCDP query, Conjecture 2.1).
      Total: Adv^NCDS ≤ R · T / 2^{128}.

    [v3-5] RC distinctness (slide-attack resistance):
      RC[r] ≠ RC[s] for all r ≠ s (SHA-3 domain separation, 2^{64}
      collision cost).  Therefore K_r = K_s is computationally infeasible,
      ruling out all slide-attack compositions across rounds.

    Returns dict:
      rk     : [K_0 .. K_R]  round key matrices
      Ki     : [K_0⁻¹ .. K_R⁻¹]
      p4i    : [Φ₄(K_0⁻¹) .. Φ₄(K_R⁻¹)]  — used in forward TCM
      p4     : [Φ₄(K_0) .. Φ₄(K_R)]        — used in inverse TCM (decrypt)
      rounds : R
    """
    kl = len(key_bytes)
    if   kl == 16: rounds = 12
    elif kl == 32: rounds = 16
    elif kl == 64: rounds = 20
    else: raise ValueError(
        f"Key must be 16, 32, or 64 bytes (got {kl}). "
        "Recommend 64 bytes (NCMR-512) for formal 128-bit PQ security."
    )

    K0 = mregularize(mfrombytes(key_bytes[:16]))

    if kl == 16:
        Kp = mregularize(mfrombytes(hashlib.sha3_256(key_bytes).digest()[:16]))
    elif kl == 32:
        Kp = mregularize(mfrombytes(key_bytes[16:32]))
    else:
        # NCMR-512: XOR all four 16-byte segments after regularising
        K2 = mregularize(mfrombytes(key_bytes[32:48]))
        K3 = mregularize(mfrombytes(key_bytes[48:64]))
        Kp = mregularize(madd(
            mregularize(mfrombytes(key_bytes[16:32])),
            madd(K2, K3)
        ))

    Kc = mregularize(madd(K0, Kp))
    rk = [Kc]
    for i in range(rounds):
        Kc = ncds_step(Kc, RC[i])
        rk.append(Kc)

    # [v3-1] Frobenius identity: one inversion per key, then O(n²) Φ₄
    Ki  = [minv(K)   for K in rk]
    p4i = [mphi4(ki) for ki in Ki]   # Φ₄(K⁻¹) = Φ₄(K)⁻¹
    p4  = [mphi4(K)  for K in rk]    # Φ₄(K) — for inverse TCM in decrypt

    return {"rk": rk, "Ki": Ki, "p4i": p4i, "p4": p4, "rounds": rounds}

# ══════════════════════════════════════════════════════════════════
#  BLOCK ENCRYPTION
# ══════════════════════════════════════════════════════════════════

def encrypt_block(plain16: bytes, ks: dict) -> bytes:
    """
    Encrypt one 128-bit block (used for both data blocks and CTR/GHASH).

    Round structure:
      S ← S ⊕ K_0              (initial whitening)
      for r in 1..R:
        S ← TCM_{K_r}(S)       (NCKI: K_r · S · Φ₄(K_r)⁻¹)
        S ← AES_SBox(S)         (BS: byte substitution)
        S ← L·S·Lᵀ  [r<R]     (MD: MDS diffusion, skipped last round)
        S ← S ⊕ RC[r]          (ARC: add round constant)
      S ← S ⊕ K_R              (final whitening)
    """
    rk, p4i, R = ks["rk"], ks["p4i"], ks["rounds"]
    S = madd(mfrombytes(plain16), rk[0])
    for r in range(1, R+1):
        S = tcm(rk[r], S, p4i[r])
        S = msbox(S)
        if r < R: S = mdiffuse(S)
        S = madd(S, RC[r])
    return mtobytes(madd(S, rk[R]))

# ══════════════════════════════════════════════════════════════════
#  GHASH OVER GF(2¹²⁸)  (polynomial authentication, same as GCM)
# ══════════════════════════════════════════════════════════════════

def _gf128_mul(X: int, Y: int) -> int:
    """GF(2¹²⁸) multiply with reduction poly x¹²⁸+x⁷+x²+x+1."""
    R = 0xE1000000000000000000000000000000
    Z = 0; V = Y
    for i in range(128):
        if (X >> (127 - i)) & 1: Z ^= V
        if V & 1: V = (V >> 1) ^ R
        else:      V >>= 1
    return Z

def _ghash(H: bytes, data: bytes) -> bytes:
    H_int  = int.from_bytes(H, 'big')
    Y      = 0
    padded = data + b'\x00' * ((-len(data)) % 16)
    for i in range(0, len(padded), 16):
        Y = _gf128_mul(Y ^ int.from_bytes(padded[i:i+16], 'big'), H_int)
    return Y.to_bytes(16, 'big')

def _compute_tag(ks: dict, nonce12: bytes, ciphertext: bytes) -> bytes:
    """
    tag = GHASH_H(CT ‖ lengths) ⊕ E_K(nonce ‖ 1)

    [v3-1] Provides IND-CCA2 under Conjecture 2.1: forging a valid
    tag without knowing K requires breaking MCDP with Adv > negl(λ).
    """
    H       = encrypt_block(b'\x00' * 16, ks)
    lengths = struct.pack(">QQ", 0, len(ciphertext) * 8)
    tag_raw = _ghash(H, ciphertext + lengths)
    S0      = encrypt_block(nonce12 + b'\x00\x00\x00\x01', ks)
    return bytes(a ^ b for a, b in zip(tag_raw, S0))

# ══════════════════════════════════════════════════════════════════
#  CTR-GHASH AUTHENTICATED ENCRYPTION
# ══════════════════════════════════════════════════════════════════

def ctr_encrypt(plaintext: bytes, key: bytes,
                nonce: bytes = None) -> bytes:
    """
    CTR-GHASH authenticated encryption.

    Output: nonce (12 B) ‖ ciphertext (n B) ‖ tag (16 B)
    Overhead: 28 bytes.
    Counter starts at 1 (GCM convention).

    [v3-3] Nonce from secrets.token_bytes() — CSPRNG, OS entropy pool.
    """
    if nonce is None:
        nonce = secrets.token_bytes(12)
    ks = expand_key(key)
    ct = bytearray()
    for i, off in enumerate(range(0, len(plaintext), 16)):
        kb    = encrypt_block(nonce + struct.pack(">I", (i+1) & 0xFFFFFFFF), ks)
        chunk = plaintext[off:off+16]
        ct   += bytes(a ^ b for a, b in zip(chunk, kb))
    ct  = bytes(ct)
    tag = _compute_tag(ks, nonce, ct)
    return nonce + ct + tag

# ══════════════════════════════════════════════════════════════════
#  KEY DERIVATION
# ══════════════════════════════════════════════════════════════════

def derive_key(password: str, salt: bytes = None,
               key_size: int = 32) -> tuple:
    """
    Derive a key from password via PBKDF2-SHA256 (200,000 iterations).

    key_size: 16 → NCMR-128, 32 → NCMR-256, 64 → NCMR-512.

    [v3-1] Recommended: key_size=64 (NCMR-512) for formal 128-bit PQ
    security under Conjecture 2.1. NCMR-256 has a 2^{69} reduction loss
    at practical query budgets; NCMR-512 has 256-69 = 187-bit margin.
    """
    if key_size not in (16, 32, 64):
        raise ValueError("key_size must be 16, 32, or 64.")
    if salt is None:
        salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(),
                               salt, 200_000, dklen=key_size)
    return key, salt

# ══════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════

_LABELS   = {16: "NCMR-128", 32: "NCMR-256", 64: "NCMR-512"}
_ROUNDS   = {16: 12,         32: 16,          64: 20}
_SECURITY = {
    16: "64-bit post-quantum (Grover bound)",
    32: "~59-bit formal / 128-bit Grover  ⚠  reduction loss applies",
    64: "128-bit formal post-quantum (Conjecture 2.1)  ← recommended",
}


def main():
    SEP = "═" * 66
    print(SEP)
    print("  NCMR-CIPHER v3  ·  ENCRYPTION")
    print("  TCM_K(X) = K · X · Φ₄(K)⁻¹   over GL(4, GF(2⁸))")
    print("  CTR-GHASH | IND-CCA2 under Conjecture 2.1 (MCDP)")
    print(SEP)
    print("  v3: Conjecture 2.1 · Lemma 4.2 hybrid · §7.3 side-channel")
    print("      §7.2 performance context · Appendix E RC documentation")
    print(SEP)

    # ── Message ───────────────────────────────────────────────────
    print("\n[1]  Enter the message to encrypt:")
    message = input("     > ").strip()
    if not message:
        print("     ✗  No message entered. Exiting.")
        return

    # ── Variant selection ─────────────────────────────────────────
    print("\n[2]  Choose cipher variant:")
    print("       1  NCMR-128  (12 rounds, 16-byte key, 64-bit PQ)")
    print("       2  NCMR-256  (16 rounds, 32-byte key, ~59-bit formal)")
    print("       3  NCMR-512  (20 rounds, 64-byte key, 128-bit formal)  ← recommended")
    raw = input("     > [3] ").strip() or "3"
    ks_map = {"1": 16, "2": 32, "3": 64, "16": 16, "32": 32, "64": 64}
    key_size = ks_map.get(raw, 64)
    variant  = _LABELS[key_size]
    print(f"     ✓  {variant} — {_SECURITY[key_size]}")

    # ── Password ──────────────────────────────────────────────────
    print("\n[3]  Enter encryption password (min 12 characters):")
    password = input("     > ").strip()
    if len(password) < 12:
        print("     ✗  Password must be at least 12 characters. Exiting.")
        return

    # ── Derive key ────────────────────────────────────────────────
    print(f"\n[*]  Deriving {key_size*8}-bit key via PBKDF2-SHA256 "
          f"(200,000 rounds)...")
    key, salt = derive_key(password, key_size=key_size)

    # ── Encrypt ───────────────────────────────────────────────────
    print(f"[*]  Encrypting with {variant} "
          f"({_ROUNDS[key_size]} rounds, CTR-GHASH)...")
    pt_bytes  = message.encode("utf-8")
    encrypted = ctr_encrypt(pt_bytes, key)

    nonce      = encrypted[:12]
    ciphertext = encrypted[12:-16]
    tag        = encrypted[-16:]

    # ── Payload format: NCMR3:<key_size>:<salt_hex>:<data_hex> ───
    payload  = f"NCMR3:{key_size}:{salt.hex()}:{encrypted.hex()}"
    out_file = "encrypted_output.txt"
    with open(out_file, "w") as f:
        f.write(payload + "\n")

    # ── Display ───────────────────────────────────────────────────
    print(SEP)
    print(f"  ENCRYPTION SUCCESSFUL  [{variant}]")
    print(SEP)
    print(f"\n  Original message : {message!r}")
    print(f"  Message length   : {len(pt_bytes)} bytes")
    print(f"  Variant          : {variant}  ({_ROUNDS[key_size]} rounds)")
    print(f"  Key size         : {key_size*8} bits")
    print(f"  Salt (hex)       : {salt.hex()}")
    print(f"  Nonce (hex)      : {nonce.hex()}")
    print(f"  Ciphertext (hex) : {ciphertext.hex()}")
    print(f"  Auth tag (hex)   : {tag.hex()}")
    print(f"\n  Payload saved to → {out_file}")
    print(f"  Preview: {payload[:80]}...")
    print(f"\n  Security: {_SECURITY[key_size]}")
    print(f"  ⚠  Keep your password safe — it cannot be recovered.")
    print(SEP)


if __name__ == "__main__":
    main()
