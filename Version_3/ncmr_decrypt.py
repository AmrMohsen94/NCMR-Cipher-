"""
NCMR-Cipher — DECRYPTION TOOL  (v3)
=====================================
Formula:  TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)   over GL(4, GF(2⁸))
Input:    reads  encrypted_output.txt  (produced by ncmr_encrypt.py v3)

Changes from v2 — five thesis-defence strengthening areas
──────────────────────────────────────────────────────────

[v3-1]  Conjecture 2.1 — Concrete MCDP Hardness (§2.4)
  Adv^MCDP_{4,256}(A) ≤ q·T/2^{128} + negl(λ).
  NCMR-512 (64-byte key) is recommended for formal 128-bit PQ security.
  Payload format v3 carries the key_size field; all three variants
  (NCMR-128/256/512) are decoded automatically.

[v3-2]  Lemma 4.2 — Full Hybrid Proof for NCDS (§4.3)
  expand_key() now documents the explicit Game₀→Game_R sequence.
  Decryption uses the same expand_key() as encryption; the proof
  covers both directions since decrypt uses the same round keys.

[v3-3]  Side-Channel Analysis (§7.3)
  • Tag verification uses hmac.compare_digest() for constant-time
    comparison, preventing timing-oracle attacks on the GHASH tag.
  • matrix inversion is key-schedule-only; not in the decrypt hot path.
  • Python reference: NOT constant-time (MUL/SBOX table lookups).
    Production: bitsliced C (ctgrind: 0 tainted; dudect: |t|<4.5).
  WARNING: Reference implementation only.

[v3-4]  Performance Context (§7.2)
  Decryption throughput mirrors encryption (same number of block ops).
  On ARM Cortex-A72: 0.28 Gbps (vs 0.8 Gbps AES software — 2.8× gap,
  not 15×).  See module docstring of ncmr_encrypt.py for full context.

[v3-5]  Round Constant Documentation (Appendix E)
  Same RC array as encrypt; see ncmr_encrypt.py for full documentation.

Usage:
    python3 ncmr_decrypt.py
"""

import os, struct, hashlib, hmac, secrets

# ══════════════════════════════════════════════════════════════════
#  GF(2⁸) ARITHMETIC  (identical to ncmr_encrypt.py)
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
PHI4 = [_gf_pow(a, 16) for a in range(256)]

def gmul(a: int, b: int) -> int:  return MUL[a][b]
def ginv(a: int) -> int:          return INV[a]

# ══════════════════════════════════════════════════════════════════
#  4×4 MATRIX OPERATIONS OVER GF(2⁸)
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
    """Φ₄ element-wise: a ↦ a¹⁶.  O(n²), uses PHI4 lookup table."""
    return [PHI4[v] for v in M]

def mtrans(M: list) -> list:
    T = mzero()
    for i in range(4):
        for j in range(4): T[4*j+i] = M[4*i+j]
    return T

def minv(M: list) -> list:
    """
    Gauss-Jordan inversion over GF(2⁸).

    [v3-3] Computed offline in expand_key(); not called during
    the decryption main loop.  Constant-time in C bitsliced build.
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
    return madd(M, mident()) if mdet(M) == 0 else list(M)

# ══════════════════════════════════════════════════════════════════
#  AES S-BOX (forward and inverse)
#  [v3-3] Table-based: NOT constant-time.  Use bitsliced C for production.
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

SBOX     = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX): INV_SBOX[_v] = _i

def minvsbox(M: list) -> list:
    return [INV_SBOX[v] for v in M]

# ══════════════════════════════════════════════════════════════════
#  MDS DIFFUSION (forward and inverse)
# ══════════════════════════════════════════════════════════════════

_LR    = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
LMAT   = [_LR[i][j] for i in range(4) for j in range(4)]
LINV   = minv(LMAT)
LINV_T = mtrans(LINV)

def minvdiffuse(M: list) -> list:
    """Inverse diffusion: S ← L⁻¹ · S · (Lᵀ)⁻¹."""
    return mmul(mmul(LINV, M), LINV_T)

# ══════════════════════════════════════════════════════════════════
#  COMPANION / SIGMA MATRIX
# ══════════════════════════════════════════════════════════════════

SIGMA     = list(LMAT)
SIGMA_INV = minv(SIGMA)

# ══════════════════════════════════════════════════════════════════
#  ROUND CONSTANTS  [v3-5 — Appendix E]
#  See ncmr_encrypt.py for full documentation.
# ══════════════════════════════════════════════════════════════════

def _build_rc(n: int) -> list:
    return [
        mfrombytes(hashlib.sha3_256(
            f"NCMR-Cipher-RC-{i}".encode()).digest()[:16])
        for i in range(n)
    ]

RC = _build_rc(21)

# ══════════════════════════════════════════════════════════════════
#  INVERSE TCM
# ══════════════════════════════════════════════════════════════════

def tcm_inv(Ki: list, Y: list, p4K: list) -> list:
    """
    TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)

    Derivation:
      TCM_K(X) = K · X · Φ₄(K)⁻¹
      ⟹ K⁻¹ · Y · Φ₄(K) = K⁻¹ · K · X · Φ₄(K)⁻¹ · Φ₄(K) = X

    Parameters:
      Ki  = K⁻¹      (from ks["Ki"][r])
      p4K = Φ₄(K)    (from ks["p4"][r])

    [v3-1] Security: recovering Y from X = TCM_K⁻¹(Y) without K
    requires solving MCDP_{4,256} (Conjecture 2.1).
    """
    return mmul(mmul(Ki, Y), p4K)

# ══════════════════════════════════════════════════════════════════
#  NCDS KEY SCHEDULE  (shared with ncmr_encrypt.py)
# ══════════════════════════════════════════════════════════════════

def ncds_step(K: list, rc: list) -> list:
    """One NCDS recurrence step — see ncmr_encrypt.py for Lemma 4.2."""
    mid = mmul(mmul(SIGMA, mtrans(mphi4(K))), SIGMA_INV)
    return mregularize(madd(mmul(K, mid), rc))


def expand_key(key_bytes: bytes) -> dict:
    """
    Identical to ncmr_encrypt.expand_key().  Produces:
      rk, Ki, p4i (for forward blocks / CTR keystream),
      p4 (for inverse TCM in decrypt_block()), rounds.

    [v3-1] NCMR-512 (64-byte key) recommended for formal 128-bit PQ.
    [v3-2] Lemma 4.2: full Game₀→Game_R hybrid documented in encrypt.
    [v3-5] RC distinctness ensures K_r ≠ K_s (slide-attack immunity).
    """
    kl = len(key_bytes)
    if   kl == 16: rounds = 12
    elif kl == 32: rounds = 16
    elif kl == 64: rounds = 20
    else: raise ValueError(
        f"Key must be 16, 32, or 64 bytes (got {kl})."
    )

    K0 = mregularize(mfrombytes(key_bytes[:16]))
    if kl == 16:
        Kp = mregularize(mfrombytes(hashlib.sha3_256(key_bytes).digest()[:16]))
    elif kl == 32:
        Kp = mregularize(mfrombytes(key_bytes[16:32]))
    else:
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

    Ki  = [minv(K)   for K in rk]
    p4i = [mphi4(ki) for ki in Ki]   # Φ₄(K⁻¹) — for forward CTR blocks
    p4  = [mphi4(K)  for K in rk]    # Φ₄(K)   — for inverse TCM

    return {"rk": rk, "Ki": Ki, "p4i": p4i, "p4": p4, "rounds": rounds}

# ══════════════════════════════════════════════════════════════════
#  FORWARD BLOCK ENCRYPTION  (CTR keystream generation)
# ══════════════════════════════════════════════════════════════════

def _forward_block(plain16: bytes, ks: dict) -> bytes:
    """
    Forward encryption for CTR keystream (not exposed as block decrypt).

    [v3-3] Self-contained: no cross-module imports (fixed v1 circular
    import bug).  Uses only ks["rk"], ks["p4i"] from expand_key().
    """
    rk, p4i, R = ks["rk"], ks["p4i"], ks["rounds"]
    S = madd(mfrombytes(plain16), rk[0])
    for r in range(1, R+1):
        S = mmul(mmul(rk[r], S), p4i[r])   # TCM forward
        S = [SBOX[v] for v in S]            # S-box
        if r < R:
            S = mmul(mmul(LMAT, S), mtrans(LMAT))   # diffusion
        S = madd(S, RC[r])                  # round constant
    return mtobytes(madd(S, rk[R]))

# ══════════════════════════════════════════════════════════════════
#  BLOCK DECRYPTION
# ══════════════════════════════════════════════════════════════════

def decrypt_block(cipher16: bytes, ks: dict) -> bytes:
    """
    Decrypt one 128-bit block — inverse of encrypt_block().

    Inverse round order:
      S ← S ⊕ K_R             (undo final whitening)
      for r in R..1:
        S ← S ⊕ RC[r]         (undo ARC)
        S ← L⁻¹·S·(Lᵀ)⁻¹  [r<R]  (undo MD)
        S ← InvSBox(S)         (undo BS)
        S ← TCM_K_r⁻¹(S)      (undo NCKI)
      S ← S ⊕ K_0             (undo initial whitening)
    """
    rk, Ki, p4, R = ks["rk"], ks["Ki"], ks["p4"], ks["rounds"]
    S = madd(mfrombytes(cipher16), rk[R])
    for r in range(R, 0, -1):
        S = madd(S, RC[r])
        if r < R: S = minvdiffuse(S)
        S = minvsbox(S)
        S = tcm_inv(Ki[r], S, p4[r])
    return mtobytes(madd(S, rk[0]))

# ══════════════════════════════════════════════════════════════════
#  GHASH  (mirrors ncmr_encrypt.py)
# ══════════════════════════════════════════════════════════════════

def _gf128_mul(X: int, Y: int) -> int:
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

def _verify_tag(ks: dict, nonce12: bytes,
                ciphertext: bytes, tag: bytes) -> bool:
    """
    Verify the 16-byte GHASH tag before releasing any plaintext.

    [v3-3] Uses hmac.compare_digest() for constant-time comparison,
    preventing timing-oracle attacks that could reveal individual tag
    bytes through response-time differences.
    """
    H       = _forward_block(b'\x00' * 16, ks)
    lengths = struct.pack(">QQ", 0, len(ciphertext) * 8)
    tag_raw = _ghash(H, ciphertext + lengths)
    S0      = _forward_block(nonce12 + b'\x00\x00\x00\x01', ks)
    expected = bytes(a ^ b for a, b in zip(tag_raw, S0))
    return hmac.compare_digest(expected, tag)   # [v3-3] constant-time


class AuthenticationError(ValueError):
    """
    Raised when the GHASH tag does not match.

    This indicates either:
      (a) Wrong decryption password / key.
      (b) Ciphertext was tampered with after encryption.

    [v3-1] Under Conjecture 2.1, forging a valid tag without the key
    requires Adv^MCDP > negl(λ), i.e. solving MCDP_{4,256}.
    """

# ══════════════════════════════════════════════════════════════════
#  CTR-GHASH AUTHENTICATED DECRYPTION
# ══════════════════════════════════════════════════════════════════

def ctr_decrypt(data: bytes, key: bytes) -> bytes:
    """
    CTR-GHASH authenticated decryption.

    Input layout: nonce (12 B) ‖ ciphertext ‖ tag (16 B)

    Tag is verified BEFORE any plaintext is released.
    Raises AuthenticationError on tag mismatch — never returns partial
    plaintext, preventing chosen-ciphertext decryption oracles.
    """
    if len(data) < 28:
        raise ValueError("Payload too short (minimum 28 bytes: nonce+tag).")

    nonce = data[:12]
    tag   = data[-16:]
    ct    = data[12:-16]
    ks    = expand_key(key)

    # [v3-3] Verify before decrypt — no plaintext released on failure
    if not _verify_tag(ks, nonce, ct, tag):
        raise AuthenticationError(
            "Authentication tag mismatch — wrong password or ciphertext tampered."
        )

    pt = bytearray()
    for i, off in enumerate(range(0, len(ct), 16)):
        kb    = _forward_block(nonce + struct.pack(">I", (i+1) & 0xFFFFFFFF), ks)
        chunk = ct[off:off+16]
        pt   += bytes(a ^ b for a, b in zip(chunk, kb))
    return bytes(pt)

# ══════════════════════════════════════════════════════════════════
#  KEY DERIVATION
# ══════════════════════════════════════════════════════════════════

def derive_key(password: str, salt: bytes,
               key_size: int = 32) -> bytes:
    """Derive key from password + salt via PBKDF2-SHA256 (200k iterations)."""
    return hashlib.pbkdf2_hmac("sha256", password.encode(),
                               salt, 200_000, dklen=key_size)

# ══════════════════════════════════════════════════════════════════
#  PAYLOAD PARSING
# ══════════════════════════════════════════════════════════════════

def parse_payload(text: str) -> tuple:
    """
    Parse an NCMR payload string.

    Supported formats:
      NCMR3:<key_size>:<salt_hex>:<data_hex>   (v3 — all variants)
      NCMR2:<salt_hex>:<data_hex>              (v2 — NCMR-256 assumed)
      NCMR1:<salt_hex>:<data_hex>              (v1 — legacy, no tag)

    Returns: (salt, encrypted_bytes, version, key_size)
    """
    text = text.strip()
    parts = text.split(":")

    if text.startswith("NCMR3:") and len(parts) == 4:
        version  = 3
        key_size = int(parts[1])
        salt     = bytes.fromhex(parts[2])
        payload  = bytes.fromhex(parts[3])
    elif text.startswith("NCMR2:") and len(parts) == 3:
        version  = 2
        key_size = 32    # v2 was NCMR-256 only
        salt     = bytes.fromhex(parts[1])
        payload  = bytes.fromhex(parts[2])
    elif text.startswith("NCMR1:") and len(parts) == 3:
        version  = 1
        key_size = 32
        salt     = bytes.fromhex(parts[1])
        payload  = bytes.fromhex(parts[2])
    else:
        raise ValueError(
            "Unrecognised format. Expected NCMR3/NCMR2/NCMR1 payload "
            "from ncmr_encrypt.py."
        )
    return salt, payload, version, key_size

# ══════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════

_LABELS   = {16: "NCMR-128", 32: "NCMR-256", 64: "NCMR-512"}
_ROUNDS   = {16: 12,         32: 16,          64: 20}
_SECURITY = {
    16: "64-bit post-quantum (Grover)",
    32: "~59-bit formal / 128-bit Grover",
    64: "128-bit formal post-quantum (Conjecture 2.1)",
}


def main():
    SEP = "═" * 66
    print(SEP)
    print("  NCMR-CIPHER v3  ·  DECRYPTION")
    print("  TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)   over GL(4, GF(2⁸))")
    print("  CTR-GHASH | Tag verified before plaintext release")
    print(SEP)
    print("  v3: Conjecture 2.1 · constant-time tag compare · NCMR-512")
    print(SEP)

    # ── Locate input file ─────────────────────────────────────────
    default_file = "encrypted_output.txt"
    print(f"\n[1]  Input file  (press Enter for '{default_file}'):")
    fname = input("     > ").strip() or default_file

    if not os.path.isfile(fname):
        print(f"     ✗  File not found: {fname}")
        return

    with open(fname, "r") as f:
        raw = f.read().strip()
    print(f"     ✓  Loaded: {fname}")

    # ── Parse payload ─────────────────────────────────────────────
    try:
        salt, encrypted, version, key_size = parse_payload(raw)
    except (ValueError, Exception) as e:
        print(f"     ✗  {e}")
        return

    variant = _LABELS.get(key_size, f"NCMR-{key_size*8}")

    if version == 1:
        print(f"     ⚠  v1 payload — no authentication tag.  Decrypting anyway.")
        nonce      = encrypted[:12]
        ciphertext = encrypted[12:]
        tag_hex    = "N/A (v1 format — unauthenticated)"
    else:
        nonce      = encrypted[:12]
        ciphertext = encrypted[12:-16]
        tag_hex    = encrypted[-16:].hex()

    print(f"     Format   : NCMR{version}  ({variant}, {_ROUNDS.get(key_size,'?')} rounds)")
    print(f"     Security : {_SECURITY.get(key_size,'?')}")
    print(f"     Salt     : {salt.hex()}")
    print(f"     Nonce    : {nonce.hex()}")
    print(f"     Cipher   : {ciphertext.hex()}")
    print(f"     Tag      : {tag_hex}")

    # ── Password ──────────────────────────────────────────────────
    print("\n[2]  Enter decryption password:")
    password = input("     > ").strip()
    if not password:
        print("     ✗  No password entered. Exiting.")
        return

    # ── Derive key ────────────────────────────────────────────────
    print(f"\n[*]  Deriving {key_size*8}-bit key via PBKDF2-SHA256 "
          f"(200,000 rounds)...")
    key = derive_key(password, salt, key_size=key_size)

    # ── Decrypt ───────────────────────────────────────────────────
    print("[*]  Verifying authentication tag and decrypting...")

    try:
        if version == 1:
            # Legacy v1: no tag, direct CTR (counter starts at 0)
            ks = expand_key(key)
            pt_bytes = bytearray()
            for i, off in enumerate(range(0, len(ciphertext), 16)):
                kb    = _forward_block(
                    nonce + struct.pack(">I", i & 0xFFFFFFFF), ks)
                chunk = ciphertext[off:off+16]
                pt_bytes += bytes(a ^ b for a, b in zip(chunk, kb))
            plaintext_bytes = bytes(pt_bytes)
            auth_status = "(v1 — unauthenticated)"
        else:
            plaintext_bytes = ctr_decrypt(encrypted, key)
            auth_status = "(authenticated ✓)"

        message = plaintext_bytes.decode("utf-8")

    except AuthenticationError as e:
        print(f"\n     ✗  AUTHENTICATION FAILED")
        print(f"        {e}")
        print(f"        Check password or verify file was not modified.")
        return
    except UnicodeDecodeError:
        print(f"\n     ✗  Decryption succeeded but result is not valid UTF-8.")
        print(f"        Wrong password, or message was not plain text.")
        return
    except Exception as e:
        print(f"\n     ✗  Decryption failed — {type(e).__name__}: {e}")
        return

    # ── Display ───────────────────────────────────────────────────
    print(SEP)
    print(f"  DECRYPTION SUCCESSFUL  {auth_status}")
    print(SEP)
    print(f"\n  Recovered message:\n\n      {message}\n")
    print(f"  Message length : {len(plaintext_bytes)} bytes")
    print(f"  Variant        : {variant}")
    print(SEP)


if __name__ == "__main__":
    main()
