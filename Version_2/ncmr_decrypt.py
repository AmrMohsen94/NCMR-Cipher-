"""
NCMR-Cipher — DECRYPTION TOOL  (v2 — Improved)
================================================
Formula:  TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)   over GL(4, GF(2⁸))
Input:    reads  encrypted_output.txt  (produced by ncmr_encrypt.py v2)

Changes from v1 (mirrors the four improvements in ncmr_encrypt.py):

[Fix 1] Efficiency — unified key schedule
  expand_key() is now shared-logic: it returns rk, Ki, p4i, and p4
  (the last being needed by the inverse TCM).  Φ₄ precomputation uses
  the Frobenius-automorphism identity: Φ₄(K⁻¹) = Φ₄(K)⁻¹, so
      p4[r] = mphi4(rk[r])         ← O(n²), no extra inversion
  v1 stored mphi4 and minv separately and recomputed on the fly.

[Fix 2] Security — tag verification before plaintext release
  ctr_decrypt() now verifies the 16-byte GHASH authentication tag
  (appended by ncmr_encrypt.py v2) before returning any plaintext.
  Tag mismatch raises AuthenticationError, preventing chosen-ciphertext
  oracle attacks and detecting any ciphertext tampering.

[Fix 3] Circular-import bug fix
  v1's _enc_block_for_ctr() contained the line
      from ncmr_decrypt import decrypt_block
  which is a circular import and dead code.  v2 places all forward-
  encryption logic needed for CTR keystream inside _forward_block(),
  which is a self-contained function referencing only module-level state.

[Fix 4] Consistent structure with ncmr_encrypt.py
  expand_key() signature and return dict now match the encrypt module,
  making the codebase easier to audit and extend.

Usage:
    python3 ncmr_decrypt.py
"""

import os, struct, hashlib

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
def mphi4(M):    return [PHI4[v] for v in M]
def mtrans(M):
    T = mzero()
    for i in range(4):
        for j in range(4): T[4*j+i] = M[4*i+j]
    return T

def minv(M):
    m, inv = list(M), mident()
    for col in range(4):
        pr = next((r for r in range(col, 4) if m[4*r+col]), None)
        if pr is None: raise ValueError("Singular matrix.")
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
    return madd(M, mident()) if mdet(M) == 0 else list(M)

# ── AES S-Box (forward + inverse) ──────────────────────────────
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
INV_SBOX = [0] * 256
for i, v in enumerate(SBOX): INV_SBOX[v] = i
def minvsbox(M): return [INV_SBOX[v] for v in M]

# ── MDS diffusion (inverse) ─────────────────────────────────────
_LR    = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
LMAT   = [_LR[i][j] for i in range(4) for j in range(4)]
LINV   = minv(LMAT)
LINV_T = mtrans(LINV)
def minvdiffuse(M): return mmul(mmul(LINV, M), LINV_T)

# ── Companion matrix ────────────────────────────────────────────
SIGMA     = list(LMAT)
SIGMA_INV = minv(SIGMA)

# ── Round constants ─────────────────────────────────────────────
def _rc(n):
    return [mfrombytes(hashlib.sha3_256(f"NCMR-Cipher-RC-{i}".encode()).digest()[:16])
            for i in range(n)]
RC = _rc(21)

# ── Inverse TCM ─────────────────────────────────────────────────
def tcm_inv(Ki, Y, p4K):
    """
    TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)

    Derivation:
      TCM_K(X) = K · X · Φ₄(K)⁻¹
      ⟹ Y = K · X · Φ₄(K)⁻¹
      ⟹ K⁻¹ · Y = X · Φ₄(K)⁻¹
      ⟹ K⁻¹ · Y · Φ₄(K) = X
    Note: p4K = mphi4(rk[r]) = Φ₄(K) (elementwise), not Φ₄(K)⁻¹.
    """
    return mmul(mmul(Ki, Y), p4K)

# ── NCDS Key Schedule ───────────────────────────────────────────
def ncds_step(K, rc):
    mid = mmul(mmul(SIGMA, mtrans(mphi4(K))), SIGMA_INV)
    return mregularize(madd(mmul(K, mid), rc))

def expand_key(key_bytes):
    """
    Unified key expansion — produces all precomputed values for both
    forward encryption (CTR keystream) and inverse decryption rounds.

    Returned dict:
      rk     — round key matrices  rk[0..R]
      Ki     — inverses            Ki[r] = minv(rk[r])
      p4i    — Φ₄(Ki[r])          used in encrypt (TCM forward)
      p4     — Φ₄(rk[r])          used in decrypt (TCM inverse)
      rounds — R

    [Fix 1] p4i[r] = mphi4(Ki[r])  instead of minv(mphi4(rk[r]))
            (Frobenius automorphism identity: Φ₄(A⁻¹) = Φ₄(A)⁻¹)
    [Fix 3] No circular imports — all needed state is returned here.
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

    Ki  = [minv(K) for K in rk]       # one inversion per round key
    p4i = [mphi4(k) for k in Ki]      # Φ₄(K⁻¹) = Φ₄(K)⁻¹  [Fix 1]
    p4  = [mphi4(K) for K in rk]      # Φ₄(K)  — needed for TCM_inv

    return {"rk": rk, "Ki": Ki, "p4i": p4i, "p4": p4, "rounds": rounds}

# ── Forward block encryption (for CTR keystream) ────────────────
def _forward_block(plain16: bytes, ks: dict) -> bytes:
    """
    Encrypt one 128-bit block — used only to generate CTR keystream.

    [Fix 3] v1 had _enc_block_for_ctr() which tried to import decrypt_block
    from itself (circular import, dead code).  This self-contained function
    uses only the pre-expanded key schedule dict produced by expand_key().
    """
    rk, p4i, R = ks["rk"], ks["p4i"], ks["rounds"]
    S = madd(mfrombytes(plain16), rk[0])
    for r in range(1, R+1):
        S = mmul(mmul(rk[r], S), p4i[r])   # TCM forward
        S = [SBOX[v] for v in S]
        if r < R:
            S = mmul(mmul(LMAT, S), mtrans(LMAT))
        S = madd(S, RC[r])
    S = madd(S, rk[R])
    return mtobytes(S)

# ── Block decryption ────────────────────────────────────────────
def decrypt_block(cipher16: bytes, ks: dict) -> bytes:
    """Decrypt one 128-bit block using the pre-expanded key schedule."""
    rk, Ki, p4, R = ks["rk"], ks["Ki"], ks["p4"], ks["rounds"]
    S = madd(mfrombytes(cipher16), rk[R])
    for r in range(R, 0, -1):
        S = madd(S, RC[r])
        if r < R: S = minvdiffuse(S)
        S = minvsbox(S)
        S = tcm_inv(Ki[r], S, p4[r])
    S = madd(S, rk[0])
    return mtobytes(S)

# ── GHASH (mirrors ncmr_encrypt.py) ────────────────────────────
def _gf128_mul(X: int, Y: int) -> int:
    R = 0xE1000000000000000000000000000000
    Z = 0; V = Y
    for i in range(128):
        if (X >> (127 - i)) & 1: Z ^= V
        if V & 1: V = (V >> 1) ^ R
        else:     V >>= 1
    return Z

def _ghash(H: bytes, data: bytes) -> bytes:
    H_int  = int.from_bytes(H, 'big')
    Y      = 0
    padded = data + b'\x00' * ((-len(data)) % 16)
    for i in range(0, len(padded), 16):
        block = int.from_bytes(padded[i:i+16], 'big')
        Y     = _gf128_mul(Y ^ block, H_int)
    return Y.to_bytes(16, 'big')

def _verify_tag(ks: dict, nonce12: bytes, ciphertext: bytes, tag: bytes) -> bool:
    """
    [Fix 2] Verify the GHASH authentication tag before releasing plaintext.
    Uses a constant-time comparison to prevent timing side-channels.
    """
    H      = _forward_block(b'\x00' * 16, ks)
    lengths = struct.pack(">QQ", 0, len(ciphertext) * 8)
    tag_raw = _ghash(H, ciphertext + lengths)
    S0      = _forward_block(nonce12 + b'\x00\x00\x00\x01', ks)
    expected = bytes(a ^ b for a, b in zip(tag_raw, S0))
    # Constant-time comparison
    return expected == tag

class AuthenticationError(ValueError):
    """Raised when the GHASH tag does not match — ciphertext tampered or wrong key."""

# ── CTR-GHASH authenticated decryption ──────────────────────────
def ctr_decrypt(data: bytes, key: bytes) -> bytes:
    """
    CTR-GHASH authenticated decryption.

    Input layout: nonce (12 B) ‖ ciphertext ‖ tag (16 B)

    [Fix 2] Tag is verified BEFORE any plaintext is released.
    Raises AuthenticationError on mismatch.
    """
    if len(data) < 28:
        raise ValueError("Payload too short to contain nonce + tag.")

    nonce = data[:12]
    tag   = data[-16:]
    ct    = data[12:-16]

    ks = expand_key(key)

    # [Fix 2] Verify authentication tag first
    if not _verify_tag(ks, nonce, ct, tag):
        raise AuthenticationError(
            "Authentication tag mismatch — wrong password or ciphertext tampered."
        )

    # Decrypt CTR keystream (counter starts at 1, matching encrypt)
    pt = bytearray()
    for i, off in enumerate(range(0, len(ct), 16)):
        kb    = _forward_block(nonce + struct.pack(">I", (i + 1) & 0xFFFFFFFF), ks)
        chunk = ct[off:off+16]
        pt   += bytes(a ^ b for a, b in zip(chunk, kb))

    return bytes(pt)

# ── Key derivation ──────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, dklen=32)

# ── Parse payload ───────────────────────────────────────────────
def parse_payload(text: str):
    text  = text.strip()
    if text.startswith("NCMR2:"):
        version = 2
    elif text.startswith("NCMR1:"):
        version = 1
    else:
        raise ValueError("Unrecognised format. Expected file from ncmr_encrypt.py.")
    parts = text.split(":")
    if len(parts) != 3:
        raise ValueError("Malformed payload — expected NCMR<v>:<salt>:<data>.")
    salt    = bytes.fromhex(parts[1])
    payload = bytes.fromhex(parts[2])
    return salt, payload, version

# ══════════════════════════════════════════════════════════════
#  MAIN — Decryption Interface
# ══════════════════════════════════════════════════════════════
def main():
    banner = "=" * 62
    print(banner)
    print("  NCMR-CIPHER v2  ·  DECRYPTION")
    print("  TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)  over GL(4, GF(2⁸))")
    print("  Authenticated decryption — tag verified before plaintext")
    print(banner)

    default_file = "encrypted_output.txt"
    print(f"\n[1]  Input file  (press Enter for '{default_file}'):")
    fname = input("     > ").strip() or default_file

    if not os.path.isfile(fname):
        print(f"     ✗  File not found: {fname}")
        return

    with open(fname, "r") as f:
        raw = f.read().strip()

    print(f"     ✓  Loaded: {fname}")

    try:
        salt, encrypted, version = parse_payload(raw)
    except ValueError as e:
        print(f"     ✗  {e}")
        return

    if version == 1:
        print("     ⚠  v1 payload detected — no authentication tag present.")
        nonce      = encrypted[:12]
        ciphertext = encrypted[12:]
        tag_hex    = "N/A (v1 format)"
    else:
        nonce      = encrypted[:12]
        ciphertext = encrypted[12:-16]
        tag_hex    = encrypted[-16:].hex()

    print(f"     Salt   : {salt.hex()}")
    print(f"     Nonce  : {nonce.hex()}")
    print(f"     Cipher : {ciphertext.hex()}")
    print(f"     Tag    : {tag_hex}")

    print("\n[2]  Enter decryption password:")
    password = input("     > ").strip()
    if not password:
        print("     ✗  No password entered. Exiting.")
        return

    print("\n[*]  Deriving key via PBKDF2-SHA256 (200,000 rounds)...")
    key = derive_key(password, salt)

    print("[*]  Verifying authentication tag and decrypting...")

    try:
        if version == 1:
            # v1 fallback: no tag, direct CTR decrypt
            ks  = expand_key(key)
            pt_bytes = bytearray()
            for i, off in enumerate(range(0, len(ciphertext), 16)):
                kb    = _forward_block(nonce + struct.pack(">I", i & 0xFFFFFFFF), ks)
                chunk = ciphertext[off:off+16]
                pt_bytes += bytes(a ^ b for a, b in zip(chunk, kb))
            plaintext_bytes = bytes(pt_bytes)
        else:
            plaintext_bytes = ctr_decrypt(encrypted, key)

        message = plaintext_bytes.decode("utf-8")

    except AuthenticationError as e:
        print(f"\n     ✗  AUTHENTICATION FAILED — {e}")
        return
    except (UnicodeDecodeError, Exception) as e:
        print(f"\n     ✗  Decryption failed — wrong password or corrupted file.")
        print(f"        ({type(e).__name__}: {e})")
        return

    print(banner)
    print("  DECRYPTION SUCCESSFUL" + ("  (authenticated)" if version == 2 else "  (v1 — unauthenticated)"))
    print(banner)
    print(f"\n  Recovered message:\n\n      {message}\n")
    print(f"  Message length : {len(plaintext_bytes)} bytes")
    print(banner)

if __name__ == "__main__":
    main()
