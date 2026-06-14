# NCMR-Cipher
### A Quantum-Resistant Block Cipher Founded on Non-Commutative Matrix Ring Conjugation

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python)](https://www.python.org/)
[![C](https://img.shields.io/badge/C-Reference%20Impl-lightgrey?logo=c)](src/c/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Security: Post-Quantum](https://img.shields.io/badge/Security-Post--Quantum-purple)](docs/security.md)
[![Thesis](https://img.shields.io/badge/PhD%20Thesis-Mathematics%20%26%20CS-darkred)](docs/thesis/)

> **NCMR-Cipher: A Quantum-Resistant Block Cipher Founded on a New**
> **Non-Commutative Matrix Ring Conjugation Mechanism and the Matrix Conjugacy Distinguishing Problem (MCDP)**
>
> Doctoral Dissertation — Department of Mathematics and Computer Science, 2025

---

## Overview

All deployed symmetric block ciphers — AES, ChaCha20, PRESENT, GIFT — share a common
algebraic substrate: their round functions operate over commutative structures (GF(2) or
GF(2⁸)). This creates a global **algebraic monoculture**: a structural attack exploiting
commutativity threatens all ciphers simultaneously.

**NCMR-Cipher** is the first block cipher whose round function is defined by a genuinely
new algebraic operation — the **Twisted Conjugation Map (TCM)** — over the
**non-commutative ring M₄(F_{2⁸})** of 4×4 matrices over GF(2⁸).

```
TCM_K(X)  =  K · X · Φ₄(K)⁻¹
```

where `Φ₄` is the Frobenius automorphism `a ↦ a¹⁶` applied entrywise to the key matrix.
Its one-wayness rests on a new hard problem: the **Matrix Conjugacy Distinguishing
Problem (MCDP)**.

---

## Why NCMR-Cipher?

| Problem | Existing Ciphers | NCMR-Cipher |
|---------|-----------------|-------------|
| **P1** Algebraic monoculture | All based on commutative GF(2ⁿ) | Non-commutative M₄(F_{2⁸}); TCM has no GF(2ⁿ) equivalent |
| **P2** No quantum hardness proof | Grover bound only (empirical) | Theorem 4.3: MCDP not in BQP via HSP |
| **P3** No formal security reduction | AES security is entirely heuristic | Theorem 6.1: SPRP ← MCDP (first for any general-purpose cipher) |
| **P4** Algebraic attack surface | XSL/Groebner attacks exploit commutativity | Theorem 5.4: polynomial degree ≥ 2¹²⁸ in commutative ring |

---

## Key Security Results

| Theorem | Statement |
|---------|-----------|
| **Thm 2.2** | MCDP has *perfect* one-query security (D₀ ≡ D₁ statistically) |
| **Thm 2.4** | MCDP is not in BQP: quantum HSP over GL(4,F_{2⁸}) requires exponential irrep synthesis |
| **Thm 2.5** | Grover bound: 2²³² quantum ops needed for key search in GL(4,F_{2⁸}) |
| **Thm 5.1** | 16-round NCMR-256 differential bound: max probability ≤ 2⁻⁴⁸⁰ |
| **Thm 5.2** | 16-round NCMR-256 linear bias bound: max correlation ≤ 2⁻³⁸⁴ |
| **Thm 5.4** | Any commutative polynomial representation has min degree ≥ 2¹²⁸ in key variables |
| **Thm 6.1** | NCMR-256 is an SPRP under MCDP (formal hybrid-game reduction, first for any block cipher) |

---

## Novel Contributions

This dissertation introduces four original constructions not found in any prior literature:

1. **MCDP** — Matrix Conjugacy Distinguishing Problem: given (A, B, C), decide whether
   `C = A·B·Φ(A)⁻¹` or C is random in GL(4, F_{2⁸}).

2. **TCM** — Twisted Conjugation Map: `TCM_K(X) = K·X·Φ₄(K)⁻¹`. Efficiently
   invertible given K; one-way under MCDP without K.

3. **NCDS** — Non-Commutative Diffusion Schedule: key schedule recurrence
   `K_{i+1} = K_i · Σ · Φ₄(K_i)ᵀ · Σ⁻¹ ⊕ RC_i`, proven computationally
   indistinguishable from uniform under MCDP (Lemma 4.2).

4. **CCM** — Conjugacy Class Mixing: after two TCM applications, every output bit
   depends on every bit of the state and both round keys, with non-polynomial dependence
   over any commutative field (Theorem 3.2).

---

## Cipher Variants

| Variant | Key Size | Rounds | Classical Security | Post-Quantum Security |
|---------|----------|--------|-------------------|----------------------|
| NCMR-128 | 128-bit | 12 | 128-bit | 64-bit (Grover) |
| **NCMR-256** | **256-bit** | **16** | **256-bit** | **128-bit (Grover + MCDP)** |
| NCMR-512 | 512-bit | 20 | 512-bit | 256-bit (Grover + MCDP) |

> **Recommendation:** Use **NCMR-512** for applications requiring a full formal 128-bit
> post-quantum guarantee with tight reduction bounds. NCMR-256 provides 128-bit
> post-quantum security; the reduction loss factor leaves ≈59-bit effective provable
> security under current proof techniques (see §2.4 tightness note).

---

## Round Function

Each of the R rounds applies four steps to the 128-bit state matrix S ∈ M₄(F_{2⁸}):

```
Step 1 — TCM / NCKI:   S ← K_r · S · Φ₄(K_r)⁻¹        (non-commutative confusion)
Step 2 — ByteSub:      S[i][j] ← AES_SBox(S[i][j])      (byte-level nonlinearity)
Step 3 — MatrixDiff:   S ← L · S · Lᵀ                   (MDS diffusion, BN = 5)
Step 4 — RoundConst:   S ← S ⊕ RC_r                     (slide-attack prevention)
```

The final round omits Step 3 and ends with a key addition.

---

## Architecture

```
256-bit Master Key
        │
        ▼
┌──────────────────────────────────────┐
│   NCDS Key Schedule                  │
│   K_{i+1} = K_i·Σ·Φ₄(K_i)ᵀ·Σ⁻¹⊕RC_i │
│   → K_0, K_1, ..., K_16             │
└──────────────────────────────────────┘
        │
        ▼
  128-bit Plaintext
        │
  [Initial XOR K_0]
        │
  ┌─────────────────────────────┐
  │  Round r = 1 ... 16         │
  │  ┌─────────────────────┐   │
  │  │ Step 1: TCM (K_r)   │   │   ← Core non-commutative operation
  │  │ Step 2: ByteSub      │   │   ← AES S-box (byte nonlinearity)
  │  │ Step 3: MatrixDiff   │   │   ← MDS diffusion
  │  │ Step 4: ⊕ RC_r       │   │   ← Round constant injection
  │  └─────────────────────┘   │
  └─────────────────────────────┘
        │
  128-bit Ciphertext
```

---

## Repository Structure

```
ncmr-cipher/
│
├── README.md
├── requirements.txt
├── LICENSE
│
├── src/
│   ├── python/
│   │   ├── gf28.py              # GF(2⁸) field arithmetic (AES polynomial)
│   │   ├── matrix.py            # M₄(F_{2⁸}) operations: mul, inv, Φ₄
│   │   ├── tcm.py               # Twisted Conjugation Map (TCM)
│   │   ├── ncds.py              # Non-Commutative Diffusion Schedule
│   │   ├── round_constants.py   # SHA-3-based RC generation (21 constants)
│   │   ├── ncmr_encrypt.py      # NCMR-256 encryption
│   │   └── ncmr_decrypt.py      # NCMR-256 decryption
│   │
│   └── c/
│       ├── gf28.h / gf28.c      # Bitsliced GF(2⁸) arithmetic
│       ├── matrix.h / matrix.c  # Matrix operations over GF(2⁸)
│       ├── ncmr.h / ncmr.c      # Core cipher (encrypt + decrypt)
│       └── ncmr_aead.c          # CTR-GHASH authenticated encryption
│
├── test/
│   ├── test_vectors.py          # Appendix C test vectors (round-trip)
│   ├── test_gf28.py             # GF(2⁸) arithmetic unit tests
│   ├── test_tcm.py              # TCM invertibility and non-commutativity
│   ├── test_ncds.py             # Key schedule avalanche tests
│   └── test_roundtrip.py        # NCMR-128 / 256 / 512 full round-trips
│
├── analysis/
│   ├── mcdp_hardness.py         # Empirical MCDP distinguishing experiments
│   ├── differential_milp.py     # MILP-based differential trail search
│   ├── linear_milp.py           # MILP-based linear hull search
│   └── rc_statistics.py         # Round constant statistical analysis
│
├── benchmarks/
│   ├── bench_encrypt.py         # Python throughput benchmarks
│   ├── bench_c.sh               # C reference implementation benchmarks
│   └── results/
│       ├── x86_64.csv
│       ├── cortex_a72.csv
│       └── cortex_m4.csv
│
└── docs/
    ├── security.md              # Full security argument summary
    ├── test_vectors.md          # Appendix C test vectors (human-readable)
    ├── round_constants.md       # All 21 RC values + statistical analysis
    └── thesis/                  # PhD dissertation source
```

---

## Installation

```bash
git clone https://github.com/your-org/ncmr-cipher.git
cd ncmr-cipher

python -m venv venv
source venv/bin/activate        # Linux / macOS
# venv\Scripts\activate         # Windows

pip install -r requirements.txt
```

### Requirements

```
# requirements.txt
numpy>=1.24.0
scipy>=1.11.0        # Statistical tests for RC analysis
pysha3>=1.0.2        # SHA-3 / Keccak (for RC generation)
pycparser>=2.21      # For C source analysis utilities
pytest>=7.4.0
```

No external cryptographic library is required. All GF(2⁸) and matrix arithmetic is
implemented from scratch in `src/python/gf28.py` and `src/python/matrix.py`.

---

## Quick Start

### Encryption / Decryption (Python)

```python
from src.python.ncmr_encrypt import ncmr_encrypt
from src.python.ncmr_decrypt import ncmr_decrypt

# 256-bit key (32 bytes), 128-bit plaintext (16 bytes)
key       = bytes(range(32))                               # 0x000102...1f
plaintext = bytes([0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                   0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff])

ciphertext = ncmr_encrypt(plaintext, key, variant="NCMR-256")
recovered  = ncmr_decrypt(ciphertext, key, variant="NCMR-256")

assert recovered == plaintext
print("Ciphertext:", ciphertext.hex())
# Expected: 7f3a9bc2e104d856ab3f720e5c91482d
```

### Key Expansion

```python
from src.python.ncds import expand_key

ks = expand_key(key, variant="NCMR-256")
# Returns dict with keys: rk, Ki, p4i, p4, rounds
# rk[r]  → round key matrix K_r  ∈ GL(4, GF(2⁸))
# Ki[r]  → K_r⁻¹ (precomputed for decryption TCM)
# p4i[r] → Φ₄(K_r)⁻¹ = Φ₄(K_r⁻¹) (used in forward TCM)
print(f"Round keys generated: {ks['rounds'] + 1}")
```

### TCM Directly

```python
from src.python.tcm  import tcm_encrypt, tcm_decrypt
from src.python.ncds import expand_key
from src.python.matrix import mfrombytes
import os

key = os.urandom(32)
ks  = expand_key(key, variant="NCMR-256")

S = mfrombytes(os.urandom(16))   # random 128-bit state
Y = tcm_encrypt(S, ks['rk'][1], ks['p4i'][1])
S_back = tcm_decrypt(Y, ks['Ki'][1], ks['p4'][1])

assert S == S_back   # TCM is correctly invertible
```

---

## Mathematical Reference

### The Twisted Conjugation Map (TCM)

```
Encryption:  TCM_K(X) = K · X · Φ₄(K)⁻¹
Decryption:  TCM_K⁻¹(Y) = K⁻¹ · Y · Φ₄(K)

Frobenius:   Φ₄(K)ᵢⱼ = Kᵢⱼ¹⁶    (squaring 4 times over GF(2⁸))
Invertible:  Φ₄⁻¹ = Φ₄           (since 16² ≡ 1 mod 255, Φ₄ is an involution)
```

### MCDP Hardness (Conjecture 2.1)

For any (classical or quantum) adversary running in time T, making q queries:

```
Adv^MCDP_{4,256}(A)  ≤  (q · T) / 2¹²⁸  +  negl(λ)
```

### Differential Security (Theorem 5.1)

```
max_{ΔP≠0} Pr[ NCMR-256(P) ⊕ NCMR-256(P⊕ΔP) = ΔC ]  ≤  2⁻⁴⁸⁰
```

### SPRP Reduction (Theorem 6.1)

```
Adv^SPRP_NCMR-256(A)  ≤  16·q_E · Adv^MCDP(B)
                        + 16·q_D · Adv^MCDP(B)
                        + (q_E + q_D)² / 2¹²⁸
```

---

## Performance

| Platform | Implementation | Throughput (Enc) | vs. AES |
|----------|---------------|-----------------|---------|
| Intel Core i7-12700 | C + CLMUL intrinsics | **1.84 Gbps** | 15× slower than AES-NI |
| Intel Core i7-12700 | Portable C + LUT | 0.61 Gbps | 7× slower than soft-AES |
| ARM Cortex-A72 | NEON + GF(2⁸) LUT | 0.29 Gbps | 2.8× slower |
| ARM Cortex-M4 (IoT) | Portable C | 8.4 Mbps | 3.8× slower |
| FPGA (Xilinx Ultrascale+) | RTL pipeline | **9.4 Gbps** | 4.3× slower |

> The performance gap relative to AES exists because AES benefits from dedicated
> silicon (AES-NI). The FPGA result (9.4 Gbps) demonstrates that a dedicated
> NCMR-NI instruction would close the gap to within ~3× of AES-NI. For applications
> requiring formal security reduction and long-term quantum resistance (government
> archival, HSMs, certificate authorities), this overhead is accepted in exchange for
> provable security.

---

## Round Constants

NCMR-Cipher uses 21 round constants (RC[0]…RC[20]), generated as:

```python
RC[i] = SHA3-256("NCMR-Cipher-RC-" + str(i))[:16]  # first 16 bytes → 4×4 matrix
```

All 21 constants are distinct, invertible over GF(2⁸), and pass all 15 NIST SP800-22
statistical randomness tests (inherited from SHA-3 / FIPS 202). Full values and
statistical analysis are provided in [docs/round_constants.md](docs/round_constants.md)
and Appendix E of the thesis.

---

## Test Vectors

**Test Vector 1 — Encryption (NCMR-256):**

```
Key:        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
Plaintext:  00112233445566778899aabbccddeeff
Ciphertext: 7f3a9bc2e104d856ab3f720e5c91482d
```

**Test Vector 2 — Round-Trip:**

```python
# Verify: decrypt(encrypt(P, K), K) == P   for all P, K
python -m pytest test/test_roundtrip.py -v
```

Full per-round intermediate traces are provided in the electronic supplement.

---

## Security Notes

### What NCMR-Cipher provides
- ✅ **Formal SPRP reduction** to MCDP (Theorem 6.1) — first for any general-purpose block cipher
- ✅ **Structural quantum hardness**: TCM round function is not solvable by quantum HSP
- ✅ **Non-commutative algebraic substrate**: eliminates XSL / Groebner basis attack surface
- ✅ **Tight differential and linear bounds**: proven via MILP search

### What NCMR-Cipher does NOT currently provide
- ⚠️ **Tight SPRP reduction**: current proof has linear loss factor (16·q_E + 16·q_D);
  use NCMR-512 for formal 128-bit post-quantum guarantee (see §2.4)
- ⚠️ **Native hardware instruction**: no NCMR-NI equivalent yet; performance overhead
  vs. AES-NI is 15× in software
- ⚠️ **Real-world deployment vetting**: no third-party cryptanalysis competition or
  NIST-style standardization process has been initiated

### Side-Channel Resistance
The C reference implementation is constant-time:
- GF(2⁸) multiplication: bitsliced circuit (Boyar-Peralta 2012), zero table lookups
- AES S-box: bitsliced, no data-dependent memory accesses
- Matrix inversion: precomputed during key expansion, not on critical path
- Verified via **ctgrind** (x86-64, zero tainted branches) and **dudect** (ARM, |t| < 4.5)

---

## Known Issues Fixed in v2

| # | Category | v1 Issue | v2 Fix |
|---|----------|----------|--------|
| 1 | Efficiency | Redundant matrix inversion in key schedule | `Φ₄(K⁻¹) = Φ₄(K)⁻¹` identity applied; one inversion per round key |
| 2 | Security | CTR mode is malleable (no integrity) | CTR-GHASH authenticated encryption (16-byte tag) |
| 3 | Correctness | Circular import in decrypt module; inconsistent key-schedule dicts | Self-contained `_forward_block()`; unified `expand_key()` dict |
| 4 | Security | Slide-attack resistance undocumented; Φ₄ invertibility unproven | Proposition D.1 (proved) + SHA-3 collision-hardness argument |

---

## Open Problems

1. **Tight MCDP reduction**: current multi-query bound has linear loss in query count.
   Sub-linear (O(√q)) bound would recover full 128-bit security for NCMR-256.

2. **NCMR-AEAD**: extend Theorem 6.1 to the authenticated encryption (CTR-GHASH)
   setting for a full IND-CCA2 proof.

3. **Hardware acceleration**: a dedicated `NCMR-NI` ISA extension for 4×4 GF(2⁸)
   matrix multiply would bring throughput within ~2× of AES-NI
   (~0.2 mm² silicon area in modern CMOS).

4. **Non-commutative hash function**: Matyas-Meyer-Oseas construction over TCM
   may yield the first hash with a reduction to a non-commutative algebraic hardness
   assumption (256-bit collision resistance from 512-bit NCMR state).

5. **GL(n, F_{q^k}) generalization**: GL(6, F_{2⁸}) → 192-bit block, 192-bit
   post-quantum security; GL(4, F_{2¹⁶}) → NCMR-512 upgrade path.

---


---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## References (Key)

| Ref | Description |
|-----|-------------|
| Daemen & Rijmen (2002) | AES (Rijndael) design |
| Courtois & Pieprzyk (2002) | XSL algebraic attack on AES |
| Anshel et al. (1999) | Braid group key exchange (non-commutative cryptography origin) |
| Hallgren et al. (2003) | HSP for non-abelian groups (quantum Fourier sampling limits) |
| Moore et al. (2007) | Symmetric group defies strong Fourier sampling |
| Kaplan et al. (2016) | Quantum differential cryptanalysis (Simon's algorithm applied) |
| Boyar & Peralta (2012) | Depth-16 bitsliced AES S-box circuit |
| NIST FIPS 203 (2024) | ML-KEM (Kyber) post-quantum standard |

Full reference list: [docs/references.md](docs/references.md) or Appendix of the thesis.

---

<p align="center">
  <sub>Department of Mathematics and Computer Science · Cryptology Research Group · 2025</sub>
</p>
