# Requirements: Symmetric Encryption, Hashes, MACs, KDFs & Algebraic Circuit Hashes

## Plain-Language Description

Even after we replace every quantum-broken asymmetric algorithm (Ed25519, RSA, Ristretto255, Groth16/BN254), the entire Ministry of Many ecosystem still relies heavily on **symmetric building blocks**:
- **Encrypting Signet's private keys at rest** in SQLite (`AES-256-GCM`).
- **Deriving unlinkable per-site IDs, session cookies, and per-app anonymous secrets** (`HMAC-SHA256`, `HKDF-SHA256/384/512`).
- **Hashing passwords/client secrets** (`Argon2id`), **commit-reveal poll votes & raffle seeds** (`SHA-256`), **RLN chat messages** (`Keccak-256`), and **ZK Merkle trees & nullifiers** (`Poseidon` / `Poseidon2`).

Quantum computers do **not** break symmetric cryptography the way Shor's algorithm breaks RSA and elliptic curves. Instead, **Grover's algorithm** gives roughly a square-root speedup on brute-force key or preimage search (cutting a 256-bit key down to 128-bit effective security), and quantum collision-finding algorithms (BHT / CNS) narrow collision security differently depending on whether you assume unlimited quantum RAM or realistic hardware.

For **algebraic hashes** used inside zero-knowledge circuits (like Poseidon and Poseidon2), there is a second, non-quantum risk: mathematical (algebraic/Gröbner/resultant) attacks against small prime fields and sponge modes, which advanced rapidly in 2025–2026. This folder sets the security-bit ranges and documents where keeping existing symmetric primitives is completely sound versus where widths, modes, or fields need upgrading.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Symmetric key secrecy (AEAD, MAC, KDF)** | **256-bit uniform keys** → **128-bit PQ key-search security** | Applies to `SIGNET_KEK`, `OIDC_PAIRWISE_SECRET`, `SESSION_SECRET`, `AUTH_SECRET`, `master_seed`, and `#minister_anon` branches. Avoid sharing `AUTH_SECRET` as a fallback for `OIDC_PAIRWISE_SECRET`. |
| **Preimage resistance (PKCE, commitments, nonces)** | **≥ 256-bit digest** → **≥ 128-bit PQ fixed-target preimage** (range: **256 – 512 bits**) | `SHA-256` already provides 128-bit PQ preimage security (sufficient for RFC 7636 PKCE `S256`). |
| **Collision resistance (Merkle nodes, poll/raffle commits, artifact pins)** | **Hardware-realistic model:** **256-bit** (`SHA-256`, NIST Category 2; ~102.4-bit CNS time + $2^{51.2}$ RAM).<br>**Strict unrestricted-QROM model:** **384 – 512 bits** (`SHA-384` = 128-bit BHT; `SHA-512` / `SHA3-512` = 170.7-bit BHT). | Decision fork: whether Ministry targets **NIST hardware-realistic 128-bit PQ** (`SHA-256` sufficient) or **strict unrestricted-QROM 128-bit collision** (`SHA-384` / `SHA-512` required for collision-critical public commits). |
| **In-circuit algebraic sponge capacity** | **256 bits** (hardware-bounded / classical-plus-algebraic margin) to **384 bits** (strict unrestricted-QROM single-squeeze sponge bound $\min(d,c)/3 \ge 128$) | `arXiv:2609.28469` (Sept 2026) proves single-squeeze quantum sponge collision bound is $\min(d, c)/3$: 384-bit capacity takes **13 BabyBear elements** or **6 Goldilocks elements** (plus rate elements!). |
| **AEAD nonce & tag hygiene** | **96-bit random nonce** (reuse prob $\approx q(q-1)/2^{97}$) + **128-bit auth tag** + AAD binding (`(group_id, key_id)` / `(purpose, 0)`) | Keep `AES-256-GCM` in Signet (`keystore.rs`); rotate KEK or use counter/SIV nonces only if single-key encryption counts ever approach $2^{32}$. |
| **Password / client-secret KDF** | **Argon2id** (RFC 9106, e.g., 64 MiB / 3 passes) over **≥ 256-bit random client secrets** | Argon2id slows offline quantum search, **but cannot give low-entropy human passwords 128-bit PQ security** (keep random high-entropy secrets for OIDC clients and HKDF seeds for user identities). |
| **Non-circuit nullifier decoupling** | `@ministryofmany/nullifier` (`deriveContextNullifier`) must retire its hardcoded BN254 `poseidon-lite` prime | Distinguish **non-circuit DB anchors** (e.g., Deforum user-subforum nullifier—can use standard domain-separated `SHA-256`/`SHA-384`!) from **in-circuit nullifiers** (must match the chosen PQ-ZK field/hash). Preserve the strict M3 firewall against mixing `mnv1:` gating tags with circuit nullifiers. |
