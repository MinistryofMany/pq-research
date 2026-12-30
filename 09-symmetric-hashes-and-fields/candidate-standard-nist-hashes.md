# Candidate: Standard Cryptographic Hashes (`SHA-256` vs. `SHA-384` / `SHA-512` / `SHA3-512` / `BLAKE3`)

## Overview
Evaluating standard, non-algebraic hash functions across Ministry of Many's out-of-circuit uses (PKCE `S256`, `@ministryofmany/poll` commit-reveal & raffle `seedCommitHash`, SNARK/STARK artifact pinning, RLN signal hashing replacing `keccak256 >> 8`, and binary-field PQ-ZK Merkle trees):

| Hash | Output Bits | Quantum Preimage (Grover) | Unrestricted QROM Collision (BHT) | CNS Time / Memory | WebCrypto Native? | Key Caveats |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`SHA-256`** | 256 | 128 bits | 85.3 bits *(requires $2^{85.3}$ qRAM)* | $2^{102.4}$ / $2^{51.2}$ | **Yes** (all browsers) | **NIST keeps SHA-256 at PQC Category 2** under realistic hardware cost models (Bernstein 2009; Jaques–Schanck 2019: classical parallel rho beats BHT). Mandatory for RFC 7636 PKCE `S256`. |
| **`SHA-384`** | 384 | 192 bits | **128 bits** | $2^{153.6}$ / $2^{76.8}$ | **Yes** (all browsers) | Meets **strict unrestricted-QROM 128-bit collision resistance** while staying native in WebCrypto and faster than SHA-256 on 64-bit CPUs. |
| **`SHA-512`** | 512 | 256 bits | **170.7 bits** | $2^{204.8}$ / $2^{102.4}$ | **Yes** (all browsers) | Maximum NIST SHA-2 margin; native everywhere; already used in Signet HKDF-SHA512. |
| **`SHA3-256 / SHA3-512` / `SHAKE256`** | 256 / 512 / XOF | 128 / 256 bits | 85.3 / 170.7 bits | $2^{102.4}$ / $2^{204.8}$ | Node 24+ / partial browser | Sponge construction (immune to length extension); note SHA-3 padding differs from Ethereum legacy Keccak-256. Required anyway for ML-DSA `EXTERNAL_MU` (`SHAKE256`). |
| **`BLAKE3`** | 256 (XOF) | 128 bits | **85.3 bits** *(capped!)* | $2^{102.4}$ / $2^{51.2}$ | No (WASM / Rust crate) | Blazing fast parallel ARX hash, great for STARK FRI Merkle trees & Binius64—**but its 256-bit internal chaining value precludes treating an extended 512-bit XOF output as a 512-bit collision-resistant hash!** |

## The Case For Each Posture
- **Keep `SHA-256` (and allow `BLAKE3` in STARKs) — NIST Hardware-Realistic Posture:**
  - Avoids unnecessary protocol churn where BHT's $2^{85.3}$ qRAM requirement is physically implausible. Keeps RFC 7636 PKCE `S256` interoperable, keeps Merkle siblings at 32 bytes, and keeps browser WebCrypto fast.
  - Note for `@ministryofmany/poll`: Vote hiding in commit-reveal depends on **high-entropy voter salt (256 bits)**, not hash width; widening SHA-256 cannot protect a low-entropy salt!
- **Upgrade Collision-Sensitive Public Commitments to `SHA-384` or `SHA-512` — Strict Unrestricted-QROM Posture:**
  - If 128-bit quantum collision resistance is required even against idealized unrestricted quantum-query adversaries (no hardware/qRAM assumptions), `SHA-384` (48 bytes) or `SHA-512` (64 bytes) is natively built into WebCrypto, Node.js, and Rust with zero external dependencies—making it an easy upgrade for poll/raffle `seedCommitHash`, artifact hashes, and non-circuit nullifiers (`@ministryofmany/nullifier`), while keeping `SHA-256` solely for RFC 7636 PKCE.
- **Replacing `Keccak-256 >> 8` (Discreetly RLN signal hash):**
  - `Keccak-256 >> 8` truncates to 248 bits (~124-bit PQ preimage, ~82.7-bit BHT collision). Because a signal-hash collision in RLN only allows **1 extra unslashed message in an epoch** (never membership forgery or key theft), mapping `SHA-256`, `SHA-384`, or `BLAKE3` cleanly into the chosen PQ RLN field $K \setminus \{0\}$ (and rejecting $x = 0$) is straightforward and removes the `@ethersproject/keccak256` legacy dependency.
