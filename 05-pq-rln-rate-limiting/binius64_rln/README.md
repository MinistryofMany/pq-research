# Binius64 PQ-RLN over $\mathbb{F}_{2^{256}}$ + SHA-256

Real **Binius64** (`binius-zk/binius64`, pinned commit `4110b5ad04dfcbd81d2ab3353401acb2d699ea01`) circuit implementing full post-quantum Rate-Limiting Nullifier (RLN) using **pure NIST SHA-256** and Shamir secret sharing over **one true 256-bit binary extension field $\mathbb{F}_{2^{256}}$** (`binius_field::GhashSq256b`).

## Cryptographic Design

- **Shamir Finite Field $K = \mathbb{F}_{2^{256}}$ (`GhashSq256b`):**
  - Base field: `Ghash128b` = $\mathbb{F}_{2^{128}} = \mathbb{F}_2[X] / (X^{128} + X^7 + X^2 + X + 1)$ (matched bit-for-bit by Binius64's native `CircuitBuilder::bmul` gate).
  - Degree-2 extension: `GhashSq256b` = $\mathbb{F}_{2^{128}}[Y] / (Y^2 + X \cdot Y + X)$ — a single true 256-bit finite field (**exact 128-bit quantum secret-search bound**; zero divisors are impossible for any $x_1 \neq x_2$).
  - In-circuit multiplication uses Karatsuba over $Y$ in 4 native `bmul` gates (`t0 = a0*b0`, `t2 = a1*b1`, `t1 = (a0^a1)*(b0^b1)`, `xt2 = X*t2`, `z0 = t0^xt2`, `z1 = z0^t1^t2`), matching `binius_field::GhashSq256b` bit-for-bit.
  - Addition/subtraction is bitwise XOR; inversion for Discreetly slashing uses exact norm inversion in `GhashSq256b`.
- **In-Circuit Hash Primitive:** Pure NIST **SHA-256** (`binius_circuits::sha256::sha256_fixed`), zero algebraic hash assumptions:
  - `identityCommitment = SHA256("rln_id\0\0" || s)` (40 B, 1 block)
  - `rateCommitment = SHA256("rln_rate" || identityCommitment || userMessageLimit_u64_be)` (48 B, 1 block)
  - Depth-20 Merkle path: `SHA256("rln_node" || left || right)` (72 B, 2 blocks × 20 levels)
  - Slope: `a1 = SHA256("rln_a1\0\0" || s || externalNullifier || messageId_u64_be)` (80 B, 2 blocks)
  - Internal nullifier: `nullifier = SHA256("rln_null" || a1)` (40 B, 1 block)
- **Quota & Non-Zero Signal Checks:**
  - Multi-message quota: 64-bit unsigned `builder.icmp_ult(message_id, user_message_limit)` asserted true (`0 <= messageId < userMessageLimit`, strictly rejecting `messageId >= userMessageLimit` and `userMessageLimit == 0`).
  - Non-zero signal: `builder.assert_non_zero(x0_lo | x0_hi | x1_lo | x1_hi)`, strictly rejecting `x == 0` in $\mathbb{F}_{2^{256}}$.
- **Public Inputs (`40` `Word`s):** `root` (8×u32), `externalNullifier` (8×u32), `nullifier` (8×u32), `x` (8×u32), `y` (8×u32).
- **Security Level Caveat:** Upstream `binius-verifier` hardcodes **`SECURITY_BITS = 96`** (below the 100–128-bit target in `REQUIREMENTS.md`; raising to 128 bits requires an upstream parameter bump).

## Verification & Slashing Tests (`src/lib.rs`)

- `gf256_roundtrip_and_inversion_exact`: verifies 32-byte ↔ `GhashSq256b` bijective encoding, exact inversion, Shamir recovery, and replay rejection.
- `zk_end_to_end_slashing_and_negative_tests`:
  - Generates and verifies TWO real `ZKProver` proofs for the same `(s, externalNullifier, messageId)` with distinct signals `x1 != x2`.
  - Runs `slash_recover_secret(x1, y1, x2, y2)` in $\mathbb{F}_{2^{256}}$, asserting `s_recovered == s` AND `hash_rate_commitment(hash_identity_commitment(s_recovered), userMessageLimit) == rateCommitment`.
  - Negative tests: rejects `messageId >= userMessageLimit`, `userMessageLimit == 0`, `x == 0`, wrong root, wrong `externalNullifier`, wrong `nullifier`, tampered `x`, tampered `y`, tampered proof bytes at 4 offsets, and truncated proof.
- `non_zk_baseline_positive_and_negative`: non-ZK validity baseline prove/verify + negative tamper checks.

## Reproduction Commands

```bash
export CARGO_BUILD_JOBS=2
RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo test --release
RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo build --release --bin bench
RAYON_NUM_THREADS=1 nice -n 19 ./target/release/bench --mode zk
RAYON_NUM_THREADS=4 nice -n 19 ./target/release/bench --mode zk
RAYON_NUM_THREADS=1 nice -n 19 ./target/release/bench --mode non-zk
RAYON_NUM_THREADS=4 nice -n 19 ./target/release/bench --mode non-zk
```
