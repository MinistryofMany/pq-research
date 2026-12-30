# StarkWare Stwo Depth-20 Circle-STARK Semaphore Prototype (Validity-Only)

Real [`starkware-libs/stwo`](https://github.com/starkware-libs/stwo) Circle-STARK custom AIR over **Mersenne31** ($\mathbb{M}_{31} = 2^{31}-1$) and **QM31** proving depth-20 Wide Poseidon2-32 Merkle membership, deterministic nullifier derivation, and signal binding.

- **Pinned Upstream Commit:** `starkware-libs/stwo` `d5a6afa9be3bea86032156401d37c079ddd3204d` (2026-11-30, crate v2.2.0)
- **Toolchain Required:** Nightly Rust (`nightly-2026-01-15`, required by `#![feature(portable_simd)]` in `stwo` v2.2.0)

## CRITICAL: Zero-Knowledge Hiding Status (NOT Zero-Knowledge!)

> **WARNING — VALIDITY PROOF ONLY:** Audited directly against `stwo` v2.2.0 (`d5a6afa9`) source (`crates/stwo/src/prover/mod.rs`, `crates/stwo/src/prover/pcs/`, `crates/stwo/src/core/vcs_lifted/`):
>
> - **No trace blinding rows or masking polynomials** exist in `CommitmentSchemeProver` or `prove_ex`.
> - **No salted Merkle leaves** exist in `Blake2sMerkleHasher` / `MerkleProverLifted`.
> - **No hiding randomization polynomial** is committed or opened in Circle-FRI.
>
> Every Circle-FRI query opens raw, unblinded trace evaluations over the extended evaluation domain, **which leaks the prover's Merkle path and secret key**. This prototype therefore demonstrates Stwo's **validity-proof** speed/size floor only — it **cannot** be deployed for FreedInk/Deforum anonymous membership without first engineering and auditing full ZK blinding inside `stwo`.

## Circuit & Protocol Design (`src/lib.rs`)

- **In-Circuit Hash:** Wide **Poseidon2-32** over `M31` (`WIDTH = 32`, `RF = 8` [4+4 full rounds], `RP = 30` partial rounds, S-box $x^5$ decomposed via `x2 = x^2`, `post = x2^2 * x` so max constraint degree $\le 3$ -> `LOG_EXPAND = 1`).
  - Digests: `9` M31 elements (**279 bits** > 256 bits)
  - Capacity: `13` M31 elements (**403 bits** -> $2^{134}$ quantum sponge bound) on Merkle/nullifier calls; `22` M31 elements (**682 bits**) on leaf calls.
  - Round constants: deterministic nothing-up-my-sleeve constants derived via BLAKE2s-256.
- **Row Chaining via Idiomatic Stwo LogUp:**
  - Preprocessed trace (`4` columns: `is_leaf`, `is_merkle`, `is_null`, `row_idx`) committed once -> **32-byte `Blake2sHash` verifier key** (`vk.preprocessed_root`), pinned and checked by `verify_semaphore`.
  - LogUp relation `ChainElements` (19 M31 elements: `(step, sk[0..9], digest[0..9])`):
    - Row 0 (`is_leaf`): emits `(+1)` for `(0, sk, leaf_out)`.
    - Rows 1..=20 (`is_merkle`): consumes `(-1)` for `(r-1, sk, cur)` and emits `(+1)` for `(r, sk, node_out)`.
    - Row 21 (`is_null`): consumes `(-1)` for `(20, sk, cur)`, asserts `cur == public.root`, computes `null_out = H("null", sk, public.scope)`, and asserts `null_out == public.nullifier`.
    - Net LogUp sum across all rows is verified equal to `SecureField::zero()`.
- **Signal Binding & Proof Canonicalization:**
  - `root`, `scope`, `nullifier`, and `signal` are mixed into `Blake2sChannel` before drawing LogUp challenges and checked in the AIR.
  - `verify_semaphore` explicitly verifies `proof.config == vk.config` and `proof.commitments[0] == vk.preprocessed_root` (preventing metadata malleability and fake preprocessed columns).
- **PCS / FRI Soundness Note:**
  - `Blake2sMerkleChannel`, `log_blowup_factor = 2`, `n_queries = 56`, `pow_bits = 16` -> `config.security_bits() = 128` (conjectured Circle-FRI regime). Note that `QM31` has field size $4 \times 31 = 124$ bits, so algebraic field-soundness caps at ~124 bits without extra OODS/batching grinding.

## Reproduction Commands

```bash
export RUSTUP_HOME=/tmp/pq-bench-s1/rustup
export CARGO_HOME=/tmp/pq-bench-s1/cargo
export CARGO_TARGET_DIR=/tmp/pq-bench-s1/target-stwo
export CARGO_BUILD_JOBS=2

# Install required nightly toolchain (isolated in /tmp)
nix shell nixpkgs#rustup --command rustup toolchain install nightly-2026-01-15 --profile minimal --no-self-update

# Run constraint debugger + positive/negative verification tests
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=2 nix shell nixpkgs#rustup --command nice -n 19 rustup run nightly-2026-01-15 cargo test --release

# Build and benchmark N=32 (log_rows=5) and N=256 (log_rows=8) at 1T and 4T
RUSTFLAGS="-C target-cpu=native" nix shell nixpkgs#rustup --command nice -n 19 rustup run nightly-2026-01-15 cargo build --release --bin bench
for lr in 5 8; do
  RAYON_NUM_THREADS=1 nice -n 19 /tmp/pq-bench-s1/target-stwo/release/bench --log-rows $lr
  RAYON_NUM_THREADS=4 nice -n 19 /tmp/pq-bench-s1/target-stwo/release/bench --log-rows $lr
done
```
