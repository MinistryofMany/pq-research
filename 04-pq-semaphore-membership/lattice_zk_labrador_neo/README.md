# Lattice-Based ZK / Folding Prototype (`NethermindEth/latticefold` & Upstream Lattice Audit)

Real [`NethermindEth/latticefold`](https://github.com/NethermindEth/latticefold) (ePrint 2024/257) Rust prototype encoding a concrete **depth-20 PQ Semaphore membership + deterministic nullifier + signal binding R1CS** over the Goldilocks cyclotomic ring (`GoldilocksRingNTT` = $\mathbb{Z}_q[X]/(X^{24}-X^{12}+1)$), lowered via `CCS::from_r1cs_padded`, committed with Ajtai commitments, and folded/verified using `NIFSProver` / `NIFSVerifier` under 128-bit Module-SIS parameters.

- **Pinned Upstream Commit (Benchmarked):** `NethermindEth/latticefold` `7f6d864edabd5e018ec68c97b268609f0eff461d` (2026-12-08, stable Rust)
- **Additional Upstream Repos Audited In-Source:**
  - `NethermindEth/latticefold-plus` (same workspace, `7f6d864e`)
  - `lattirust/labrador` (`024c48e49025765ef3a7c08889b2d2fc61de0612`, 2025-04-22)

## CRITICAL HONESTY AUDIT: What Upstream Supports Today vs. Ministry Requirements

1. **NOT Zero-Knowledge (Validity-Only Folding!):**
   - `NethermindEth/latticefold` implements a **non-ZK folding scheme**: Ajtai commitments are plain `A · f` (`commitment/homomorphic_commitment.rs`) with **zero hiding randomness**, sumcheck round polynomials have **no blinding**, and `LFProof` exposes raw evaluations `u_s, v_s, x_s` directly.
   - It **cannot** hide the member's identity or Merkle path without adding ZK Ajtai masking, ZK sumcheck blinding, and a **final ZK decider SNARK** to prove knowledge of the folded accumulator witness.
2. **Folding Step Only (No Standalone Decider SNARK):**
   - `NIFSProver::prove` / `NIFSVerifier::verify` only folds an accumulated `LCCCS` instance with a fresh `CCCS` instance into a new `LCCCS`. A standalone proof of membership still requires sending or recursively compressing the final accumulator witness (`Witness<R>`) via a separate decider proof (not implemented in `latticefold`).
3. **Upstream Status of Sibling Lattice Crates (Audited Directly in Source):**
   - **`NethermindEth/latticefold-plus` (`7f6d864e`):** Work-in-progress prototype (`crates/latticefold-plus/README.md` explicitly lists *"Add / use 128-bit ring / or support 128-bit security through extensions"* and *"Support CCS"* as open TODOs); `PlusProof` does not yet implement `CanonicalSerialize`; non-ZK validity-only.
   - **`lattirust/labrador` (`024c48e4`):** Stale research PoC (pinned to `nightly-2025-03-10`, last commit April 2025). In `src/lib.rs`, `//pub mod r1cs;` is commented out; in `src/prover.rs:47-52`, `merlin.absorb_crs(&crs)` and `merlin.absorb_instance(&instance)` are commented out due to a `nimue/keccak` stack overflow; only single-round `PrincipalRelation` (`num_witnesses=2, witness_len=64`) is tested; non-ZK validity-only.
   - **Research/Browser Gaps:** None of `latticefold`, `latticefold-plus`, or `labrador` has an independent security audit, a Noir/Circom compiler frontend, or a browser WASM/mobile SDK. Furthermore, adding full ZK masking (`ePrint 2026/1289`) increases prover/verifier cost and proof size, and `ePrint 2026/2898` (LEASH) identified parameter/extraction subtleties in original LaBRADOR.

## Circuit & Parameter Design (`src/lib.rs`)

- **Ring & 128-bit Module-SIS Parameters:** Directly taken from Nethermind's `crates/latticefold/benches/config.toml` (`goldilocks`, $n = 16{,}384$):
  - Ring: `GoldilocksRingNTT` = $\mathbb{Z}_q[X]/(X^{24}-X^{12}+1)$ with $q = 2^{64} - 2^{32} + 1$
  - $\kappa = 17$, $B = 8{,}192$ ($2^{13}$), $L = 5$ ($B^L = 2^{65} > q$), $B_{\text{small}} = 2$, $K = 13$
  - Short challenge set (`GoldilocksChallengeSet`): 24 coefficients in $[-32, 32)$, size $|C| = 64^{24} = 2^{144} > 2^{128}$
- **Depth-20 PQ Semaphore R1CS:**
  - Width-3 Poseidon-style algebraic permutation over `GoldilocksRingNTT` (`RF = 8` full rounds, `RP = 22` partial rounds, S-box $x^5$ via 3 R1CS constraints, MDS `[[2,1,1],[1,2,1],[1,1,2]]`).
  - Public inputs (`l = 4`): `(root, scope, nullifier, signal_hash)` aligned with LatticeFold's `z = [x_ccs, 1, w_ccs]` convention.
  - Constraints: Leaf commitment + 20 Merkle levels (booleanity `bit * (bit - 1) = 0` + branchless conditional swap + node hash) + root equality + per-scope nullifier + quadratic signal binding.
  - Exact size: **`3,079` R1CS constraints**, **`3,098` private witnesses**, **`4` public inputs** -> padded via `CCS::from_r1cs_padded` to **`16,384` CCS rows** ($s = 14$), Ajtai decomposed vector length `15,490`.

## Reproduction Commands

```bash
export CARGO_BUILD_JOBS=2
# Run positive & negative R1CS/CCS + NIFS fold verification tests (stable Rust)
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=2 nice -n 19 cargo test --release -- --test-threads=1

# Build and benchmark at 1T and 4T
RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo build --release --bin bench
RAYON_NUM_THREADS=1 nice -n 19 ./target/release/bench 5
RAYON_NUM_THREADS=4 nice -n 19 ./target/release/bench 5
```
