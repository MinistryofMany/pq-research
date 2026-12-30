# Binius64 Depth-20 SHA-256 Semaphore Membership Prototype

Real [`binius-zk/binius64`](https://github.com/binius-zk/binius64) circuit proving depth-20 **NIST SHA-256** Merkle membership, deterministic SHA-256 nullifier derivation, and arbitrary signal binding — zero algebraic hashes anywhere.

- **Pinned Upstream Commit:** `binius-zk/binius64` `4110b5ad04dfcbd81d2ab3353401acb2d699ea01` (2026-12-29, crate v0.1.0)
- **In-Circuit Hash Gadget:** `binius_circuits::sha256::sha256_fixed` (43 SHA-256 compression blocks total)
- **Commitment / PCS Hash Suite:** `binius_hash::StdHashSuite` (SHA-256 leaf + SHA-256 2-to-1 compression)

## Circuit Specification (`src/lib.rs`)

- **Public inputs (`inout`, 24 × 32-bit big-endian words, high 32 bits constrained to zero):**
  - `root`: 256-bit Merkle root (`8` words)
  - `scope`: 256-bit scope (`8` words)
  - `nullifier`: 256-bit deterministic nullifier (`8` words)
- **Private witness:**
  - `sk`: 256-bit identity secret (`8` words, high 32 bits constrained to zero)
  - `siblings[0..20]`: 20 × 256-bit Merkle sibling digests (`160` words, high 32 bits constrained to zero)
  - `path_bits`: 64-bit packed direction mask (bit `lvl` selects left/right child order at depth `lvl`)
- **Relations proved:**
  1. `leaf = SHA256("member\0\0" || sk)` (40 bytes, 1 SHA-256 block)
  2. For `lvl = 0..20`: `cur = SHA256("node" || left || right)` where `(left, right)` swaps by bit `lvl` of `path_bits` (68 bytes, 2 SHA-256 blocks per level = 40 blocks)
  3. `cur == root`
  4. `SHA256("null" || sk || scope) == nullifier` (68 bytes, 2 SHA-256 blocks)
- **Signal binding:** Arbitrary byte slice `signal: &[u8]` bound into the Fiat–Shamir transcript via `ZKProver::prove_sig` / `ZKVerifier::verify_sig`.
- **Circuit size:** `15,652` AND constraints, `0` IMUL constraints, `4,258` zero constraints, `24` public words, `20,207` private words.

## Honest Zero-Knowledge & Soundness Status

1. **ZK-hiding IS supported upstream via `ZKProver` / `ZKVerifier`** (`binius_prover::zk_config` / `binius_verifier::zk_config`):
   - Wraps the non-ZK Binius64 IOP in an IronSpartan outer constraint system (symbolically compiled from the inner verifier) with witness blinding (`outer_layout.with_blinding()`) and a Batched ZK BaseFold oracle compiler (`OracleSetupChannel::new(true)`).
   - **Plain `Prover` / `Verifier` is NOT zero-knowledge** (validity proof only; leaks witness information — benchmarked alongside only to quantify the exact ZK overhead).
2. **Hardcoded 96-bit FRI security target (CRITICAL CAVEAT):**
   - Upstream `binius_verifier::SECURITY_BITS` is hardcoded to **`96`** (`crates/verifier/src/verify.rs:37`), below Ministry's 100–128-bit PQ target. Raising this to 128 bits requires patching upstream and increases FRI query count (~1.33×) and proof size.
3. **ZK wrapper cost on small circuits:**
   - Enabling `ZKProver` / `ZKVerifier` increases peak native RSS from **34.7 MB** (non-ZK) to **581.3 MB** (ZK), proof size from **136 KB** to **378 KB**, prove time from **~10 ms** to **~258–278 ms**, and verify time from **~3.4 ms** to **~288–305 ms** (exceeding Ministry's 1–30 ms server verification target and 500 MB iOS Safari Jetsam ceiling).

## Reproduction Commands

```bash
export CARGO_TARGET_DIR=/tmp/pq-bench-s1/target
export CARGO_BUILD_JOBS=2

# Run positive and negative tests (ZK and non-ZK)
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=2 nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo test --release

# Build benchmark binary
RUSTFLAGS="-C target-cpu=native" nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo build --release --bin bench

# Run 1-thread and 4-thread benchmarks
RAYON_NUM_THREADS=1 nice -n 19 /tmp/pq-bench-s1/target/release/bench --mode all
RAYON_NUM_THREADS=4 nice -n 19 /tmp/pq-bench-s1/target/release/bench --mode all
```
