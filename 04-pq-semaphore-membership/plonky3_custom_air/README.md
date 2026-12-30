# Plonky3 Depth-20 Explicit-ZK Custom AIR Semaphore Prototype

Real [`Plonky3/Plonky3`](https://github.com/Plonky3/Plonky3) custom AIRs proving depth-20 Merkle membership (`leaf = H("member", sk)`), deterministic nullifier derivation (`nullifier = H("null", sk, scope)`), and signal binding — with **explicit zero-knowledge witness hiding** enabled end-to-end.

- **Pinned Upstream Commit:** `Plonky3/Plonky3` `0d803737b681774186cd283b1fd2d8e493655c82` (2026-10-26, crates v0.8.0)
- **Base / Challenge Field:** `BabyBear` ($p = 2^{31} - 2^{27} + 1$) with degree-5 binomial extension `BinomialExtensionField<BabyBear, 5>` (**155-bit challenge field** > 128-bit PQ target)

## Explicit Zero-Knowledge Hiding Configuration (`src/configs.rs`)

Plonky3 v0.8.0 provides explicit, opt-in zero-knowledge hiding when **all three** components are enabled together (verified here):

1. **`MerkleTreeHidingMmcs` (`SALT_ELEMS = 5`):** Appends 5 random `BabyBear` elements ($5 \times 31 = 155$ bits > 128 bits) to every committed Merkle leaf so Merkle openings do not leak trace values.
2. **`HidingFriPcs` (`num_random_codewords = 5`):** Adds `Challenge::DIMENSION = 5` uniform random codewords to mask extension-field batching and enforces the Lagrange quotient masking budget $N \ge 2 \cdot (\text{num\_queries} + \text{dim} \cdot \text{opening\_points})$. Here $N = 256 \ge 2 \cdot (57 + 5 \cdot 2) = 134$.
3. **`p3-uni-stark` ZK randomization (`config.is_zk() == 1`):** Automatically doubles the extended trace domain (`log_ext_degree = log_degree + 1`), commits the randomization polynomial, and verifies its out-of-domain opening.

Note: In production, `StdRng` must be seeded from OS CSPRNG (`getrandom`), and prover data must never be reused across proofs (enforced at runtime by `HidingFriPcsProverData`'s single-use `AtomicBool`).

## Three Benchmarked Variants (Speed vs. Cryptographic Assumption)

| Variant | In-Circuit Hash | PCS / MMCS & Challenger Hash | Cryptographic Assumption |
| :--- | :--- | :--- | :--- |
| **`p2-p2`** (`Poseidon2SemaphoreAir` + `Poseidon2ZkConfig`) | **Wide Poseidon2-32** (`BabyBear`, width 32, `RF=8, RP=30`, official Grain-LFSR constants, 9-elem = 279-bit digests, 13–22 elem = **403–682-bit capacity** $\Rightarrow 2^{134}$–$2^{227}$ QROM sponge bound) | Poseidon2-16 `MerkleTreeHidingMmcs` + `DuplexChallenger` | Algebraic (Poseidon2) + Conjectured FRI (128-bit LDT) |
| **`p2-b3`** (`Poseidon2SemaphoreAir` + `Blake3ZkConfig`) | **Wide Poseidon2-32** (same 403–682-bit capacity AIR) | **BLAKE3** `MerkleTreeHidingMmcs` + `SerializingChallenger32<Blake3>` | Algebraic in-circuit only; non-algebraic BLAKE3 commitments + Conjectured FRI (128-bit LDT) |
| **`b3-b3`** (`Blake3SemaphoreAir` + `Blake3ZkConfig`) | **Full BLAKE3-in-circuit** (`blake3::keyed_hash`, delegating all 7 compression rounds to upstream `p3-blake3-air::Blake3Air`) | **BLAKE3** `MerkleTreeHidingMmcs` + `SerializingChallenger32<Blake3>` | **Pure non-algebraic BLAKE3** (zero Poseidon anywhere) + Conjectured FRI (128-bit LDT) |

All three variants use:
- `TRACE_HEIGHT = 256` (row 0 = leaf, rows 1..=20 = 20 Merkle levels, row 21 = nullifier + root check, rows 22..255 = pad)
- **Zero preprocessed columns** (**0 B** setup key)
- Max constraint degree **3**
- `FRI_LOG_BLOWUP = 2`, `FRI_NUM_QUERIES = 57`, `FRI_QUERY_POW_BITS = 16` -> **`ConjecturedSecurity::compute_ldt_only(...) = 128` bits** (conjectured FRI regime; proved Johnson-bound security would require raising query counts ~1.5–2×).

## Reproduction Commands

```bash
export CARGO_TARGET_DIR=/tmp/pq-bench-s1/target
export CARGO_BUILD_JOBS=2

# Run positive & negative tests (with debug constraint checker + undeclared next-row read check)
RUSTFLAGS="-C target-cpu=native" RAYON_NUM_THREADS=2 nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo test

# Build release benchmark binary
RUSTFLAGS="-C target-cpu=native" nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo build --release --bin bench

# Run isolated 1-thread and 4-thread benchmarks for each variant
for v in p2-p2 p2-b3 b3-b3; do
  RAYON_NUM_THREADS=1 nice -n 19 /tmp/pq-bench-s1/target/release/bench --variant $v
  RAYON_NUM_THREADS=4 nice -n 19 /tmp/pq-bench-s1/target/release/bench --variant $v
done
```
