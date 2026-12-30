# Ligetron (Ligero WASM-IR + WebGPU) Depth-20 SHA-256 PQ Semaphore Prototype

Real [`ligeroinc/ligero-prover`](https://github.com/ligeroinc/ligero-prover) (`v1.7.0`, commit `4b1cdef1bfdf4497fb3e38170db4541fba3f6c12`) native WebGPU prover & verifier built against Google Dawn, proving a real Rust `wasm32-wasip1` guest program (`src/main.rs`) for depth-20 FIPS 180-4 SHA-256 Merkle membership, deterministic nullifier derivation, and public signal binding.

- **Pinned Upstream Commit:** `ligeroinc/ligero-prover` `4b1cdef1bfdf4497fb3e38170db4541fba3f6c12` (`v1.7.0`, 2026-08-25)
- **WebGPU Runtime:** Google Dawn (`v20261225.195847` / `2dbf4a96a139011949c7c57d096c4302482131f5`) over Vulkan 1.4
- **Guest Artifact:** `pq_semaphore_ligetron.wasm` (`35,829 B` stripped `wasm32-wasip1` release binary)

## Protocol, Security & Zero-Knowledge Audit

Audited directly in `include/params.hpp`, `src/webgpu_prover.cpp`, and `src/webgpu_verifier.cpp` (`4b1cdef1`):

- **Proof System:** Ligero linear-code MPC-in-the-head IOP over BN254 scalar field `Fr` (`zkp::bn254_gmp`, used purely arithmetically — zero elliptic curve operations) with SHA-256 Merkle tree commitments (`zkp::sha256`).
- **Parameters (`params.hpp`):**
  - `sample_size = 192` column queries
  - `default_row_size (k) = 8192`, `default_packing_size (l) = k - sample_size = 8000`
  - `default_encoding_size (n) = 4 * k = 32768` (Reed-Solomon rate $\rho = 1/4$)
  - Proximity soundness at $\rho = 1/4$, 192 queries: ~128-bit post-quantum hash/code-based soundness, transparent setup (no trusted ceremony).
- **Zero-Knowledge Hiding Status:** **YES — FULL ZERO-KNOWLEDGE (MPC-in-the-head blinding).** Each witness row packs $l = k - 192$ witness elements alongside $192$ fresh random blinding field elements (`params::sample_size = 192`), so opening any $192$ columns reveals zero information about private inputs (`private-indices: [1, 2, 3]`). Verified end-to-end with all private inputs zeroed out in `webgpu_verifier`.
- **Envelope Malleability Caveat (Discovered in Negative Testing):** `proof_data.gz` is a gzip-compressed protobuf `LigeroProofEnvelope`. Flipping cryptographic payload bytes inside the gzip stream or decompressed protobuf (`merkle_tree`, `encoded_*`, `sampled_data`) is strictly rejected by `webgpu_verifier`. However, flipping the trailing gzip `ISIZE` byte (`len - 1`) is ignored by `boost::iostreams::gzip_decompressor` — applications must never use the raw `.gz` file hash as a canonical proof identifier.

## Guest Circuit Design (`src/main.rs`)

- **Arguments (1-indexed Ligetron JSON interface):**
  - Private (`"private-indices": [1, 2, 3]`): `[1]` 32-byte `sk`, `[2]` 640-byte `merkle_siblings` (20 × 32 B), `[3]` 20-byte `merkle_indices`
  - Public: `[4]` 32-byte `root`, `[5]` 32-byte `scope`, `[6]` 32-byte `nullifier`, `[7]` 32-byte `signal_hash`
- **Hash Construction:** Standard FIPS 180-4 SHA-256 (`ligetron::sha2::sha256`):
  - `leaf = SHA256("MINISTRY_LEAF" || sk)` (1 block)
  - `node = SHA256("MINISTRY_NODE" || left || right)` (2 blocks × 20 levels)
  - `nullifier = SHA256("MINISTRY_NULL" || sk || scope)` (2 blocks)
  - Total: **43 SHA-256 compression calls** -> compiles in Ligetron's WASM-IR VM to **`598,869` linear constraints** and **`2,631,122` quadratic constraints**.
- **Branchless Private Path Selection:** Uses `assert_zero(bit * (1 - bit))` and XOR-mask swap (`mask = 0u32.wrapping_sub(bit)`) to eliminate all secret-dependent control flow in Ligetron's symbolic WASM interpreter.

## CPU vs. WebGPU Architecture Caveat

Upstream `ligero-prover` `v1.7.0` explicitly states in `README.md`: *"Currently, we don't provide a fallback implementation if WebGPU is not available on your system. Technically, every device with the support of DX12/Vulkan/Metal should be able to run with the exception of iOS devices (specifically, iPhones)."*

- **There is NO pure-CPU native prover/verifier backend.** On a headless server or browser without a hardware GPU, Ligetron can only run on CPU by emulating WebGPU WGSL shaders through a software Vulkan rasterizer (`llvmpipe` / SwiftShader), which takes **97.4 s to prove and 23.6 s to verify** on 4 Zen 3 cores (and >199 s single-threaded).
- **Even the server-side verifier requires WebGPU**, taking **2.52 s** on an NVIDIA RTX 2080 Ti (and **23.56 s** on 4-core CPU `llvmpipe`).

## Reproduction Commands

```bash
# 1. Build native webgpu_prover and webgpu_verifier (requires Google Dawn + wabt + boost + gmp + protobuf + openssl)
mkdir -p build && cd build
nice -n 19 cmake -DCMAKE_BUILD_TYPE=Release -DDawn_DIR=/path/to/dawn/lib64/cmake/Dawn /path/to/ligero-prover
nice -n 19 make -j 2 webgpu_prover webgpu_verifier

# 2. Build the depth-20 SHA-256 guest WASM binary
CARGO_BUILD_JOBS=2 nice -n 19 cargo build --release --target wasm32-wasip1

# 3. Run positive/negative verification tests and GPU/CPU benchmarks
LIGERO_BUILD=/path/to/build WASM_BIN=/path/to/pq_semaphore_ligetron.wasm ./bench.sh
```
