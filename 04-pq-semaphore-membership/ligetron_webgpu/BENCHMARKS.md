# Benchmarks: Ligetron v1.7.0 Depth-20 SHA-256 PQ Semaphore (WebGPU & CPU `llvmpipe`)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux 6.18.66 NixOS, 94 GiB RAM
- **GPUs Detected (`vulkaninfo --summary`):**
  - `GPU0`: **NVIDIA GeForce RTX 2080 Ti** (Vulkan 1.4.357, driver 620.73.04, `DiscreteGPU`, hardware)
  - `GPU1`: Intel Graphics (BMG G31, Mesa 26.3.1, Vulkan 1.4.363)
  - `GPU2`: **Mesa `llvmpipe`** (LLVM 21.1.8, 256-bit AVX2 software Vulkan 1.3.1 CPU rasterizer)
- **Upstream Commit:** `ligeroinc/ligero-prover` `4b1cdef1bfdf4497fb3e38170db4541fba3f6c12` (`v1.7.0`), Google Dawn `2dbf4a96` (`v20261225.195847`)
- **Guest Program:** `pq_semaphore_ligetron.wasm` (`35,829 B`), 43 SHA-256 blocks -> **`598,869` linear constraints + `2,631,122` quadratic constraints**
- **ZK Hiding Status:** **YES — Full Zero-Knowledge** (`sample_size = 192` random blinding symbols per row, `rate = 1/4`, ~128-bit PQ soundness; verified with all private inputs zeroed in `webgpu_verifier`).
- **Methodology:** `nice -n 19`; hardware GPU rows are median of 3 runs; CPU `llvmpipe` measured with `VK_ICD_FILENAMES=.../lvp_icd.x86_64.json` and `LP_NUM_THREADS=4` (and `1`); isolated Peak RSS via Linux `ru_maxrss` (`VmHWM`).
- **Tests:** 12/12 PASS on NVIDIA RTX 2080 Ti (valid depth-20 prove & verify with zeroed private inputs; prover rejects wrong root, wrong scope, wrong nullifier; verifier rejects wrong root, mismatched `signal_hash`, and tampered proof bytes at `gz_byte0`, `gz_byte64`, `gz_mid`, `proto_mid`, `proto_tail`).

## Summary Results

| Backend / Adapter | Packing (`k`) | Proof Size (`.gz`) | Proof Size (Raw Protobuf) | Core Prove (ms) | Wall Prove (ms) | Core Verify (ms) | Wall Verify (ms) | Prove Peak RSS | Verify Peak RSS |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **NVIDIA RTX 2080 Ti (Vulkan HW)** | 4096 | 12,053,915 B (11.50 MiB) | — | — | 6,993.1 | — | 2,620.1 | 321.0 MB | 232.1 MB |
| **NVIDIA RTX 2080 Ti (Vulkan HW, default)** | **8192** | **7,851,369 B** (7.49 MiB)\* | **9,734,611 B** (9.28 MiB) | **4,630.0**\* | **5,147.6** | **2,165.0**\* | **2,519.7** | **287.8 MB** | **222.1 MB** |
| **NVIDIA RTX 2080 Ti (Vulkan HW)** | 16384 | 8,377,576 B (7.99 MiB) | — | — | 5,559.0 | — | 2,952.3 | 329.4 MB | 235.2 MB |
| **CPU `llvmpipe` (Vulkan SW, 4T)** | 8192 | 8,243,058 B (7.86 MiB) | 9,734,611 B (9.28 MiB) | **96,139.0** | **97,400.0** | **21,810.0** | **23,560.0** | **279.3 MB** | **279.3 MB** |
| **CPU `llvmpipe` (Vulkan SW, 1T)** | 8192 | — | — | >199,000\*\* | >199,000\*\* | — | — | — | — |

\*On `packing = 8192`, gzipped proof size varies between `7.65–8.24 MB` (`7.30–7.86 MiB`) across fresh random proofs (fixed `9,734,611 B` uncompressed protobuf). Core GPU stage breakdown from `show_timer()` at `packing = 8192`: `stage1 = 986 ms`, `stage2 = 2,482 ms`, `stage3 = 1,162 ms` (`4,630 ms` total); `Verify time = 2,165 ms`.
\*\*CPU `llvmpipe` 1T (`LP_NUM_THREADS=1`) exceeded **199 s** (>3 min 19 s) without completing stage 1–3 (~4× slower than 4T -> ~380 s projected) and was stopped to avoid saturating host services.

## Key Engineering Observations (Why Ligetron Fails Ministry's Requirements on SHA-256)

1. **Multi-megabyte proofs (~7.5–11.5 MiB) blow past Ministry's 650 KB ceiling by ~12×:** Because Ligero has $\mathcal{O}(\sqrt{N})$ proof size and 43 SHA-256 blocks expand to `2.63M` quadratic constraints in WASM-IR, even at optimal `packing = 8192` the gzipped proof is **7.49–7.86 MiB** (`9.28 MiB` raw). Uploading 7.8 MiB over 1 Mbps mobile LTE takes >60 seconds.
2. **Server verification is a DoS hazard (~2.52 s *with an RTX 2080 Ti*, ~23.56 s on 4-core CPU):** Ministry targets **1–30 ms** CPU server verification. Ligetron's verifier re-executes the entire symbolic circuit and WebGPU shaders, taking **84× longer** than budget even on a discrete desktop GPU, and **785× longer** on 4-core CPU `llvmpipe`.
3. **Hard WebGPU dependency + iPhone/iOS exclusion:** `ligero-prover` has no native CPU fallback and explicitly notes iPhones/iOS are unsupported. Emulating WebGPU on CPU via `llvmpipe` takes **97.4 s** on 4 desktop Zen 3 cores (>3 min single-threaded).
4. **Developer ergonomics are great, but backend cost dominates:** Writing the depth-20 SHA-256 Semaphore program in plain Rust took only ~85 LOC (`35.8 KB` WASM), and Ligero provides clean built-in ZK hiding — however, for SHA-256 membership, the proof size, verifier latency, and WebGPU requirement make Ligetron unsuitable for FreedInk/Deforum.
