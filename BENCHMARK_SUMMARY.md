# Post-Quantum Prototype & Benchmark Summary (Folders 04, 05, 06 & 07)

All implementations below were built from real upstream cryptographic libraries, verified with positive and adversarial negative test suites, and benchmarked **strictly one at a time** on `AMD Ryzen 7 5800X` (NixOS Linux, `nice -n 19`, `RAYON_NUM_THREADS=1` & `4` max). No replacement algorithms are selected here; every prototype documents its exact upstream pin, security properties, and concrete caveats.

---

## 1. Folder 04 — PQ Semaphore Membership (`04-pq-semaphore-membership/`)

Depth-20 Merkle membership (`leaf = H("member", sk)`), deterministic nullifier (`H("null", sk, scope)`), and signal binding.

| Implementation | Upstream Pin | ZK Hiding? | Soundness / Security | Prove 1T / 4T | Verify 1T / 4T | Proof Size | Peak RSS | Details |
| :--- | :--- | :---: | :--- | ---: | ---: | ---: | ---: | :--- |
| **`plonky3_custom_air` (`p2-b3`)** — Wide Poseidon2-32 AIR + BLAKE3 Hiding PCS | `Plonky3` v0.8.0 (`0d803737`) | **YES** (`HidingFriPcs`) | 128b conjectured FRI, 155b `BabyBear^5`, 403b sponge cap | **47.1 / 36.7 ms** | **25.8 / 26.7 ms** | **287.9 KiB** *(0 B setup)* | **15.7 MB** | [README](./04-pq-semaphore-membership/plonky3_custom_air/README.md) · [BENCH](./04-pq-semaphore-membership/plonky3_custom_air/BENCHMARKS.md) |
| **`plonky3_custom_air` (`p2-p2`)** — Wide Poseidon2-32 AIR + Poseidon2-16 PCS | `Plonky3` v0.8.0 (`0d803737`) | **YES** (`HidingFriPcs`) | 128b conjectured FRI, 155b `BabyBear^5` | **79.7 / 50.4 ms** | **27.8 / 28.1 ms** | **285.2 KiB** *(0 B setup)* | **14.8 MB** | [BENCH](./04-pq-semaphore-membership/plonky3_custom_air/BENCHMARKS.md) |
| **`plonky3_custom_air` (`b3-b3`)** — Full BLAKE3 AIR + BLAKE3 Hiding PCS | `Plonky3` v0.8.0 (`0d803737`) | **YES** (`HidingFriPcs`) | 128b conjectured FRI, **zero algebraic hashes** | **252.7 / 123.7 ms** | **28.5 / 28.1 ms** | **2.63 MiB** *(foldable ~6×)* | **135.3 MB** | [BENCH](./04-pq-semaphore-membership/plonky3_custom_air/BENCHMARKS.md) |
| **`stwo_custom_air` (`N=32` / `N=256`)** — Circle-STARK M31 + LogUp | `stwo` v2.2.0 (`d5a6afa9`, nightly) | **NO (validity-only)** | 128b conjectured Circle-FRI (`QM31` = 124b); **leaks witness** | **4.1 / 15.6 ms** (1T) | **1.5 / 1.7 ms** | **166.9 / 212.8 KiB** | **5.0 / 8.2 MB** | [README](./04-pq-semaphore-membership/stwo_custom_air/README.md) · [BENCH](./04-pq-semaphore-membership/stwo_custom_air/BENCHMARKS.md) |
| **`noir_provekit` (`zk + sha256` / `skyscraper`)** — Noir R1CS + WHIR | `worldfnd/provekit` (`88f109dd`) | **PARTIAL ZK** *(unblinded `[A(α)·w, B(α)·w, C(α)·w]`)* | **128b proved Johnson bound** | **46.3 / 23.8 ms** *(sky: 83.7 / 40.8)* | **22.0 / 14.0 ms** | **~230 KiB** *(146 KiB `.pkp`)* | **23.1 MB** | [README](./04-pq-semaphore-membership/noir_provekit/README.md) · [BENCH](./04-pq-semaphore-membership/noir_provekit/BENCHMARKS.md) |
| **`binius64_sha256` (`ZKProver` vs. non-ZK)** — 43 NIST SHA-256 blocks | `binius64` v0.1.0 (`4110b5ad`) | **YES** (IronSpartan) | **96b hardcoded upstream `SECURITY_BITS`**, pure SHA-256 | **278.0 / 258.4 ms** *(non-ZK: 9.9 ms)* | **291.5 / 305.3 ms** *(non-ZK: 3.4 ms)* | **369.4 KiB** *(5.26 MiB PK)* | **581.8 MB** *(non-ZK: 34.7 MB)* | [README](./04-pq-semaphore-membership/binius64_sha256/README.md) · [BENCH](./04-pq-semaphore-membership/binius64_sha256/BENCHMARKS.md) |
| **`ligetron_webgpu`** — 43 SHA-256 blocks in WebGPU/WASM | `ligero-prover` v1.7.0 (`4b1cdef1`) | **YES** (full ZK) | ~128b PQ Ligero; requires WebGPU (excludes iOS) | **4,630 ms** *(RTX 2080 Ti)* / **96,139 ms** *(CPU 4T)* | **2,165 ms** *(GPU)* / **21,810 ms** *(CPU)* | **7.49 MiB** `.gz` *(9.73 MB raw)* | **287.8 MB** | [README](./04-pq-semaphore-membership/ligetron_webgpu/README.md) · [BENCH](./04-pq-semaphore-membership/ligetron_webgpu/BENCHMARKS.md) |
| **`lattice_zk_labrador_neo`** — Depth-20 R1CS NIFS Folding Step | `NethermindEth/latticefold` (`7f6d864e`) | **NO (validity-only)** | 128b Module-SIS; folding step only (no final decider SNARK) | **1,805.9 / 756.4 ms** | **65.2 / 65.7 ms** | **192.1 KiB** `LFProof` | **439.3 MB** | [README](./04-pq-semaphore-membership/lattice_zk_labrador_neo/README.md) · [BENCH](./04-pq-semaphore-membership/lattice_zk_labrador_neo/BENCHMARKS.md) |
| **`anthropic_ascon_ring_vrf`** (`Suite::Aes` / `Suite::Shake`, 1024 ring) | `anthropics/crypto-notes` (`a9d52cd5`) | **YES** | Cat-1 only; +8 B salt needed for QPR; unaudited; $O(N)$ ring hits **40 MiB @ $2^{20}$** | **3.3 / 7.9 ms** *(portable: 22.7 ms)* | **1.9 / 6.5 ms** | **4,428 B** *(+8 B = 4,436 B)* | **4.5 MB** | [README](./04-pq-semaphore-membership/anthropic_ascon_ring_vrf/README.md) · [BENCH](./04-pq-semaphore-membership/anthropic_ascon_ring_vrf/BENCHMARKS.md) |

---

## 2. Folder 05 — PQ RLN Rate-Limiting (`05-pq-rln-rate-limiting/`)

All PQ-RLN candidates enforce depth-20 Merkle membership, `0 <= messageId < userMessageLimit`, `x != 0`, and Shamir secret sharing over **one true 247–256-bit finite field $K$**, passing end-to-end two-message secret-slashing recovery tests.

| Implementation | Shamir Field $K$ | Soundness / ZK | Prove 1T / 4T | Verify 1T / 4T | Proof Size | Peak RSS | Details |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`custom_air_extension_rln` (`p2-b3`)** — Plonky3 + BLAKE3 PCS | BabyBear $\mathbb{F}_{p^8}$ (247.3b, zero-divisor-free) | 128b conjectured FRI / **Explicit ZK** | **54.2 / 38.6 ms** | **26.8 / 27.1 ms** | **301.3 KiB** *(0 B setup)* | **16.1 MB** | [README](./05-pq-rln-rate-limiting/custom_air_extension_rln/README.md) · [BENCH](./05-pq-rln-rate-limiting/custom_air_extension_rln/BENCHMARKS.md) |
| **`noir_provekit_rln` (`zk + sha256`)** — Noir + WHIR | Native 254-bit prime `Fr` | **128b proved Johnson** / **Partial ZK** *(unblinded evals)* | **71.8 / 41.1 ms** | **24.2 / 16.1 ms** | **~286 KiB** *(160 KiB `.pkp`)* | **26.0 MB** | [README](./05-pq-rln-rate-limiting/noir_provekit_rln/README.md) · [BENCH](./05-pq-rln-rate-limiting/noir_provekit_rln/BENCHMARKS.md) |
| **`binius64_rln` (`ZKProver`)** — Pure NIST SHA-256 | $\mathbb{F}_{2^{256}}$ (`GhashSq256b`, zero-divisor-free) | **96b hardcoded** / **Explicit ZK** | **343.8 / 332.3 ms** *(non-ZK: 10.5 ms)* | **377.8 / 425.5 ms** *(non-ZK: 3.8 ms)* | **369.5 KiB** *(5.53 MiB PK)* | **581.5 MB** *(non-ZK: 37.5 MB)* | [README](./05-pq-rln-rate-limiting/binius64_rln/README.md) · [BENCH](./05-pq-rln-rate-limiting/binius64_rln/BENCHMARKS.md) |
| **`staged_groth16_bridge`** — Discreetly Baseline Audit | 254-bit prime `Fr` | **0b PQ soundness** / Perfect ZK | — | — | 128–256 B *(5.54 MiB `.wasm`+`.zkey`)* | `5,826` R1CS | [README](./05-pq-rln-rate-limiting/staged_groth16_bridge/README.md) · [BENCH](./05-pq-rln-rate-limiting/staged_groth16_bridge/BENCHMARKS.md) |

---

## 3. Folder 07 — PQ Partially-Blind Editable Vote Tokens (`07-partially-blind-vote-tokens/`)

All candidates enforce `UNIQUE(group, participant, version)` quota boundaries, public scope binding (`freedink-vote:<version_id>`), and tamper-proof editable votes.

| Implementation | Issuance (Rounds) | First-Vote Prove 1T / 4T | Offline Verify? | First-Vote Size | **Vote Edit** (Sign / Verify / Wire) | Peak RSS | Details |
| :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| **`signet_merkle_ephemeral_key`** (Plonky3 BLAKE3 PCS + ML-DSA-65) | `0.34 ms` (1 RTT) | **56.5 / 44.4 ms** | **YES** (`29.0 ms`) | **296.7 KiB** | **0.23–0.29 ms** / **0.11 ms** / **3,369 B** | **17.8 MB** | [README](./07-partially-blind-vote-tokens/signet_merkle_ephemeral_key/README.md) · [BENCH](./07-partially-blind-vote-tokens/signet_merkle_ephemeral_key/BENCHMARKS.md) |
| **`commit_mldsa_zk_prove`** (`ML-DSA-44` / `65` verified in Plonky3) | `0.25 ms` (1 RTT) | `44`: **1,481 / 652 ms**<br>`65`: **2,388 / 969 ms** | **YES** (`206–214 ms`) | `44`: **5.03 MiB**<br>`65`: **5.33 MiB** | **0.31–0.37 ms** / **0.11 ms** / **3,357 B** | **258–416 MB** | [README](./07-partially-blind-vote-tokens/commit_mldsa_zk_prove/README.md) · [BENCH](./07-partially-blind-vote-tokens/commit_mldsa_zk_prove/BENCHMARKS.md) |
| **`pq_blind_signatures`** (Jeudy–Sanders CRYPTO 2025, FLINT 3.6.0) | `987 ms` E2E (**3 moves**, stateful) | Included in issuance | **YES** (`107.7 ms`) | **41.2 KiB** *(83.8 KiB raw)* | **~0.25 ms** / **0.11 ms** / **3.3 KiB** *(via `pk_vote`)* | **51.1 MB** | [README](./07-partially-blind-vote-tokens/pq_blind_signatures/README.md) · [BENCH](./07-partially-blind-vote-tokens/pq_blind_signatures/BENCHMARKS.md) |
| **`tee_mldsa_or_mac_tokens`** (Simulated TEE ML-KEM-768 + ML-DSA-65 / Online MAC) | Enclave `0.35 ms` / MAC `0.87 µs` (1 RTT) | **0.30 ms** | Enclave: **YES** (`0.21 ms`)<br>MAC: **NO (Online)** | **8.42 KiB** / **5.25 KiB** | **0.32 ms** / **0.11 ms** / **3,357 B** | **3.6 MB** | [README](./07-partially-blind-vote-tokens/tee_mldsa_or_mac_tokens/README.md) · [BENCH](./07-partially-blind-vote-tokens/tee_mldsa_or_mac_tokens/BENCHMARKS.md) |

---

## 4. Folder 06 — PQ MPC Stage-1 Nullifiers (`06-stage1-voprf-nullifiers/mpc_nullifiers/`)

All prototypes enforce blindness of `(sybil_id, badge_type)`, unrevealable Signet key `K` (0 offline guesses), exact 256-bit determinism, and **in-circuit cryptographic key pinning (`Com_K`)** replacing RFC 9497 DLEQ (verified with real adversarial 1-bit key-flip abort tests over TCP `127.0.0.1`). Full comparison: [mpc_nullifiers/README.md](./06-stage1-voprf-nullifiers/mpc_nullifiers/README.md) · [mpc_nullifiers/BENCHMARKS.md](./06-stage1-voprf-nullifiers/mpc_nullifiers/BENCHMARKS.md).

| Library / Protocol | Trust Model | 100% PQ? | PRF + KeyPin | Latency (Cold / Amortized or Total) | Wire Comm | Peak RSS | Key Caveat |
| :--- | :--- | :---: | :--- | ---: | ---: | ---: | :--- |
| **`pq_2pc_rust` (Malicious DualEx)** | **2PC Dishonest Majority** (Minister ↔ 1 Signet) | **YES** (ML-KEM-768 Base OT) | **AES-256-DM** (4 blks) | **75.3 ms** cold / **14.1 ms** amort | **2.95 / 2.12 MiB** | **38.6 MiB** | ≤ 1-bit selective-abort leakage (DualEx); zero non-collusion needed |
| **`pq_2pc_rust` (Malicious DualEx)** | **2PC Dishonest Majority** | **YES** (ML-KEM-768 Base OT) | **SHA-256(`K\|\|x`)** (4 comp) | **86.9 ms** cold / **27.8 ms** amort | **5.53 / 4.70 MiB** | **38.6 MiB** | Ultra-conservative NIST SHA-256; ≤ 1-bit DualEx leakage |
| **`mpz_tlsn_bench` (`mpz-garble` + drop-in `MlKem768Ot`)** | **2PC Semi-Honest** *(upstream DEAP removed)* | **YES w/ drop-in ML-KEM** *(stock CO15 = classical)* | **SHA-256(`K\|\|x`)** | **60.0 ms** *(CO15: 40.0 ms)* | **3.21 MiB** *(CO15: 2.80 MiB)* | **19.2 MiB** | Proves ML-KEM Base OT adds only **+19.6 ms / +416 KiB**; needs malicious layer on top |
| **`mp_spdz_bench` (`tinier` / `mascot` / `lowgear`)** | **2PC Full Malicious Dishonest Majority** | **Stock OT = Classical** (`SimpleOT` Curve25519!) | `tinier` AES-256-DM<br>`mascot` MiMC-256<br>`lowgear` MiMC-256 (FHE) | `tinier`: **395.7 ms** (11.3 online)<br>`mascot`: **289.9 ms** (10.8 online)<br>`lowgear`: **~54 ms** amort (9.2 online) | `102.3 MB`<br>`93.1 MB`<br>`1.76 MB` amort | `28.6 MiB`<br>`218.6 MiB`<br>`240.1 MiB` | Full malicious (0-bit leakage), **but** stock `OT/BaseOT.cpp` uses classical Curve25519; `lowgear` 1-time keygen took 151.2 s |
| **`mp_spdz_bench` (`malicious-rep-bin` / `sy-rep-field`)** | **3PC Malicious Honest Majority** | **YES** *(zero public-key OT!)* | AES-256-DM (`rep-bin`)<br>MiMC-256 (`sy-rep-field`) | **17.5 ms** (14.8 online)<br>**13.3 ms** (12.2 online) | **748.8 KiB**<br>**126.4 KiB** | **13.4 MiB**<br>**11.1 MiB** | Requires 3 non-colluding Signet nodes (at most 1 corrupt) |
| **`threshold_3pc_rust` (Pure-Rust RSS + SPDZ MAC)** | **3PC Malicious Honest Majority** (3 Signet + Minister) | **YES** (6× ML-KEM-768 channels) | **MiMC-256** ($p = 2^{256}-587$) | **26.9 ms** cold / **26.5 ms** amort | **600 B / 1 RTT** Minister + **143.4 KiB** inter-node | **3.11 MiB** | Exact 1-RTT HTTP shape for Minister; $2^{-254}$ MAC soundness; requires 3 independent Signet nodes |
