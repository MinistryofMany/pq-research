# Benchmarks: Candidate 4 (`tee_mldsa_or_mac_tokens`)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux NixOS, 94 GiB RAM
- **Compiler:** `rustc 1.99.1`, `RUSTFLAGS="-C target-cpu=native"`, `CARGO_BUILD_JOBS=2`, `nice -n 19`
- **Crates:** `fips204 v0.5.2` (ML-DSA-65), `fips203 v0.5.0` (ML-KEM-768), `aes-gcm v0.11.1` (AES-256-GCM), `hmac v0.13.0`, `sha2 v0.11.3`, `postcard v1.2.0`
- **Boundary Note:** Enclave isolation is simulated in-process (non-Nitro host). Timings measure the real PQ cryptographic operations only, excluding AWS Nitro vsock/hypervisor IPC (~0.5–2 ms) and network RTT.
- **Methodology:** Median over 50 full-lifecycle iterations (`RAYON_NUM_THREADS=1`); Peak RSS via `/proc/self/status` `VmHWM`; wire sizes via `postcard`.
- **Tests:** 2/2 full-lifecycle test suites PASS (attestation root & PCR0 enforcement, AEAD AAD MITM rejection, quota double-issuance rejection, offline/online redemption, double-redemption rejection, valid vote edit without double-counting, replayed `edit_seq` rejection, wrong-key edit rejection, wrong `version_id` rejection).

## Measured Results

### Option 4A: Attested TEE ML-DSA-65 (Offline FreedInk Verification)

| Phase / Operation | Median Latency | Wire Payload | Details |
| :--- | ---: | ---: | :--- |
| **Attestation Verify (ML-DSA-65 doc)** | **0.097 ms** (96.6 us) | **6,631 B** (6.48 KiB) | `ML-KEM-768 ek=1,184 B`, `ML-DSA-65 pk=1,952 B`, `sig=3,309 B` |
| **Issuance — Client Encrypt** | **0.185 ms** (184.6 us) | **3,137 B** (3.06 KiB) | Ephemeral ML-DSA-65 keygen + ML-KEM-768 encaps + AES-256-GCM |
| **Issuance — Enclave Sign** | **0.354 ms** (354.1 us) | **3,339 B** (3.26 KiB) | ML-KEM-768 decaps + quota check + ML-DSA-65 sign + AES-256-GCM |
| **Issuance — Client Decrypt** | **0.005 ms** (5.1 us) | — | AES-256-GCM decrypt certificate |
| **First Vote — Client Sign** | **0.296 ms** (295.9 us) | **8,622 B** (8.42 KiB) | `pk_vote` + Signet cert sig + initial ballot sig |
| **First Vote — FreedInk Offline Verify** | **0.205 ms** (205.1 us) | — | 2× ML-DSA-65 verify (offline, zero Signet call) |
| **Vote Edit — Client Sign** | **0.319 ms** (318.7 us) | **3,357 B** (3.28 KiB) | Ephemeral ML-DSA-65 sign over `(version_id, new_vote, seq)` |
| **Vote Edit — FreedInk Offline Verify** | **0.107 ms** (106.8 us) | — | Monotonic `edit_seq` + 1× ML-DSA-65 verify |
| **Peak RSS (`VmHWM`)** | — | — | **3.56 MB** (3,644 kB) |

### Option 4B: Online Signet HMAC-SHA256 MAC Tokens

| Phase / Operation | Median Latency | Wire Payload | Trade-offs |
| :--- | ---: | ---: | :--- |
| **Issuance — Signet HMAC-SHA256** | **0.00087 ms** (0.87 us) | **108 B** | Fast, tiny token; excludes TLS/network RTT |
| **First Vote — Signet Online MAC Check** | **0.00021 ms** (0.21 us) | — | **Requires Signet online at redemption** + leaks redemption timing to Signet |
| **First Vote — FreedInk + Online MAC + `pk_vote` Verify** | **0.109 ms** (109.3 us) | **5,375 B** (5.25 KiB) | Ephemeral ML-DSA-65 `pk_vote` enables offline tamper-proof edits (`3.28 KiB`) |
| **Peak RSS (`VmHWM`)** | — | — | **3.56 MB** (3,644 kB) |

## Key Findings
1. **Sub-millisecond cryptographic performance & tiny footprint:** Option 4A completes the entire issuance + first-vote + edit cryptographic flow in **< 1.6 ms total** at **3.56 MB RAM** and **8.42 KiB** first-vote payload (35× smaller than Plonky3 Merkle ZK, ~5× smaller than Jeudy–Sanders lattice blind signatures).
2. **Trust assumption is the decisive trade-off:** Option 4A relies on TEE hardware/attestation security rather than mathematical blindness (and real Nitro silicon attestation is still classical ECDSA P-384 today). Option 4B additionally sacrifices offline verification and leaks redemption timestamps to Signet.
