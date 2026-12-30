# Post-Quantum MPC Stage-1 Nullifier Benchmarks & Security Audit

All measurements below were captured on real local TCP loopback sockets (`127.0.0.1`) on the same Linux NixOS host (`AMD Ryzen 7 5800X`), running strictly one benchmark at a time (`nice -n 19`, `RAYON_NUM_THREADS=1`, `--cpus=2` for MP-SPDZ container runs). Rust builds used `rustc 1.99.1` (`--release`); MP-SPDZ used official precompiled `MP-SPDZ v0.4.4` (`Linux-adx`) binaries.

---

## 1. Master Side-by-Side Comparison

> **Notes on reading the table:**
> - **Total Data** is sum of bytes sent across all participating parties.
> - **Rounds / Turns:** Message exchanges on the wire (note: `threshold_3pc_rust` and MP-SPDZ 3PC are **1 RTT** from Minister's HTTP perspective, while running multi-round traffic among the 3 Signet nodes).
> - **LAN vs. WAN sensitivity:** High-round protocols (`tinier`, `mascot`, `mal-rep-bin`, `sy-rep-field`, `threshold_3pc_rust`) are very fast on local loopback / low-latency LAN, but multiply round count by inter-party RTT on WAN links unless converted to offline-triple / cube preprocessing. Low-round garbled-circuit protocols (`pq_2pc_rust`, `mpz_tlsn_bench`, `yao`) stay at **2–12 message turns** even over WAN.

### A. 2-Party Dishonest Majority (Minister ↔ 1 Signet — Preserves Single-Signet Trust Model)

| Implementation & Protocol | PRF + KeyPin | Malicious Security | PQ Status (Base OT / Prep) | Cold-Start Latency | Amortized / Online Latency | Total Bytes (Cold / Amort.) | Rounds / Turns | Peak RSS |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `pq_2pc_rust` **DualEx** | AES-256-DM (4 blks, 34,128 AND) | **Malicious DualEx** (≤ 1-bit selective-abort leakage; catches `N_dedup` forgery) | **100% PQ** (FIPS 203 ML-KEM-768 Base OT + KOS-IKNP) | **75.26 ms** (Base OT: 64.61 ms) | **14.08 ms** (reusing session Base OT) | 2.95 MiB / **2.12 MiB** | 12 / **6 turns** | 38.60 MiB |
| `pq_2pc_rust` **DualEx** | SHA-256(`K\|\|x`) (4 compr., 76,388 AND) | **Malicious DualEx** (≤ 1-bit selective-abort leakage) | **100% PQ** (ML-KEM-768 Base OT + KOS-IKNP) | **86.92 ms** (Base OT: 62.42 ms) | **27.76 ms** (reusing session Base OT) | 5.53 MiB / **4.70 MiB** | 12 / **6 turns** | 38.60 MiB |
| `pq_2pc_rust` Semi-Honest | AES-256-DM (4 blks) | Semi-honest (key-pinning only; does NOT catch garbler `N_dedup` forgery) | **100% PQ** (ML-KEM-768 Base OT) | **40.64 ms** (Base OT: 22.73 ms) | **3.76 ms** | 1.47 MiB / **1.06 MiB** | 6 / **2 turns** | 38.60 MiB |
| `pq_2pc_rust` Semi-Honest | SHA-256(`K\|\|x`) | Semi-honest | **100% PQ** (ML-KEM-768 Base OT) | **49.91 ms** (Base OT: 23.49 ms) | **8.92 ms** | 2.76 MiB / **2.35 MiB** | 6 / **2 turns** | 38.60 MiB |
| `mpz_tlsn_bench` (**PQ-Upgraded**) | SHA-256(`K\|\|x`) (256-bit key) | Semi-honest (`mpz-garble::semihonest`) | **PQ Base OT** (drop-in ML-KEM-768 + KOS) | **60.04 ms** | *(new session/run)* | **3.21 MiB** | 7 IO-turns | 19.22 MiB |
| `mpz_tlsn_bench` (Stock CO15) | SHA-256(`K\|\|x`) (256-bit key) | Semi-honest (`mpz-garble::semihonest`) | **CLASSICAL** (`chou_orlandi` Ristretto255 ECDH) | **39.96 ms** | *(new session/run)* | **2.80 MiB** | 7 IO-turns | 19.22 MiB |
| `mpz_tlsn_bench` (**PQ-Upgraded**) | AES-128-DM (4 blks) *(128-bit key caveat!)* | Semi-honest | **PQ Base OT** (drop-in ML-KEM-768 + KOS) | **35.41 ms** | *(new session/run)* | **1.05 MiB** | 7 IO-turns | 19.22 MiB |
| `mpz_tlsn_bench` (Stock CO15) | AES-128-DM (4 blks) *(128-bit key caveat!)* | Semi-honest | **CLASSICAL** (`chou_orlandi` Ristretto255 ECDH) | **16.40 ms** | *(new session/run)* | **663.2 KiB** | 7 IO-turns | 19.22 MiB |
| `MP-SPDZ` `yao-party.x` | AES-256-DM (4 blks, 35,328 AND) | Semi-honest (speed floor reference) | **CLASSICAL** (Curve25519 `SimpleOT`) | **93.38 ms** | **11.44 ms** online | **1.16 MB** | ~12 rounds | 15.39 MiB |
| `MP-SPDZ` `yao-party.x` | SHA-256 (90,292 AND) | Semi-honest (speed floor reference) | **CLASSICAL** (Curve25519 `SimpleOT`) | **45.91 ms** | **44.79 ms** online | **2.91 MB** | ~12 rounds | 15.39 MiB |
| `MP-SPDZ` `tinier-party.x` | AES-256-DM (35,328 AND) | **Full Malicious** (zero leakage, 40-bit stat. sec.) | **CLASSICAL** (Curve25519 `SimpleOT`) | **395.74 ms** (off: 372.8 ms) | **11.28 ms** online (9 KiB) | **102.33 MB** | ~1,185 rounds | 28.64 MiB |
| `MP-SPDZ` `tinier-party.x` | SHA-256 (90,292 AND) | **Full Malicious** (zero leakage, 40-bit stat. sec.) | **CLASSICAL** (Curve25519 `SimpleOT`) | **1,152.85 ms** (off: 1,001.6 ms) | **137.98 ms** online (24 KiB) | **260.15 MB** | ~8,957 rounds | 28.64 MiB |
| `MP-SPDZ` `mascot-party.x` | MiMC-256 (`p = 2^256 - 587`) | **Full Malicious** (zero leakage, OT-SPDZ) | **CLASSICAL** (Curve25519 `SimpleOT`) | **289.87 ms** (off: 261.3 ms) | **10.79 ms** online (41.7 KiB) | **93.08 MB** | ~703 rounds | 218.63 MiB |
| `MP-SPDZ` `mascot-party.x` | Legendre-256 (`p = 2^256 - 587`) *(86-bit PQ caveat!)* | **Full Malicious** (zero leakage, OT-SPDZ) | **CLASSICAL** (Curve25519 `SimpleOT`) | **339.91 ms** (off: 324.8 ms) | **1.20 ms** online (49.4 KiB) | **147.07 MB** | ~79 rounds | 218.63 MiB |
| `MP-SPDZ` `lowgear-party.x` | MiMC-162 (128-bit FHE prime) | **Full Malicious** (zero leakage, RLWE-BGV HE) | **PQ RLWE-HE triples** *(1-time 151.2s FHE keygen uses MASCOT!)* | **5.67 s** / 81,920-triple batch (~**54 ms** amort./query) | **9.19 ms** online (20.9 KiB) | **222.12 MB** / batch (~**1.76 MB** amort./query) | ~1,449 (661 online) | 240.11 MiB |
| `MP-SPDZ` `lowgear-party.x` | Legendre-256 (128-bit FHE prime) *(caveat!)* | **Full Malicious** (zero leakage, RLWE-BGV HE) | **PQ RLWE-HE triples** *(1-time MASCOT keygen!)* | **5.70 s** / batch (~**37 ms** amort./query) | **1.27 ms** online (24.7 KiB) | **222.14 MB** / batch (~**1.39 MB** amort./query) | ~805 (15 online) | 240.11 MiB |

### B. 3-Party Honest Majority Malicious (3 Independent Signet Nodes, ≤ 1 Corrupt)

| Implementation & Protocol | PRF + KeyPin | Malicious Security | PQ Status | Cold-Start Latency | Amortized / Online Latency | Total Bytes | Rounds | Peak RSS |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `threshold_3pc_rust` (Pure Rust) | MiMC-256 (`p = 2^256 - 587`, 162 rds) | **Full Malicious** (SPDZ-wise MAC, `2^-254` soundness + RSS check) | **100% PQ** (6× ML-KEM-768 + AES-256-GCM + SHA-256) | **26.88 ms** (Minister HS: 1.49 ms) | **26.46 ms** (**600 B / 1 RTT** Minister↔Nodes) | **157.3 KiB** cold / **144.0 KiB** amort. | **1 RTT** Minister; 337 inter-node | **3.11 MiB** |
| `MP-SPDZ` `sy-rep-field-party.x` | MiMC-256 (`p = 2^256 - 587`) | **Full Malicious** (SPDZ-wise RSS, 40-bit stat. sec.) | **Zero public-key OT** (PQ over ML-KEM TLS/WireGuard) | **13.30 ms** (setup: 31.2 ms) | **12.18 ms** online | **126.4 KiB** (0.126 MB) | ~336 rounds | 11.08 MiB |
| `MP-SPDZ` `ps-rep-field-party.x` | MiMC-256 (`p = 2^256 - 587`) | **Full Malicious** (Post-Sacrifice RSS) | **Zero public-key OT** (PQ over ML-KEM TLS/WireGuard) | **17.08 ms** (setup: 29.5 ms) | **16.02 ms** online | **187.8 KiB** (0.188 MB) | ~332 rounds | — |
| `MP-SPDZ` `sy-rep-field-party.x` | Legendre-256 (`p = 2^256 - 587`) *(86-bit PQ caveat!)* | **Full Malicious** (SPDZ-wise RSS) | **Zero public-key OT** *(Legendre PRF 86-bit PQ caveat)* | **3.65 ms** | **1.30 ms** online | **297.2 KiB** (0.297 MB) | ~20 rounds | — |
| `MP-SPDZ` `ps-rep-field-party.x` | Legendre-256 (`p = 2^256 - 587`) *(86-bit PQ caveat!)* | **Full Malicious** (Post-Sacrifice RSS) | **Zero public-key OT** *(Legendre PRF 86-bit PQ caveat)* | **3.79 ms** | **1.45 ms** online | **345.7 KiB** (0.346 MB) | ~15 rounds | — |
| `MP-SPDZ` `malicious-rep-bin-party.x` | AES-256-DM (4 blks, 35,328 AND) | **Full Malicious** (Binary RSS, 40-bit stat. sec.) | **Zero public-key OT** (PQ over ML-KEM TLS/WireGuard) | **17.46 ms** (off: 1.95 ms) | **14.83 ms** online | **748.8 KiB** (0.749 MB) | ~96 rounds | 13.37 MiB |
| `MP-SPDZ` `malicious-rep-bin-party.x` | SHA-256 (90,292 AND) | **Full Malicious** (Binary RSS) | **Zero public-key OT** (PQ over ML-KEM TLS/WireGuard) | **391.75 ms** (off: 5.58 ms) | **385.20 ms** online | **2.96 MB** | ~3,233 rounds | — |
| `MP-SPDZ` `ps-rep-bin-party.x` | AES-256-DM (4 blks) | **Full Malicious** (Post-Sacrifice Binary RSS) | **Zero public-key OT** *(huge batch-size distortion for 1 query)* | **2,059.48 ms** | **2,051.06 ms** online | **201.77 MB** | ~145 rounds | — |

---

## 2. Standalone PQ Base OT vs. Classical Base OT Audit (128 OTs over TCP)

Directly measured inside `mpz_tlsn_bench` over real loopback TCP sockets (`127.0.0.1`):

| Base OT Protocol | Assumption | Median Latency (128 OTs) | Serialized Bytes (Total) | Post-Quantum? |
| :--- | :--- | ---: | ---: | :--- |
| Stock `mpz_ot::chou_orlandi` | Ristretto255 ECDH (`curve25519-dalek`) | **10.02 ms** | **8.06 KiB** (8,252 B) | **NO (broken by Shor's algorithm)** |
| Drop-in `MlKem768Ot` (`fips203`) | NIST FIPS 203 ML-KEM-768 (`ek_0 ⊖ ek_1 = C`) | **29.65 ms** | **424.06 KiB** (434,236 B) | **YES (NIST Category 3 PQ)** |

**Key takeaway:** Replacing classical Chou-Orlandi Base OT with FIPS 203 ML-KEM-768 costs only **+19.6 ms** and **+416 KiB** once per persistent session (amortizing to **0 ms / 0 B** per subsequent registration query!).

---

## 3. Honest Library & Protocol Audits

### A. `pq_2pc_rust` (Pure-Rust PQ 2PC-PRF)
- **What is 100% PQ:** FIPS 203 ML-KEM-768 Base OT (Bellare–Micali / Masny–Rindal oblivious-key `ek_0 ⊖ ek_1 = C_i` over `R_q^3 × {0,1}^256`, `q = 3329`), AES-128/SHA-256 KOS-checked IKNP OT extension, Half-Gates + Free-XOR garbling (GKWY19 TCCR hash), AES-256-DM / SHA-256 circuits.
- **Exact Malicious Security Bound (DualEx):** Execution 1 (Signet garbles, Minister evaluates) + Execution 2 (Minister garbles, Signet evaluates without output decoding bits) + commit-before-reveal equality check (`h_M` before `h_S`).
  - Prevents silent forgery of `N_dedup` even if `Com_K` matches (tested directly!).
  - **Honest caveat:** DualEx has the well-known **≤ 1-bit selective-abort leakage bound** (Mohassel–Franklin 2006 / Huang–Katz–Evans 2012): a malicious party who intentionally garbles a corrupt circuit can learn at most 1 bit of the peer's secret before triggering an immediate abort. Eliminating that final 1 bit requires full zero-leakage Authenticated Garbling (WRK17 / `emp-ag2pc`, ~5–7× more bandwidth) or BDOZ/Tinier (~50× more bandwidth, as measured in MP-SPDZ `tinier-party.x`).

### B. `tlsnotary/mpz` (`rev a56adf8`)
1. **Classical Base OT by default:** `mpz_ot::chou_orlandi` uses `curve25519-dalek` Ristretto255 ECDH. However, `mpz_ot::kos::{Sender, Receiver}` is cleanly generic over `OTSender<Block> + Flush` / `OTReceiver<bool, Block> + Flush`. Our `mpz_tlsn_bench/src/pq_base_ot.rs` demonstrates that replacing CO15 with FIPS 203 ML-KEM-768 requires **~170 LOC** with zero patches to `mpz`.
2. **Semi-honest garbling only in current `mpz-garble`:** `mpz-garble` at `a56adf8` only implements `protocol::semihonest` (DEAP was removed in the VM refactor; TLSNotary now relies on semi-honest garbling + `mpz-zk` QuickSilver VOLE-ZK). Achieving malicious security against a corrupt Signet garbler requires adding DualEx or Authenticated Garbling on top of `mpz-garble-core`.
3. **No prebuilt AES-256 circuit in `mpz-circuits-data`:** Ships `AES128` (128-bit key = 64-bit Grover PQ key security), `SHA256_COMPRESS` (full 256-bit key security), `BLAKE3_COMPRESS`, and `KECCAK_PERMUTE`.

### C. `MP-SPDZ v0.4.4`
1. **Research software warning:** MP-SPDZ's own maintainers document that it is research/benchmarking software rather than an audited production daemon.
2. **Classical Base OT in OT-based 2PC:** Audited directly in `OT/BaseOT.cpp`: `yao-party.x`, `tinier-party.x`, and `mascot-party.x` all invoke `SimpleOT` / `SimplestOT_C` (Curve25519 Chou-Orlandi ECDH). Making them 100% PQ requires replacing `OT/BaseOT.cpp` with a PQ Base OT (e.g., ML-KEM-768) AND replacing MP-SPDZ's classical TLS transport with PQ TLS / WireGuard.
3. **LowGear RLWE-HE caveat:** While LowGear's triple-generation batches use post-quantum RLWE-BGV homomorphic encryption (amortizing to ~1.76 MB and ~54 ms/query across an 81,920-triple batch), MP-SPDZ's default one-time FHE key generation (`LowGear-Secrets`, 151.2 s) internally invokes MASCOT (classical Base OT) unless key material is generated via PQ Base OT or a dedicated ceremony. Also, LowGear's default prime is ~128 bits (not 256 bits).
4. **3PC RSS protocols (`malicious-rep-bin`, `sy-rep-field`, `ps-rep-field`):** Use **zero public-key OT**—purely information-theoretic / symmetric RSS—so wrapping their inter-node transport in ML-KEM TLS or PQ WireGuard makes them 100% PQ immediately.
5. **Legendre PRF PQ caveat:** `nullifier_legendre.mpc` is extraordinarily fast (1.3–3.8 ms, 15–20 rounds in 3PC), **but** per `ePrint 2024/544` and Minister's Stage-1 candidate analysis, a 256-bit prime Legendre PRF provides only **~86 quantum bits** (128 classical bits) under classical-query Legendre hardness.

### D. `threshold_3pc_rust` (Pure-Rust 3PC Malicious RSS)
- **Trust model change:** Shifts from 2PC dishonest majority (Minister ↔ 1 Signet) to **3-party honest majority** (3 Signet nodes, ≤ 1 corrupt). If 2 Signet nodes collude (or share the same cloud account/admin/backup bucket), both `K` and `x` are compromised. Conversely, if operated across 3 genuinely independent administrative domains, compromising 1 Signet node reveals neither `K` nor `x`!
- **Operational ergonomics:** From Minister's side, a registration is a **single 1-RTT fan-out** (`600 B` total across 3 nodes over ML-KEM-768 + AES-256-GCM).
- **WAN round sensitivity:** Online-only MiMC-256 uses **337 inter-node rounds** (`26.5 ms` on loopback, but `~340 ms` on a 1 ms cross-AZ link or `~3.4 s` on a 10 ms cross-region link). If Signet nodes sit across regions, precomputing RSS cube triples `(r, r^2, r^3)` cuts online communication from 337 rounds to 162 rounds (or switching to Poseidon2/AES-256-RSS cuts rounds to ~96).
- **Primitive maturity:** MiMC-256 is an MPC/ZK-friendly algebraic cipher (less battle-tested than AES-256 / SHA-256).

---

## 4. Adversarial & Correctness Test Summary

Every single prototype was verified for both **bit-for-bit reference correctness** and **active adversarial abort**:

| Prototype | Correctness Check | Adversarial Tests Executed & Passed |
| :--- | :--- | :--- |
| `pq_2pc_rust` | Bit-for-bit match against Rust `aes::Aes256` & `sha2::Sha256` (7/7 unit + TCP tests pass) | 1. Signet flips 1 bit of `K` → **ABORT** (`Com_K != pinned_com_k`)<br>2. Signet tampers garbled table → **ABORT**<br>3. Signet keeps `Com_K` valid but forges `N_dedup` in Exec 1 → **ABORT** (caught by DualEx equality check!) |
| `mpz_tlsn_bench` | Bit-for-bit match against Rust `sha2::Sha256` & `aes::Aes128` (2/2 async TCP tests pass for both CO15 and ML-KEM-768 Base OT) | 1. Signet flips 1 bit of `K` → **ABORT** (`Com_K != pinned_com_k`) |
| `mp_spdz_bench` | Exact output agreement across `yao`, `tinier`, `mal-rep-bin`, `ps-rep-bin` (Boolean) and across `mascot`, `sy-rep-field`, `ps-rep-field` (Arithmetic) | 1. Party 0 flips 1 bit of `K` in `sy-rep-field` MiMC-256 → `Com_K` changes (`4176325...` vs `3211762...`) → detected & aborted |
| `threshold_3pc_rust` | Bit-for-bit match against plaintext `MiMC-256` over `p = 2^256 - 587` (2/2 unit + 3-node TCP tests pass) | 1. Node P1 flips 1 bit of key share `K` → **ABORT** (RSS share consistency check)<br>2. Node P1 injects `+1` error in MiMC round 50 mult → **ABORT** (SPDZ-wise MAC check `D != 0`)<br>3. Node P2 tampers output share sent to Minister → **ABORT** (Minister RSS consistency check) |
