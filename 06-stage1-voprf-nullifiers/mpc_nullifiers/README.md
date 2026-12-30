# Post-Quantum MPC Stage-1 Nullifier Prototypes & Benchmarks

This directory contains four working, tested, and benchmarked **Multi-Party Computation (MPC)** prototypes for Minister's Stage-1 Sybil-deduplication nullifier service (`N_dedup`), replacing the elliptic-curve RFC 9497 VOPRF (`ristretto255-SHA512`) without elliptic curves.

All four implementations evaluate a deterministic symmetric or arithmetic PRF together with an **in-circuit cryptographic key commitment (`Com_K`)** bound to the exact same secret key wires `K`, replacing RFC 9497 DLEQ proofs:

- **Input framing:** `x = SHA-256(LP("minister/null/v1") || LP("dedup") || LP(sybil_id) || LP(badge_type))` where `LP(s) = u32_be(len(s)) || s`.
- **Blindness:** Signet learns **0 bits** of Minister's input `x` (and **0 bits** of `N_dedup` during evaluation via evaluator-only decoding or private one-time masking).
- **Unrevealable secret key:** Minister learns **0 bits** of Signet's 256-bit secret key `K` (0 offline guesses if Minister + dedup ledger are compromised).
- **Exact determinism:** 0% rounding error; bit-for-bit identical 256-bit `N_dedup` matching plaintext reference implementations.
- **Key consistency / pinning:** `Com_K = PRF(K, pin)` is computed inside the same MPC execution on the same key wires `K`. Every implementation includes an adversarial key-swap test where flipping 1 bit of `K` triggers an abort.

## Directory Layout

| Directory | Library / Architecture | Security & Trust Model | PRFs Implemented | Post-Quantum Status |
| :--- | :--- | :--- | :--- | :--- |
| [pq_2pc_rust/](./pq_2pc_rust/) | Pure-Rust 2PC (FIPS 203 ML-KEM-768 Base OT + IKNP/KOS + Half-Gates/Free-XOR + DualEx) | 2-party **dishonest majority** (Minister ↔ 1 Signet); both semi-honest and **malicious DualEx** (≤ 1-bit selective-abort leakage) | AES-256-DM (4 blocks, shared key schedule) + KeyPin; SHA-256(`K\|\|x`) + KeyPin | **100% PQ** (ML-KEM-768 Base OT + AES/SHA-256) |
| [mpz_tlsn_bench/](./mpz_tlsn_bench/) | Real `tlsnotary/mpz` (`a56adf8`) Rust crates (`mpz-garble`, `mpz-ot`, `mpz-circuits`, `mpz-vm-core`) | 2-party **dishonest majority**; **semi-honest** garbled circuits (`protocol::semihonest`) + KOS OT extension | SHA-256(`K\|\|x`) + KeyPin (256-bit key); AES-128-DM (128-bit key caveat) | **Stock: CLASSICAL** (`chou_orlandi` Ristretto255 ECDH). **Upgraded here: PQ Base OT** via drop-in 170-LOC `MlKem768Ot` trait impl |
| [mp_spdz_bench/](./mp_spdz_bench/) | Real `MP-SPDZ v0.4.4` `.mpc` programs across 8 C++ protocol VMs | Both **2PC malicious dishonest majority** (`tinier`, `mascot`, `lowgear`) + semi-honest `yao`, AND **3PC malicious honest majority** (`mal-rep-bin`, `ps-rep-bin`, `sy-rep-field`, `ps-rep-field`) | AES-256-DM + KeyPin; SHA-256 + KeyPin; MiMC-256 + KeyPin; Legendre-256 + KeyPin | **Mixed (see audit):** `yao`/`tinier`/`mascot` use classical Curve25519 `SimpleOT`; `lowgear` uses PQ RLWE-HE triples (with MASCOT keygen); 3PC RSS uses **zero public-key OT** |
| [threshold_3pc_rust/](./threshold_3pc_rust/) | Pure-Rust 3-party Malicious RSS over `p = 2^256 - 587` + SPDZ-wise MAC check (`2^-254` soundness) + ML-KEM-768/AES-256-GCM mesh | **3-party honest majority** (1-of-3 Signet nodes malicious) + **1-RTT** Minister client | MiMC-256 (162 rounds, `x^3`) + KeyPin | **100% PQ** (ML-KEM-768 + AES-256-GCM + SHA-256 + MiMC-256) |

See [BENCHMARKS.md](./BENCHMARKS.md) for all measured numbers, adversarial test logs, PQ Base-OT audits, and architectural trade-offs.

## How to Run Each Implementation

### 1. `pq_2pc_rust`
```bash
cd pq_2pc_rust
cargo test --release
cargo run --release --bin bench
```

### 2. `mpz_tlsn_bench`
```bash
cd mpz_tlsn_bench
cargo test --release
cargo run --release --bin bench
```

### 3. `threshold_3pc_rust`
```bash
cd threshold_3pc_rust
cargo test --release
cargo run --release --bin bench
```

### 4. `mp_spdz_bench`
Unpack official `MP-SPDZ v0.4.4` Linux release (`data61/MP-SPDZ`) with Bristol Fashion circuits (`mkskeller/bristol-fashion` in `Programs/Circuits/`) and execute:
```bash
MP_SPDZ_DIR=/path/to/mp-spdz BENCH_DIR=$PWD/mp_spdz_bench bash mp_spdz_bench/run_benchmarks.sh
```
