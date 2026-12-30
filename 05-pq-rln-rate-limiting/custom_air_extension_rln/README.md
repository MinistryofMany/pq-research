# Plonky3 Custom ZK-AIR PQ-RLN over BabyBear $\mathbb{F}_{p^8}$

Real **Plonky3** (`Plonky3/Plonky3` v0.8.0, pinned commit `0d803737b681774186cd283b1fd2d8e493655c82`) custom explicit-ZK STARK AIR implementing full post-quantum Rate-Limiting Nullifier (RLN) over **one true 247.3-bit prime extension field** $K = \mathbb{F}_{p^8}$.

## Cryptographic Design

- **Shamir Finite Field $K$:** Degree-8 binomial extension of BabyBear ($p = 2^{31} - 2^{27} + 1 = 2{,}013{,}265{,}921$):
  $$K = \mathbb{F}_p[u] / (u^8 - 11), \quad |K| = p^8 \approx 2^{247.26}$$
  - Single true finite field (matches Plonky3's `BinomialExtensionField<BabyBear, 8>`): **zero divisors are mathematically impossible**, guaranteeing exact Shamir inversion $(x_2 - x_1)^{-1} \in K$ for every $x_1 \neq x_2$.
  - Provides a **123.6-bit** quantum exhaustive-search bound on the secret $s \in K$.
  - Explicit AIR multiplication $c = a \cdot b \pmod{u^8 - 11}$:
    $$c_k = \sum_{i=0}^{k} a_i b_{k-i} + 11 \sum_{i=k+1}^{7} a_i b_{8+k-i}$$
- **Explicit $x \neq 0$ Proof in $K$:** The prover supplies witness `x_inv` $\in K$ and the AIR enforces $x \cdot x_{\text{inv}} = (1, 0, \dots, 0) \in K$ on the share row, making `x == 0` strictly unsatisfiable.
- **In-Circuit Hash:** Width-32 BabyBear Poseidon2 (`default_babybear_poseidon2_32()`, Grain-LFSR constants, `RF = 8` [4+4 full], `RP = 30` partial, degree-3 S-box decomposition `x3 = x^3`, `post = x3 * x3 * x`):
  - `9`-element digests (**278.2 bits**), minimum `13`-element sponge capacity (**401.8 bits**, ~134-bit quantum sponge bound).
  - Domain-separated tags: `DOMAIN_ID` (`"RLNI"`), `DOMAIN_RATE` (`"RLNR"`), `DOMAIN_NODE` (`"RLNM"`), `DOMAIN_A1` (`"RLNA"`), `DOMAIN_NULL` (`"RLNN"`).
- **Statement Proved (24 active rows, padded to `N = 256`, `796` columns, max degree 3):**
  1. Row 0 (`is_id`): `identityCommitment = H_ID(s)`
  2. Row 1 (`is_rate`): `rateCommitment = H_RATE(identityCommitment, userMessageLimit)` AND 16-bit bit-decomposed quota check `messageId + 1 + diff == userMessageLimit` enforcing $0 \le \text{messageId} < \text{userMessageLimit} \le 65535$ with zero mod-$p$ wraparound.
  3. Rows 2..=21 (`is_merkle`): Depth-20 Merkle inclusion proof from `rateCommitment` to public `root`.
  4. Row 22 (`is_a1`): Checks `cur == root` and computes slope `a1 = H_A1(s, externalNullifier, messageId)` mapped into $K$.
  5. Row 23 (`is_null_share`): Checks `nullifier == H_NULL(a1)`, Shamir line `y == s + a1 * x` in $K$, and invertibility `x * x_inv == 1` in $K$.
- **Explicit Zero-Knowledge Configuration (`src/configs.rs`):**
  - `HidingFriPcs` (`HIDING_RANDOM_CODEWORDS = 5`) + `MerkleTreeHidingMmcs` (`MMCS_SALT_ELEMS = 5` = 155-bit leaf salt) + `p3-uni-stark` ZK randomization polynomial.
  - FRI challenge field: `BinomialExtensionField<BabyBear, 5>` (155 bits).
  - FRI parameters: `log_blowup = 2`, `num_queries = 57`, `query_proof_of_work_bits = 16`, `log_final_poly_len = 2` -> **`ConjecturedSecurity::compute_ldt_only = 128` bits**.
  - Hiding budget verified: `2 * (57 + 5 * 2) = 134 <= 256`.
  - Both **Poseidon2-16 Hiding PCS** (`p2-p2`) and **BLAKE3 Hiding PCS** (`p2-b3`) are implemented and benchmarked.

## Verification & Slashing Tests (`src/lib.rs`)

- `extension_field_k8_arithmetic_and_inversion_exact`: verifies explicit $(u^8 - 11)$ multiplication and inversion match Plonky3's `BinomialExtensionField<BabyBear, 8>` and rejects `0`.
- `rln_end_to_end_slashing_and_negative_tests_poseidon2_pcs`:
  - Generates and verifies TWO real ZK proofs for the same `(s, externalNullifier, messageId)` with distinct signals `x1 != x2`.
  - Runs `slash_recover_secret(x1, y1, x2, y2)` in $K$, asserting `s_recovered == s` AND `H_RATE(H_ID(s_recovered), userMessageLimit) == rateCommitment`.
  - Verifies duplicate `x` is classified as replay (no slashing).
  - Negative tests (verified in both debug constraint checker and `--release` verifier): rejects wrong root, tampered `externalNullifier`, tampered `nullifier`, tampered `y`, tampered proof bytes, `messageId >= userMessageLimit`, `userMessageLimit == 0`, and `x == 0`.
- `rln_blake3_pcs_zk_positive_and_negative`: end-to-end ZK prove/verify + tampered-`y` rejection under BLAKE3 Hiding PCS.

## Reproduction Commands

```bash
export CARGO_BUILD_JOBS=2
RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo test --release
RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo build --release --bin bench
RAYON_NUM_THREADS=1 nice -n 19 ./target/release/bench --variant p2-p2
RAYON_NUM_THREADS=4 nice -n 19 ./target/release/bench --variant p2-p2
RAYON_NUM_THREADS=1 nice -n 19 ./target/release/bench --variant p2-b3
RAYON_NUM_THREADS=4 nice -n 19 ./target/release/bench --variant p2-b3
```
