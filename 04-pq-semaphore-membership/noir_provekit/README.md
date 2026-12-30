# Noir + ProveKit Depth-20 PQ Semaphore Prototype

Real **Noir** circuit (`src/main.nr`) compiled to R1CS and proved/verified with **ProveKit** ([`worldfnd/provekit`](https://github.com/worldfnd/provekit)) using **Spartan + WHIR/Zook** over the BN254 scalar field `Fr` used **purely arithmetically** (zero elliptic-curve group operations).

- **Pinned Upstream Commit:** `worldfnd/provekit` `88f109dd24fbe117eb313384378f3ebf0a33b1db` (2026-12-28)
- **Noir Compiler:** `nargo 1.0.0-beta.26` (`40d6574f851d926f93e0c3a271bac3e6e82ac905`)
- **Toolchain Required:** Nightly Rust `nightly-2026-03-04` (`rustc 1.96.0-nightly`, pinned by ProveKit's `rust-toolchain.toml` for `portable_simd`, `const_unsigned_bigint_helpers`, and `vec_split_at_spare`)

## Circuit Design (`src/main.nr`)

- **Hash Primitive:** Noir's built-in `std::hash::poseidon2_permutation` (width-4 Poseidon2 over BN254 `Fr`, natively lowered by `provekit-r1cs-compiler` to R1CS constraints — zero external Noir packages required).
  - **256-bit Secret Key:** Split into two 128-bit field halves `(sk_lo, sk_hi)` so full 256-bit HKDF-derived entropy is preserved within BN254 `Fr` (~253.6 bits/element).
  - **Domain Separation & Capacity:** Every permutation uses 2 rate elements + 2 fixed capacity elements (**508-bit capacity**):
    - Leaf: `poseidon2_permutation([sk_lo, sk_hi, DOMAIN_LEAF, 0])[0]`
    - Merkle node: `poseidon2_permutation([left, right, DOMAIN_NODE, 0])[0]`
    - Nullifier (2-permutation sponge): `s1 = perm([sk_lo, sk_hi, DOMAIN_NULL, 0])`, `s2 = perm([s1[0] + scope, s1[1], s1[2], s1[3]])`, `nullifier = s2[0]`
- **Merkle Tree:** Depth 20 (`TREE_DEPTH = 20`, up to $2^{20} = 1{,}048{,}576$ members), with `merkle_indices: [bool; 20]` (booleanity enforced by 20 1-bit ACIR range checks).
- **Public Inputs:** `(root, scope, nullifier, signal_hash)` — bound into both the R1CS witness (`w[1..=4]`) and the Fiat-Shamir transcript via ProveKit's `hash_public_inputs` and `make_public_weight`.
- **Compiled R1CS Size (`provekit-cli circuit-stats`):**
  - ACIR: `130` opcodes (`23` Poseidon2 permutations, `20` 1-bit range checks, `87` AssertZero)
  - Before Gaussian Elimination: `6,271` constraints, `8,320` witnesses
  - After Gaussian Elimination: **`6,132` constraints**, **`6,160` committed witnesses** (`w1 = 6,160`, `w2 = 0`, single commitment, padded to `MIN_WHIR_NUM_VARIABLES = 13` -> $2^{13} = 8{,}192$) + `2,028` virtual solving-only witnesses.

## CRITICAL AUDIT: WHIR Security Level & Zero-Knowledge Blinding Status

Inspected directly in `provekit/common/src/whir_r1cs.rs` and `provekit/prover/src/whir_r1cs.rs` at commit `88f109dd`:

1. **Exact Post-Quantum Soundness Parameters (Proved Johnson Bound):**
   - `DecodingRegime::Johnson` (**proved Johnson bound**, NOT conjectured up-to-capacity)
   - `WHIR_SECURITY_BITS = 128` (128-bit target security)
   - `WHIR_POW_BITS = 10` (10 grinding bits per PoW slot)
   - `WHIR_STARTING_LOG_INV_RATE = 2` (initial rate $\rho = 1/4$), adaptive rate schedule (`knee_weight = 0.5`), folding factor `3`
   - `MIN_WHIR_NUM_VARIABLES = 13` ($2^{13} = 8{,}192$ witness vector floor)
   - Merkle/transcript hash: configurable (`skyscraper` default, `sha256`, `keccak`, `blake3`, `poseidon2`) — pure symmetric/hash PQ assumptions, zero elliptic-curve operations.

2. **Zero-Knowledge Blinding Status — PARTIAL ZK (Important Caveat!):**
   - **Spartan sumcheck blinding is ON:** Sumcheck round polynomials are masked by random cubic univariates `g`, committed separately in `whir_blinding` (`provekit/prover/src/whir_r1cs.rs:158-170`, `run_zk_sumcheck_prover`).
   - **Witness commitment hiding is ON by default (`--witness-mode zk`):** Uses `ZookConfig` in `Mode::ZeroKnowledge` with mask proximity checks (`whir::protocols::mask_proximity`), doubling `.np` proof size (~235 KB vs. ~119 KB in `--witness-mode standard`).
   - **CRITICAL CAVEAT documented directly in `provekit/common/src/whir_r1cs.rs:141-149`:**
     > *"A hiding commitment alone is not full proof ZK — the alpha, public-input, and challenge evaluations are still sent in the clear."*
     Specifically, in `provekit/prover/src/whir_r1cs.rs:375-377`, the prover sends the 3 unblinded linear witness evaluations `[A(α)·w, B(α)·w, C(α)·w]` in the clear via `merlin.prover_message(eval)`. While a single proof only reveals 3 random linear combinations over a 6,160-element witness (unlike an unblinded STARK opening raw trace cells), this is **not formally full zero-knowledge** without blinding the R1CS evaluation claims (e.g., via witness-masking terms across multiple proofs of the same `sk`). For Ministry production anonymity, this gap must either be closed upstream in ProveKit or formally bounded across a user's lifetime proof count.

## Reproduction Commands

```bash
# Build provekit-cli (from worldfnd/provekit @ 88f109dd)
export CARGO_BUILD_JOBS=2
RUSTFLAGS="-C target-cpu=native" nice -n 19 cargo build --profile release-fast --bin provekit-cli

# Run Noir unit tests, positive/negative CLI verification tests, and 1T/4T benchmarks
PROVEKIT_CLI=/path/to/provekit-cli NARGO=/path/to/nargo ./bench.sh
```
