# Noir + ProveKit PQ-RLN over Native 254-bit Prime Field `Fr`

Real **Noir** circuit (`src/main.nr`) compiled to R1CS and proved/verified with **ProveKit** ([`worldfnd/provekit`](https://github.com/worldfnd/provekit)) using **Spartan + WHIR/Zook** over Noir's native **254-bit prime field `Fr`** (used purely arithmetically — zero elliptic-curve operations).

- **Pinned Upstream Commit:** `worldfnd/provekit` `88f109dd24fbe117eb313384378f3ebf0a33b1db`
- **Noir Compiler:** `nargo 1.0.0-beta.26` (`40d6574f851d926f93e0c3a271bac3e6e82ac905`)
- **Toolchain Required:** Nightly Rust `nightly-2026-03-04` (`rustc 1.96.0-nightly`)

## Cryptographic & Circuit Design (`src/main.nr`)

- **Shamir Finite Field $K = \mathbb{F}_r$ (254-bit Prime Field):**
  - Prime modulus `r = 21888242871839275222246405745257275088548364400416034343698204186575808495617` (~253.6 bits, **126.8-bit** quantum exhaustive-search bound on `s`).
  - Zero extension-field complexity and zero possibility of zero divisors — Discreetly's existing `shamirRecovery(x1, x2, y1, y2)` modular inversion over `Fr` works directly without modification.
- **Hash Primitive:** Built-in `std::hash::poseidon2_permutation` (width-4 Poseidon2 over `Fr`, 2 rate + 2 fixed capacity elements = **507-bit capacity**, zero external Noir dependencies):
  - `identity_commitment = H_ID(s) = perm([s, 0, DOMAIN_ID, 0])[0]`
  - `rate_commitment = H_RATE(id_comm, user_message_limit) = perm([id_comm, user_message_limit, DOMAIN_RATE, 0])[0]`
  - Depth-20 Merkle path: `H_NODE(left, right) = perm([left, right, DOMAIN_NODE, 0])[0]`
  - Slope `a1 = H_A1(s, external_nullifier, message_id)` (2-perm sponge preserving 507-bit capacity)
  - Internal nullifier: `nullifier = H_NULL(a1) = perm([a1, 0, DOMAIN_NULL, 0])[0]`
- **Mandatory RLN Checks Enforced In-Circuit:**
  1. Depth-20 Merkle membership of `rate_commitment` against public `root`.
  2. Multi-message quota enforcement: `assert(message_id < user_message_limit)` on unsigned `u32` (strictly enforces $0 \le \text{messageId} < \text{userMessageLimit} < 2^{32}$, rejecting `message_id >= user_message_limit` and `user_message_limit == 0`).
  3. Non-zero signal binding: `assert(x != 0)` in `Fr`.
  4. Shamir share equation: `assert(s + a1 * x == y)` in `Fr`.
- **Compiled R1CS Stats (`provekit-cli circuit-stats`):**
  - ACIR: `143` opcodes (`25` Poseidon2 permutations, `20` 1-bit + `3` 32-bit range checks, `93` AssertZero, `43` private inputs, `5` public inputs: `root`, `external_nullifier`, `nullifier`, `x`, `y`).
  - Before Gaussian Elimination: `6,864` constraints, `9,133` witnesses.
  - After Gaussian Elimination: **`6,709` constraints**, **`6,773` committed witnesses** (`w1 = 109`, `w2 = 6,664` due to 32-bit LogUp range check) + `2,217` virtual solving-only witnesses.

## CRITICAL AUDIT: WHIR Soundness & Partial-ZK Caveat

1. **Post-Quantum Soundness (Proved Johnson Bound):**
   - `DecodingRegime::Johnson` (**128-bit proved Johnson bound**, not conjectured FRI), `WHIR_POW_BITS = 10`, initial rate $\rho = 1/4$, folding factor `3`, pure hash-based PCS (`skyscraper` default or `sha256`).
2. **Partial-ZK Caveat (`provekit/common/src/whir_r1cs.rs:147-149`):**
   - With default `--witness-mode zk`, ProveKit enables Spartan sumcheck blinding (`g`) and Zook hiding witness commitments, **but** explicitly warns in `provekit/common/src/whir_r1cs.rs:147-149` that *"A hiding commitment alone is not full proof ZK — the alpha, public-input, and challenge evaluations are still sent in the clear."*
   - Specifically, the 3 linear witness evaluation claims `[A(α)·w, B(α)·w, C(α)·w]` are transmitted unblinded in `provekit/prover/src/whir_r1cs.rs:375-377`. Because Discreetly chat users reuse the same room secret `s` across hundreds or thousands of honest messages in different epochs, upstream full-ZK evaluation blinding in ProveKit is required before production deployment to prevent cross-epoch linear-leakage attacks on `s`.

## Verification, Slashing & Reproduction

`bench.sh` verifies:
- 6/6 Noir unit tests (`nargo test`) including in-circuit Shamir slashing recovery and negative rejections (`wrong_root`, `quota_exceeded`, `zero_limit`, `zero_signal_x`, `tampered_y`).
- End-to-end ProveKit slashing test: generates and verifies TWO real `.np` proofs (`Prover.toml` and `Prover2.toml`, same `(s, external_nullifier, message_id)` with `x1 != x2`), reads public inputs directly via `provekit-cli show-inputs --hex`, runs Discreetly's `Fr` modular-inversion recovery, and asserts `s_recovered == s`.
- 10/10 ProveKit negative tests (prover rejection of wrong root, `message_id >= user_message_limit`, `x == 0`, tampered `y`; verifier rejection of tampered `.np` bytes at 4 offsets, cross-mode VK mismatch, and tampered public `y` inside the decompressed postcard payload).

```bash
PROVEKIT_CLI=/path/to/provekit-cli NARGO=/path/to/nargo nice -n 19 ./bench.sh
```
