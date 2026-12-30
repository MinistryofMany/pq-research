# Candidate & Architecture Reference: `anthropics/crypto-notes` — Ascon Ring VRF (`000013`) & PQ Zcash / Tachyon (`000012`)

This file captures the two notes from `anthropics/crypto-notes` that directly intersect Folder 04's anonymous membership + deterministic nullifier problem (and `@ministryofmany/poll` verifiable randomness).

---

## 1. Ascon Ring VRF & PQ VRFs (`000013-pq-vrf`)

### How It Works
Note `000013` constructs stateless post-quantum Verifiable Random Functions (VRFs) at **NIST Category 1 (128-bit)** from symmetric ciphers (VOLE-in-the-head, like FAEST), hash trees, and Module-LWE. Most relevant to Ministry of Many is the **Ascon Ring VRF** (`designs/d-ring`):

- A user holds a secret symmetric key whose public key sits inside a public ring/list of member public keys.
- Given a public input (analogous to a FreedInk/Deforum `scope`), the prover outputs a **deterministic, unique, unbiased pseudorandom value** (analogous to a Semaphore **nullifier**) plus a non-interactive zero-knowledge proof that:
  1. The prover knows the secret key for *one* public key in the member set (without revealing which one), and
  2. The nullifier was uniquely computed from that secret key and the public `scope`.
- Also included in `000013` (relevant if `@ministryofmany/poll` ever upgrades its commit-reveal raffles to verifiable PQ randomness):
  - **AES-sum VRF:** 4,962 B proof, 48 B pk, 38 ms prove / 22 ms verify (Python-only prototype; conservative AES-128 PRP assumption).
  - **Ascon VRF:** 3,464 B proof, 56 B pk, 3.3 ms prove / 1.4 ms verify (Rust + Lean; custom Ascon keyed mode).
  - **Lattice VRF (MLWE):** 886 B proof, **323 KB pk**, 86 ms prove / 17 ms verify (Rust + Lean; quantum uniqueness + pseudorandomness).
  - **Merkle Table / Spend-on-win Lottery:** 656 B / 32 B proofs for pre-numbered slots (hash-only).

### Where It Excels
- **Tiny Proofs Compared to STARKs (for small rings):** VOLE-in-the-head symmetric proofs are on the order of **~3.5–10+ KB** (vs. 100–635 KB for hash-based STARKs) and run in **single-digit milliseconds** natively on AVX-512.
- **No Algebraic Hash Risk:** Uses Ascon or AES rather than Poseidon/Poseidon2, sidestepping algebraic/Gröbner cryptanalysis.
- **No Trusted Setup & Direct Nullifier Uniqueness:** Uniqueness of the nullifier holds even under maliciously generated keys.

### Where It Falls Short for Ministry's Semaphore Replacement
1. **Ring Size Scaling vs. Merkle Depth 20:** Ring VRFs prove membership in a list of keys; without a Merkle accumulator, proof/verification time scales poorly toward $2^{20}$ members compared to a Merkle STARK. (For small FreedInk blogs of 10–100 reviewers it is intriguing; for large Deforum forums it hits scaling walls unless paired with a Merkle tree—which turns it back into a general ZK proof.)
2. **NIST Category 1 Only & Unstandardized Custom Modes:** All `000013` parameters target **Category 1 (128-bit)** only. The Ascon VRF uses a bespoke keyed Ascon mode and **only has a weak quantum bound on pseudorandomness** (`SOUNDNESS.md`); the Ascon Ring VRF requires an **extra 8-byte salt per proof** to achieve quantum pseudorandomness; and the conservative AES-sum VRF is Python-only with no Rust crate or Lean tie.
3. **No Arbitrary Message Binding / Signal Extension Out of the Box:** Would need custom extension for FreedInk/Deforum message binding and cannot directly carry RLN's Shamir line constraints (Folder 05) without building a custom VOLE-in-the-head circuit.
4. **Unaudited Research Code:** No browser WASM benchmark, no external audit, and machine code / constant-time execution are unproved (`SOUNDNESS.md`).

---

## 2. PQ Zcash / Tachyon Exploration (`000012-pq-zcash`) — Architecture Reference

Note `000012` is **not a usable library**—it is a 12-ledger architectural exploration replacing elliptic curves in Zcash Tachyon with hashes and lattices. Its concrete findings are directly informative for Folder 04 & Folder 05 design tradeoffs:

- **Fundamental PQ Impossibility Result (Theorem K5):** Proves why no PQ commitment can combine short unique encodings with unlimited additive homomorphism (the quantum Abelian Hidden Subgroup algorithm breaks them). That explains why PQ Semaphore/RLN cannot simply drop in a "PQ Pedersen commitment" and must move checks inside a ZK proof or use noise-bounded lattices.
- **Hash Recursion vs. Lattice Folding Sizes (Measured Prototypes):**
  - Hash-based recursive proofs: **81 KB** (pre-merge) → **60 KB** (final proof), shrinkable to **29 KB / 15 KB** with additional heuristic layers.
  - Lattice folding proofs: **286 KB** (pre-merge) → **84 KB** (final proof).
  - Lattice value commitments: **594 B** commitment (sums up to 7 terms), **38 KB** zero-balance proof.
  - Many prototypes use **keyed BLAKE3** (assuming random-oracle behavior) instead of Poseidon.
- **Critical `SOUNDNESS.md` Admissions:**
  - Nothing is proved about the prototype source code or binaries (tested only).
  - Recursion extraction is **assumed** for both hash-recursive and lattice-folding designs; only the "logged design" avoids that assumption, yielding a **classical-only** $2^{111}$ bound (below $2^{128}$).
  - **Explicit disclaimer:** *"No design has a quantum security level as a whole."*

---

## Summary Verdict for Folder 04

- **Ascon Ring VRF (`000013`)** is included in the Folder 04 scorecard as an **experimental small-ring symmetric-ZK candidate** (and noted for `@ministryofmany/poll` verifiable randomness), clearly marked as Category 1, unaudited, and unstandardized.
- **PQ Zcash (`000012`)** is **not** a candidate library to adopt, but an architectural benchmark confirming that hash-based ZK proofs (~60–200 KB) currently beat lattice-folding proofs (~84–286 KB) on both size and assumption maturity for single-step membership proofs.
