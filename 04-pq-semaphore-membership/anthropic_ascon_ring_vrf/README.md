# Anthropic `000013-pq-vrf` — Ascon Ring VRF (+ Ascon VRF & Lattice VRF)

Adapted benchmark and verification harness wrapping the unmodified Rust crates from [`anthropics/crypto-notes/notes/000013-pq-vrf`](https://github.com/anthropics/crypto-notes/tree/main/notes/000013-pq-vrf) pinned at commit `a9d52cd52f439085d5bcb306a8c318cd258878e9` (2026-12-22).

## Vendored Upstream Crates

- `vendor/code/primitives` (`vrf-primitives` v0.1.0) — Portable SHAKE128, AES, `GF(2^128)`, and Ascon primitives (zero external crates.io dependencies).
- `vendor/designs/d-ring/rust` (`ascon-ring-vrf` v0.1.0) — Ascon Ring VRF (fixed 1,024-key ring capacity, 40 B public keys, 4,428 B proofs, `Suite::Aes` and `Suite::Shake`).
- `vendor/designs/d-symmetric/rust` (`ascon-vrf` v0.1.0) — Plain single-key Ascon VRF (`Recommended` 3,464 B, `Fast` 4,103 B, `Slow` 3,204 B).
- `vendor/designs/d-lattice/rust` (`lattice-vrf` v0.1.0) — Single-key Module-LWE VRF (~886 B proof, 323,328 B public key).

## Semaphore Mapping

`src/lib.rs` maps `ascon-ring-vrf` to Semaphore semantics:

- **Member key**: 20-byte secret key -> 40-byte public key (`F(k, H("key"))`).
- **Group**: `SemaphoreRingGroup::from_members` accepts `1..=1024` distinct public keys and pads spare slots to `RING_SIZE = 1024` by repeating the last member key (per upstream specification).
- **Scope**: VRF `input` bytes.
- **Signal binding**: VRF `message` bytes (signed inside the transcript `h0` without altering the deterministic nullifier).
- **Nullifier**: 32-byte deterministic VRF output `H'(scope, F(k, H("input", scope)))`.

## Zero-Knowledge & Security Caveats (`SOUNDNESS.md`)

1. **Zero-knowledge (hiding) status:** **ZK-enabled by construction** (VOLE-in-the-head with FAEST v3 residue masks; prover draws fresh 60-byte `coins` including a 16-byte per-proof salt). Reusing coins reveals the secret key.
2. **NIST Category 1 only (128-bit target, no margin):** Key search is estimated at $2^{141}$–$2^{142}$ gates vs. nominal $2^{143}$ (AES-128). Does not scale to Category 3.
3. **Quantum pseudorandomness / anonymity salt caveat:** With the crate's 16-byte salt, the Lean quantum bounds on honest members lose a $\sqrt{n}$ factor across $n$ proofs (vacuous by $2^{63.5}$ proofs or $n \cdot W \ge 2^{124}$). Achieving the stronger quantum bound up to $2^{64}$ proofs requires **+8 bytes of salt** (24 B salt -> **4,436 B** proof), and even then the ideal-permutation evidence stays below $1/2$ only up to $2^{56}$ quantum queries.
4. **Bespoke keyed Ascon mode:** Relies on an unstandardized keyed Ascon mode analyzed only by the authors (`a-cipher-modes.md`) and bounded in Lean only in the ideal-permutation model.
5. **Deployment domain label missing:** Upstream crate carries no deployment label; all deployments sharing the unmodified crate share a global $2^{30}$-key multi-user limit.
6. **Unaudited "as-is" research code:** No external cryptographic audit; Lean ties cover only the `portable` build (not the x86-64 AVX2/AES-NI backend, machine code, or constant-time execution).
7. **Ring scaling vs. depth-20 Merkle STARKs:** Unmodified `ascon-ring-vrf` requires the verifier (and prover) to hold and scan the full list of $N$ public keys ($40N$ bytes). At $N = 2^{20}$ (1,048,576 members), the raw ring is **40 MiB** and scanning/hashing takes ~200 ms, whereas Merkle STARKs verify against a single 32-byte root in $O(\log N)$ time. Upstream sketches an Ascon Merkle tree variant (~19.4 KB at $2^{20}$), but it is unimplemented and requires a trusted beacon-salted root.

## Reproduction Commands

```bash
export CARGO_TARGET_DIR=/tmp/pq-bench-s1/target
export CARGO_BUILD_JOBS=2

# Run Semaphore adapter tests (positive & negative cases)
nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo test --release

# Run upstream ascon-ring-vrf unit, rejection, vector, and flag tests
nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo test --release --manifest-path vendor/designs/d-ring/rust/Cargo.toml

# Run native x86-64 benchmark (AES-NI / PCLMULQDQ / AVX2)
RUSTFLAGS="-C target-cpu=native" nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo run --release --bin bench

# Run portable benchmark (WASM-like scalar/no-intrinsics baseline)
nix shell nixpkgs#rustc nixpkgs#cargo --command nice -n 19 cargo run --release --features portable --bin bench -- --ring-only
```
