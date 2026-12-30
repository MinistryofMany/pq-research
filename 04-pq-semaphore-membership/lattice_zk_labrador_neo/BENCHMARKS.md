# Benchmarks: `NethermindEth/latticefold` Depth-20 Semaphore R1CS/CCS Folding (Validity-Only)

- **Host:** AMD Ryzen 7 5800X (8C/16T, AVX2), Linux 6.18.66 NixOS, 94 GiB RAM
- **Toolchain:** Stable `rustc 1.99.1`, `RUSTFLAGS="-C target-cpu=native"`, `opt-level = 3`, `lto = "thin"`
- **Upstream Commit:** `NethermindEth/latticefold` `7f6d864edabd5e018ec68c97b268609f0eff461d` (2026-12-08)
- **ZK Hiding Status:** **NO — VALIDITY-ONLY FOLDING (NOT ZERO-KNOWLEDGE, NO DECIDER SNARK)**
- **Parameters (128-bit Module-SIS from Nethermind `config.toml`):** `GoldilocksRingNTT` ($\mathbb{Z}_q[X]/(X^{24}-X^{12}+1)$, $q = 2^{64}-2^{32}+1$), $\kappa = 17$, $B = 8{,}192$, $L = 5$, $B_{\text{small}} = 2$, $K = 13$, challenge set $|C| = 2^{144}$.
- **Circuit Size:** Depth-20 Poseidon-style Merkle membership + nullifier + signal binding (`3,079` R1CS constraints, `3,098` private witnesses, `4` public inputs -> padded CCS $m = 16{,}384$ rows [$s = 14$], $n = 3{,}103$ columns, Ajtai decomposed witness length `15,490`).
- **Methodology:** `nice -n 19`, 1 warm-up + median of 5 runs per thread count (`RAYON_NUM_THREADS=1` and `4`); isolated Peak RSS read from `/proc/self/status` `VmHWM`.
- **Tests:** 3/3 PASS (`test_depth20_r1cs_and_latticefold_nifs_valid` with `CanonicalSerialize`/`CanonicalDeserialize` proof round-trip, `test_rejects_wrong_root_scope_nullifier`, and `test_verifier_rejects_tampered_proof_and_public_inputs` rejecting wrong public `root`, tampered `signal_hash`, and corrupted `LFProof`).

## Summary Results (Validity-Only Folding Step — No ZK, No Final Decider)

| Threads | Ajtai Setup (ms) | Ajtai Commit (ms) | Commitment Size | NIFS Fold Prove (ms) | NIFS Fold Verify (ms) | `LFProof` Size (`ark_serialize`) | Peak RSS (`VmHWM`) |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | 21.98 | 38.55 | 3,272 B (3.20 KiB) | **1,805.90** | **65.16** | **196,656 B** (192.05 KiB) | **419.72 MB** |
| **4** | 22.75 | 11.31 | 3,272 B (3.20 KiB) | **756.44** | **65.66** | **196,656 B** (192.05 KiB) | **439.28 MB** |

*Note:* Both compressed (`Compress::Yes`) and uncompressed (`Compress::No`) `ark_serialize` sizes of `LFProof<GoldilocksRingNTT>` are identical (`196,656 B`) because ring/field elements have no elliptic-curve point compression.

## Key Engineering Observations

1. **Today's open-source lattice folding is slower, heavier in RAM, and larger than ProveKit/Plonky3/Stwo:** Even *without* zero-knowledge blinding or a final decider SNARK, a single LatticeFold folding step on a 3,079-constraint depth-20 Semaphore R1CS takes **1,806 ms (1T) / 756 ms (4T)** to prove, **65.2 ms** to verify (>2× Ministry's 30 ms budget), uses **420–439 MB Peak RSS** (perilously close to iOS Safari's ~500 MB Jetsam hard ceiling!), and produces a **192.05 KiB** folding proof (dominated by $2K = 26$ decomposed instances' commitments and evaluation vectors).
2. **Decomposition width ($2K = 26$) drives RAM and proof bloat in LatticeFold v1:** Because `B_small = 2, K = 13` decomposes each of the 2 instances into 13 sub-instances (`26` total), LatticeFold materializes 26 sets of MLEs and commitments during `LFDecompositionProver` + `LFFoldingProver`. LatticeFold+ (`ePrint 2025/247`) and Neo/SuperNeo aim to replace this decomposition with monomial/pay-per-bit range proofs, but Nethermind's `latticefold-plus` crate is still an incomplete WIP without 128-bit ring security or serialization.
3. **Critical production blockers:** Neither `NethermindEth/latticefold`, `latticefold-plus`, nor `lattirust/labrador` provides zero-knowledge witness hiding, a final decider SNARK, a circuit compiler, browser WASM support, or an independent audit. Lattice-based ZK remains a promising **future-horizon** research family, not a 2026 production replacement for Ministry's Semaphore v4.
