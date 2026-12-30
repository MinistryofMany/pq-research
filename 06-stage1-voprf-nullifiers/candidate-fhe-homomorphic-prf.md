# Candidate: Homomorphic PRF Evaluation (FHE — `TFHE-rs` / BFV / BGV)

## Overview
Minister generates an FHE key pair locally (keeping decryption private), encrypts its fixed-length credential digest, and sends the ciphertext to Signet. Signet homomorphically evaluates a deterministic PRF (AES, Pasta, HERA, LowMC, or a vetted keyed sponge) under Signet's secret key and returns the encrypted output for Minister to decrypt into `N_dedup`.

## The Case For Homomorphic PRF Evaluation
- **Strict 2-message round-trip structure:** Like RFC 9497 VOPRF, requires only one request and one response (no multi-round interactive 2PC chatter over WAN links).
- **Strong Rust library infrastructure exists (`TFHE-rs`):** Unlike paper-only lattice VOPRFs, Zama's `TFHE-rs` is real, actively maintained Rust code with GPU acceleration support.
- **Server-side only:** Heavy FHE evaluation stays on Signet's server CPU/GPU, never touching a user's browser or phone.

## Weaknesses, Risks & Honest Gaps (Major Malicious-Security Blockers!)
- **FHE alone is ONLY semi-honest—malicious security is very expensive:**
  1. **Circuit Privacy (Protecting Signet's key from Minister):** Standard FHE semantic security hides Minister's input from Signet, **not** Signet's secret key from Minister! A malicious Minister inspecting residual ciphertext noise can leak Signet's key unless Signet runs explicit sanitization/rerandomization. A CCS 2025 malicious TFHE study (`ePrint 2025/216`) measured **112.1 ms/ciphertext** for sanitization plus **22.63 s proving / 24.47 s verifying** (on 16 threads!) for receiver material well-formedness.
  2. **Key-Consistency Proof (Protecting Minister from Signet):** Signet must prove in PQ zero knowledge that it evaluated the exact agreed PRF circuit under its pinned secret key on Minister's exact ciphertext—otherwise Signet can silently substitute a per-user key.
  3. **Critical `TFHE-rs` Trap (cross-review catch!):** Zama's documented `CompactPkeProof` (`tfhe::zk`) only proves *input encryption* well-formedness AND **uses BLS12-446 (an elliptic curve—NOT post-quantum!)**. It does *not* provide a PQ server evaluation proof.
- **Heavy latency & huge cold evaluation keys:**
  - Bare TFHE AES-128 on one i7-12700H core: **~32 seconds** (`ePrint 2025/075`).
  - BFV Pasta-3/4 (single thread Ryzen 9 7900X): **2.02–4.44 s**; BGV HERA: **17.2 s**; raw SEAL N=16,384 ciphertext ≈ **1 MiB** before compression, plus large relinearization/Galois evaluation keys.
  - ADDG specialized TFHE OPRF (`2023/232`): 151 ms on 64 Xeon cores (7.1 s on 1 core), ~2.5 MB setup, ~71 KB online—**but its verification heuristic was broken (26.3% cheating)** and authors withdrew parameter endorsement.

## Fit Summary for Ministry
Conceptually clean 2-message flow, **but currently outperformed by malicious 2PC-PRF on private LANs** because adding genuine PQ malicious input checks, circuit privacy, and PQ key-consistency proofs to FHE pushes total complexity and latency into multi-second/multi-megabyte research territory.
