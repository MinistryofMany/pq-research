# Candidate: Ligetron (Ligero WASM-IR + WebGPU)

## Overview
Compile a standard C/C++ or Rust hash-based Semaphore program directly to a restricted WebAssembly subset and prove execution using **Ligetron** (`ligeroinc/ligero-prover`, Apache-2.0), which implements a linear-code MPC-in-the-head IOP (**Ligero**) with browser **WebGPU** acceleration.

## The Case For Ligetron
- **No custom circuit DSL or AIR engineering:** Write ordinary Rust/C code (using SHA-256 or Poseidon2) compiled to WASM—dramatically lowering circuit authoring friction compared to Stwo/Plonky3 AIRs.
- **Built-in zero knowledge & transparent PQ security:** MPC-in-the-head provides inherent witness hiding using pure symmetric/hash assumptions with no trusted setup.
- **Streaming witness memory model:** Keeps client memory allocation structured for browser execution.

## Weaknesses, Risks & Honest Gaps
- **Severe real-world mobile/laptop performance & proof-size numbers (cross-review catch):** PSE's published benchmarks for Ligero on SHA-256 recorded **29.77 s and 93.59 s *with WebGPU already enabled***, and a laptop run produced a **10.29 MB proof** taking **9.16 s to verify**. Earlier claims of "35–200 KB proofs" and "fast WebGPU / slow CPU fallback" do not hold up on standard SHA-256 workloads.
- **$\mathcal{O}(\sqrt{N})$ proof size & linear-ish verifier scaling:** Both proof size and server verification time degrade much faster with circuit size than polylogarithmic STARK/WHIR systems—a DoS and bandwidth hazard for server verification.
- **Incomplete WebGPU browser coverage (~85–90% in 2026):** WebGPU is still absent by default on **iOS < 26**, **Firefox Android**, Intel Macs, and older Android GPUs—leaving 10–15% of users on an even slower CPU path.
- **Single-vendor ecosystem:** Primarily driven by Ligero Inc., with less independent cryptographic audit history on the full WASM-IR guest compiler than ProveKit or Plonky3.

## Custom Engineering & Lean 4 Effort
- Lowest circuit LOC (~500–1,000 LOC Rust/C guest + ~1,200 LOC SDK glue), **but** high integration/benchmark risk due to WebGPU dependency, multi-MB proofs, and multi-second verification unless benchmarked specifically on a tiny Poseidon2 Semaphore circuit.
