# Candidate: Binius64 RLN ($\mathbb{F}_{2^{256}}$ Shamir + SHA-256 / BLAKE3)

## Overview
Build Discreetly's PQ RLN circuit in Rust on **Binius64** (`binius-zk/binius64`) with `--zk` enabled, using **SHA-256 or BLAKE3** for the depth-20 Merkle tree and rate commitment, and performing Shamir secret sharing $y = s \oplus (a_1 \otimes x)$ directly over the binary tower field **$\mathbb{F}_{2^{256}}$** (where addition/subtraction is XOR and multiplication/inversion follows the canonical binary tower).

## The Case For Binius64 RLN
- **Zero algebraic-hash risk:** Uses NIST-standard SHA-256 or BLAKE3 natively inside binary fields—no Poseidon2 algebraic cryptanalysis risk or small-field sponge-width compromises.
- **Exact 256-bit Shamir field naturally:** $\mathbb{F}_{2^{256}}$ is a true 256-bit finite field (exact 128-bit quantum secret-search bound, zero divisors impossible for any $x_1 \neq x_2$), with clean binary-tower serialization.
- **Strong low-RAM native footprint:** Binary-field representation keeps memory low, and native ARM `PMULL` / x86 `CLMUL`/`GFNI` hardware instructions make native mobile (Mopro) or desktop proving fast.
- **Pure hash-based transparent PQ security** with `--zk` IronSpartan/BaseFold witness hiding.

## Weaknesses, Risks & Honest Gaps
- **Browser WASM speed penalty (major risk for web chat):** Discreetly is currently a Next.js web app (`apps/web`). Because browser WebAssembly lacks native `CLMUL`/`GFNI`/`PMULL`, Binius64's binary-field multiplications slow down steeply in Chrome/Safari browsers compared to native apps—potentially making interactive chat proving feel sluggish on phones unless Discreetly ships native apps or browser benchmarks prove acceptable.
- **Unmeasured `--zk` mobile-browser latency:** PSE's ~5 s / 22–45 MB mobile SHA-256 benchmark was on *original non-ZK Binius V0*, not Binius64 `--zk`.
- **Larger constant proof size (~188–350 KiB) & heavier server verification (~15–34 ms):** Server verification throughput per core is noticeably lower than WHIR or Stwo/Plonky3, requiring more API CPU capacity or horizontal scaling for busy chat rooms.
- **Rust-only circuit authoring (`binius_circuits`)** with an evolving v1 API.

## Custom Engineering & Lean 4 Effort
- ~3,000–4,500 LOC incremental Rust (`binius_circuits` RLN + $\mathbb{F}_{2^{256}}$ Shamir recovery + WASM/TS) (~45–85 LLM hrs) + ~2,500–4,500 LOC Lean 4 ($\mathbb{F}_{2^{256}}$ tower arithmetic & Shamir theorem, ~70–130 LLM hrs) → **~115–215 frontier LLM hours** (sharing Lib 1 Binius64 core).
