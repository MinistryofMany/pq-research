# Candidate: Server-to-Server Malicious Committed-Key 2PC-PRF (AES-256 / HMAC-SHA512)

## Overview
Exploit the fact that Stage 1 runs **exclusively server-to-server** between Minister and Signet over a private internal link—never on a phone. Instead of searching for a single-round PQ algebraic VOPRF, Minister and Signet run **malicious-secure Two-Party Computation (2PC)** (authenticated garbling / VOLE-OT) to jointly evaluate a **battle-tested symmetric PRF** (two domain-separated **AES-256** blocks for 256-bit output, or **HMAC-SHA-256/512**) where Minister supplies the private credential digest, Signet supplies its secret key `k` verified against a **session-committed pin**, and only Minister learns `N_dedup`.

## The Case For Malicious 2PC-PRF
- **Zero novel algebraic or lattice assumptions:** Relies purely on **AES-256 or SHA-256/512** (plus PQ base OT from ML-KEM), avoiding the young, rapidly broken lattice/Dark-Matter/isogeny OPRF literature completely.
- **Exact determinism (zero correctness error):** Unlike lattice rounding OPRFs (e.g., LeOPaRd/Beasley), AES-256 and HMAC-SHA512 have **0% error probability**—the same anchor always yields the exact same `N_dedup` forever.
- **Preserves ALL three VOPRF invariants mathematically:**
  1. Signet never sees Minister's plaintext credential.
  2. Minister never sees Signet's secret key (zero offline guessing if Minister is compromised).
  3. Key pinning is enforced cryptographically inside the 2PC protocol (committed once per persistent session as authenticated MAC'd wire shares so Signet cannot swap keys!).
- **Credible server-to-server latency:** Faller et al. (`ePrint 2023/1176`) measured a garbled AES-256 OPRF at **72.6 ms local LAN** (**2.07 s WAN**) and **6.79 MB/query** on a laptop i7—completely practical for low-volume badge registration on a private 1 Gbps link.
- **No phone or browser impact:** Zero bytes or milliseconds added to client devices.

## Weaknesses, Risks & Honest Gaps (Cross-Reviewed Engineering Traps!)
- **Trap 1 — 2-Block AES-256 requirement doubles baseline traffic:** A single 128-bit AES block gives weak PQ collision resistance on a dedup ledger; evaluating **2 domain-separated AES-256 blocks** for a 256-bit output doubles Faller et al.'s baseline to **~13.6 MB** per registration (or use HMAC-SHA-256/512 at ~45,150 AND gates).
- **Trap 2 — Naive per-query key pinning causes a 4× blowup:** Evaluating `SHA-256(k) == pin` (~22.5k AND gates) inside every Boolean 2PC call costs 3.5×–4× more than AES-256 (~6.8k AND gates), pushing traffic to **~30+ MB**. To avoid this, commit `k` **once per persistent session** as authenticated MAC'd wire shares (`emp-ag2pc`/VOLE) or use a 2-block AES key commitment.
- **Trap 3 — Classical Base OT default:** Off-the-shelf `emp-ot` / `emp-ag2pc` and `MP-SPDZ` bootstrap OT extensions with **classical Chou-Orlandi ECDH base OTs**—you **must** replace the base OT with a PQ base OT (ML-KEM Masny-Rindal / BMM) for genuine PQ security.
- **No audited turnkey Rust crate exists:** Requires writing a dedicated framed binary mTLS transport (Minister's current JSON Signet client caps responses at 8 KiB) and benchmarking the *complete* malicious, pinned-key, PQ-base-OT registration flow end-to-end.
- **Gold (`ePrint 2024/1955`) as a lighter 2PC variant:** Power-residue PRF achieved **970 KiB / 510 ms LAN** single query (17.1 KiB / 19.4 ms batched over 1,000), plus estimated +703 KiB key verification + 296 KiB leakage-free extension—smaller bandwidth than garbled AES, but relies on the newer power-residue assumption rather than AES/SHA.

## Custom Engineering & Lean 4 Effort (`signet-pq-voprf` Option 3A)
- **Wrapping existing 2PC/VOLE core + custom Rust PQ base OT + session key-pinning + 2-block AES-256/HMAC + framed transport:** ~3,800–6,100 LOC (~55–100 LLM hrs) + ~2,000–3,500 LOC Lean 4 protocol/key-pin specs (~45–90 LLM hrs) → **~100–190 frontier LLM hours**.
- **Pure-Rust 2PC from scratch:** ~5,800–9,600 LOC (~100–180 LLM hrs) + ~2,500–4,500 LOC Lean 4 (~60–120 LLM hrs) → **~160–300 frontier LLM hours** *(full mechanized UC proof in Lean 4 would add 15k+ LOC / 400+ hrs)*.
