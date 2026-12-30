# Candidate: Genuine PQ Blind & Partially-Blind Signatures (Lattice / Multivariate)

## Overview
Replace `RSAPBSSA-SHA384-PSS-Randomized` directly with an algebraic post-quantum blind or partially-blind signature protocol. Where a scheme lacks native public-metadata binding, version scope is enforced by publishing **one common public key per `(group, version)`** in a signed manifest (preserving blindness across all voters of that version).

| Scheme | Family & Scope | Moves | Signature Size | Issuance Traffic | Published Native Timing | Key Caveats |
| :--- | :--- | :---: | ---: | ---: | :--- | :--- |
| **del Pino–Katsumata** (CRYPTO 2022) | Lattice (**genuine partial**) | 2 | **102.6 KB** | **851 KB** (ROM opt) / **34 MB** (QROM) | Unmeasured mobile | Huge issuance message; QROM proof only for 34 MB base |
| **Jeudy–Sanders** (CRYPTO 2025, `2024/1289`) | Lattice (per-version key) | 3 (stateful) | **~41 KB** | ~60 KB | **1.10 s** total / **91 ms** verify (i7-12800H) | Stateful 3-move signer; no browser measurement |
| **Blazy–Mallordy–Wen** (`2026/1690`) | Lattice | ~1.1 rounds avg | **4.7–5.6 KB** (est.) | ~110 KB (est.) | Unmeasured | Brand-new 2026 preprint; repetition/restart complexity |
| **BRaccoon** (`2026/1084`) | Lattice (rejection-free signer) | 4 | **31.8 KB** | **862 KB** | Unmeasured (estimates) | Classical ROM; $2^{32}$ sessions/key; heavy issuance |
| **Plover Threshold Blind** (`2025/1566`) | Lattice threshold committee | 3 exchanges | **115–306 KB** | 24.6 KB/party | 2.3 s finalize / **1.3 s** verify | Moves Signet to multi-server committee; no identifiable abort |
| **PoMFRIT** (USENIX 2026, MAYO-128f) | Multivariate (per-version key) | 2 | **41.65 KB** (6.73 KB w/ extra assumption) | **0.47 KB** | **75.6 ms** client / **41.8 ms** verify (Ultra 9) | Relies on unstandardized **MAYO** (higher cryptanalytic risk post-Hawk!) |

*(Disqualified proposals recorded during research: **HAWK** withdrawn July 29, 2026; **matrix-code equivalence partially-blind signature** broken in < 1 minute in `ePrint 2025/1909`; **BLAZE+ / BlindOR / CSI-Otter** suffered concurrent ROS-style forgery attacks in `ePrint 2023/1603`.)*

## The Case For Genuine PQ Blind / Partially-Blind Signatures
- **Drop-in conceptual match to Privacy Pass / current FreedInk:** Immediate bearer token with zero Merkle cohort delays and zero external witness downloads.
- **No general-purpose STARK prover needed in the voting flow:** Keeps voting decoupled from Discreetly/FreedInk's membership prover.
- **Compact & fast *potential* on PoMFRIT or Blazy–Mallordy–Wen:** PoMFRIT's 0.47 KB issuance and 75.6 ms native client time (and Blazy–Mallordy–Wen's ~5 KB signature estimate) show where the academic frontier is heading.
- **Pairs cleanly with ephemeral `pk_vote`:** Blinding `H(pk_vote)` instead of a bare nonce upgrades editable votes to `< 1 ms` tamper-proof signed updates.

## Weaknesses, Risks & Honest Gaps
- **Zero audited Rust/browser libraries exist in late 2026:** Every single candidate above is an academic paper or C/Rust research artifact with **no audited implementation** and **no measured iOS Safari / low-end Android browser timings**.
- **Concurrent one-more unforgeability & restart hazards:** Multi-move and rejection-sampling protocols break Signet's simple 1-row SQL reservation unless the database tracks session state, allowed retries, and terminal status—and a client retry must never replay signer randomness or burn/multiply a quota.
- **High cryptanalytic churn:** Recent breaks (Hawk, matrix-code equivalence, BLAZE+/BlindOR/CSI-Otter) show how fragile novel lattice/multivariate blind protocols are compared to standardized FIPS 204 ML-DSA + Merkle trees.
- **Classical ROM vs. QROM gap:** Most practical size optimizations (del Pino–Katsumata 851 KB, BRaccoon, Beullens–Lyubashevsky–Nguyen–Seiler) are proved in the classical ROM rather than the Quantum Random Oracle Model (QROM).

## Custom Engineering & Lean 4 Effort (`ministry-pq-blind-token` Option 4C)
- **Code:** ~4,000–7,000 LOC lattice blind core & Signet stateful reservations + ~3,000–5,500 LOC internal lattice NIZKs + ~1,200–1,800 LOC WASM/TS (**8,200–14,300 LOC** → **~140–250 frontier LLM hours**).
- **Lean 4:** ~5,000–9,000 LOC (transcript/norm/blindness/restart-safety specs → **~140–280 frontier LLM hours**).
- **Total:** **~280–530 frontier LLM hours**, plus mandatory external academic-grade cryptographer audit.
