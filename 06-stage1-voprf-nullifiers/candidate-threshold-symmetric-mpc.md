# Candidate: Threshold Symmetric MPC ($t$-of-$n$ Independent Evaluators)

## Overview
Eliminate the single Signet key holder altogether by secret-sharing the Stage-1 symmetric PRF key $k$ across **$n$ independent servers** (e.g., 2-of-3 or 3-of-4). At registration, Minister secret-shares its credential digest among the committee; the servers run a **malicious-secure MPC protocol** evaluating a symmetric PRF (AES-256, HMAC, or specialized Legendre/keyed-sponge PRF) and return output shares that only Minister reconstructs into `N_dedup`.

## The Case For Threshold Symmetric MPC
- **Stronger compromise boundary than single-server Signet:** Compromising any fewer than $t$ evaluators reveals **neither** the user's plaintext credential **nor** the PRF key—eliminating the single-box Signet risk where a full compromise of Signet exposes both the key and the dedup ledger.
- **Pure symmetric/hash PQ assumptions (for AES/HMAC):** No lattice or isogeny assumptions required; exact determinism with zero rounding errors.
- **High availability (when $t < n$, e.g., 2-of-3):** Survives single-node outages during maintenance without stalling Minister badge issuance.

## Weaknesses, Risks & Honest Gaps
- **Requires genuinely independent administrative domains:** Running 3 VMs inside the same AWS account, same Terraform state, or same backup bucket provides almost zero real non-collusion security—true threshold security requires separate infrastructure/operators/custody.
- **2-of-2 hurts availability:** A simple 2-of-2 split cuts availability (either node down halts registrations).
- **Library maturity gap:** `MP-SPDZ` provides rich MPC protocol matrices, **but its maintainers explicitly state it is research software, not audited production code**, and default base OTs must be audited/upgraded to PQ base OTs.
- **Distributed Legendre PRF security caveat (cross-review catch):** The concrete ESORICS 2025 distributed Legendre OPRF (`ePrint 2024/544`) achieved fast WAN numbers (**215 ms online, 144 KB online, 432 KB offline** on 4 servers / 1 corrupt; **815 ms / 6.3 MB** on 7 servers / 2 corrupt), **but its 256-bit prime profile provides only 86 quantum bits** (128 classical bits) and assumes classical-query Legendre hardness—do not mistake its 128-bit label for 128-bit PQ security!
- **Collusion recovers historical shares:** If $\ge t$ servers collude (or retain old shares), they can recover both the key and historical input shares.

## Custom Engineering & Lean 4 Effort
- Comparable to or heavier than 2PC-PRF (Option 3A) plus multi-operator key-ceremony, share-commitment pinning, and committee coordination infrastructure (~5,000–9,000 LOC Rust/MPC + ~2,500–4,500 LOC Lean 4 → **~140–270 frontier LLM hours**).
