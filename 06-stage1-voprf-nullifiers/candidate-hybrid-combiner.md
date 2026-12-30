# Candidate: Hybrid Classical + PQ Combiner (`HKDF(VOPRF_ristretto(x) || PQ_PRF(x))`)

## Overview
Rather than a standalone primitive, this is a **hedging pattern** that combines Signet's existing battle-tested **RFC 9497 `ristretto255-SHA512` VOPRF** with whichever PQ Stage-1 candidate is selected (2PC-PRF, Lattice VOPRF, TEE HMAC, or Threshold MPC):

```text
N_dedup = HKDF-SHA512(
    ikm  = VOPRF_ristretto(input) || PQ_Stage1_PRF(input),
    salt = "",
    info = "minister/v1/nullifier/hybrid-dedup",
    L    = 64
)
```

## The Case For a Hybrid Combiner
- **Hedges against young PQ-OPRF cryptanalytic surprises:** In 2026 alone, multiple PQ OPRF proposals suffered serious breaks (Dark Matter 2026/2928, ADDG verification heuristic, POKÉ withdrawal, CSIDH-512 classical estimates). Combining Ristretto255 with a PQ candidate guarantees that **if a classical flaw breaks the new PQ layer, Ristretto255 still prevents key recovery/forgeries today**, while **if a quantum computer breaks Ristretto255 later, the PQ layer still protects `N_dedup`**.
- **Low incremental cost:** Ristretto255 VOPRF is already implemented, tested, and takes < 1 ms and < 100 bytes—adding almost zero latency or bandwidth on top of any PQ layer.
- **Note on HNDL asymmetry:** Because Signet's Ristretto255 `pkS` and Stage-1 traffic live exclusively on a private server-to-server PQ-TLS link (never exposed to browsers), passive internet HNDL cannot target the Ristretto255 leg; an attacker would need to steal both `pkS` and the dedup ledger.

## Weaknesses, Risks & Honest Gaps
- **Blindness requires *both* layers to remain blind:** While offline-guessing resistance holds if *either* PRF key stays secret, **input privacy (blindness)** fails if *either* layer leaks the plaintext input to Signet (for example, combining Ristretto with a plaintext TEE still exposes plaintext inside the TEE).
- **Still creates a new `N_dedup` namespace:** Because `N_dedup` changes from `VOPRF_ristretto(x)` to `HKDF(VOPRF_ristretto(x) || PQ(x))`, it still requires the same Stage-1 migration/dual-index plan as a pure PQ switch.
- **Maintains two code paths:** Requires keeping and auditing both Ristretto255 and the new PQ backend until Ristretto255 is eventually retired.

## Custom Engineering & Lean 4 Effort
- Negligible incremental effort on top of the chosen PQ Stage-1 candidate (~150–300 LOC Rust/TS + ~200 LOC Lean 4 combiner invariance).
