# Candidate: Attested Hardware TEE Enclave Running Plain HMAC-SHA256 / SHA-512

## Overview
Instead of hiding the credential mathematically via a VOPRF, run Signet's Stage-1 PRF inside a **hardware-isolated Trusted Execution Environment (TEE)**—**AWS Nitro Enclaves**, **AMD SEV-SNP**, or **Intel TDX**. Minister verifies fresh hardware attestation binding the enclave's measured code + ephemeral PQ session key + **commitment to Signet's stable data key**, sends the credential digest over an end-to-end encrypted channel straight into the enclave, and the enclave computes plain **HMAC-SHA-256/512** (keeping the key strictly inside the enclave and never logging inputs).

## The Case For an Attested TEE Enclave
- **Fastest, smallest, and simplest runtime by orders of magnitude:** Warm evaluation takes **< 1–5 ms** and **< 1 KB** over the wire—indistinguishable from classical Ristretto255 performance.
- **100% deterministic, zero novel cryptography:** Plain HMAC-SHA-256/512 has decades of cryptanalysis, zero rounding errors, and trivial 256–512-bit PQ security.
- **Lowest engineering & Lean 4 effort:** Avoids writing custom 2PC engines or research-grade lattice ZK proofs (~20–38 frontier LLM hours vs. 100–580 hours).
- **Direct fit with existing AWS Lightsail / KMS ecosystem** if migrating Signet onto an Nitro/SEV-SNP/TDX-capable EC2 host.

## Weaknesses, Risks & Honest Gaps (Critical PQ & Trust Caveats!)
- **Changes the fundamental trust model:** Privacy and key secrecy move from **pure mathematics** to **CPU vendor hardware, microcode patches, TCB hygiene, and side-channel isolation**. Inside the enclave, the measured code *does* see plaintext credentials.
- **Classical silicon attestation & key-release roots today (cross-review catch!):**
  - **AWS Nitro Enclaves:** Documented attestation root uses **ECDSA P-384**, and AWS KMS `RecipientInfo` encryption **only accepts `RSAES-OAEP-SHA-256`**! A recorded KMS recipient-wrapped persistent key is exposed to future RSA recovery unless wrapped/re-keyed carefully.
  - **AMD SEV-SNP:** Documented vendor endorsement chain uses **ECDSA P-384**.
  - **Intel TDX:** PQ DICE-based TDX attestation is on Intel's future roadmap (Diamond Rapids), not yet broadly shipped in cloud instances.
  - *Implication:* Wrapping an enclave output in a software ML-DSA signature does not fix a classical initial attestation root—this is **not** a pure end-to-end PQ trust chain until cloud silicon roots upgrade.
- **Must pin the *data key*, not just the enclave image:** Image attestation alone proves *what code* is running, not that two boots or two enclaves loaded the same `master_seed`. Pin a public commitment to the PRF data key alongside the image measurement.
- **Operational complexity:** Managing enclave image reproducibility, TCB revocation, disaster recovery of the sealed key, and durable anti-rollback storage for the dedup ledger can easily dominate the simplicity of HMAC itself.

## Custom Engineering & Lean 4 Effort (`signet-pq-voprf` Option 3C)
- **Code:** ~1,000–1,800 LOC Rust/TS (attestation verifier, data-key commitment pinning, E2E enclave channel, Signet glue → **~12–22 frontier LLM hours**).
- **Lean 4:** ~400–800 LOC (key-pin & rollback state-machine invariants → **~8–16 frontier LLM hours**).
- **Total:** **~20–38 frontier LLM hours**.
