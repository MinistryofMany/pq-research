# Candidate: Stateful Hash-Based Signatures (LMS/XMSS) & NIST Round 3 Horizon

## Overview
This note documents two groups evaluated during research so their status and disqualifiers are explicitly recorded:

1. **Stateful Hash-Based Signatures (LMS/HSS, XMSS/XMSS^MT — NIST SP 800-208, RFC 8554/8391):** Pure hash-based signatures with tiny public keys (56–64 B) and smaller signatures than SLH-DSA (~1.8–8.7 KB).
2. **NIST Additional Digital Signatures Round 3 (NIST IR 8610, May 2026):** NIST's ongoing process to standardize ultra-short and non-lattice backup signatures (~2029–2030 target).

## Why Stateful HBS (LMS / XMSS) Are Disqualified for Web Servers
- **Catastrophic state-reuse failure:** Every signature consumes a one-time Merkle leaf index. If the same index is **ever** used twice—due to horizontal container replicas, concurrent requests, VM/disk snapshot restore, backup rollback, or crash-before-fsync—the underlying WOTS+ one-time key leaks enough secret material for **complete key compromise and arbitrary forgery**.
- **Operational mismatch:** NIST SP 800-208 restricts LMS/XMSS to dedicated hardware modules enforcing atomic non-volatile monotonic counters and forbidding key cloning. They are suitable for offline firmware signing, **not** for stateless OIDC providers, 5-minute status-list publishers, or dynamic VC issuance.

## NIST Additional Signatures Round 3 Horizon (8 Active Candidates, Late 2026)
In May 2026 (NIST IR 8610), NIST advanced 9 candidates to Round 3 (eliminating CROSS, LESS, Mirath, PERK, and RYDE). On **July 29, 2026**, the **HAWK** team withdrew HAWK after key-recovery cryptanalysis—leaving **8 active candidates**:

| Candidate | Family | Cat. 1 Public Key | Cat. 1 Signature | Key Trade-Off |
| :--- | :--- | ---: | ---: | :--- |
| **SQIsign** | Isogeny | **83 B** | **200 B** | Near-classical compactness; heavy signing latency & complex math |
| **MAYO** | Multivariate (whipped UOV) | ~1.4 KB | ~321–454 B | Compact pk & tiny sig; ongoing multivariate cryptanalysis |
| **SNOVA** | Multivariate | Low–mid KB | ~248–376 B | Compact sigs; newer design under Round 3 scrutiny |
| **UOV / QR-UOV** | Multivariate | 100–300+ KB (15–50% less for QR) | ~96–300 B | Tiny signatures, very large public keys |
| **FAEST** | MPC-in-the-Head (AES/VOLE) | ~32–64 B | ~2.8–5.5 KB | Conservative AES-only assumption; ML-DSA-class size |
| **MQOM** | MPC-in-the-Head (MQ) | Hundreds B–few KB | ~2.7–3.2 KB | Non-lattice moderate size |
| **SDitH** | Code-based / VOLEitH | ~70 B | ~5.5–8.2 KB | Conservative syndrome-decoding assumption; larger sigs |

## Takeaway for Ministry
None of these Round 3 schemes are usable before **~2029–2030**. Their existence—especially **SQIsign** (200 B sig) and **MAYO/SNOVA** (~250–450 B sig)—is the strongest reason to keep Minister's `did:web`, JWKS, and `@ministryofmany/client` verification layer strictly **crypto-agile** (key-ID + explicit algorithm allowlist + multi-key overlap).
