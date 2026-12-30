# Candidate: FN-DSA / FALCON (Draft NIST FIPS 206)

## Overview
FN-DSA (FFT over NTRU-Lattice-Based Digital Signature Algorithm, derived from FALCON) is NIST's compact lattice signature candidate. It achieves the smallest combined public key + signature size of NIST's primary PQC signature cohort.

| Parameter Set | NIST Level | Public Key | Private Key | Padded Signature (Raw / Base64url) | Native Sign / Verify |
| :--- | :---: | ---: | ---: | ---: | :--- |
| **FN-DSA-512** | 1 | 897 B | 1,281 B | ~666 B / ~888 chars | ~200–350 µs / ~40 µs |
| **FN-DSA-1024** | 5 | 1,793 B | 2,305 B | ~1,280 B / ~1,707 chars | ~400–700 µs / ~80 µs |

## The Case For FN-DSA
- **3.6× to 5× smaller signatures than ML-DSA:** At ~666 bytes (~888 base64url chars) for FN-DSA-512, a single badge VC is only ~1.4 KB, and even 10 embedded badges in an `id_token` stay around ~15–20 KB—dramatically easing HTTP header, cookie, and mobile bandwidth pressure.
- **Extremely fast integer-only verification:** ~40–80 µs native verify using pure integer arithmetic (no floating-point needed for verification!), making browser and mobile verification very lightweight once libraries mature.
- **Stateless and compact public keys:** 897 B (FN-DSA-512) fits cleanly in `did:web` and JWKS documents.

## Weaknesses, Risks & Honest Gaps
- **Not yet a finalized standard (late 2026):** FIPS 206 remains in development without a guaranteed finalized publication date; OIDs, padded encoding rules, and JOSE/COSE identifiers are not finalized RFCs.
- **No production KMS, runtime, or browser support:** **Not supported** in AWS KMS, OpenSSL default TLS/JOSE stacks, Node.js native `node:crypto`, `jose`, or browser WebCrypto. Only early/experimental Rust (`fn-dsa`) and C (`wolfCrypt`) implementations exist.
- **Notoriously difficult, side-channel-sensitive signing:** Signing requires 64-bit IEEE-754 floating-point FFTs and discrete Gaussian sampling over Falcon trees. Cross-platform floating-point rounding differences complicate Known-Answer Tests, and constant-time signing without timing/power/cache leaks is very hard to implement (and unsafe to attempt in JavaScript).
- **NTRU lattice assumption:** Distinct from Module-LWE/SIS (useful for diversity, though carrying its own specialized algebraic structure).

## Fit Summary for Ministry
Unusable for immediate production deployment in late 2026 due to missing FIPS 206 finalization and absent KMS/Node/JOSE support, **but a top candidate for a future second-wave migration** once FIPS 206 and AWS KMS adopt it—specifically to shrink VC and OIDC token sizes by 3–5×.
