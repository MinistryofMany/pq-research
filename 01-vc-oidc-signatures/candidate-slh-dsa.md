# Candidate: SLH-DSA (NIST FIPS 205 — Stateless Hash-Based Signatures)

## Overview
SLH-DSA (Stateless Hash-Based Digital Signature Algorithm, standardized from SPHINCS+) relies **exclusively on cryptographic hash function properties** (SHA-2 or SHAKE). It offers twelve parameter sets crossing NIST Categories 1, 3, and 5 with either small (`s`) or fast (`f`) trade-offs.

| Parameter Set | NIST Level | Public Key | Private Key | Signature (Raw / Base64url) | Native Sign / Verify | JS Sign / Verify |
| :--- | :---: | ---: | ---: | ---: | :--- | :--- |
| **SLH-DSA-*-128s** | 1 | 32 B | 64 B | 7,856 B / 10,475 chars | ~50–150 ms / ~1–3 ms | ~150–500+ ms / ~5–15 ms |
| **SLH-DSA-*-128f** | 1 | 32 B | 64 B | 17,088 B / 22,784 chars | ~3–10 ms / ~2–5 ms | ~15–50 ms / ~8–20 ms |
| **SLH-DSA-*-192s** | 3 | 48 B | 96 B | 16,224 B / 21,632 chars | ~100–300 ms / ~2–5 ms | ~300–900+ ms / ~10–25 ms |
| **SLH-DSA-*-256s** | 5 | 64 B | 128 B | 29,792 B / 39,723 chars | ~100–350 ms / ~3–7 ms | ~300–1,000+ ms / ~15–35 ms |
| **SLH-DSA-*-256f** | 5 | 64 B | 128 B | 49,856 B / 66,475 chars | ~10–30 ms / ~4–10 ms | ~50–150 ms / ~20–50 ms |

## The Case For SLH-DSA
- **Most conservative assumption in all of PQC:** Immune to any future mathematical breakthrough against lattices, codes, multivariate polynomials, or isogenies. If SHA-2 or SHAKE holds, SLH-DSA holds.
- **Stateless:** Unlike LMS/XMSS, safe across horizontally scaled containers and crash recoveries without leaf-index reuse catastrophe.
- **Tiny public keys (32–64 bytes):** Keeps `/.well-known/did.json` and `/.well-known/jwks.json` compact.
- **Finalized NIST standard & active JOSE draft:** FIPS 205 is finalized; `draft-ietf-cose-sphincs-plus-11` (reusing RFC 9964 `kty: "AKP"`) reached IESG evaluation in December 2026. Native support exists in OpenSSL 3.5+, Node.js 24+/25/26 `node:crypto`, and Rust (`slh-dsa`, `fips205`).
- **Strong niche fit:** Excellent for **offline root keys**, `did:web` root key-rotation anchors, or rare long-lived issuer endorsements where 8–16 KB once is irrelevant and 20+ year conservatism matters most.

## Weaknesses, Risks & Honest Gaps
- **No AWS KMS support (late 2026):** Cannot back `#key-2` in AWS KMS HSMs; requires either software keys or dedicated CloudHSM/custom HSM custody.
- **Severe signature bloat for OIDC & multi-badge VCs:** Even the smallest variant (`128s`, 7.8 KB raw → 10.5 KB base64url) causes a single badge VC to exceed 11 KB, and 10 embedded badges in an `id_token` to exceed **140+ KB** after double base64url encoding.
- **Slow signing on `s` variants / huge signatures on `f` variants:** `128s`/`192s`/`256s` take 50–350 ms per native signature—painful when re-minting multiple badges per OIDC login or refreshing active status lists every 5 minutes at scale.
- **No browser WebCrypto support:** Requires WASM (`slh-dsa`/`fips205`) or `@noble/post-quantum` in browsers (~5–35 ms verify on phones).
- **JOSE/COSE spec still finalizing:** Not yet an RFC as of December 2026 (IESG evaluation).

## Fit Summary for Ministry
Strong candidate for a **long-lived root/anchor tier** (e.g., signing root DID rotation records or infrequent checkpoints), but poor fit as the sole high-frequency signer for per-login OIDC tokens and multi-badge JWTs.
