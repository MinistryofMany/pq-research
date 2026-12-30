# Candidate: ML-DSA (NIST FIPS 204 — ML-DSA-44 / 65 / 87)

## Overview
ML-DSA (Module-Lattice-Based Digital Signature Algorithm, derived from CRYSTALS-Dilithium) is NIST's primary general-purpose post-quantum signature standard (FIPS 204) and the first PQ signature algorithm finalized for JOSE/COSE (**RFC 9964**, May 2026).

| Parameter Set | NIST Level | Public Key | Expanded Private Key (Seed) | Signature (Raw / Base64url) | Native Sign / Verify | JS (`@noble/pq`) Verify |
| :--- | :---: | ---: | ---: | ---: | :--- | :--- |
| **ML-DSA-44** | 2 (~AES-128) | 1,312 B | 2,560 B (32 B) | 2,420 B / 3,227 chars | ~280 µs / ~80 µs | ~1–2 ms |
| **ML-DSA-65** | 3 (~AES-192) | 1,952 B | 4,032 B (32 B) | 3,309 B / 4,412 chars | ~430 µs / ~120 µs | ~1.5–3 ms |
| **ML-DSA-87** | 5 (~AES-256) | 2,592 B | 4,896 B (32 B) | 4,627 B / 6,170 chars | ~640 µs / ~190 µs | ~2–4 ms |

## The Case For ML-DSA
- **Full end-to-end standards & KMS alignment:** Finalized in FIPS 204, **RFC 9964** (`alg`: `ML-DSA-44/65/87`, `kty: "AKP"`, 32-byte seed `priv`), and cleanly inherited by W3C `vc-jose-cose`.
- **AWS KMS GA + `EXTERNAL_MU`:** All three parameter sets are GA in AWS KMS (FIPS 140-3 Level 3 HSMs, since June 2025). Using `MessageType="EXTERNAL_MU"` (passing the 64-byte FIPS 204 representative $\mu = \text{SHAKE256}(\text{tr} \| \text{0x00} \| \text{0x00} \| M, 64)$) removes the 4,096-byte `RAW` payload cap while outputting a **standard pure FIPS 204 signature** verifiable by any RFC 9964 verifier.
- **Native server ecosystem:** Supported natively in **Node.js 24.7+/25/26** (OpenSSL 3.5+ via `node:crypto` and `crypto.subtle`), **`jose` v6.1+**, Cloudflare Workers, and Rust (`aws-lc-rs`, `ml-dsa`, `fips204`).
- **Fast signing & verification:** Sub-millisecond native operations handle Minister's 5-minute Bitstring Status List refreshes and multi-badge OIDC re-minting with ease.
- **Browser/phone viability:** Chrome 155 ships WebCrypto ML-DSA; for Safari/WebKit (which lacks `crypto.subtle` ML-DSA), a thin Rust→WASM wrapper (`ml-dsa`/`fips204`) or `@noble/post-quantum` verifies in **~1–10 ms** on desktop and mobile phones with zero secret-key side-channel exposure (verification uses public inputs only).

## Weaknesses, Risks & Honest Gaps
- **Token & cookie bloat (double base64url expansion):** Embedding 1–10 ML-DSA-65 badges in an `id_token` yields **~10 KB to 63+ KB** (signatures alone exceed 63.2 KB at 10 badges due to double base64url encoding). While Minister's `/oidc/token` returns JSON (not a header), RP session cookies (e.g., `demo-client`) break browser 4 KB cookie limits at **1 badge**. Requires BFF opaque cookies, `/userinfo` by-reference delivery, or badge-set Merkle batching.
- **Runtime upgrade prerequisite:** Minister currently pins Node 20 and `jose` v5; both must be upgraded to Node 24.7+ and `jose` v6.1+.
- **AWS KMS operational realities:** Asymmetric signing costs **$0.15 per 10,000 requests** (US East) with an adjustable default quota of **1,000 combined Sign/Verify req/s** per account/Region. `EXTERNAL_MU` must hash the exact ASCII JWS signing input (`base64url(protected).base64url(payload)`) with the raw public key (`tr`), never DER SPKI or decoded JSON, and KMS receives only `μ` (authorization of payload contents remains Minister's responsibility).
- **Safari WebCrypto gap & JS audit caveat:** Safari/WebKit still lacks `crypto.subtle` ML-DSA; `@noble/post-quantum` is **self-audited** (+ test-vector study), not independently audited, making a thin Rust→WASM wrapper over `ml-dsa`/`fips204` an attractive alternative if higher browser assurance is desired.
- **Lattice assumption:** Structured Module-LWE/SIS is well-studied but newer than hash functions; rejection sampling causes signing tail-latency variance (p99 ~3–5× p50).

## Custom Engineering & Lean 4 Effort
- **Core primitive:** Already exists in `aws-lc-rs`, `ml-dsa`/`fips204`, OpenSSL 3.5+, and `jose` v6.1+.
- **Ministry glue (`ministry-pq-jose-wasm`):** ~400–700 LOC Rust→WASM Safari verifier + ~1,100–1,900 LOC TS (`EXTERNAL_MU`, RFC 9964 `AKP`, `did:web`, Status List PQ) + ~800–1,500 LOC Lean 4 (framing, `#key-2`/`#key-3` authority separation, rollback-latch invariants) → **~30–58 frontier LLM hours**.
