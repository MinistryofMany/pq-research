# Candidate: Attested TEE Web Attestation (Nitro / TDX / SEV-SNP)

## Overview
Run a minimal, open-source, reproducible web-attestation proxy inside an **attested hardware enclave** (AWS Nitro Enclaves, Intel TDX, or AMD SEV-SNP). The user's browser establishes a PQ-encrypted channel (`X25519MLKEM768`) to the verified enclave; the enclave terminates TLS 1.3 (`X25519MLKEM768` via `rustls` + `aws-lc-rs`) directly to the target origin (or inspects the user's attested session response), extracts *only* the requested claim (e.g., `age >= 21`), discards all cookies/PII in volatile enclave RAM, and signs a clean **FIPS 204 ML-DSA** attestation for Minister.

## The Case For TEE Web Attestation
- **Only web-proof option with turnkey TLS 1.3 `X25519MLKEM768` today:** Works immediately with every modern TLS 1.3 origin (`id.me`, banks, gov sites) with zero MPC-TLS or in-browser AES-GCM ZK proving!
- **Sub-second UX on every phone and browser:** Zero MV3 browser extension offscreen-WASM headaches, zero multi-second proving, zero Jetsam RAM crashes.
- **Trivial ML-DSA attestation output:** The enclave signs the extracted claim directly with FIPS 204 ML-DSA.
- **Lowest custom-crypto complexity:** Uses standard `rustls` + `aws-lc-rs` + `ml-dsa` inside a measured container image.

## Weaknesses, Risks & Honest Gaps
- **Shifts privacy trust from pure math to hardware & enclave code:** The enclave's RAM temporarily holds the user's plaintext session cookies / `id.me` response. Privacy relies on reproducible builds, verified attestation, zero-logging code, and absence of CPU speculative-execution / side-channel leaks.
- **Classical silicon attestation roots today:** AWS Nitro (ECDSA P-384 + RSAES-OAEP-SHA-256 KMS recipient), AMD SEV-SNP (ECDSA P-384), and current Intel TDX silicon roots remain classical until hardware vendors roll out PQ silicon attestation (e.g., Intel Diamond Rapids DICE).
- **Origin bot-detection / IP challenges:** An origin server sees the enclave's datacenter IP instead of the user's home IP, which can trigger Cloudflare/WAF/anti-fraud challenges on sites like `id.me` unless the user authenticates interactively through the enclave or passes a short-lived session token.
- **Client attestation verification UX:** For a user to trust that the enclave isn't silently swapped by the server operator, the browser/extension must verify the enclave's hardware attestation quote before sending session credentials.

## Custom Engineering & Lean 4 Effort
- Enclave TLS 1.3 fetcher/parser + ML-DSA attester + client quote verification + host allowlist: ~1,500–2,500 LOC Rust/TS (~20–35 LLM hrs) + ~500–1,000 LOC Lean 4 policy/redaction invariants (~10–20 LLM hrs) → **~30–55 frontier LLM hours**.
