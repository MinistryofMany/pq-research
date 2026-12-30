# Requirements: Privacy-Preserving Web Attestations (Stage-6 TLSNotary Replacement / Upgrade)

## Plain-Language Description

For badges that cannot be verified through a simple email link or standard OAuth login—such as proving your age or state residency from an account page like `id.me` without handing Minister your password, session cookies, birthdate, or street address—Minister's Stage-6 roadmap uses **web proofs (TLSNotary)**.

The idea is simple: your browser connects to a trusted website over HTTPS, selectively blacks out private details (like your login cookie, full name, and exact birthday), and produces a cryptographic proof showing Minister: *"This exact HTTPS response genuinely came from `id.me`, and it says this person is over 21."* Minister verifies the proof, throws away any sensitive intermediate data, and issues an `age-over-21` badge (plus fuzzed future eligibility records for higher age thresholds).

Today, `tlsn` (beta.1) is **still TLS 1.2-only** (no TLS 1.3 or `X25519MLKEM768` post-quantum key exchange), uses classical ECDH base oblivious transfer (`Chou-Orlandi`) inside `mpz`, and uses classical notary signing keys. That leaves recorded origin TLS 1.2 traffic vulnerable to **Harvest Now, Decrypt Later** (which could expose a user's login cookies or PII years later!) and leaves portable notary attestations vulnerable to offline forgery once a classical notary key is broken.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum origin confidentiality (HNDL)** | **TLS 1.3 with `X25519MLKEM768`** (128–256-bit PQ KEX + AES-256-GCM / ChaCha20-Poly1305) | **Critical:** Web sessions carry live user cookies and sensitive PII (`id.me`, banks, gov portals). Passive recording of TLS 1.2 ECDHE origin traffic is a real Day-0 HNDL exposure! |
| **Post-quantum attestation soundness** | **128 to 256 bits PQ** on notary/attestor output signature (e.g., FIPS 204 ML-DSA) and any ZK redaction proof (**no Groth16!**) | Prevents offline forgery of portable attestations once CRQCs arrive. Note: target Web2 origin server certificates themselves will remain classical until the public web finishes its X.509 PQ rollout (live-session threat, not HNDL). |
| **Selective redaction privacy** | **0 bits leaked** of redacted request headers (cookies/auth tokens) and redacted response PII (exact DOB, address) to Minister or any third party | Must resist both classical and quantum transcript analysis (no classical base-OT privacy gaps). |
| **Origin compatibility** | Works with **TLS 1.3-only** HTTPS origins (e.g., modern Cloudflare/AWS/gov sites) without requiring origin server changes | TLS 1.2-only tools fail on modern TLS 1.3-enforcing sites. |
| **Client latency & bandwidth** | **1 – 15 s** total attestation flow; **< 1 – 20 MB** traffic; **< 500 MB** client RAM | Runs infrequently (one-time badge onboarding), so multi-second latency is acceptable; browser extension (MV3 offscreen document) or mobile-friendly web flow required. |
| **SSRF & open-proxy protection** | Strict host allowlist on any WebSocket/TCP relay or proxy + mandatory `TLSN_VERIFIER_URL` allowlist enforcement | Prevents Minister's relay/verifier from being abused as an open proxy or SSRF pivot. |
| **PII zero-retention invariant** | Minister extracts only schema-validated badge claims (`age-over-21`, fuzzed eligibility dates ±30 days) and discards raw transcripts | Enforces Minister's zero-PII-storage policy. |
