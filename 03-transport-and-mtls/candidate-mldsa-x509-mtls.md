# Candidate: ML-DSA X.509 mTLS (`X25519MLKEM768` + RFC 9881 Certs)

## Overview
Upgrade Signet from `rustls 0.23.41` (`ring`) to **`rustls` ≥ 0.23.44** with the **`aws-lc-rs`** cryptographic provider and upgrade Minister/FreedInk to **Node.js 24.7+** (OpenSSL 3.5+). Negotiate **`X25519MLKEM768`** (RFC 10024) for hybrid PQ key exchange and authenticate both server and client using a dedicated private **RFC 9881 ML-DSA-65/87** X.509 PKI (generated via OpenSSL 3.5+ or AWS Private CA), keeping Signet's existing CN/SAN role pinning.

## The Case For ML-DSA X.509 mTLS
- **Preserves Signet's exact architecture and role boundary:** Keeps per-service certificate identities (`prf-minister`, `freedink`, `signet-admin`) and existing connection-level authorization checks (`src/identity.rs`) intact without introducing an extra network daemon.
- **Full PQ confidentiality AND PQ authentication in one standard protocol:** Closes HNDL immediately via `X25519MLKEM768` and closes future CRQC impersonation via FIPS 204 ML-DSA certificates.
- **Native Rust + Node.js support (late 2026):** `rustls` ≥ 0.23.44 (Sept 2026) enables ML-DSA certificates by default via `aws-lc-rs` + `rustls-webpki`; OpenSSL 3.5+ (bundled in Node 24+) and AWS Private CA support ML-DSA CAs and leaf certificates.
- **Clean operational scaling:** Standard certificate expiration, revocation, and multi-service key issuance without pairwise $O(N^2)$ PSK management.
- **LAN overhead is negligible:** ~10–20 KB for mutual ML-DSA cert chains + `CertificateVerify` adds < 1–2 ms on a private loopback/Docker network.

## Weaknesses, Risks & Honest Gaps
- **Build-chain complexity on Signet's Debian Bookworm Dockerfile:** Switching from pure-Rust/minimal `ring` to `aws-lc-rs` introduces a **C toolchain** build dependency (and requires CMake + Go, plus bindgen depending on target, if FIPS mode is enabled). Note also that `aws-lc-rs` FIPS mode has specific rules around hybrid groups (`X25519MLKEM768` vs. `SECP256R1MLKEM768`).
- **Mutual TLS interop must be explicitly tested:** RFC 9881 covers X.509 certificate encoding, while TLS 1.3 handshake signatures (`CertificateVerify`) follow `draft-ietf-tls-mldsa`. You must run a live Node 24+ ↔ `rustls 0.23.44+` test verifying server + client `CertificateVerify`, CN/SAN extraction via `x509-parser` (verify `x509-parser` handles RFC 9881 ML-DSA OIDs cleanly!), and role enforcement.
- **Private PKI operations:** Requires generating and safely storing an offline ML-DSA CA key and calendaring 1–3 year leaf cert rotations.

## Custom Engineering & Lean 4 Effort
- **No custom crypto library required.** Dependency upgrades (`rustls`, `aws-lc-rs`, `x509-parser`, Node 24+), Dockerfile toolchain update, PKI generation script, and mutual interop tests (~300–600 LOC Rust/Docker/shell).
