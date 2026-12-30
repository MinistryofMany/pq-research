# Candidate: TLS 1.3 External Pre-Shared Key (RFC 8446 / 9258)

## Overview
Because Signet ↔ Minister/FreedInk is a small, closed topology with only 2–3 internal peers, TLS 1.3 allows authenticating both peers using an out-of-band **256-bit symmetric External Pre-Shared Key (PSK)** combined with **`X25519MLKEM768`** (`psk_dhe_ke` mode) for PQ forward secrecy—eliminating X.509 certificates and asymmetric signatures entirely on the internal link.

## The Case For TLS 1.3 External PSK
- **Zero lattice or PKI assumptions for authentication:** Peer authentication relies **exclusively on symmetric HMAC / HKDF / AEAD**—immune to any algebraic break in ML-DSA, FN-DSA, or X.509 parsers.
- **Minimal handshake size and maximum speed:** No 10–20 KB certificate chains, no CA operations, no certificate expiration outages from forgotten renewals.
- **Natural fit for tiny internal topologies:** With 2–3 distinct PSK identities (`prf-minister`, `freedink`, `signet-admin`), Signet could map each PSK identity directly to its existing `Role` enum (`Prf`, `Client`, `Admin`).

## Weaknesses, Risks & Honest Gaps
- **Major Rust blocker — upstream `rustls` does NOT support external PSKs:** `rustls` Issue #174 remains open in late 2026 (`rustls` only supports session-resumption PSKs, not RFC 8446 out-of-band external PSKs). Using TLS 1.3 external PSKs would **force Signet off `rustls`** onto C `openssl` bindings (`tokio-openssl`) or a forked TLS stack.
- **Node.js PSK hash quirk (cross-review catch):** Node.js 24's legacy `pskCallback` interface binds TLS 1.3 PSKs to **SHA-256** by default rather than SHA-384, requiring careful OpenSSL/Node cipher-suite verification to ensure consistent hash/AEAD parameters on both sides.
- **Manual pairwise secret rotation:** No built-in expiration/chain rotation like X.509; rotating a PSK requires coordinated dual-key provisioning on both Signet and the calling service.
- **Symmetric key exposure on both ends:** Unlike asymmetric client certs (where Signet only holds the public CA/pin, never Minister's private key), a PSK gives Signet and Minister the *same* authentication secret—compromising either endpoint allows impersonating the other unless asymmetric auth or separate directional secrets are enforced.

## Custom Engineering & Lean 4 Effort
- Replacing `axum-server`/`tokio-rustls` in Signet with `tokio-openssl` + PSK identity→role mapping + Node.js TLS client config (~500–900 LOC Rust/TS).
