# Candidate: Hybrid PQ Key Exchange (`X25519MLKEM768`) + Short-Lived Classical mTLS (Interim Bridge)

## Overview
Upgrade Signet's `rustls` provider from `ring` to **`aws-lc-rs`** and Node.js to **24+** so every external and internal TLS 1.3 link negotiates **`X25519MLKEM768`** (RFC 10024), while temporarily keeping Signet's existing short-lived **ECDSA P-256** mTLS certificates and CN/SAN pinning until ML-DSA TLS interop (`draft-ietf-tls-mldsa`) finishes maturing across Node and `rustls`.

## The Case For Hybrid KEX + Classical mTLS Interim
- **Immediately neutralizes the only Day-0 transport threat (HNDL):** Because TLS 1.3 key exchange is decoupled from certificate signatures, negotiating `X25519MLKEM768` protects recorded traffic confidentiality against future CRQCs *right now*, even with classical certificates.
- **Zero PKI or `x509-parser` disruption:** Existing `gen-dev-certs`, OpenSSL P-256 CA scripts, and Signet's `x509-parser` identity pinning work unchanged.
- **Universal interoperability today:** `X25519MLKEM768` + ECDSA P-256 is already battle-tested across Cloudflare Edge, `cloudflared`, Node 24+, and `rustls` (`aws-lc-rs`).
- **Low-risk stepping stone:** Switching Signet to `aws-lc-rs` now completes 80% of the upgrade needed to flip certificates to RFC 9881 ML-DSA later.

## Weaknesses, Risks & Honest Gaps
- **Not end-to-end post-quantum:** Does not protect mTLS peer authentication once a live CRQC exists; requires a planned second migration to swap certificates to ML-DSA (or layer WireGuard+PQ PSK underneath).
- **Still requires auditing all Cloudflare Tunnel legs:** Browser→Cloudflare, Cloudflare→`cloudflared`, and `cloudflared`→loopback origin are separate hops; connector version, protocol, and fallback settings must be verified so classical fallback cannot quietly downgrade KEX.
- **Still adds `aws-lc-rs` C build dependency** to Signet's Debian Bookworm container build.

## Custom Engineering & Lean 4 Effort
- Minimal code change: bump `rustls`, swap `ring` → `aws-lc-rs` in `Signet/Cargo.toml` and `src/main.rs`, upgrade Node 24+ on callers, and verify `X25519MLKEM768` negotiation (~100–200 LOC Rust/Docker/tests).
