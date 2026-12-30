# Candidate: WireGuard + PQ Pre-Shared Key (Static PSK or Rosenpass)

## Overview
Move post-quantum transport secrecy and peer authentication down to **Layer 3 (network tunnel)** using Linux kernel **WireGuard** (`Noise_IKpsk2`) configured with a **256-bit pre-shared key**—either rotated out-of-band or rotated automatically every ~2 minutes by **Rosenpass** (a Rust daemon performing PQ key exchange using Classic McEliece + lattice KEM).

## The Case For WireGuard + PQ PSK / Rosenpass
- **Decouples PQ transport from every application language/TLS library:** Automatically protects Signet (Rust), Minister (Node), FreedInk (Node), Postgres, and Redis simultaneously without touching `rustls`, OpenSSL, or `x509-parser`.
- **Ultra-conservative cryptographic diversity (with Rosenpass):** Static 256-bit WireGuard PSK relies purely on symmetric primitives (BLAKE2s + ChaCha20-Poly1305) for PQ confidentiality/auth—zero lattice assumptions. Adding Rosenpass hedges with **Classic McEliece** (code-based, decades of cryptanalysis) alongside lattice KEM and adds PQ forward secrecy via 2-minute PSK rotation.
- **Tiny packet overhead and kernel speed:** Near-line-rate encryption with virtually zero handshake bloat or per-request latency.
- **Composable defense-in-depth:** Can be stacked underneath Signet's application mTLS (keeping mTLS for per-service role pinning while WireGuard+PSK provides an independent L3 PQ envelope).

## Weaknesses, Risks & Honest Gaps
- **L3 host/interface identity is NOT per-service role identity:** WireGuard authenticates a network peer/IP, not an application certificate CN/SAN. Unless every service (`Minister`, `FreedInk`, `admin`) runs on a separate WireGuard peer key/IP and Signet enforces role checks by source IP (or keeps L7 mTLS on top), WireGuard alone does **not** preserve Signet's `Prf` vs. `Client` vs. `Admin` role separation.
- **Rosenpass KEM standardization caveat (cross-review catch):** The published Rosenpass whitepaper uses ephemeral **Kyber-512** (pre-standard) alongside Classic McEliece rather than standardized FIPS 203 ML-KEM—verify the exact deployed Rosenpass release's ML-KEM status before relying on its lattice half.
- **Static PSK lacks PQ forward secrecy:** If a static 256-bit WireGuard PSK is ever compromised later without Rosenpass rotation, past recorded Curve25519 handshakes become decryptable by a CRQC.
- **Operational daemon overhead:** Requires Linux kernel WireGuard/container `NET_ADMIN` capabilities and monitoring an extra Rosenpass daemon alongside Docker Compose.

## Custom Engineering & Lean 4 Effort
- **No custom crypto library required.** Infrastructure/network configuration + peer-key provisioning + optional Rosenpass sidecar (~200–500 LOC infra/config).
