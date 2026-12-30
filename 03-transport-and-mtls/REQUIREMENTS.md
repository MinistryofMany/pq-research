# Requirements: Transport Encryption & Service-to-Service Mutual Authentication (mTLS)

## Plain-Language Description

Every time a browser talks to Minister, FreedInk, Discreetly, or Deforum—or when Minister and FreedInk talk privately to Signet—their messages travel over an encrypted network tunnel. That tunnel has two separate jobs:

1. **Secrecy (Key Exchange):** Lock the conversation so an eavesdropper who records network traffic today cannot read it years later with a quantum computer ("Harvest Now, Decrypt Later"). This is the most urgent part of a post-quantum transition because recorded traffic cannot be retroactively un-recorded.
2. **Identity (Mutual Authentication):** Make sure Signet only accepts requests from the real Minister or FreedInk server (and separates which server is allowed to call `/prf/*`, `/sign`, or `/key/rotate`), and make sure Minister/FreedInk are talking to the real Signet rather than an imposter.

Today, external traffic flows through Cloudflare Tunnel (`cloudflared`), and Signet's internal link uses mutual TLS (`rustls 0.23.41` with `ring` and ECDSA P-256 certificates) plus certificate name pinning on an isolated `internal: true` Docker network.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum key exchange (HNDL defense)** | **128 to 256 bits PQ** (`X25519MLKEM768` / ML-KEM-768 or ML-KEM-1024; NIST Category 3–5) | Highest immediate priority across all external legs (browser→Cloudflare, Cloudflare→`cloudflared`, `cloudflared`→origin) and internal Signet links. Hybrid preferred for defense-in-depth. |
| **Post-quantum peer authentication** | **128 to 256 bits PQ** (ML-DSA-44/65/87 certs OR ≥ 256-bit symmetric PSK) | Must preserve Signet's strict role separation: `Prf` clients (`prf-minister`) must never reach `/sign` or `/key/rotate`, and `Client` (`freedink`) must never reach `/key/rotate` (`Admin`). |
| **Symmetric session cipher** | **256-bit key AEAD** (AES-256-GCM or ChaCha20-Poly1305) | Gives 128-bit PQ confidentiality against Grover search on recorded traffic. |
| **Pre-shared key / CA entropy** | **256 bits** (32-byte CSPRNG PSK or FIPS 204 seed) | Offline root CA key or out-of-band rotated PSK. |
| **Handshake size & latency** | **1 – 25 KB** handshake; **< 5 – 20 ms** LAN handshake RTT | Public web leg (`X25519MLKEM768`: 1,216 B client / 1,120 B server shares) fits inside initial TCP congestion window. Internal Signet LAN tolerates 10–20 KB ML-DSA mutual cert chains easily. |
| **Runtime interoperability** | Rust (`Signet`, Debian Bookworm container) ↔ Node.js 24+ (`Minister`, `FreedInk`) | Signet currently pins `rustls 0.23.41` + `ring` (`ring` lacks ML-KEM and ML-DSA). Replacement must verify real end-to-end interop between Rust and Node.js. |
| **Network isolation compatibility** | Compatible with Docker `internal: true` network (no host ports, no internet egress) | Must not require online OCSP/CRL fetches or external cloud control planes at steady state. |
| **Fail-closed identity pinning** | Reject missing/unknown/wrong-role peer identities at connection/handshake time | Must preserve Signet's dedicated private trust root (never sharing a broad public/org CA). |
