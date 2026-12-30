# Candidate: Direct OIDC / OpenID4VCI & zkEmail / DKIM Alternatives

## Overview
Evaluate two non-MPC-TLS paths for issuing third-party badges on Minister:

1. **Direct OIDC / OAuth 2.0 / OpenID4VCI (e.g., existing GitHub plugin, or `id.me` / government OpenID4VCI where available):** Minister authenticates directly with the upstream identity provider over **TLS 1.3 `X25519MLKEM768`**, verifies the upstream ID token/credential, extracts only the minimal claim (e.g., `age-over-21`), discards PII, and issues a Minister ML-DSA badge.
2. **zkEmail / DKIM Proofs:** The user takes an official email sent by a Web2 service (e.g., confirmation email from a university, employer, or platform) and generates a **PQ-ZK proof** (STARK / Binius64 / ProveKit—*not* Groth16!) verifying the email's DKIM signature and selected fields without revealing the email address or body.

## The Case For Direct OIDC / OpenID4VCI & zkEmail
- **Direct OIDC / OpenID4VCI:**
  - **Zero client ZK/MPC/extension overhead:** Works instantaneously on every phone and desktop browser (including iOS Safari).
  - **Already PQ-confidential today:** Origin transport already uses TLS 1.3 `X25519MLKEM768`, and upstream tokens upgrade cleanly as providers adopt RFC 9964 ML-DSA.
  - **Already proven in Minister:** The `github` plugin validates the `redirect` wizard step end-to-end.
- **zkEmail / DKIM:**
  - **No live proxy, notary, or browser extension required:** Works asynchronously from any existing email without needing the target Web2 site to cooperate or expose an OIDC API.
  - **Strong client-side privacy:** Full email content never leaves the user's device (assuming local PQ-ZK proving).

## Weaknesses, Risks & Honest Gaps
- **Direct OIDC / OpenID4VCI gaps:**
  - **Requires upstream provider cooperation (and often paid/gated partner agreements, e.g., `id.me`):** Cannot attest arbitrary Web2 accounts that don't expose OAuth/OIDC/OpenID4VCI.
  - **Upstream IdP knows the user logged into Minister:** Unlike TLSNotary or zkEmail, the upstream provider sees an OAuth redirect to `ministry.id` (though relying parties downstream still never learn the upstream identity).
- **zkEmail / DKIM gaps:**
  - **Real-world DKIM & DNSSEC are still classical RSA-2048 / Ed25519:** Mail providers and DNSSEC have **not** deployed PQ DKIM/DNSSEC yet (ML-DSA causes UDP/EDNS0 fragmentation in DNSSEC), so a CRQC could forge arbitrary historical DKIM emails once RSA-2048 breaks!
  - **Proving RSA-2048 / SHA-256 inside a PQ-ZK prover in a phone browser is heavy:** Requires replacing classical Groth16 zkEmail circuits with ProveKit/Binius64 (and 2048-bit RSA big-integer arithmetic inside small-field STARKs is expensive).
  - **Limited to facts that actually appear inside signed emails.**

## Fit Summary for Ministry
Direct OIDC/OpenID4VCI is the cleanest, fastest PQ-ready option wherever an upstream provider supports it (already used for GitHub); zkEmail is a useful asynchronous fallback for Web2 email proofs once paired with a PQ-ZK backend, though bounded by classical upstream DKIM/DNSSEC until mail infrastructure upgrades.
