# Candidate: Attested Hardware Enclave Issuing Plain ML-DSA (or MAC) Vote Tokens

## Overview
Instead of mathematical blinding, run Signet's vote-token issuer inside an **attested hardware enclave** (AWS Nitro Enclaves, AMD SEV-SNP, or Intel TDX). The browser opens an end-to-end encrypted channel terminating inside the verified enclave (never visible in plaintext to FreedInk or the host OS!), proves its 1-tuple eligibility, and sends a random 256-bit serial (or ephemeral `pk_vote`). The enclave enforces `UNIQUE(group, participant, version)` against durable anti-rollback storage, forgets the pairing immediately (zero logging), and returns a **plain FIPS 204 ML-DSA-44/65 signature** (2.4–3.3 KB) over `(scope, serial)`—or a 32-byte HMAC tag if online verification is acceptable.

## The Case For Attested Enclave Vote Tokens
- **Best mobile phone & browser UX by far:** **< 10 ms** client work, **2.4 KB** ML-DSA-44 token (or **64 B** MAC token), zero client-side ZK proving, zero Safari Jetsam memory risk, zero Merkle cohort waiting.
- **100% standardized FIPS 204 ML-DSA verification offline:** FreedInk verifies ML-DSA signatures offline using standard `node:crypto` on Node 24.7+ (no online Signet call at vote redemption, unless choosing the symmetric MAC variant).
- **Immediate bearer entitlement & trivial editable votes:** Certifying ephemeral `pk_vote` gives `< 1 ms` tamper-proof vote edits on any phone.
- **Minimal custom cryptography:** Zero blind-signature math, zero custom ZK circuits.

## Weaknesses, Risks & Honest Gaps
- **No mathematical blindness:** The enclave sees **both** the participant identity and the unblinded token serial during issuance. Anonymity relies entirely on enclave code attestation, zero-logging discipline, operator isolation, and absence of CPU hardware side-channels.
- **Classical silicon attestation & key-release roots today:** AWS Nitro attestation uses ECDSA P-384 and Nitro KMS `RecipientInfo` only accepts RSAES-OAEP-SHA-256; AMD SEV-SNP uses ECDSA P-384; Intel TDX PQ DICE attestation is future roadmap (Diamond Rapids). Furthermore, **browsers cannot natively verify Nitro/SEV-SNP/TDX quotes directly without bundling vendor roots & custom JS/WASM attestation verifiers**—meaning clients must verify the enclave quote before trusting the channel!
- **Rollback / fork hazard on 1-tuple quota:** Enclaves have ephemeral RAM; restoring an old disk snapshot of the SQLite issuance ledger could let a compromised host replay issuances unless coupled to an external monotonic anti-rollback authority.
- **MAC-token sub-variant caveat:** Using a 32-byte HMAC tag instead of ML-DSA shrinks tokens to 64 B, **but** either gives FreedInk the shared MAC key (letting a compromised FreedInk mint unlimited tokens!) or forces an online Signet call at every redemption (giving Signet redemption visibility and breaking offline verification).

## Custom Engineering & Lean 4 Effort
- Enclave issuer + browser E2E attested channel + quote verification + durable anti-rollback storage: ~1,500–2,500 LOC Rust/TS (~20–35 LLM hrs) + ~500–1,000 LOC Lean 4 (~10–20 LLM hrs) → **~30–55 frontier LLM hours**.
