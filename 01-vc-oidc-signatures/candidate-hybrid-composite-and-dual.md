# Candidate: Hybrid Composite & Dual Independent Signatures (ML-DSA + Ed25519)

## Overview
A hybrid approach combines a post-quantum signature (ML-DSA) with a battle-tested classical signature (Ed25519 or ES256) so that a token or credential remains unforgeable as long as **at least one** of the two schemes remains unbroken. Two concrete wire patterns exist:

1. **IETF Hybrid Composite JWS (`draft-ietf-jose-pq-composite-sigs-07`):** Combines both signatures under one composite `alg` identifier and one RFC 9964 `AKP` key pair. Draft `-07` profiles **`ML-DSA-44-Ed25519`** (1,344 B pk, **2,484 B sig** = 3,312 base64url chars; note `-07` does *not* define `ML-DSA-65-Ed25519`). The sibling X.509 composite spec is already finalized as **RFC 10073**.
2. **Dual Independent Signatures (Multi-Proof W3C VC / JWS JSON Serialization):** Attaches two completely standard signatures—one **RFC 9964 ML-DSA** and one **RFC 8032 Ed25519**—and requires relying parties to verify **both** (non-strippable).

## The Case For Hybrid Signatures
- **Defense-in-depth against classical surprises:** Hedging ML-DSA with Ed25519 protects Minister if a surprise classical cryptanalytic break ever hits structured lattices (as happened to HAWK in July 2026), while ML-DSA protects against future quantum computers.
- **Negligible size overhead over pure ML-DSA:** Adding Ed25519 adds only **+32 B public key** and **+64 B signature** (~+86 base64url chars)—less than 3% extra weight on top of ML-DSA.
- **Dual Independent pattern avoids draft-spec churn:** By issuing two standard signatures (RFC 9964 ML-DSA + RFC 8032 Ed25519), you can use **two standard AWS KMS keys** today without waiting for composite RFCs or composite KMS support.

## Weaknesses, Risks & Honest Gaps
- **Composite JWS is still a draft (`-07`):** Algorithm identifiers, pre-hash domain separators, and profiles are not yet finalized RFCs, and `jose` v6.1+ / OpenSSL 3.5+ do not support JOSE composite algorithms out of the box without custom glue.
- **No single-key AWS KMS composite signing:** AWS KMS does not execute a composite ML-DSA+Ed25519 signature in one API call. Both composite and dual-signature approaches require **two KMS calls** (doubling KMS cost to ~$0.30/10k sigs and doubling latency/quota consumption) and careful `EXTERNAL_MU` pre-hash matching for composite mode.
- **Stripping-attack discipline (Dual Signatures):** In multi-signature W3C VCs or JWS JSON Serialization, verifiers (`@ministryofmany/client`) must strictly enforce **"both signatures valid"**—if a bug accepts *any* valid signature, an attacker can strip the unbroken half.
- **Extra complexity on OIDC tokens:** Standard OIDC expects a compact 3-part JWS (`header.payload.sig`), which fits a composite signature cleanly but does *not* fit JWS JSON Serialization without custom RP handling.

## Fit Summary for Ministry
Strong option if your threat model explicitly requires **hedging against both quantum computers AND unforeseen classical lattice breaks**, at the cost of either tracking a pre-RFC JOSE composite draft or managing dual-signature verification and double KMS calls.
