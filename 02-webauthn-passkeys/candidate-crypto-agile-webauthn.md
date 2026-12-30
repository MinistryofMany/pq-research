# Candidate: Crypto-Agile WebAuthn (`pubKeyCredParams` Upgrade + Staged Re-Enrollment)

## Overview
Upgrade Minister's server runtime to **Node.js 24.7+** and **`@simplewebauthn/server` v14+** (which natively verifies RFC 9964 COSE ML-DSA IDs `-48`, `-49`, `-50`), advertise `pubKeyCredParams: [-49, -50, -48, -7, -8, -257]` (PQ preferred, classical ES256/EdDSA/RS256 fallback), track the enrolled COSE algorithm per authenticator, and schedule mandatory re-enrollment as consumer OS vendors ship hardware ML-DSA passkeys.

## The Case For Crypto-Agile WebAuthn
- **Aligns effort with actual quantum threat timing:** Fresh WebAuthn assertions are **not** vulnerable to Harvest Now, Decrypt Later. No attacker can replay today's classical login years later; forgery requires a live CRQC.
- **Zero UX friction & 100% browser/phone compatibility today:** Works seamlessly on every iPhone, Android device, and desktop browser without requiring companion apps or fragile browser-stored secrets.
- **Immediate early-adopter PQ support:** Users running **1Password's PQ passkeys** (where platform-supported) or **Yubico PQC Beta** hardware keys automatically enroll ML-DSA passkeys today—and every iOS/Android/Windows user automatically gets PQ passkeys the day Apple/Google/Microsoft enable them, with zero further server changes.
- **Zero custom cryptography:** Relies entirely on RFC 9964, WebAuthn Level 3, SimpleWebAuthn v14+, and Node 24+ native crypto.

## Weaknesses, Risks & Honest Gaps
- **99%+ of users stay classically authenticated in the short term:** Apple Secure Enclave, Android Keystore/StrongBox, Windows Hello TPM, and existing YubiKey 5 devices (non-upgradeable ECC hardware) do not yet ship hardware ML-DSA passkeys.
- **Long-lived classical key risk:** If a user enrolls an ES256 passkey today and never rotates it before a CRQC arrives, an attacker who obtained their public key could derive the private key and impersonate them later. Requires active tracking of credential algorithm IDs and a re-enrollment campaign before CRQCs become practical.
- **Upgrade sequencing trap:** Minister currently runs SimpleWebAuthn v9 on Node 20. Advertising `-48/-49/-50` *before* upgrading the server will allow early PQ authenticators to enroll credentials that Minister cannot verify.
- **Attestation chains remain classical:** FIDO Metadata Service (MDS) X.509 roots remain classical ECC/RSA for now.

## Custom Engineering & Lean 4 Effort
- **No custom cryptographic library required.** Standard dependency upgrade (`Node 24.7+`, `@simplewebauthn/server` v14+) + DB algorithm tracking + re-enrollment UX (~200–400 LOC TS).
