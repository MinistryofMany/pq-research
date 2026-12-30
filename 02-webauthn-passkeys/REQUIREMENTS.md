# Requirements: User Sign-In Authentication (WebAuthn / Passkeys)

## Plain-Language Description

When a person logs into their Minister wallet (`ministry.id`) to manage their badges or approve a login to Discreetly, FreedInk, or Deforum, Minister has to know it is really them—without using traditional passwords that get phished or leaked in database breaches. Today, Minister uses **passkeys (WebAuthn)** stored on the user's phone, laptop, or security key, with email magic links as a fallback.

A post-quantum sign-in system must let everyday users on standard iPhones, Android phones, and desktop browsers log in smoothly and securely, while ensuring that a future quantum computer cannot impersonate a user—even if the user registered their key years earlier and never rotated it.

Unlike encrypted network traffic, login challenges are fresh random numbers valid for only a few seconds or minutes, so recording a classical login today does **not** let a quantum attacker replay it years later. The real risk is an unrotated classical public key sitting in the database when a live quantum computer arrives.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum unforgeability** | **128 to 256 bits** (NIST Category 1/2 minimum; Category 3 preferred) | Targets COSE ML-DSA (`-48` ML-DSA-44, `-49` ML-DSA-65, `-50` ML-DSA-87) per RFC 9964 once authenticators support them. |
| **Phishing resistance** | Origin-bound authentication (`ministry.id`) | Native WebAuthn enforces origin binding in the browser; alternative channels (magic links, companion apps) must carefully document any weakening. |
| **Challenge freshness & entropy** | **256 bits** (32-byte CSPRNG challenge), single-use, **60 – 300 s** TTL | Prevents replay; eliminates Harvest-Now-Decrypt-Later risk on recorded login assertions. |
| **Key & signature storage headroom** | Public key up to **2,600 B**; assertion signature up to **4,700 B** | Minister's Prisma schema already stores public keys as strings; verify column/API payload limits and upgrade `@simplewebauthn/server` from v9 → **v14+** (and Node 20 → **24.7+**) *before* advertising PQ COSE IDs. |
| **Device & browser coverage** | **~100% consumer reach** (iOS Safari, Android Chrome, desktop Chrome/Firefox/Safari) | Consumer OS secure elements (Apple Secure Enclave, Android StrongBox, Windows Hello TPM) and YubiKey 5 do **not** yet broadly ship hardware ML-DSA passkeys in late 2026. |
| **Login latency (end-to-end UX)** | **< 500 ms – 2 s** (excluding biometric prompt) | Must not noticeably degrade sign-in on mid-range phones. |
| **Hardware key-theft resistance** | Non-extractable hardware key preferred; software key acceptable only as additive factor | Software keys in browser IndexedDB/OPFS are vulnerable to XSS/device exfiltration and browser storage eviction. |
| **Rotation & re-enrollment** | Explicit credential algorithm tracking + forced re-enrollment trigger | Classical keys cannot be upgraded in-place to PQ keys; Minister must track each authenticator's COSE algorithm ID to prompt rotation when PQ hardware ships. |
