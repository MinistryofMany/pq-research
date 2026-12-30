# Candidate: Native Mobile PQ Companion Authenticator

## Overview
Build a lightweight native iOS/Android companion app (or native wallet) that generates and signs ML-DSA-44/65 login challenges directly using Apple's native `CryptoKit` ML-DSA (iOS/macOS) or Rust (`ml-dsa`/`aws-lc-rs`) via UniFFI on Android, linked to browser logins via QR code or push challenge (similar to Duo/Okta Verify or out-of-band wallet sign-in).

## The Case For a Native PQ Companion App
- **Full ML-DSA authentication *today* without browser WebCrypto or WebAuthn OS blockers:** Apple already exposes ML-DSA in native Swift `CryptoKit`, and Android native apps can run constant-time Rust `ml-dsa` directly with OS Keystore-encrypted key storage (avoiding Safari's 7-day IndexedDB eviction).
- **No JS side-channel or XSS exposure:** Private signing keys live completely outside the web browser DOM and JS heap.
- **Potential synergy with native PQ-ZK proving:** If Ministry of Many also ships native mobile apps (via Mopro) for faster Semaphore/RLN proving, the companion authenticator and native prover can share one app.

## Weaknesses, Risks & Honest Gaps
- **Massive product & operational lift:** Maintaining, signing, and distributing iOS App Store and Android Play Store apps is a major ongoing burden for an ecosystem that is currently 100% web-first.
- **Weaker phishing resistance than native WebAuthn:** Out-of-band QR/push approval does not automatically enforce browser-verified TLS origin binding the way WebAuthn does—requiring careful channel-binding design (e.g., CTAP hybrid / caBLE-style proximity or strict domain confirmation) to avoid phishing proxies.
- **Adoption friction:** Requiring new users to install a native app just to sign into `ministry.id` creates a steep onboarding wall compared to one-tap browser passkeys.

## Custom Engineering & Lean 4 Effort
- Native iOS (Swift) + Android (Kotlin/Rust UniFFI) app + out-of-band challenge/pairing server protocol: ~3,000–6,000 LOC mobile/backend code (outside pure crypto libraries).
