# Candidate: Classical Passkey + Browser Software PQ Second Factor

## Overview
Keep standard hardware-backed classical WebAuthn (for phishing-resistant, biometric hardware theft resistance) and layer a browser-stored **software ML-DSA-44/65 device key** (in IndexedDB / OPFS, signed via Chrome 155+ WebCrypto or a thin Rust→WASM `ml-dsa` module on Safari/Firefox) as a required second signature on login or sensitive actions (like DPoP-style session/assertion binding).

## The Case For Hybrid Classical Passkey + Software PQ Factor
- **True hybrid PQ login *today* on every browser and phone:** Does not wait for Apple Secure Enclave, Android StrongBox, or YubiKey hardware refreshes.
- **Defense-in-depth:** A quantum attacker who breaks the classical ES256 passkey still cannot forge the ML-DSA device signature; a classical XSS or local-storage attacker who steals the software ML-DSA key still cannot bypass the hardware biometric passkey (for interactive sign-ins).
- **Fast on phones:** ML-DSA-44/65 signing in WASM (`ml-dsa`/`fips204`) or Chrome 155 WebCrypto runs in ~2–15 ms on modern phones.

## Weaknesses, Risks & Honest Gaps
- **Browser storage eviction breaks the PQ factor:** iOS Safari aggressively purges script-writable storage (IndexedDB/OPFS) after 7 days of non-use unless installed as a PWA or actively visited—causing users to lose their PQ device key and fall into a recovery flow.
- **Extractable software key:** Unlike Secure Enclave, a software private key in IndexedDB/WASM memory can be exfiltrated by any XSS bug or malicious browser extension. (Pure JS signing via `@noble/post-quantum` also lacks constant-time guarantees; a Rust→WASM signer is safer but still lives in JS-reachable memory.)
- **Multi-device UX friction:** Unlike synced iCloud/Google passkeys, browser-local PQ keys do not automatically sync across a user's laptop and phone unless Minister implements encrypted key sync or per-device enrollment + recovery.
- **Custom protocol maintenance:** Deviates from standard WebAuthn, adding bespoke client/server verification state and recovery edge cases.

## Custom Engineering & Lean 4 Effort
- Reuses `ministry-pq-jose-wasm` (Folder 01) + ~600–1,000 LOC TS for IndexedDB key lifecycle, dual-assertion challenge binding, and lost-device recovery UX.
