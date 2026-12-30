# Candidate: Proxy-TLS 1.3 (`X25519MLKEM768`) + PQ-ZK Selective Redaction

## Overview
Instead of splitting the TLS handshake across 2-Party Computation (which makes ML-KEM decapsulation painfully expensive), use a **Proxy-TLS + PQ-ZK** architecture (patterned on Reclaim / Primus proxy mode, **strictly using a PQ-ZK backend like Binius64, ProveKit, or VOLE-ZK—never Groth16!**):

1. The user's browser/extension negotiates a **completely standard TLS 1.3 `X25519MLKEM768` + AES-256-GCM** session directly with the target origin (`id.me`), tunneled through an attestor TCP proxy that records only the encrypted ciphertext transcript and binds it with a timestamp + **ML-DSA** proxy signature.
2. Client-side, the user keeps their TLS traffic keys and private cookies completely local and generates a **PQ-ZK proof** (e.g., **Binius64** or **ProveKit** proving TLS 1.3 HKDF key derivation + AES-256-GCM decryption of only the unredacted byte ranges of the committed ciphertext).
3. Minister verifies the proxy's ML-DSA transcript signature + the PQ-ZK selective-redaction proof and issues the badge.

## The Case For Proxy-TLS + PQ-ZK
- **Cleanest pure-cryptography path to TLS 1.3 `X25519MLKEM768`:** Because the TLS handshake is *not* split inside 2PC, the client immediately gets full TLS 1.3 and `X25519MLKEM768` compatibility with every modern Web2 origin—closing the origin HNDL gap today!
- **Lower client bandwidth than MPC-TLS:** Avoids gigabits/tens of megabytes of interactive garbled-circuit MPC traffic over user connections.
- **No CPU hardware enclave trust:** Privacy of cookies and redacted PII rests purely on PQ-ZK witness hiding (no Intel/AMD/AWS TEE trust required).
- **Strong synergy with Binius64 or ProveKit:** AES-256-GCM and SHA-256/384 inside TLS 1.3 are bitwise circuits where **Binius64** excels natively (and **ProveKit** has mobile-tuned SHA-256).

## Weaknesses, Risks & Honest Gaps
- **Changes the network-path trust model vs. pure MPC-TLS:** The attesting proxy sits in the TCP path and sees domain/SNI, timing, and packet sizes, AND if the proxy colludes with a malicious prover, it can fabricate a fake ciphertext transcript (standard notary/proxy collusion assumption—same as a malicious TLSNotary notary).
- **Beware Groth16 in existing commercial SDKs:** Many existing Proxy-TLS SDKs (Reclaim/Primus defaults) still use Groth16/BN254 for AES-GCM proofs—those are **not** PQ-sound and must be replaced with a PQ-ZK circuit (VOLE-ZK / Binius64 / ProveKit).
- **Still requires proving TLS 1.3 AES-256-GCM decryption client-side:** Proving AES-256-GCM decryption of a 10–50 KB HTML/JSON response in a browser WASM PQ-ZK prover is non-trivial (likely several seconds to 15+ s in browser WASM without native `CLMUL`/`AES-NI`, though infrequent onboarding tolerates multi-second proving).
- **Origin server certs remain classical** until public Web2 sites adopt ML-DSA TLS certificates (live-session threat, not HNDL).

## Custom Engineering & Lean 4 Effort (`ministry-pq-webproof` Option 6A)
- **Code:** ~3,300–5,300 LOC Rust/Noir/TS (encrypted allowlisted proxy + transcript commitment + TLS 1.3 key-schedule/AES-256-GCM PQ-ZK circuit + ML-DSA notary + extension client → **~50–90 frontier LLM hours**).
- **Lean 4:** ~2,000–3,500 LOC (transcript binding, selective redaction soundness, key-schedule equivalence → **~45–90 frontier LLM hours**).
- **Total:** **~95–180 frontier LLM hours**.
