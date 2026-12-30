# Candidate: Upgrading TLSNotary (`tlsn` / `mpz`) to PQ Base OT + 2PC ML-KEM + TLS 1.3

## Overview
Keep Minister's existing Stage-6 MPC-TLS architecture (`tlsn` + `mpz` + `tlsn-verifier` sidecar + browser extension + `ws-proxy`) and upgrade the underlying `tlsn`/`mpz` stack to full post-quantum security:
1. Replace `mpz-ot`'s classical **Chou-Orlandi** (ECDH) base OT with a **PQ base OT** (ML-KEM-OT / Masny-Rindal / McEliece-OT), while keeping `mpz`'s already-PQ symmetric/LPN OT extensions, Garbled Circuits, and VOLE-ZK (tuned to 256-bit security).
2. Upgrade `tlsn` from TLS 1.2 to **TLS 1.3 + `X25519MLKEM768`**, implementing **2-Party ML-KEM decapsulation** (splitting NTTs, compression, and Fujisaki-Okamoto SHA3/SHAKE re-encryption inside MPC!) plus the TLS 1.3 HKDF key schedule inside MPC.
3. Upgrade the notary's attestation signature to **FIPS 204 ML-DSA**.

## The Case For Upgrading MPC-TLS (`tlsn`)
- **Zero trusted hardware and minimal proxy metadata trust:** Keeps the pure-cryptography MPC security model where neither the notary nor any enclave ever sees the user's unredacted cookies or response plaintext.
- **Preserves Minister's existing Stage-6 wiring:** Minister `main` (`0240aaf`) already has the `tlsn-attestation` plugin, `/api/tlsn/submit`, and real `tlsn-verifier` sidecar (`services/tlsn-verifier/src/tlsn.rs`).
- **Natural fit if upstream PSE/TLSNotary ships TLS 1.3 + PQ:** Deferring Stage-6 PQ until upstream `tlsn` lands TLS 1.3 and PQ base OT lets Minister adopt upstream work rather than maintaining a deep fork.

## Weaknesses, Risks & Honest Gaps
- **Enormous cryptographic & engineering difficulty for 2PC ML-KEM:** Unlike classical ECDH (where splitting key agreement across 2 parties is cheap linear elliptic-curve point addition), splitting **ML-KEM decapsulation** inside 2PC requires running NTT polynomial math + rounding + Fujisaki-Okamoto SHA3/SHAKE re-encryption inside MPC circuits—dramatically inflating bandwidth, latency, and implementation risk.
- **Upstream `tlsn` is not there yet (late 2026):** `tlsn` beta.1 still lists **TLS 1.3 as future work** (TLS 1.2 only in production/beta) and has no `X25519MLKEM768` or PQ base OT shipped.
- **Current TLS 1.2 deployment has Day-0 HNDL exposure:** Running classical TLS 1.2 MPC-TLS today exposes passively recorded origin traffic to future decryption, and classical notary keys allow future offline forgery of portable attestations.
- **MV3 extension complexity:** Running heavy MPC-TLS + 2PC ML-KEM in a Chrome MV3 offscreen WASM document (plus a dedicated `ws-proxy` TCP relay) has steep browser/mobile UX friction (does not work natively on iOS Safari!).

## Custom Engineering & Lean 4 Effort (`ministry-pq-webproof` Option 6B — If Built Before Upstream)
- **Code:** ~6,000–12,000 LOC Rust (PQ base OT + 2PC ML-KEM decapsulation circuit + TLS 1.3 MPC KDF + ML-DSA notary → **~130–240 frontier LLM hours**, plus high research risk).
- **Lean 4:** ~3,000–6,000 LOC (protocol state machine & key-schedule binding → **~80–170 frontier LLM hours**).
- **Total:** **~210–410 frontier LLM hours**. *(Drops dramatically if waiting for upstream `tlsn` to ship TLS 1.3 + PQ.)*
