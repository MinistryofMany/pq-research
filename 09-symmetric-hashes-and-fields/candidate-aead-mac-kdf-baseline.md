# Candidate: Retain & Harden Symmetric Baseline (`AES-256-GCM`, `HMAC-SHA256/512`, `HKDF`, `Argon2id`) & `@ministryofmany/nullifier` Split

## Overview
Most of Ministry of Many's symmetric layer is **already post-quantum secure** (128-bit+ PQ security under Grover's algorithm) and does **not** need exotic replacements—only targeted hygiene checks and a clean split of `@ministryofmany/nullifier` when BN254 is retired.

## Component-by-Component Assessment

### 1. `AES-256-GCM` (`Signet/src/keystore.rs` KEK Sealing) — **Retain**
- **Security:** Uniform 256-bit `SIGNET_KEK` gives **128-bit PQ key security** (zeroized on drop via `zeroize`, AAD binds `(group_id, key_id)` and `(purpose, 0)` cleanly preventing cross-table replay).
- **Hygiene checks:** 96-bit random nonces give collision probability $\approx q(q-1)/2^{97}$ (completely safe for low-volume key sealing; only switch to SIV/counter nonces if a single KEK ever encrypts $> 2^{32}$ blobs). Standard keystore APIs do not expose a coherent quantum chosen-message oracle.

### 2. `HMAC-SHA256` (`Minister/oidc-tokens.ts` pairwise `sub`/`jti`, `Signet/src/prf.rs` Stage-2 `mnv1:`, `FreedInk/session.ts` & Deforum cookies) — **Retain (Optional Tag Widening to HMAC-SHA512)**
- **Security:** Public hash collision bounds (BHT $2^{n/3}$) do **not** apply to keyed HMAC! With uniform 256-bit keys, offline key recovery has a **128-bit PQ exponent**, and online forgery of a 256-bit tag requires $v/2^{256}$ classical attempts.
- **Hygiene checks:**
  - Verify every HMAC secret (`OIDC_PAIRWISE_SECRET`, `SESSION_SECRET`, `AUTH_SECRET`, `USER_NULLIFIER_HASH_SECRET`) is provisioned from **≥ 256 bits of CSPRNG entropy**.
  - Remove the `OIDC_PAIRWISE_SECRET ?? AUTH_SECRET` fallback in `Minister/apps/minister/src/lib/oidc-tokens.ts:22` so pairwise identity derivation never shares key material with session JWTs.
  - Note: Upgrading to `HMAC-SHA512` gives a 512-bit tag if desired, but breaks byte-stability for existing pairwise `sub`s and `mnv1:` tags unless versioned (`mnv2:`).

### 3. `HKDF-SHA256 / 384 / 512` (`minister-client/packages/identity/src/derive.ts`, `Signet/src/prf.rs`) — **Retain & Extend**
- **Security:** Fully PQ-safe for 256-bit seeds and 32-byte derived children.
- **Clean PQ Identity Transition:** When retiring Semaphore v4's BabyJubJub EdDSA identity, **keep the entire L1 (`#minister_anon` fragment + `rpMixSecret`) and L2 (`ministry/v1/ctx/...`) HKDF-SHA256 hierarchy intact**—simply derive a versioned child (e.g., `info = "ministry/v2/pq-ctx/" + ctxId`) and feed the 32-byte output directly as the hash-based PQ identity secret `sk`! This preserves deterministic multi-device recovery while cleanly separating legacy and PQ leaf/nullifier namespaces.

### 4. `Argon2id` (`Minister` OIDC Client Secret Hashing) — **Retain**
- **Security:** Appropriate for high-entropy random OIDC client secrets (≥ 256 bits) where offline guessing is already infeasible even under Grover. Do not rely on Argon2id or PBKDF2 to make low-entropy human passwords 128-bit PQ-safe (FreedInk already migrated away from password-encrypted vaults to `#minister_anon` HKDF).

### 5. `@ministryofmany/nullifier` (`deriveContextNullifier`) — **Clean Two-Path Split**
Currently `minister-client/packages/nullifier/src/derive.ts` hardcodes BN254 `FIELD` and `poseidon-lite/poseidon2`:
- **Path A — Out-of-Circuit DB Anchors (e.g., Deforum `user-subforum` nullifier, pseudonymous poll voter handles):** These are **never proved inside a ZK circuit**—they are computed server-side from Minister's pairwise `sub` and stored in Postgres! Migrating them to domain-separated **`HMAC-SHA256` / `SHA-384` / `SHA-512`** eliminates the BN254 dependency entirely with zero algebraic-hash risk and native WebCrypto/Node speed.
- **Path B — In-Circuit Context Nullifiers (e.g., anonymous membership/poll handles derived from a ZK proof's nullifier):** Must match the exact field and hash chosen in Folder 04/05 (vetted full-round Poseidon2, Rescue-Prime, or SHA-256/BLAKE3 inside Binius64/ProveKit). Keep the runtime `^mnv1:` cross-primitive guard (`M3`) enforced in both paths.
