# Post-Quantum Candidate Research

This directory organizes the post-quantum cryptography evaluation for the Ministry of Many ecosystem (`Minister`, `Signet`, `minister-client`, `Discreetly`, `FreedInk`, `deforum-space`, and `infra`).

**No replacement algorithms are selected here.** Every folder presents transparent requirements, individual candidate cases, and an objective scorecard to support final cryptographic and architectural selection.

---

## Directory Structure

- **[docs/ministry-of-many-post-quantum-research.md](./docs/ministry-of-many-post-quantum-research.md)** — High-level post-quantum transition research dossier across all 7 Ministry of Many repositories (threat model, codebase invariants, standards/HSM status, and decision forks).
- **[BENCHMARK_SUMMARY.md](./BENCHMARK_SUMMARY.md)** — Master dashboard of all real built & benchmarked prototypes across Folders 04, 05, 06 (`mpc_nullifiers/`), and 07.
- **[ANTHROPIC_CRYPTO_NOTES.md](./ANTHROPIC_CRYPTO_NOTES.md)** — Full fit and maturity assessment of `anthropics/crypto-notes` (223 notes, Dec 2026), including independent critiques (Symbolic Software) and exact mapping into Ministry's 9 folders.
- Each primitive folder (`01` through `09`) contains:
  - `REQUIREMENTS.md` — Plain-language description of what the primitive does, followed by technical properties and numerical requirement ranges.
  - `candidate-*.md` — Individual technical cases for each candidate (strengths, weaknesses, phone/browser reality, build lift).
  - `SCORECARD.md` — Side-by-side rubric evaluation of every candidate in that folder.

---

## Primitive Folders & Scorecards

| Folder | Current Primitive(s) | Primary Repos | Requirements | Scorecard |
| :--- | :--- | :--- | :--- | :--- |
| `01-vc-oidc-signatures` | Ed25519 (`EdDSA`), AWS KMS `#key-2`, `#key-3`, Bitstring Status Lists | `Minister`, `minister-client`, all RPs | [REQUIREMENTS](./01-vc-oidc-signatures/REQUIREMENTS.md) | [SCORECARD](./01-vc-oidc-signatures/SCORECARD.md) |
| `02-webauthn-passkeys` | FIDO2 / WebAuthn (`ES256` / `EdDSA`), `@simplewebauthn/server` v9 | `Minister` | [REQUIREMENTS](./02-webauthn-passkeys/REQUIREMENTS.md) | [SCORECARD](./02-webauthn-passkeys/SCORECARD.md) |
| `03-transport-and-mtls` | ECDHE / X25519, `rustls` + `ring`, ECDSA P-256 mTLS, `cloudflared` | `Signet`, `Minister`, `FreedInk`, `infra` | [REQUIREMENTS](./03-transport-and-mtls/REQUIREMENTS.md) | [SCORECARD](./03-transport-and-mtls/SCORECARD.md) |
| `04-pq-semaphore-membership` | Semaphore v4 (Groth16/BN254 + BabyJubJub + LeanIMT) | `FreedInk`, `deforum-space`, `minister-client` | [REQUIREMENTS](./04-pq-semaphore-membership/REQUIREMENTS.md) | [SCORECARD](./04-pq-semaphore-membership/SCORECARD.md) |
| `05-pq-rln-rate-limiting` | Semaphore v3 + RLN (Groth16/BN254 + Shamir over BN254) | `Discreetly`, `minister-client` | [REQUIREMENTS](./05-pq-rln-rate-limiting/REQUIREMENTS.md) | [SCORECARD](./05-pq-rln-rate-limiting/SCORECARD.md) |
| `06-stage1-voprf-nullifiers` | RFC 9497 VOPRF (`ristretto255-SHA512`) + DLEQ | `Signet`, `Minister` | [REQUIREMENTS](./06-stage1-voprf-nullifiers/REQUIREMENTS.md) | [SCORECARD](./06-stage1-voprf-nullifiers/SCORECARD.md) |
| `07-partially-blind-vote-tokens` | `RSAPBSSA-SHA384-PSS-Randomized` (2048-bit RSA) | `Signet`, `FreedInk`, `minister-client` | [REQUIREMENTS](./07-partially-blind-vote-tokens/REQUIREMENTS.md) | [SCORECARD](./07-partially-blind-vote-tokens/SCORECARD.md) |
| `08-tlsnotary-web-proofs` | TLSNotary (`tlsn` TLS 1.2 + `mpz` Chou-Orlandi base OT) | `Minister` (Stage 6) | [REQUIREMENTS](./08-tlsnotary-web-proofs/REQUIREMENTS.md) | [SCORECARD](./08-tlsnotary-web-proofs/SCORECARD.md) |
| `09-symmetric-hashes-and-fields` | AES-256-GCM, SHA-256/384/512, Keccak-256, HMAC, HKDF, Argon2id, Poseidon | All 7 repos | [REQUIREMENTS](./09-symmetric-hashes-and-fields/REQUIREMENTS.md) | [SCORECARD](./09-symmetric-hashes-and-fields/SCORECARD.md) |

---

## Unified Scorecard Rubric

Every `SCORECARD.md` grades candidates on a consistent **1 to 5** scale across four quantitative axes, plus factual columns for **Security Model**, **Bits of Security (Classical / Quantum)**, **Interactive vs. Non-Interactive**, **Latency**, **Payload/Key Size**, and **Custom Build Lift**:

| Score | Security (1–5) | Speed (1–5) | Phone & Browser Viability (1–5) | Maturity & Audit Status (1–5) |
| :---: | :--- | :--- | :--- | :--- |
| **5** | Conservative, battle-tested PQ assumption (NIST FIPS / hash-only / AES-256) with tight PQ proofs & full privacy/soundness (≥128-bit PQ). | Sub-millisecond to <50 ms on target runtime; negligible UX or server impact. | Works natively or via fast lightweight WASM (<50 MB RAM) across Chrome, Firefox, and iOS Safari with zero header/Jetsam issues. | Published NIST FIPS / IETF RFC standard with multiple independent audits and production HSM/runtime support. |
| **4** | Well-studied PQ assumption (MLWE/MSIS, STARKs with verified ZK hiding, or strong hybrid) meeting ≥128-bit PQ target with minor caveats. | Fast and comfortable for the use case (50–500 ms client or <100 ms server). | Runs reliably on desktop + mobile browsers (including iOS Safari) with modest WASM download/RAM (<250 MB) and single-thread fallback. | Standardized or widely deployed production library/protocol with external audits, minor ecosystem gaps (e.g., browser WebCrypto or HSM still rolling out). |
| **3** | Plausible PQ security (100–128-bit conjectured FRI/WHIR, algebraic hash, or TEE hardware trust boundary) with meaningful trade-offs or caveats. | Acceptable for infrequent flows (0.5–4 s client or 0.1–1 s server), tight for interactive chat/high-TPS loops. | Viable on modern phones/desktops, but hits noticeable latency, RAM (250–450 MB), upload size, or Safari `SharedArrayBuffer`/WebGPU limitations. | Active v0.x/v1.0 open-source library or NIST Round 2/3 draft; partial audits or missing ZK/PQ hardening. |
| **2** | Weakened security property (e.g., classical-only soundness, $2^{-39}$ cheat probability, vacuous QROM bound, young/unscrutinized math, or stateful hazard). | Slow (4–15 s client or 1–10 s server) or heavy bandwidth/round overhead. | Fragile on phones (risk of iOS Safari Jetsam crashes, >10 s stalls, WebGPU-only, or large multi-MB downloads); or requires native companion app. | Research prototype, academic PoC, or unaudited "as-is" release (including `anthropics/crypto-notes`). |
| **1** | Quantum-broken on core property, missing mandatory ZK hiding, or fundamentally unsuitable for the threat model (e.g., stateful HBS on web servers). | Impractical (>15–30 s client or prohibitive server/bandwidth cost). | Does not run in consumer mobile browsers (or N/A — explicitly marked **`N/A (Server-only)`** when the primitive never runs on phones/browsers!). | Paper-only, broken/archived, or no usable implementation. |

> **Note on `Phone & Browser Viability`:** For strictly server-to-server primitives (Folder 03 internal Signet mTLS and Folder 06 Stage-1 VOPRF), the table explicitly labels **`N/A (Server-only)`** so server-only protocols are not unfairly penalized.
> **Note on `Bits of Security`:** Every entry distinguishes **Classical / Quantum** bits, notes **proved vs. conjectured** bounds (especially for FRI/WHIR STARKs), and flags **vacuous concrete reductions** where formal proofs do not translate into real parameter margins.
