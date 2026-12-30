# Requirements: Stage-1 Sybil-Dedup Nullifier Service (Replacing RFC 9497 VOPRF)

## Plain-Language Description

When someone verifies a credential on Minister (such as a GitHub account or an email address) to earn a badge, Minister wants to stop the same real-world account from creating ten fake Minister accounts to evade bans or stuff polls on relying-party apps. At the same time, Minister wants strong privacy:

- **Signet** (the isolated cryptographic vault service) holds a secret key and a deduplication ledger, so it can tell whether a credential has been registered before and generate unlinkable per-site tags (`mnv1:...`). **Signet must never see the user's raw email address or GitHub ID.**
- **Minister** sees the user's credential briefly during verification, then throws it away—it must **never hold Signet's secret key**. That way, even if hackers break into Minister and steal the deduplication ledger, they **cannot run an offline guessing attack** (hashing millions of emails/GitHub IDs) to discover who is in the ledger.
- **Verifiability (Key Pinning):** Minister must be mathematically sure that Signet used its **one pinned, unchanging secret key** rather than secretly switching to a special key to tag or track a specific user.

Today, Minister and Signet achieve all three properties with an **RFC 9497 Verifiable Oblivious PRF (`ristretto255-SHA512`)** plus a discrete-log equality (DLEQ) proof. Because Ristretto255 is an elliptic curve broken by Shor's algorithm—and **no standardized post-quantum VOPRF exists yet**—we must evaluate both emerging PQ VOPRF math and alternative server-to-server architectures that achieve the exact same privacy and unrevealable-key guarantees.

Crucially, **this runs strictly server-to-server between Minister and Signet over a private internal link, only during badge registration—never on a user's phone or browser.**

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum security (key secrecy & blinding)** | **128 to 256 bits PQ** | Must resist quantum key recovery from any published public key/commitment and protect blinded inputs against quantum adversaries. |
| **Blindness (user PII protection)** | Signet learns **0 bits** of `(sybil_id, badge_type)` during evaluation | Note: Signet legitimately sees plaintext `badge_type` and opaque `owner_handle` at the later ledger-registration step, never the raw `sybil_id`. |
| **Offline-guessing resistance** | Compromised Minister without live Signet access can make **0 offline guesses** against stored `N_dedup` values | Requires an unrevealable high-entropy secret (**256 bits** master seed) held strictly outside Minister's process and AWS SSM `/minister/*` path. |
| **Determinism & zero correctness-error tolerance** | Exact deterministic output for identical `(sybil_id, badge_type)`; failure/divergence probability **0** (ideal) or **$< 2^{-64}$ to $2^{-80}$** across lifetime queries | **Lattice trap:** Rounding-based lattice OPRFs with $2^{-32}$ per-query error can produce two different `N_dedup` values for the same credential across billions of queries, silently breaking Sybil dedup! |
| **Key-consistency verification (pinning)** | Minister must reject any evaluation produced under a key other than Signet's pinned key (soundness **≥ 128 bits**) | An mTLS certificate authenticates *who* answered, **not** *which key* computed the PRF. |
| **Output width (`N_dedup`)** | **256 to 512 bits** (32 – 64 bytes; currently 64 bytes) | **Must NOT be 64 bits** (disqualifies bare Leap output due to dedup collision risk; rehashing a 64-bit output to 64 bytes cannot add entropy!). |
| **Stage-2 compatibility** | Feeds directly into Signet's existing Stage-2 **HKDF-SHA512 + HMAC-SHA256** per-RP `mnv1:` derivation | Stage 2 is already symmetric/PQ! Note: switching Stage 1 creates a **new `N_dedup` namespace**, requiring a deliberate migration plan for existing dedup entries. |
| **Server-to-server latency (registration only)** | **1 ms – 2.5 s** (p95; ideal **< 500 ms** on LAN) | Runs only during badge verification wizards (low frequency), never on normal OIDC logins or phone browsers! Minister's current HTTP adapter caps responses at 8 KiB / 5 s, so larger protocols need a dedicated binary/framed transport. |
| **Server-to-server bandwidth** | **< 1 KB – 15 MB** per registration (ideal **< 2 MB**) | Private LAN/Docker link (1 Gbps moves 10 MB in ~80 ms); much looser budget than mobile browsers. |
| **Input framing** | Unambiguous length-prefixed encoding `LP("minister/null/v1") \|\| LP("dedup") \|\| LP(sybil_id) \|\| LP(badge_type)` | Prevents variable-length concatenation collisions; locally pre-hashing inside the blinded input hides anchor length. |
