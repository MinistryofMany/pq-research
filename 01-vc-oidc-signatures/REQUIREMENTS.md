# Requirements: Verifiable Credential & OIDC Digital Signatures

## Plain-Language Description

Minister acts like a digital notary and passport office for the Ministry of Many ecosystem. When a user proves a fact about themselves (for example, that they control an email domain or a GitHub account), Minister issues a digitally signed **badge** attesting to that fact. When the user logs into an app like Discreetly, FreedInk, or Deforum, Minister signs a login pass (**ID token** and **access token**) carrying only the badges the user approves, re-minted specifically for that app so different apps cannot track the same person across sites. Minister also publishes signed **revocation lists** every 5 minutes so apps can check whether a previously issued badge has been revoked.

This signing library must let Minister stamp badges, login tokens, and revocation lists so that **anyone** (a web server, a desktop browser, or a phone) can verify that a signature genuinely came from Minister—and so that **nobody**, even with a large quantum computer, can forge a fake badge, fake login token, or fake revocation list.

It must also preserve a strict separation of power: the high-security vault key that stamps badges (`#key-2`, kept in a hardware security module) must stay separate from the everyday web-server key that stamps short-lived login tokens (`#key-3`), so a compromised web server still cannot forge permanent badges.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum unforgeability (EUF-CMA)** | **128 to 256 bits** (NIST PQC Category 1/2 minimum; Category 3 preferred range; Category 5 optional) | Must resist Shor's algorithm and known quantum lattice/hash attacks. |
| **Cryptographic statelessness** | **Strictly stateless** (no per-signature monotonic counter state) | Minister runs as containerized web services where horizontal scaling, crash recovery, or snapshot rollback would catastrophically break stateful schemes (LMS/XMSS). |
| **Key-authority separation** | **2 distinct signing keys** (`#key-2` in DID `assertionMethod`, `#key-3` in JWKS only) | `#key-2` signs Badge VCs and Bitstring Status Lists (refreshed every 5 min); `#key-3` signs OIDC `id_token` / `access_token`. A stolen `#key-3` must never verify as a badge issuer. |
| **Hardware custody (`#key-2`)** | Non-extractable HSM / KMS key (AWS KMS FIPS 140-3 L3 preferred) | Must support payloads > 4,096 bytes (directly or via standard pre-hashing/`EXTERNAL_MU`) without silently degrading signature format. |
| **Signature size budget** | **64 B – 5,000 B** raw (~86 – 6,700 base64url chars) | Ideal: < 1,500 B. Above ~2,500 B, embedding 1–10 badges in an `id_token` produces 7–63+ KB tokens (due to double base64url encoding), requiring BFF opaque cookies or `/userinfo` delivery rather than browser cookies (4 KB hard cap) or raw HTTP headers (8–16 KB defaults). |
| **Public key size budget** | **32 B – 3,000 B** per key | Published at `/.well-known/did.json` and `/.well-known/jwks.json`; cached by relying parties and browsers. |
| **Private key seed entropy** | **256 bits** (32-byte CSPRNG seed, e.g., RFC 9964 `AKP` `priv`) | Must support deterministic expansion from seed where standardized. |
| **Signing latency (server)** | **< 1 ms – 25 ms** per signature (p95) | Status lists sign every 5 min; OIDC logins re-mint 1–10 badges per login; KMS adds ~5–20 ms network RTT + regional TPS limits. |
| **Verification latency (server & client)** | **< 1 ms** native server; **1 – 15 ms** in desktop/mobile browsers (including iOS Safari) | Must run reliably on Node.js (server), Chrome, Firefox, and **iOS/macOS Safari** (even where WebCrypto lacks native PQ support). |
| **Standards & wire compatibility** | Compact JWS (`vc+jwt`, `at+jwt`, `JWT`), W3C VC Data Model 2.0, `did:web`, W3C Bitstring Status List | Standard algorithm identifiers (e.g., RFC 9964) strongly preferred over bespoke encodings; must support overlapping key-ID rotation during migration. |
| **Side-channel resistance** | Constant-time server signing; public-input-only browser verification | JavaScript lacks constant-time guarantees for secret-key operations; signing must stay server-side/HSM or in constant-time native/WASM code. |
