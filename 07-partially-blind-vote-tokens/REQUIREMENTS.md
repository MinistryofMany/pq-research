# Requirements: Anonymous Editable Vote Tokens (Replacing Partially-Blind RSA)

## Plain-Language Description

In **FreedInk**, before a draft blog post is published, eligible reviewers on that blog vote anonymously to approve or reject it (default 2/3 supermajority). Today, FreedInk uses **partially-blind RSA tokens** signed by **Signet** (and generalized in `@ministryofmany/blind-token` for future Deforum ban votes):

1. While logged into FreedInk, the reviewer's phone or browser asks for **one** anonymous voting ticket for a specific post version. It hides the ticket's serial number inside a mathematical "carbon-copy envelope" so neither FreedInk nor Signet can see the serial number inside—while leaving the **post version label** (`freedink-vote:<version_id>`) visible on the outside.
2. **Signet** checks its independent ledger to enforce **"one ticket per `(group, participant, version)`"**, stamps the envelope with the blog's private key, and hands it back. Because Signet never saw the inside, nobody can link the person who requested the ticket to the ticket that is later redeemed.
3. Later, the browser opens the envelope and submits its vote **completely anonymously** (no login cookie required—even over Tor). FreedInk verifies Signet's stamp for that post version and counts the vote.
4. **Crucial FreedInk behavior:** While the review window is still open, a voter is allowed to **edit / change their vote** by re-submitting with the same ticket! FreedInk updates their existing vote row rather than rejecting the repeat or counting a second vote.

Because 2048-bit RSA is broken by Shor's algorithm, a quantum computer could factor a blog's public key and forge unlimited fake votes. A post-quantum replacement must preserve unlinkable voting, strict per-version scope binding, Signet's independent 1-ticket-per-participant quota, **vote editing while review is open**, and smooth execution on everyday phones and browsers.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum one-more unforgeability** | **128 to 256 bits PQ** under **concurrent** issuance sessions | After $q$ completed issuances, a quantum adversary must not produce $q+1$ distinct valid voting entitlements (must resist ROS-style concurrent forgery attacks). |
| **Unlinkability (blindness)** | Signet + FreedInk observing issuance cannot link a redeemed vote back to the participant better than random guessing within the anonymity cohort | Must protect against key/metadata tagging (common group key/root for all eligible voters) and never leak `C`, opening randomness `r`, or unique witness fetches. |
| **Public scope / version binding** | Exact binding to `<infoPrefix>:<actionKey>` (e.g., `freedink-vote:<version_id>`) | A ticket issued for version A must never verify for version B; Signet must enforce the public scope rather than signing an opaque user blob. |
| **Independent quota boundary** | Preserves Signet's `UNIQUE(group_id, participant_id, version_id)` reservation + rollback on transient error | A compromised FreedInk DB alone should not be able to mint valid Signet-authorized entitlements. |
| **Editable vote support (CRITICAL)** | One counted row per entitlement, **mutable by its holder while review is open**, with no second vote counted | Current FreedInk (`review/+server.ts:109`) upserts on `(post_version_id, token_nonce)`. A naive "spent token = reject forever" table breaks this feature! Ideally also prevents a log-leaker/MITM from overwriting a voter's ballot. |
| **Token / secret entropy** | **256 bits** (32-byte CSPRNG nonce / secret `s` / ephemeral ML-DSA seed) | Prevents guessing or linkability from low-entropy tokens. |
| **Client latency (phone browser)** | Issuance: **< 50 ms – 2 s**; Redemption: **< 50 ms – 5 s** (ideal **< 2 s**); **Vote edits: ideal < 50 ms** | Must work cleanly on iOS Safari and 2 GB Android Chrome (avoiding 10+ s proving on every vote edit!). |
| **Client peak RAM & payload size** | RAM **< 200 – 450 MB**; Issuance request **< 2 – 200 KB** (note: Signet currently caps blinded requests at 1,024 base64 chars—must be raised); Redemption token/proof **2.5 KB – 350 KB** (ceiling **≤ 650 KB**) | Remember mobile uplink bandwidth and Tor Browser tolerance. |
| **Public offline verification** | FreedInk verifies redeemed votes against Signet's public key/root **without calling Signet at redemption time** | Preserves anonymous redemption availability even if Signet is temporarily offline (unlike online MAC verification). |
| **Existing SDK bug to fix regardless** | Fix `spki.slice().buffer` / `pkcs8.slice().buffer` pooled-Buffer over-read in `@ministryofmany/blind-token/src/server/crypto.ts:73` | Independent of PQ choice; FreedInk currently works around it manually. |
