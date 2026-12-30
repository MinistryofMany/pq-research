# Candidate: Signet Per-Version Merkle Tree + Blindly Certified Ephemeral ML-DSA Key

## Overview
Reuse the exact PQ membership prover built for FreedInk/Deforum (`ministry-pq-semaphore`, Folder 04) while preserving Signet's independent `UNIQUE(group, participant, version)` trust boundary—and pair it with an **ephemeral browser-generated ML-DSA-44 voting keypair** to make vote edits instant and tamper-proof:

1. **Issuance (1 round-trip):** The browser generates an ephemeral keypair `(pk_vote, sk_vote)` (e.g., ML-DSA-44) and random opening `r`, computes a hiding leaf `C = H("vote-leaf", scope, pk_vote, r)`, and sends `C` to Signet via FreedInk. Signet enforces `UNIQUE(group_id, participant_id, version_id)`, appends `C` to that version's Merkle tree, and signs the **Merkle root** `(scope, tree_size, root)` with standard **FIPS 204 ML-DSA**.
2. **Initial Vote (anonymous redemption):** The browser downloads the **entire public leaf array** for that version (for typical FreedInk blogs of 10–10,000 reviewers, that's only **0.3 KB – 320 KB**—smaller than one PQ proof!—completely eliminating witness-fetch linkability!), computes its Merkle path locally, and submits:
   - `pk_vote` (derived upsert key `J = H(pk_vote)` — stored **independent of root** so root updates never grant a second vote!),
   - **one PQ Merkle membership proof** proving `H("vote-leaf", scope, pk_vote, r)` is in a Signet-signed root (**Signet's ML-DSA root signature is verified by FreedInk *outside* the ZK circuit!**), and
   - `Sig_{sk_vote}(scope || ballot || seq_no = 1)`.
3. **Editing a Vote (instant, zero ZK!):** Because `pk_vote` is now certified for that review version, changing the vote only sends `Sig_{sk_vote}(scope || new_ballot || seq_no = 2)`—taking **< 1 ms** and **~2.4 KB**, with zero ZK re-proving!

## The Case For Signet Merkle + Ephemeral ML-DSA Key
- **Maximum ecosystem reuse (lowest custom crypto risk):** Zero bespoke lattice blind-signature protocols, zero ROS concurrency bugs, zero in-circuit ML-DSA verification! Reuses the exact same audited PQ Semaphore prover as FreedInk/Deforum/Discreetly.
- **Preserves Signet's independent quota boundary:** A compromised FreedInk DB alone cannot forge a leaf inside a Signet-signed Merkle root.
- **Strictly stronger editable-vote security than FreedInk today:** Even if redemption logs or a proxy leak the submitted vote, **nobody without `sk_vote` can overwrite the voter's ballot**, and monotonic `seq_no` prevents stale edit replays—while vote edits take **< 1 ms** on any phone!
- **Zero witness-fetch linkability:** Downloading the whole leaf list (32 B × $N$ reviewers) avoids querying an individual Merkle path.
- **Standard FIPS 204 ML-DSA on Signet:** Simple, fast, audited signing on the server.

## Weaknesses, Risks & Honest Gaps
- **Cohort / anonymity-set timing trade-off (crucial protocol choice!):** Unlike an immediate bearer blind signature, Merkle membership hides a voter only among leaves *already in the signed root*. If voter #1 registers and votes immediately when `tree_size = 1`, their anonymity set is 1! Mitigations: wait for a minimum cohort / publish batched checkpoints, or delay voting until multiple reviewers have enrolled (or enroll all eligible reviewers' commitments at review-open if you accept changing Signet's role to snapshot-signing).
- **Requires browser to persist `sk_vote` (until review closes):** If the user clears storage or switches devices mid-review, they cannot edit their cast vote (same as losing a bearer nonce today).
- **Inherits Folder 04's mobile-browser PQ-ZK proving latency & proof size** on the *initial* vote (one proof per post version, then `< 1 ms` per edit).
- **Root non-equivocation:** Signet must serve a consistent append-only root history (preventing a malicious Signet from issuing a unique singleton root to track one user).

## Custom Engineering & Lean 4 Effort (`ministry-pq-blind-token` Option 4A, reusing Lib 1)
- **Code:** ~900–1,400 LOC Rust (Signet per-version tree + checkpoints + ML-DSA root signer) + ~700–1,100 LOC Rust/WASM (ephemeral ML-DSA-44 + `<1 ms` edits) + ~500 LOC TS (**2,100–3,000 LOC** → **~20–35 frontier LLM hours**).
- **Lean 4:** ~1,000–1,800 LOC (1-tuple quota, root-independent `J = H(pk_vote)` uniqueness, monotonic `seq_no` edit replay safety → **~20–40 frontier LLM hours**).
- **Total:** **~40–75 frontier LLM hours**.
