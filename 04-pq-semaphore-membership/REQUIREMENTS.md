# Requirements: Post-Quantum Anonymous Membership Proofs (Replacing Semaphore v4)

## Plain-Language Description

In **FreedInk** (collaborative anonymous blogs) and **Deforum** (badge-gated forums), a member needs to publish an article, leave a comment, or cast a poll vote while proving two things to the server:

1. *"I am a legitimate, non-banned member of this specific blog or sub-forum role right now."*
2. *"This action has a unique stamp (nullifier) tied to me and this specific topic/poll—so I cannot stuff a poll twice—without revealing which member I am."*

Today, FreedInk and Deforum do this with **Semaphore v4**: every user's browser holds a secret derived deterministically from their Ministry login (`#minister_anon` HKDF tree), builds a mathematical proof of membership inside a tree of all eligible members, and sends that proof to the server.

Because current Semaphore v4 relies on elliptic curves (Groth16 over BN254 + BabyJubJub keys), a quantum computer could forge fake membership proofs (breaking **soundness**), and if a BabyJubJub public key were ever leaked, recover the user's secret to link all their past actions. (Note: Ministry currently stores only the hashed commitment, not raw BabyJubJub points, and recorded Groth16 proofs themselves are perfectly zero-knowledge.)

A post-quantum replacement must let a user on an ordinary phone or desktop browser prove membership and produce a unique per-scope nullifier **without any elliptic curves, without any trusted setup ceremony, and without leaking which member in the group generated the proof**.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum soundness** | **100 to 128 bits** PQ soundness (explicitly state **proved** vs. **conjectured** FRI/WHIR regime; **no BN254 Groth16 wrapper**) | Must remain unforgeable against a quantum adversary; wrapping a STARK in Groth16 destroys PQ soundness. |
| **Zero-knowledge (witness hiding)** | **Mandatory, verified hiding** (computational or statistical ZK) | **Critical trap:** Many STARK/Binius provers default to *non-hiding* validity proofs (which leak the Merkle path and deanonymize the user!). Blinding/hiding must be enabled and audited end-to-end. |
| **Transparent setup** | **No circuit-specific trusted setup** | Eliminates Powers-of-Tau ceremonies and toxic-waste risk. |
| **Identity secret & digest entropy** | **256 bits** secret `sk` (fed directly from existing L2 HKDF-SHA256 tree); **≥ 256-bit** Merkle digests & nullifiers (**256 – 384 bits** if targeting unrestricted-QROM collision bounds) | Eliminate BabyJubJub EdDSA keys completely unless external signature verification is specifically needed (`leaf = H("member", sk)`, `nullifier = PRF(sk, scope)`). |
| **Group size / Merkle depth** | Dynamic depth **1 – 20** (up to $2^{20} \approx 1\text{M}$ devices; typical FreedInk/Deforum groups are $10 - 10,000$) | Must preserve deterministic leaf ordering (`orderKeys` in `@ministryofmany/membership`), per-role sub-trees (`author`, `comment`, `anon:post`), and fail-closed `requireCurrentRoot: true` ban exclusion. |
| **Client prover latency (desktop browser)** | **0.3 – 4 s** (warm) | Must run in Chrome, Firefox, and **Safari** (desktop & iOS). |
| **Client prover latency (mobile phone browser)** | **1 – 10 s** target (acceptable ceiling **≤ 15 s** on low-end 2 GB Android; **must complete cleanly on iOS Safari**) | Note: Browser WASM lacks native ARM `PMULL` / x86 `GFNI`/`CLMUL`; benchmark real mobile Safari + 2 GB Android Chrome, not just native iPhone apps! |
| **Client peak RAM** | **< 200 – 450 MB** (hard ceiling **< 500 MB**) | iOS Safari enforces aggressive Jetsam tab termination with no swap (plus WASM compile spikes). |
| **Client artifact / WASM download** | **1 – 10 MB** (ideal **< 5 MB**, cached) | Replacing 4–30 MB Groth16 `.zkey` downloads improves mobile cold start. |
| **Serialized proof size** | **30 KB – 650 KB** (ideal **< 250 KB**) | Remember mobile upload speed (635 KB takes ~5 s on 1 Mbps LTE) and DB storage if proofs are retained for auditability. |
| **Server verifier latency** | **1 – 30 ms** per proof (native Rust/Node) | Must support FreedInk/Deforum publishing, commenting, and poll bursts without DoS vulnerability. |
| **Browser header constraints** | Must work cleanly with **full-page OIDC redirects**; ideally viable **without requiring `SharedArrayBuffer` on Safari** | **HTML Spec rule:** A child iframe cannot self-isolate for `SharedArrayBuffer`, and WebKit's `COEP: credentialless` ticket remains open. Single-thread WASM `simd128` fallback must remain usable. |
