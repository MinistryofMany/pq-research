# Requirements: Post-Quantum Rate-Limiting Nullifier (Replacing Semaphore v3 + RLN in Discreetly)

## Plain-Language Description

**Discreetly** is an anonymous group chat room where nobody—not even the server—knows who sent a given message. The challenge with anonymous chat is spam: if you do not know who sent a message, how do you stop one troll from flooding the room?

**RLN (Rate-Limiting Nullifier)** solves this using a mathematical trapdoor built on secret sharing:
- Each room gives every member a small message allowance per time window (for example, 1 message every few seconds).
- Whenever you send a message within your allowance, your browser creates a hidden "point on a secret line" and proves in zero knowledge that you are a valid room member following the rules. One point reveals **nothing** about your identity.
- If you cheat and send **too many messages in the same time window**, you are mathematically forced to release a **second point on that exact same line**. Two points uniquely define a straight line, so the Discreetly server immediately solves the line, recovers your room secret, finds your membership leaf in the room tree, and **permanently bans you**—all without ever knowing who you are when you behave honestly.

Today, Discreetly runs RLN using **Groth16 over BN254** (broken by quantum computers: a quantum attacker could forge fake RLN proofs and spam rooms indefinitely without ever triggering secret recovery). A post-quantum replacement must preserve anonymous messaging, exact per-epoch rate-limit slashing, ephemeral-room support (where Redis stores only the share coordinates `x:y` transiently and never message text), and snappy interactive chat UX on phones and browsers.

## Technical Properties & Requirements

| Property | Target / Acceptable Range | Notes & Ecosystem Constraints |
| :--- | :--- | :--- |
| **Post-quantum soundness** | **100 to 128 bits** PQ soundness (no BN254 Groth16 wrapper) | Prevents quantum attackers from forging membership or bypassing Shamir share consistency. |
| **Zero-knowledge (one-share hiding)** | **Mandatory explicit witness hiding** + computational one-share privacy | Honest single-message sends in an epoch must not link messages across epochs or leak the member's Merkle leaf. |
| **Shamir field size & zero-divisor freedom** | **One true finite field $K$ of 247 to 256+ bits** (e.g., 254-bit `Fr`, Goldilocks $\mathbb{F}_{p^4} \approx 256\text{ bits}$, BabyBear/KoalaBear $\mathbb{F}_{p^8} \approx 247.3\text{–}247.9\text{ bits}$, or $\mathbb{F}_{2^{256}}$) | **Critical math rule:** Never use a single 31-bit/64-bit element (trivial collisions) or independent parallel limb-wise lines (product ring $\mathbb{F}_p^d$ has zero divisors that break inversion/slashing and leak secret limbs!). Must enforce $x \neq 0$. |
| **Secret & rate-commitment entropy** | **247 to 256 bits** secret $s$ (gives **123.5 – 128 bits** quantum exhaustive-search bound) | Must preserve per-room slashing scope (recovering a room child secret must **never** expose the user's Ministry root or other rooms' secrets). |
| **Multi-message quota support** | Enforces $0 \le \text{messageId} < \text{userMessageLimit}$ in-circuit, bound into leaf `rateCommitment = H(H(s), userMessageLimit)` | Each slot gets an independent slope $a_1 = H(s, \text{extNull}, \text{messageId})$; duplicate `x` = replay, distinct `x` on same slot = slash & ban. |
| **Signal hash (`x`) binding** | **248 to 384 bits** mapped into $K \setminus \{0\}$ | Replacing `keccak256 >> 8` (248 bits); colliding $x$ lets a spammer send 1 extra unslashed message in an epoch, not forge membership. |
| **Merkle tree depth** | Fixed depth **20** ($2^{20} \approx 1\text{M}$ leaves; live root recomputed from active `membershipLeaf` rows) | Must prevent parallel old/new proof acceptance from granting double quotas during migration. |
| **Client prover latency (interactive chat!)** | **0.2 – 2.5 s** desktop browser; **0.5 – 5 s** mobile browser target (hard UX ceiling **≤ 8 s**) | Much tighter latency sensitivity than blogging/voting because users send chat messages back-to-back! |
| **Client peak RAM & download** | **< 200 – 450 MB** RAM (iOS Safari Jetsam-safe); **1 – 10 MB** WASM/artifact | Must not crash mobile Safari tabs during long chat sessions; dispose WASM buffers per message. |
| **Serialized proof size** | **30 KB – 350 KB** target (ceiling **≤ 650 KB**) | Discreetly's `pipeline.ts` **already strips proofs before Redis WebSocket broadcasts**; proof size affects client→API upload and persistent DB rows (ephemeral rooms store only `x:y` in Redis via Lua script). |
| **Server verifier latency** | **1 – 20 ms** per message (including live Merkle root recomputation) | Must handle active chat rooms without becoming a CPU DoS vector; pre-verification rate limits required. |
