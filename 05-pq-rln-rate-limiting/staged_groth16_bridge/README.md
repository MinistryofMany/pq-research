# Staged Groth16 Bridge & Discreetly Baseline Architecture

Read-only baseline inspection of `MinistryofMany/Discreetly` documenting the production Groth16/BN254 RLN circuit, artifact sizes, verification/slashing pipeline, and the mandatory schema and protocol seams needed to prevent double-quota abuse during a future PQ-RLN cutover.

> **Security Posture:** This is a **temporary transition strategy**, not a post-quantum endpoint. Groth16 over BN254 is perfectly zero-knowledge (past proofs cannot be retroactively deanonymized even by a CRQC, and Discreetly uses hash-only Semaphore v3 identities with no BabyJubJub public point), **but** BN254 Groth16 has **0-bit post-quantum soundness** — a CRQC attacker can forge arbitrary room-membership proofs and spam rooms indefinitely without exposing a real secret share.

---

## 1. Inspected Discreetly Production RLN Stack

All measurements below come directly from read-only inspection of `MinistryofMany/Discreetly`:

- **ZK Backend:** `rlnjs` `3.2.0` (`snarkjs` Groth16 over BN254 / `bn128`), `@semaphore-protocol/group` `3.10.1`, `poseidon-lite` `0.2.0`, `ffjavascript` `0.2.60` (`packages/crypto/package.json`).
- **Field:** BN254 scalar field $F_r$, prime modulus
  `r = 21888242871839275222246405745257275088548364400416034343698204186575808495617` (~253.6 bits).
- **Merkle Tree:** Depth 20 (`MERKLE_TREE_DEPTH = 20`, up to $2^{20} = 1{,}048{,}576$ leaves) built live on every message from non-revoked `MembershipLeaf.rateCommitment` rows (`services/api/src/messaging/pipeline.ts:50-55`).
- **Commitments & Hash Functions:**
  - `identityCommitment = poseidon1([identitySecret])` (`packages/crypto/src/shamir.ts:20-22`)
  - `rateCommitment = poseidon2([identityCommitment, userMessageLimit])` (`packages/crypto/src/field.ts:40-45`)
  - `signalHash (x) = BigInt(keccak256(utf8Bytes(content))) >> 8n` (248-bit slice; `packages/crypto/src/signal-hash.ts:6-9`)
  - **Note on `x == 0`:** Neither `calculateSignalHash` nor `verify-message.ts` explicitly rejects `x == 0` today; a PQ replacement MUST enforce $x \in K \setminus \{0\}$ both in-circuit and at the API boundary so `y = s + a1 * 0 = s` can never accidentally reveal `s` on an honest message.

### Compiled Circuit & Artifact Inventory (`packages/circuits/artifacts/rln/`)

Parsed directly from the binary `final.zkey` header (`zkey` v1, 10 sections) and `verification_key.json`:

| Artifact / Metric | Exact Value | Notes |
| :--- | ---: | :--- |
| **`circuit.wasm`** | **2,399,653 B** (2.29 MiB) | Witness generator downloaded by browser client |
| **`final.zkey`** | **3,406,133 B** (3.25 MiB) | Circuit-specific Groth16 proving key (trusted setup) |
| **`verification_key.json`** | **3,626 B** (3.54 KiB) | Server-side BN254 VK (`nPublic = 5`, 6 `IC` points) |
| **Total Client Artifact Payload** | **5,805,786 B** (5.54 MiB) | `circuit.wasm + final.zkey` |
| **R1CS Variables (`nVars`)** | **5,844** | From `final.zkey` Section 2 |
| **R1CS Constraints** | **5,826** | Max constraint index `5,825`, `22,946` A/B matrix coeffs (Section 4) |
| **FFT Domain Size (`domainSize`)** | **8,192** ($2^{13}$) | Next power of two above constraints |
| **Public Signals (`nPublic`)** | **5** | `y`, `root`, `internalNullifier`, `x`, `externalNullifier` |
| **Raw Groth16 Proof Bytes** | **128 B** (compressed) / **256 B** (uncompressed) | 2 G1 points (`pi_a`, `pi_c`) + 1 G2 point (`pi_b`) |
| **JSON Proof Envelope (`Message.proof`)** | **~1.1–1.3 KB** | `snarkjs` decimal strings + 5 decimal public signals + `epoch` + `rlnIdentifier` |

---

## 2. Live Verification, Persistence, and Slashing Data Flow

Inspected in `services/api/src/messaging/{pipeline,verify-message,collision,ephemeral-collision,ban}.ts` and `packages/db/prisma/schema.prisma`:

1. **Pre-SNARK Checks (`verify-message.ts`):**
   - Extracts proof-bound `epoch`, `x`, `y`, `root`, `nullifier` (never trusts a separate client-supplied epoch).
   - Enforces `|epoch - currentEpoch| <= epochErrorRange` (default `±1`, i.e., a 3-epoch acceptance window).
   - Recomputes `signalHash = keccak256(content) >> 8` and asserts `signalHash === x`.
   - Recomputes the room Merkle root from active `MembershipLeaf` rows and verifies the Groth16 proof.
2. **Collision Detection & Slashing (`pipeline.ts`, `ban.ts`):**
   - **Ephemeral rooms (`EPHEMERAL`):** Uses an atomic Redis Lua `GET`-or-`SET PX` script (`ephemeral-collision.ts:20`) storing ONLY `"<x>:<y>"` under key `eph:nul:<roomId>:<epoch>:<nullifier>` with TTL `4 * room.rateLimit` (covering the `±1` epoch window with margin). Never persists message text or full proof blobs.
   - **Persistent rooms (`PERSISTENT`):** Looks up `(roomId, epoch, rlnNullifier)` in `Message` (`@@unique([roomId, epoch, rlnNullifier])`). **Important storage observation:** `pipeline.ts:143` currently stores the entire `proof` JSON blob in `Message.proof`, and `collision.ts:25-26` reads `prior.proof.snarkProof.publicSignals.{x, y}` out of that JSON column! With 230–380 KB PQ proofs, storing full proofs in Postgres would bloat `Message` rows ~200–350×. Before enabling PQ-RLN, Discreetly should store normalized `(shareX, shareY)` columns on `Message` (dropping or optionally omitting the verified proof blob after verification), matching ephemeral rooms!
   - **Broadcast stripping:** `pipeline.ts:101-110, 169-177` already strips `proof` before publishing `BroadcastMessage` over Redis WebSockets — PQ proof sizes impact only client→API upload and (if retained) Postgres storage, never room fan-out.
   - **Slashing (`ban.ts:25-60`):** On same `(roomId, epoch, nullifier)` with `x1 !== x2`, computes:
     $$s = y_1 - x_1 \cdot \frac{y_2 - y_1}{x_2 - x_1} \in F_r$$
     recomputes `identityCommitment = poseidon1([s])` and `rateCommitment = poseidon2([identityCommitment, userMessageLimit])`, and atomically bans the matching `Membership` + revokes all of its `MembershipLeaf` rows.

---

## 3. Mandatory Migration Hygiene: Double-Quota Prevention

A naive dual-stack rollout (accepting both Groth16-BN254 and PQ-RLN proofs simultaneously in the same room) creates a **double-quota spam vulnerability**: a member holding a legacy leaf and a PQ leaf (or submitting one Groth16 proof and one PQ proof in the same epoch) produces two completely different `internalNullifier` values because Poseidon/BN254 and the PQ hash/field are unrelated, letting every member double their spam quota per epoch without triggering Shamir recovery.

To prevent double-quota abuse during the staged cutover, Discreetly must enforce four hard seams:

1. **Per-Room `rlnProtocolVersion` Column (Hard Cut, Never Dual-Accept):**
   - Add an immutable/epoch-gated enum on `Room` (e.g., `GROTH16_BN254_V1 | PQ_RLN_V2`) plus a `rlnCutoverEpoch BigInt?` if migrating live rooms.
   - For any `(roomId, epoch)`, **exactly one** RLN protocol version is accepted:
     - `epoch < rlnCutoverEpoch`: accept ONLY `GROTH16_BN254_V1` against `GROTH16` leaves.
     - `epoch >= rlnCutoverEpoch` (or after a clean 3-epoch drain window `rlnCutoverEpoch + 2` to clear the `±1` epoch skew): accept ONLY `PQ_RLN_V2` against `PQ` leaves.
   - Never accept both versions for the same `(roomId, epoch)`.
2. **Versioned Proof Envelope & Normalized Share Columns:**
   - Wrap proofs in a discriminated union `{ version: 'groth16-bn254-v1' | 'pq-rln-v2', ... }` in `@ministryofmany/rln`.
   - Persist `shareX: String` and `shareY: String` (canonical field-element encoding — e.g., fixed-length hex for 254-bit `Fr`, 8×u32 BabyBear extension tuple, or 32-byte $\mathbb{F}_{2^{256}}$ hex) directly on `Message` and in Redis `eph:nul:<roomId>:<epoch>:<version>:<nullifier>`, so collision detection is independent of proof format and `Message` does not need to store 250+ KB proof blobs.
3. **One-Time Leaf Upgrade Coupled to `Membership.anonEpoch`:**
   - Existing `Membership.anonEpoch` (`schema.prisma:83`) already prevents unbounded replace-leaf-then-spam loops (audit finding C1).
   - A room upgrade from `V1` to `V2` issues at most **one** `PQ_RLN_V2` leaf per `ACTIVE` `Membership` (atomically revoking its `V1` leaf once the cutover epoch passes), ensuring a banned member (`status = BANNED`) can never re-register a PQ leaf.
4. **Cross-Room Secret Isolation Preserved:**
   - Recovering `s` via PQ Shamir slashing MUST only expose the per-room child secret derived via HKDF from the user's Ministry identity secret + `roomId` / `rlnIdentifier`, never the root secret or other rooms' keys.
