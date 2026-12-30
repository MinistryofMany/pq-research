# Candidate: Noir + ProveKit RLN (`worldfnd/provekit` — Spartan + WHIR over 254-bit `Fr`)

## Overview
Adapt the existing experimental **`Rate-Limiting-Nullifier/rln.nr`** Noir circuit (ensuring pure hash-only Semaphore v3-style identity, depth-20 Merkle proof, `0 <= messageId < userMessageLimit`, and Shamir line $y = s + a_1 x \pmod{r}$) and run it on **ProveKit** (Spartan + WHIR) using the 254-bit scalar field `Fr` **purely arithmetically** (zero elliptic-curve operations).

## The Case For Noir + ProveKit RLN
- **Eliminates the small-field Shamir redesign completely:** Because Noir's native field `Fr` is already a single 254-bit prime field (~127-bit quantum secret search), the Shamir equation $y = s + a_1 x \pmod r$, non-zero $x$ check, and Discreetly's existing `shamirRecovery(x1, x2, y1, y2)` inversion math carry over with **zero extension-field complexity** and zero risk of limb zero-divisors.
- **Zero-knowledge hiding by default & audited v1 backend:** ProveKit hides witnesses by default, selects proved Johnson-bound 128-bit security + 10 grinding bits on `main`, and v1 was independently audited by Least Authority.
- **Maximum code & audit reuse:** Shares the exact same Noir/ProveKit/WASM toolchain as `ministry-pq-semaphore` (Folder 04 Option 1A), cutting custom Rust + Lean 4 work dramatically.
- **Proven low-RAM mobile execution:** Measured at ~145 MB RSS on a 2 GB Android phone and 1.20 s native on iPhone SE 3 for World's more complex credential circuit.

## Weaknesses, Risks & Honest Gaps
- **Proof size & mobile chat upload latency:** ProveKit proofs are large (~150 KB – 635 KB depending on circuit). In a real-time chat app on a congested 1 Mbps LTE connection, uploading a 500–600 KB proof adds ~4–5 seconds per message—even though Discreetly strips proofs before Redis fan-out. Persistent rooms storing full proofs in Postgres will also see 500×–3,000× larger `Message.proof` blobs unless Discreetly stores only verified `(x, y, nullifier)` after verification!
- **Interactive mobile *browser* chat latency unmeasured:** Native iPhone SE 3 (1.2 s) and 16-worker M4 Max Chrome (3.02 s) are not single-threaded iOS Safari! Without `SharedArrayBuffer` on Safari (remember: child iframes cannot self-isolate, and WebKit lacks `COEP: credentialless`), single-thread mobile Safari latency could exceed comfortable chat UX ceilings unless verified by prototype.
- **Compiled `.pkp` prover key download:** Clients must fetch and cache the sparse-R1CS `.pkp` payload (~1.5–10 MB).

## Custom Engineering & Lean 4 Effort (`ministry-pq-rln` Option 2A, sharing Lib 1A)
- **Code:** ~300–450 LOC Noir RLN circuit + ~1,500–2,200 LOC Rust Shamir/WASM/Discreetly adapter + ~500 LOC TS (**2,300–3,150 LOC** → **~20–35 frontier LLM hours**).
- **Lean 4:** ~1,800–3,000 LOC (Shamir recovery uniqueness theorem, non-zero $x$, quota range check → **~35–70 frontier LLM hours**).
- **Total:** **~55–105 frontier LLM hours**.
