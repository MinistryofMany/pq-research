# Candidate 3: Genuine PQ Blind Signatures (Jeudy–Sanders CRYPTO 2025)

Reproducible build, verification, and benchmark harness for the upstream **Jeudy–Sanders CRYPTO 2025** lattice blind signature implementation ([`latticeblindsignature/lattice-blind-signature`](https://github.com/latticeblindsignature/lattice-blind-signature), `ePrint 2024/1289`: *"Improved Lattice Blind Signatures from Recycled Entropy"*), built cleanly against `FLINT 3.6.0`, `GMP`, and `MPFR` via `nix shell`.

## Files
- `bench_e2e.c` — Standalone end-to-end 3-move blind issuance, unblinding, positive/negative public verification, exact compressed & uncompressed wire-size calculator (matching upstream `scripts/parameters.py`), and Peak RSS (`VmHWM`) measurement harness.
- `build_and_bench.sh` — Reproducible Nix build and benchmark script (`nice -n 19`, `make -j 2`).
- `BENCHMARKS.md` — Full measured latency, wire-size, round-count, and memory results.

## Honest Assessment Against FreedInk Requirements

1. **Partial Blindness (`freedink-vote:<version_id>`): NOT natively supported.**
   - Jeudy–Sanders is a **standard (full) blind signature** over a 32-byte message `msg`, with no public metadata field.
   - To bind `version_id` publicly, Signet must generate a **separate keypair per `(group_id, version_id)`** and publish `pk_{group,version}` (**53.94 KiB**) in a Signet-signed manifest. Because `keygen` takes **~0.83–1.10 s** single-threaded, every new post revision incurs ~1 s server keygen and 54 KiB key publication.
2. **Concurrent One-More Unforgeability (ROS Resistance) & Security Level:**
   - The protocol is explicitly designed to resist concurrent ROS-style attacks up to $Q = 2^{32}$ issuances via stateful unique binary tags (`tag_gen`, Hamming weight 5), Encryption-to-the-Sky (`ct_t`), and two lattice NIZKs (`proof_1` during issuance, `proof_2` during unblinding/showing).
   - **Stateful signer hazard:** Signet must strictly enforce monotonic, never-reused tag generation across concurrent issuance sessions and crash/restart recovery; replaying a tag or accepting partial retries compromises one-more unforgeability.
   - **Classical vs. Quantum Security Margin:** Upstream `scripts/parameters.py` sets `QUANTUM = False` (targeting 128-bit *classical* CoreSVP hardness under `realistic_sieving` in the classical ROM; quantum CoreSVP is lower, ~115 bits, and no QROM reduction is given for the compact parameter set).
3. **Layering FreedInk Editable Votes:**
   - Instead of blinding a bare nonce, the voter generates an ephemeral **FIPS 204 ML-DSA-65** keypair `(pk_vote, sk_vote)` and obtains a blind signature on `msg = SHA-256("freedink-vote-pk:" || pk_vote)` (32 bytes).
   - **First Vote:** Voter submits `(bsig, pk_vote, vote, edit_seq=1, ML-DSA-65.Sign(sk_vote, ...))` (~47.4 KiB compressed / ~89 KiB uncompressed). FreedInk verifies `bsig_verify` offline (~103 ms) and registers `pk_vote` keyed by `(version_id, H(pk_vote))`.
   - **Vote Edit:** Voter signs `(version_id, new_vote, edit_seq)` with `sk_vote` (~0.25 ms sign, ~0.11 ms verify, 3.3 KiB) with zero lattice blind-signature re-proving.
4. **Deployment / Browser Portability Gap:**
   - Upstream is C11 academic research code tied to `FLINT` + `GMP` + `MPFR` + x86 `AES-NI`, with no audited Rust or browser WASM implementation, and wide rejection-sampling variance (`prove_1` ranges from 210 ms to 1,351 ms; `prove_2` ranges from 144 ms to 1,204 ms).
