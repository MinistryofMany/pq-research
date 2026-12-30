# Candidate Group: `anthropics/crypto-notes` Signature & Threshold Prototypes (`000001`, `000003`, `000006`, `000007`, `000008`)

This file evaluates the five signature-related notes in `anthropics/crypto-notes` against Folder 01's requirements for Minister's VC/OIDC signing (`#key-2` vault key and `#key-3` ephemeral web key). None of these are audited or standardized production libraries; they are evaluated here for completeness in the scorecard.

---

## 1. Threshold ML-DSA (`000001-threshold-ml-dsa`)

- **What it is:** A design-space study (35 worked-out designs, Rust prototypes, ~23,500 Lean theorems) for $t$-of-$n$ threshold signing that outputs an **unmodified FIPS 204 ML-DSA-65 signature** (so verifiers see a normal ML-DSA-65 JWS). Solves ML-DSA's rejection-sampling bottleneck via Moulin (masked scalar Gaussian check) and Gyre (public wrap-mod-$q$ check) circuits.
- **Ministry Fit:** Only relevant if Ministry replaces single-HSM AWS KMS custody for `#key-2` with distributed multi-party threshold custody without changing relying-party verifiers.
- **Numbers (running 17-of-25 example):**
  - Honest majority ($\le 8$ corrupt): **0.1–0.4 MB/signer**, **~0.1 s** (or tens of KB at seconds–minutes).
  - Dishonest majority (16 corrupt): **megabytes/signer** (or 20 KB via FHE at seconds + circular-security assumption).
  - **The note's own pragmatic benchmark:** Sending a **plain list of individual ML-DSA signatures** costs **3.3 KB/signer** with **zero interactive protocol and zero new assumptions**—and the note itself observes this is often the right choice.
- **Maturity & Caveats:** Unaudited research designs; many bounds are classical ROM or paper-argued; not compatible with AWS KMS FIPS 140-3 L3 HSM signing.

---

## 2. FAEST' + Potluck (`000006-faest`) & Threshold MQOM/SDitH (`000008-threshold-mpc-in-the-head`)

- **What it is:**
  - **FAEST v3** is a **NIST Round 3 additional-signature** candidate built purely from **AES + SHAKE** via VOLE-in-the-head (no lattices). At 128-bit security: **32 B public key**, **4.1–5.2 KB signatures** (or **3.5–4.2 KB** for Even–Mansour `FAEST-EM-128f`).
  - Note `000006` proposes **FAEST'**, moving the message hash to the last Fiat–Shamir challenge so almost all work runs offline as a **one-time presignature**; **Potluck** then does 2-of-3 threshold online signing in **0.1 s** (vs. 3.9–5.2 s for direct MPC of unmodified FAEST v3).
  - Note `000008` applies Potluck to **unmodified NIST Round 3 MQOM & SDitH** verifiers (2-of-3 MQOM presignature = **137 rounds / 10.5 MB per party**; 2-round online signing = ~2 KB/signer).
- **Ministry Fit:** Symmetric-only hedge if lattice assumptions (ML-DSA / FN-DSA) were ever broken, or future multi-party `#key-2` custody.
- **Caveats & Maturity:**
  - **Not yet standardized:** FAEST, MQOM, and SDitH are NIST Round 3 candidates (not FIPS standards; no RFC 9964 JOSE/COSE codepoints; no AWS KMS HSM support).
  - **Verifier break (`FAEST'`):** `FAEST'` alters the FAEST v3 verifier at 3 points, breaking compatibility with standard FAEST v3.
  - **Stateful presignature hazard:** Reusing a Potluck presignature leaks the key (re-introducing statefulness risk in containerized deployments), and `FAEST'` has higher fault-injection sensitivity.
  - **Proof gaps:** `000006` mixes fixed-hash MPC proofs with ROM single-signer proofs (random-oracle heuristic) and ideal-cipher assumptions for AES; `000008` proves **classical ROM bounds only** at Level 1.

---

## 3. Fast ML-KEM / ML-DSA (`000003`) & Verified ML-DSA (`000007`)

- **`000003-fast-mlkem-mldsa`:** Vectorized C + x86-64 (AVX2/AVX-512) / AArch64 (NEON) FIPS 203/204 implementation achieving **1.5×–2.4× speedup** over 25 libraries via multi-state Keccak stitching.
  - **Why NOT a drop-in for Ministry:** C + assembly only (no browser WASM); the Rust crate, CPU detection, and compiled C machine code are **unproved**; and hardware timing tests under `000015` observed **timing leakage on Apple M2 even with DIT enabled**.
- **`000007-verified-ml-dsa`:** Scalar ML-DSA-44/65/87 (~0.5 ms signing — **3.5–4× slower than AWS-LC**) with Lean proofs over x86-64 / AArch64 binaries.
  - **Why NOT a drop-in for Ministry:** Independent analysis (Symbolic Software) showed the concrete Lean security reduction costs ~$2^{165}$ field operations vs. ~$2^{112}$ brute force (**vacuous concrete bound**); its own `README.md` admits the x86-64 binaries **break one of the processor model's Ice Lake memory-reload rules**; and its ML-DSA-87 transcription refuses empty messages $M'$.

---

## Summary Verdict for Folder 01

- **Do not deploy** `000003` or `000007` over production, FIPS-validated/audited libraries (`AWS-LC`, `OpenSSL 3.5+`, `libcrux`, `ml-dsa` / `@noble/post-quantum`).
- Keep **`000001`** (threshold ML-DSA) and **`000006`/`000008`** (FAEST/MQOM/SDitH) strictly as **long-term research / NIST Round 3 watch items**—recognizing that single-key AWS KMS FIPS 140-3 L3 HSMs or simple multi-signature lists avoid the interactive complexity and presignature state risks.
