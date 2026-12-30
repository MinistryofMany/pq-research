# Candidate: Sylvanite (`anthropics/crypto-notes` — Note `000005-pq-voprf`)

## Overview & Mechanism

**Sylvanite** (published December 2026 in `anthropics/crypto-notes/notes/000005-pq-voprf`) is an experimental, two-message post-quantum OPRF / VOPRF / POPRF matching the **RFC 9497** message flow: one request from the client (`Minister`), one response from the server (`Signet`), under a published server key, with **no trusted setup** and **no per-client state**.

- **Underlying PRF:** Damgård's **power-residue PRF**, $x \mapsto \chi(k + x) = (k + x)^g \bmod p$, where $p = \ell g + 1$ is a 662-bit prime and $\ell \approx 2^{213}$ is the subgroup order.
- **Oblivious Evaluation:** Because $\chi$ is multiplicative, blinding is affine: the client computes $z = \mu(k + x)$ homomorphically from Signet's published Module-LWE encryption $\mathrm{Enc}(k)$ over the ring $R = \mathbb{Z}[Y]/(Y^{256}+1)$ using a ring element $t = 6 + Y - Y^{13} - Y^{85} - Y^{221} - Y^{233}$ of prime norm $p$ ($R/tR \cong \mathbb{F}_p$). Because ring representatives have small coefficients ($\le 5$), a **31-bit ciphertext modulus $q$** suffices for the 662-bit field. Signet decrypts $z$, returns $\chi(z)$, and Minister unblinds by dividing by $\chi(\mu)$.
- **Verifiability Mechanism (IMPORTANT DIFFERENCE FROM RFC 9497):** Signet sends **no cryptographic proof (no DLEQ)**. Instead, the client embeds **hidden check slots** inside the request and checks whether Signet answered the check slots consistently with the validated public key.
- **Implementation & Formalization:** Includes a paper (`sylvanite.pdf`), Rust crates (`core`, `bridge`, `tokens` Privacy Pass, `pw` password hardening, `wasm`), and 22 Lean 4 claims (`C1`–`C22`) proved via Aeneas Rust-to-Lean translation.

---

## Measured / Reported Performance & Sizes

- **Protocol interaction:** **2 messages (1 RTT)**, stateless server, no per-client session state (matches Signet's existing HTTP `/prf/eval` architecture).
- **Public key size:** **415 KB** (published by Signet and validated by Minister on startup/rotation).
- **Per-evaluation communication:** **62.5 KB** total (easily fits on Signet ↔ Minister LAN; exceeds Minister's current 8 KiB HTTP response cap, so the adapter cap must be raised).
- **Latency:** **Tens of milliseconds** per evaluation on server CPU (well within the 1 ms – 2.5 s registration budget).
- **Determinism:** Exact algebraic output $\chi(k + x) \bmod p$ with no LWE rounding-divergence ambiguity once decryption succeeds (exact homomorphic evaluation modulo $t$).
- **Output width:** 213-bit subgroup element hashed with the input via SHAKE256 to full 256–512-bit `N_dedup`.

---

## Where It Excels

1. **Exact RFC 9497 Interaction Shape:** Unlike 2PC-PRF (multi-round interactive) or threshold MPC (requires multi-server committee), Sylvanite is a drop-in **1-request / 1-response** stateless server protocol between Minister and Signet.
2. **Statistical Server-Side Blindness:** Privacy against a malicious Signet (once Minister validates the 415 KB public key) is **statistical in the Random Oracle Model**—it does not depend on any computational hardness assumption (so even a future break of Module-LWE does not retroactively deanonymize past blinded requests).
3. **Practical Server-to-Server Footprint:** 62.5 KB and tens of milliseconds are tiny compared to generic FHE AES/SHA evaluation (seconds to tens of seconds, megabytes of keys/ciphertexts) and far more compact than generic lattice-VOPRF ZK proofs.
4. **Working Rust + WASM Prototype & Fault-Check Design:** Comes with runnable Rust code (including a double-decryption fault-detection latch `C4` and a `wasm` crate), making it immediately benchmarkable as a research prototype.

---

## Where It Falls Short (Critical Security & Maturity Caveats)

1. **Significantly Weaker Verifiability Than RFC 9497 DLEQ ($2^{-39}$ Cheat Probability):**
   - Signet sends **no zero-knowledge proof of key consistency**.
   - A cheating Signet that substitutes a different key or returns a targeted bad value slips past the client's hidden check slots with probability **$2^{-39}$ per attempt**.
   - Worse, **this failure probability accumulates across all evaluations**, so Sylvanite's own `SOUNDNESS.md` requires deployments to **globally count and halt on rejected responses across all clients** (easy to enforce in Ministry's single-client Minister → Signet topology, but still far weaker than cryptographic 128-bit DLEQ soundness and vulnerable to subtle misconfiguration).
2. **Vacuous Concrete QROM Security Bound (Symbolic Software Critique + `SOUNDNESS.md`):**
   - Although Sylvanite targets NIST Category 3 and suggests rotating keys after $2^{55}$–$2^{63}$ requests, its own `SOUNDNESS.md` admits: *"With the estimated costs of attacks inserted, the QROM bounds on pseudorandomness and passwords become vacuous within the lifetime of a key."*
   - Independent analysis by Symbolic Software calculated that the Lean-proved QROM password-hardening bound becomes **vacuous after only $2^{16.3} \approx 80{,}700$ sessions** against a $2^{128}$ quantum attacker. (That is a proof-tightness gap rather than a known practical break, but it means the Lean proof does *not* actually deliver 128-bit QROM assurance at production scale.)
3. **Young, Less-Cryptanalyzed PRF Assumption:**
   - Security against malicious clients relies on **Damgård's power-residue PRF** (alongside Module-LWE), which has far less cryptanalytic scrutiny than AES or SHA-2/SHA-3.
   - The power-residue PRF is **broken under quantum superposition queries** (van Dam–Hallgren–Ip); security relies strictly on Signet answering only classical queries.
4. **Unaudited, Unstandardized, Unmaintained "As-Is" Release:**
   - Published in `anthropics/crypto-notes` with *"as is, without warranty of any kind; pull requests and issues will not be accepted."*
   - No NIST/CFRG standardization, no external cryptographer audit, and untranslated Rust glue (`sylvanite`, `wasm`, `ct`, RNG/locks/storage) is outside the Lean proofs.

---

## Phone & Browser Viability

- **Not required for Stage-1 Nullifiers:** Stage 1 runs strictly server-to-server (`Minister` ↔ `Signet`) on a private LAN.
- **If evaluated for Folder 07 (Privacy Pass tokens):** Sylvanite ships a `wasm` and `tokens` crate, and 62.5 KB / tens of ms is technically runnable in browsers, **but** its 415 KB public key per blog/issuer and $2^{-39}$ accumulating cheat probability (requiring a global client-wide reject counter—impossible across anonymous independent browser voters!) make it a poor fit for FreedInk's public anonymous voting.

---

## Custom Build & Audit Lift

- **If adopted as a starting reference:** Code already exists in Rust, **but** taking it anywhere near production would require an independent cryptographic audit of the power-residue PRF + Module-LWE parameters, formal review of the 26,870 lines of Lean definitions, hardening/auditing the untranslated Rust layer, and accepting (or replacing) the $2^{-39}$ cut-and-choose verifiability model (**~6–12+ months of external cryptographer review**, not merely LLM coding hours).
