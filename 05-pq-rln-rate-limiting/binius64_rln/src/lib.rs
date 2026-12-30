use binius_circuits::sha256::sha256_fixed;
use binius_core::{constraint_system::ValueVec, word::Word};
use binius_field::{
    Field, Ghash128b, GhashSq256b, arithmetic_traits::InvertOrZero, field::ExtensionField,
};
use binius_frontend::{Circuit, CircuitBuilder, Wire};
use binius_hash::StdHashSuite;
use binius_prover::{OptimalPackedB128, Prover, zk_config::ZKProver};
use binius_transcript::{ProverTranscript, VerifierTranscript};
use binius_verifier::{Verifier, config::StdChallenger, zk_config::ZKVerifier};
use rand::CryptoRng;
use sha2::{Digest, Sha256};

pub const MERKLE_DEPTH: usize = 20;

const DOMAIN_ID_W0: u32 = u32::from_be_bytes(*b"rln_");
const DOMAIN_ID_W1: u32 = u32::from_be_bytes(*b"id\0\0");
const DOMAIN_RATE_W0: u32 = u32::from_be_bytes(*b"rln_");
const DOMAIN_RATE_W1: u32 = u32::from_be_bytes(*b"rate");
const DOMAIN_NODE_W0: u32 = u32::from_be_bytes(*b"rln_");
const DOMAIN_NODE_W1: u32 = u32::from_be_bytes(*b"node");
const DOMAIN_A1_W0: u32 = u32::from_be_bytes(*b"rln_");
const DOMAIN_A1_W1: u32 = u32::from_be_bytes(*b"a1\0\0");
const DOMAIN_NULL_W0: u32 = u32::from_be_bytes(*b"rln_");
const DOMAIN_NULL_W1: u32 = u32::from_be_bytes(*b"null");

/// Canonical mapping from 32 bytes to a single element of GF(2^256) = GhashSq256b
/// = F_{2^128}[Y] / (Y^2 + X*Y + X), where F_{2^128} = F_2[X] / (X^128 + X^7 + X^2 + X + 1).
pub fn bytes32_to_gf256(bytes: &[u8; 32]) -> GhashSq256b {
    let a0_lo = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
    let a0_hi = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    let a1_lo = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
    let a1_hi = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
    let a0 = (a0_lo as u128) | ((a0_hi as u128) << 64);
    let a1 = (a1_lo as u128) | ((a1_hi as u128) << 64);
    <GhashSq256b as ExtensionField<Ghash128b>>::from_bases([Ghash128b::new(a0), Ghash128b::new(a1)])
}

/// Canonical inverse mapping from GF(2^256) = GhashSq256b back to 32 bytes.
pub fn gf256_to_bytes32(elem: GhashSq256b) -> [u8; 32] {
    let a0 = u128::from(<GhashSq256b as ExtensionField<Ghash128b>>::get_base(&elem, 0));
    let a1 = u128::from(<GhashSq256b as ExtensionField<Ghash128b>>::get_base(&elem, 1));
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&(a0 as u64).to_be_bytes());
    out[8..16].copy_from_slice(&((a0 >> 64) as u64).to_be_bytes());
    out[16..24].copy_from_slice(&(a1 as u64).to_be_bytes());
    out[24..32].copy_from_slice(&((a1 >> 64) as u64).to_be_bytes());
    out
}

/// Shamir share y = s + a1 * x in GF(2^256) (addition is XOR, multiplication is GhashSq256b).
pub fn gf256_shamir_eval(s: &[u8; 32], a1: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
    let s_k = bytes32_to_gf256(s);
    let a1_k = bytes32_to_gf256(a1);
    let x_k = bytes32_to_gf256(x);
    gf256_to_bytes32(s_k + a1_k * x_k)
}

/// Discreetly server Shamir slashing recovery over GF(2^256):
///   s_recovered = y1 - x1 * (y2 - y1) * (x2 - x1)^{-1}
/// (in characteristic 2, subtraction and addition are both XOR).
pub fn slash_recover_secret(
    x1: &[u8; 32],
    y1: &[u8; 32],
    x2: &[u8; 32],
    y2: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    let x1_k = bytes32_to_gf256(x1);
    let y1_k = bytes32_to_gf256(y1);
    let x2_k = bytes32_to_gf256(x2);
    let y2_k = bytes32_to_gf256(y2);
    let dx = x2_k - x1_k;
    if dx == GhashSq256b::ZERO {
        return Err("duplicate x: replay, not a slashing collision");
    }
    let dx_inv = dx.invert_or_zero();
    let slope = (y2_k - y1_k) * dx_inv;
    let s_recovered = y1_k - x1_k * slope;
    Ok(gf256_to_bytes32(s_recovered))
}

pub fn hash_identity_commitment(s: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rln_id\0\0");
    h.update(s);
    h.finalize().into()
}

pub fn hash_rate_commitment(id_comm: &[u8; 32], user_message_limit: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rln_rate");
    h.update(id_comm);
    h.update(user_message_limit.to_be_bytes());
    h.finalize().into()
}

pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rln_node");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn hash_slope_a1(s: &[u8; 32], external_nullifier: &[u8; 32], message_id: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rln_a1\0\0");
    h.update(s);
    h.update(external_nullifier);
    h.update(message_id.to_be_bytes());
    h.finalize().into()
}

pub fn hash_nullifier(a1: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"rln_null");
    h.update(a1);
    h.finalize().into()
}

pub fn hash_signal_nonzero(msg: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ministry-rln-signal-gf256:");
    h.update(msg);
    let mut out: [u8; 32] = h.finalize().into();
    if out == [0u8; 32] {
        out[0] = 1;
    }
    out
}

pub fn bytes32_to_be_u32_words(bytes: &[u8; 32]) -> [Word; 8] {
    core::array::from_fn(|i| {
        let w = u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
        Word(w as u64)
    })
}

#[derive(Clone, Debug)]
pub struct RlnWitnessInput {
    pub s: [u8; 32],
    pub user_message_limit: u64,
    pub message_id: u64,
    pub siblings: [[u8; 32]; MERKLE_DEPTH],
    pub leaf_index: u64,
    pub external_nullifier: [u8; 32],
    pub x: [u8; 32],
    pub root: [u8; 32],
    pub nullifier: [u8; 32],
    pub y: [u8; 32],
    pub rate_commitment: [u8; 32],
}

impl RlnWitnessInput {
    pub fn build_valid(
        s: [u8; 32],
        user_message_limit: u64,
        message_id: u64,
        external_nullifier: [u8; 32],
        x: [u8; 32],
        leaf_index: u64,
    ) -> Result<Self, &'static str> {
        if message_id >= user_message_limit {
            return Err("quota violation: message_id >= user_message_limit");
        }
        if x == [0u8; 32] {
            return Err("invalid signal: x == 0 in GF(2^256)");
        }
        Ok(Self::build_unchecked(
            s,
            user_message_limit,
            message_id,
            external_nullifier,
            x,
            leaf_index,
        ))
    }

    pub fn build_unchecked(
        s: [u8; 32],
        user_message_limit: u64,
        message_id: u64,
        external_nullifier: [u8; 32],
        x: [u8; 32],
        leaf_index: u64,
    ) -> Self {
        let mut siblings = [[0u8; 32]; MERKLE_DEPTH];
        for (lvl, sib) in siblings.iter_mut().enumerate() {
            let mut h = Sha256::new();
            h.update(b"binius64-rln-sibling");
            h.update((lvl as u64).to_le_bytes());
            *sib = h.finalize().into();
        }
        let id_comm = hash_identity_commitment(&s);
        let rate_commitment = hash_rate_commitment(&id_comm, user_message_limit);
        let mut cur = rate_commitment;
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right = ((leaf_index >> lvl) & 1) == 1;
            cur = if is_right {
                hash_node(sib, &cur)
            } else {
                hash_node(&cur, sib)
            };
        }
        let a1 = hash_slope_a1(&s, &external_nullifier, message_id);
        let nullifier = hash_nullifier(&a1);
        let y = gf256_shamir_eval(&s, &a1, &x);
        Self {
            s,
            user_message_limit,
            message_id,
            siblings,
            leaf_index,
            external_nullifier,
            x,
            root: cur,
            nullifier,
            y,
            rate_commitment,
        }
    }

    pub fn public_inout_words(&self) -> Vec<Word> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.root));
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.external_nullifier));
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.nullifier));
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.x));
        out.extend_from_slice(&bytes32_to_be_u32_words(&self.y));
        out
    }
}

/// Pack 8 x 32-bit big-endian wires (each with high 32 bits == 0) into 4 x 64-bit wires
/// matching `bytes32_to_gf256`: `[a0_lo, a0_hi, a1_lo, a1_hi]`.
fn pack_u32x8_to_gf256(b: &CircuitBuilder, w: &[Wire; 8]) -> [Wire; 4] {
    [
        b.bxor(b.shl(w[0], 32), w[1]),
        b.bxor(b.shl(w[2], 32), w[3]),
        b.bxor(b.shl(w[4], 32), w[5]),
        b.bxor(b.shl(w[6], 32), w[7]),
    ]
}

/// Exact multiplication in GF(2^256) = GhashSq256b = F_{2^128}[Y] / (Y^2 + X*Y + X)
/// using 4 native Binius64 `bmul` (GF(2^128) GHASH) gates via Karatsuba over Y:
///   t0 = a0 * b0
///   t2 = a1 * b1
///   t1 = (a0 ^ a1) * (b0 ^ b1)
///   xt2 = X * t2        (X = 0x02 in Ghash128b)
///   z0 = t0 ^ xt2
///   z1 = z0 ^ t1 ^ t2
fn gf256_mul_circuit(b: &CircuitBuilder, a: [Wire; 4], rhs: [Wire; 4]) -> [Wire; 4] {
    let [a0_lo, a0_hi, a1_lo, a1_hi] = a;
    let [b0_lo, b0_hi, b1_lo, b1_hi] = rhs;

    let (t0_lo, t0_hi) = b.bmul(a0_lo, a0_hi, b0_lo, b0_hi);
    let (t2_lo, t2_hi) = b.bmul(a1_lo, a1_hi, b1_lo, b1_hi);

    let sa_lo = b.bxor(a0_lo, a1_lo);
    let sa_hi = b.bxor(a0_hi, a1_hi);
    let sb_lo = b.bxor(b0_lo, b1_lo);
    let sb_hi = b.bxor(b0_hi, b1_hi);
    let (t1_lo, t1_hi) = b.bmul(sa_lo, sa_hi, sb_lo, sb_hi);

    let ghash_x_lo = b.add_constant_64(2);
    let ghash_x_hi = b.add_constant_64(0);
    let (xt2_lo, xt2_hi) = b.bmul(t2_lo, t2_hi, ghash_x_lo, ghash_x_hi);

    let z0_lo = b.bxor(t0_lo, xt2_lo);
    let z0_hi = b.bxor(t0_hi, xt2_hi);
    let z1_lo = b.bxor(b.bxor(z0_lo, t1_lo), t2_lo);
    let z1_hi = b.bxor(b.bxor(z0_hi, t1_hi), t2_hi);
    [z0_lo, z0_hi, z1_lo, z1_hi]
}

pub struct RlnSha256Circuit {
    pub circuit: Circuit,
    pub root: [Wire; 8],
    pub external_nullifier: [Wire; 8],
    pub nullifier: [Wire; 8],
    pub x: [Wire; 8],
    pub y: [Wire; 8],
    pub s: [Wire; 8],
    pub user_message_limit: Wire,
    pub message_id: Wire,
    pub siblings: [[Wire; 8]; MERKLE_DEPTH],
    pub path_bits: Wire,
}

impl RlnSha256Circuit {
    pub fn build() -> Self {
        let builder = CircuitBuilder::new();
        let zero = builder.add_constant(Word::ZERO);
        let mask_u32 = builder.add_constant_64(0xffff_ffff);

        // Public inputs (40 words: 8 x 32-bit BE words each for root, external_nullifier, nullifier, x, y)
        let root: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());
        let external_nullifier: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());
        let nullifier: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());
        let x: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());
        let y: [Wire; 8] = core::array::from_fn(|_| builder.add_inout());

        // Private witnesses
        let s: [Wire; 8] = core::array::from_fn(|_| builder.add_witness());
        let user_message_limit = builder.add_witness();
        let message_id = builder.add_witness();
        let siblings: [[Wire; 8]; MERKLE_DEPTH] =
            core::array::from_fn(|_| core::array::from_fn(|_| builder.add_witness()));
        let path_bits = builder.add_witness();

        // Enforce 32-bit word precondition (high 32 bits == 0) on all 32-bit BE inputs
        for (label, arr) in [
            ("root", &root),
            ("ext_null", &external_nullifier),
            ("nullifier", &nullifier),
            ("x", &x),
            ("y", &y),
            ("s", &s),
        ] {
            for (i, &w) in arr.iter().enumerate() {
                builder.assert_eq(format!("{label}_u32[{i}]"), builder.shr(w, 32), zero);
            }
        }
        for (lvl, sib) in siblings.iter().enumerate() {
            for (i, &w) in sib.iter().enumerate() {
                builder.assert_eq(format!("sib_u32[{lvl}][{i}]"), builder.shr(w, 32), zero);
            }
        }

        // 1. Multi-message quota enforcement: 0 <= message_id < user_message_limit (64-bit unsigned)
        let quota_ok = builder.icmp_ult(message_id, user_message_limit);
        builder.assert_true("quota_message_id_lt_limit", quota_ok);

        // Split u64 user_message_limit and message_id into big-endian 32-bit words (high 32 bits == 0)
        let limit_hi = builder.shr(user_message_limit, 32);
        let limit_lo = builder.band(user_message_limit, mask_u32);
        let msg_id_hi = builder.shr(message_id, 32);
        let msg_id_lo = builder.band(message_id, mask_u32);

        // 2. Identity commitment: SHA256("rln_id\0\0" || s) [40 bytes -> 1 compression block]
        let mut id_msg = Vec::with_capacity(10);
        id_msg.push(builder.add_constant(Word(DOMAIN_ID_W0 as u64)));
        id_msg.push(builder.add_constant(Word(DOMAIN_ID_W1 as u64)));
        id_msg.extend_from_slice(&s);
        let id_comm = sha256_fixed(&builder.subcircuit("identity_commitment"), &id_msg, 40);

        // 3. Rate commitment: SHA256("rln_rate" || id_comm || user_message_limit_be64) [48 bytes -> 1 block]
        let mut rate_msg = Vec::with_capacity(12);
        rate_msg.push(builder.add_constant(Word(DOMAIN_RATE_W0 as u64)));
        rate_msg.push(builder.add_constant(Word(DOMAIN_RATE_W1 as u64)));
        rate_msg.extend_from_slice(&id_comm);
        rate_msg.push(limit_hi);
        rate_msg.push(limit_lo);
        let mut cur = sha256_fixed(&builder.subcircuit("rate_commitment"), &rate_msg, 48);

        // 4. Depth-20 Merkle inclusion proof: SHA256("rln_node" || left || right) [72 bytes -> 2 blocks each]
        let node_tag0 = builder.add_constant(Word(DOMAIN_NODE_W0 as u64));
        let node_tag1 = builder.add_constant(Word(DOMAIN_NODE_W1 as u64));
        for (lvl, sib) in siblings.iter().enumerate() {
            let is_right_msb = builder.shl(path_bits, (Word::BITS - 1 - lvl) as u32);
            let mut node_msg = Vec::with_capacity(18);
            node_msg.push(node_tag0);
            node_msg.push(node_tag1);
            for w in 0..8 {
                node_msg.push(builder.select(is_right_msb, sib[w], cur[w]));
            }
            for w in 0..8 {
                node_msg.push(builder.select(is_right_msb, cur[w], sib[w]));
            }
            cur = sha256_fixed(&builder.subcircuit(format!("merkle_lvl_{lvl}")), &node_msg, 72);
        }
        for w in 0..8 {
            builder.assert_eq(format!("root[{w}]"), cur[w], root[w]);
        }

        // 5. Slope a1 = SHA256("rln_a1\0\0" || s || external_nullifier || message_id_be64) [80 bytes -> 2 blocks]
        let mut a1_msg = Vec::with_capacity(20);
        a1_msg.push(builder.add_constant(Word(DOMAIN_A1_W0 as u64)));
        a1_msg.push(builder.add_constant(Word(DOMAIN_A1_W1 as u64)));
        a1_msg.extend_from_slice(&s);
        a1_msg.extend_from_slice(&external_nullifier);
        a1_msg.push(msg_id_hi);
        a1_msg.push(msg_id_lo);
        let a1 = sha256_fixed(&builder.subcircuit("slope_a1"), &a1_msg, 80);

        // 6. Internal nullifier: SHA256("rln_null" || a1) [40 bytes -> 1 block]
        let mut null_msg = Vec::with_capacity(10);
        null_msg.push(builder.add_constant(Word(DOMAIN_NULL_W0 as u64)));
        null_msg.push(builder.add_constant(Word(DOMAIN_NULL_W1 as u64)));
        null_msg.extend_from_slice(&a1);
        let computed_null = sha256_fixed(&builder.subcircuit("nullifier"), &null_msg, 40);
        for w in 0..8 {
            builder.assert_eq(format!("nullifier[{w}]"), computed_null[w], nullifier[w]);
        }

        // 7. Explicit x != 0 in GF(2^256)
        let x_gf = pack_u32x8_to_gf256(&builder, &x);
        let x_or_lo = builder.bor(x_gf[0], x_gf[1]);
        let x_or_hi = builder.bor(x_gf[2], x_gf[3]);
        let x_or_all = builder.bor(x_or_lo, x_or_hi);
        builder.assert_non_zero("x_nonzero_gf256", x_or_all);

        // 8. Shamir line over ONE TRUE 256-bit binary field GF(2^256) = GhashSq256b:
        //    y = s XOR (a1 * x)
        let s_gf = pack_u32x8_to_gf256(&builder, &s);
        let a1_gf = pack_u32x8_to_gf256(&builder, &a1);
        let y_gf = pack_u32x8_to_gf256(&builder, &y);
        let prod_gf = gf256_mul_circuit(&builder.subcircuit("gf256_mul"), a1_gf, x_gf);
        for i in 0..4 {
            let expected_y = builder.bxor(s_gf[i], prod_gf[i]);
            builder.assert_eq(format!("shamir_y_gf256[{i}]"), expected_y, y_gf[i]);
        }

        let circuit = builder.build();
        Self {
            circuit,
            root,
            external_nullifier,
            nullifier,
            x,
            y,
            s,
            user_message_limit,
            message_id,
            siblings,
            path_bits,
        }
    }

    pub fn populate_witness(&self, input: &RlnWitnessInput) -> Result<ValueVec, String> {
        let mut filler = self.circuit.new_witness_filler();
        let root_w = bytes32_to_be_u32_words(&input.root);
        let ext_w = bytes32_to_be_u32_words(&input.external_nullifier);
        let null_w = bytes32_to_be_u32_words(&input.nullifier);
        let x_w = bytes32_to_be_u32_words(&input.x);
        let y_w = bytes32_to_be_u32_words(&input.y);
        let s_w = bytes32_to_be_u32_words(&input.s);

        for i in 0..8 {
            filler[self.root[i]] = root_w[i];
            filler[self.external_nullifier[i]] = ext_w[i];
            filler[self.nullifier[i]] = null_w[i];
            filler[self.x[i]] = x_w[i];
            filler[self.y[i]] = y_w[i];
            filler[self.s[i]] = s_w[i];
        }
        filler[self.user_message_limit] = Word(input.user_message_limit);
        filler[self.message_id] = Word(input.message_id);
        for (lvl, sib) in input.siblings.iter().enumerate() {
            let sib_w = bytes32_to_be_u32_words(sib);
            for i in 0..8 {
                filler[self.siblings[lvl][i]] = sib_w[i];
            }
        }
        filler[self.path_bits] = Word(input.leaf_index);

        self.circuit
            .populate_wire_witness(&mut filler)
            .map_err(|e| format!("populate_wire_witness: {e}"))?;
        let witness = filler.into_value_vec();
        self.circuit
            .constraint_system()
            .verify(&witness)
            .map_err(|e| format!("constraint_system verify: {e}"))?;
        Ok(witness)
    }
}

pub type StdZKVerifier = ZKVerifier<StdHashSuite>;
pub type StdZKProver = ZKProver<OptimalPackedB128, StdHashSuite>;
pub type StdNonZKVerifier = Verifier<StdHashSuite>;
pub type StdNonZKProver = Prover<OptimalPackedB128, StdHashSuite>;

pub fn setup_zk(
    circuit: &RlnSha256Circuit,
    log_inv_rate: usize,
) -> (StdZKVerifier, StdZKProver) {
    let cs = circuit.circuit.constraint_system().clone();
    let verifier = StdZKVerifier::setup(cs, log_inv_rate).expect("ZKVerifier::setup");
    let prover = StdZKProver::setup(&verifier).expect("ZKProver::setup");
    (verifier, prover)
}

pub fn prove_zk(
    prover: &StdZKProver,
    witness: &ValueVec,
    context: &[u8],
    rng: impl CryptoRng,
) -> Vec<u8> {
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover
        .prove_sig(witness, context, rng, &mut transcript)
        .expect("ZKProver::prove_sig");
    transcript.finalize()
}

pub fn verify_zk(
    verifier: &StdZKVerifier,
    public_words: &[Word],
    context: &[u8],
    proof_bytes: &[u8],
) -> Result<(), String> {
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof_bytes.to_vec());
    verifier
        .verify_sig(public_words, context, &mut transcript)
        .map_err(|e| format!("verify_sig: {e}"))?;
    transcript
        .finalize()
        .map_err(|e| format!("transcript finalize: {e}"))?;
    Ok(())
}

pub fn setup_non_zk(
    circuit: &RlnSha256Circuit,
    log_inv_rate: usize,
) -> (StdNonZKVerifier, StdNonZKProver) {
    let cs = circuit.circuit.constraint_system().clone();
    let verifier = StdNonZKVerifier::setup(cs, log_inv_rate).expect("Verifier::setup");
    let prover = StdNonZKProver::setup(verifier.clone()).expect("Prover::setup");
    (verifier, prover)
}

pub fn prove_non_zk(prover: &StdNonZKProver, witness: &ValueVec) -> Vec<u8> {
    let mut transcript = ProverTranscript::new(StdChallenger::default());
    prover
        .prove(witness, &mut transcript)
        .expect("Prover::prove");
    transcript.finalize()
}

pub fn verify_non_zk(
    verifier: &StdNonZKVerifier,
    public_words: &[Word],
    proof_bytes: &[u8],
) -> Result<(), String> {
    let mut transcript = VerifierTranscript::new(StdChallenger::default(), proof_bytes.to_vec());
    verifier
        .verify(public_words, &mut transcript)
        .map_err(|e| format!("verify: {e}"))?;
    transcript
        .finalize()
        .map_err(|e| format!("transcript finalize: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn gf256_roundtrip_and_inversion_exact() {
        let a = hash_signal_nonzero(b"gf256-a");
        let b = hash_signal_nonzero(b"gf256-b");
        let a_k = bytes32_to_gf256(&a);
        assert_eq!(gf256_to_bytes32(a_k), a);
        let a_inv = a_k.invert_or_zero();
        assert_eq!(a_k * a_inv, GhashSq256b::ONE);

        // Shamir line algebra sanity check
        let s = hash_signal_nonzero(b"secret-s");
        let a1 = hash_signal_nonzero(b"slope-a1");
        let y1 = gf256_shamir_eval(&s, &a1, &a);
        let y2 = gf256_shamir_eval(&s, &a1, &b);
        let recovered = slash_recover_secret(&a, &y1, &b, &y2).expect("recover");
        assert_eq!(recovered, s);
        assert!(slash_recover_secret(&a, &y1, &a, &y1).is_err());
    }

    #[test]
    fn zk_end_to_end_slashing_and_negative_tests() {
        let rln = RlnSha256Circuit::build();
        let s = hash_signal_nonzero(b"discreetly-binius64-alice-secret");
        let user_message_limit = 4u64;
        let message_id = 3u64; // valid: 0 <= 3 < 4
        let ext_null = hash_signal_nonzero(b"room-42:epoch-1700000");
        let x1 = hash_signal_nonzero(b"first message in slot 3");
        let x2 = hash_signal_nonzero(b"second spam message in slot 3");
        assert_ne!(x1, x2);

        let leaf_index = 0b10101_11001_00110_10110u64;
        let in1 =
            RlnWitnessInput::build_valid(s, user_message_limit, message_id, ext_null, x1, leaf_index)
                .expect("valid input 1");
        let in2 =
            RlnWitnessInput::build_valid(s, user_message_limit, message_id, ext_null, x2, leaf_index)
                .expect("valid input 2");
        assert_eq!(in1.nullifier, in2.nullifier);
        assert_eq!(in1.root, in2.root);
        assert_eq!(in1.rate_commitment, in2.rate_commitment);

        let wit1 = rln.populate_witness(&in1).expect("valid witness 1");
        let wit2 = rln.populate_witness(&in2).expect("valid witness 2");
        let pub1 = in1.public_inout_words();
        let pub2 = in2.public_inout_words();
        assert_eq!(pub1.as_slice(), wit1.inout());
        assert_eq!(pub2.as_slice(), wit2.inout());

        let (verifier, prover) = setup_zk(&rln, 1);
        let ctx = b"discreetly-pq-rln-gf256-v1";
        let proof1 = prove_zk(&prover, &wit1, ctx, StdRng::seed_from_u64(0xdead_beef_0001));
        let proof2 = prove_zk(&prover, &wit2, ctx, StdRng::seed_from_u64(0xdead_beef_0002));

        // Positive verification of both proofs
        verify_zk(&verifier, &pub1, ctx, &proof1).expect("valid ZK proof 1 must verify");
        verify_zk(&verifier, &pub2, ctx, &proof2).expect("valid ZK proof 2 must verify");

        // === MANDATORY END-TO-END SLASHING RECOVERY TEST ===
        let s_recovered =
            slash_recover_secret(&in1.x, &in1.y, &in2.x, &in2.y).expect("slashing recovery");
        assert_eq!(s_recovered, s, "recovered secret must equal s in GF(2^256)");
        let id_comm_rec = hash_identity_commitment(&s_recovered);
        let rate_comm_rec = hash_rate_commitment(&id_comm_rec, user_message_limit);
        assert_eq!(
            rate_comm_rec, in1.rate_commitment,
            "H(H(s_recovered), userMessageLimit) must match rateCommitment leaf"
        );

        // === NEGATIVE TESTS ===
        // 1. Quota violation: messageId == userMessageLimit fails constraint satisfaction
        let quota_bad = RlnWitnessInput::build_unchecked(
            s,
            user_message_limit,
            user_message_limit,
            ext_null,
            x1,
            leaf_index,
        );
        assert!(
            rln.populate_witness(&quota_bad).is_err(),
            "messageId >= userMessageLimit must fail circuit constraints"
        );

        // 2. Quota violation: userMessageLimit == 0 fails constraint satisfaction
        let zero_lim = RlnWitnessInput::build_unchecked(s, 0, 0, ext_null, x1, leaf_index);
        assert!(
            rln.populate_witness(&zero_lim).is_err(),
            "userMessageLimit == 0 must fail circuit constraints"
        );

        // 3. Forbidden x == 0 in GF(2^256) fails constraint satisfaction
        let zero_x = RlnWitnessInput::build_unchecked(
            s,
            user_message_limit,
            0,
            ext_null,
            [0u8; 32],
            leaf_index,
        );
        assert!(
            rln.populate_witness(&zero_x).is_err(),
            "x == 0 must fail circuit constraints"
        );

        // 4. Wrong Merkle root rejected by verifier
        let mut bad_root = pub1.clone();
        bad_root[0] = Word(bad_root[0].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_root, ctx, &proof1).is_err());

        // 5. Wrong externalNullifier rejected by verifier
        let mut bad_ext = pub1.clone();
        bad_ext[8] = Word(bad_ext[8].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_ext, ctx, &proof1).is_err());

        // 6. Wrong nullifier rejected by verifier
        let mut bad_null = pub1.clone();
        bad_null[16] = Word(bad_null[16].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_null, ctx, &proof1).is_err());

        // 7. Tampered x rejected by verifier
        let mut bad_x = pub1.clone();
        bad_x[24] = Word(bad_x[24].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_x, ctx, &proof1).is_err());

        // 8. Tampered y rejected by verifier
        let mut bad_y = pub1.clone();
        bad_y[32] = Word(bad_y[32].0 ^ 1);
        assert!(verify_zk(&verifier, &bad_y, ctx, &proof1).is_err());

        // 9. Tampered proof bytes rejected by verifier
        for &offset in &[0usize, 32, proof1.len() / 2, proof1.len() - 1] {
            let mut tampered = proof1.clone();
            tampered[offset] ^= 0x01;
            assert!(
                verify_zk(&verifier, &pub1, ctx, &tampered).is_err(),
                "tampered proof at byte {offset} unexpectedly verified"
            );
        }

        // 10. Truncated proof rejected by verifier
        assert!(verify_zk(&verifier, &pub1, ctx, &proof1[..proof1.len() - 16]).is_err());
    }

    #[test]
    fn non_zk_baseline_positive_and_negative() {
        let rln = RlnSha256Circuit::build();
        let s = hash_signal_nonzero(b"nonzk-secret");
        let ext_null = hash_signal_nonzero(b"nonzk-ext");
        let x = hash_signal_nonzero(b"nonzk-signal");
        let input = RlnWitnessInput::build_valid(s, 3, 1, ext_null, x, 12345).expect("valid");
        let witness = rln.populate_witness(&input).expect("witness");
        let pub_words = input.public_inout_words();

        let (verifier, prover) = setup_non_zk(&rln, 1);
        let proof = prove_non_zk(&prover, &witness);
        verify_non_zk(&verifier, &pub_words, &proof).expect("valid non-ZK proof must verify");

        let mut bad_y = pub_words.clone();
        bad_y[39] = Word(bad_y[39].0 ^ 1);
        assert!(verify_non_zk(&verifier, &bad_y, &proof).is_err());

        let mut tampered = proof.clone();
        tampered[proof.len() / 2] ^= 0x80;
        assert!(verify_non_zk(&verifier, &pub_words, &tampered).is_err());
    }
}
