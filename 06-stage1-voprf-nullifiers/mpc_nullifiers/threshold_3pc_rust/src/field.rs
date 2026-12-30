use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

/// Prime modulus `p = 2^256 - 587 = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdb5`.
/// Note `p % 3 == 2`, so `gcd(3, p - 1) == 1` and `x |-> x^3` is a bijection on `F_p` for MiMC-256.
pub const MODULUS_C: u64 = 587;
pub const MODULUS: [u64; 4] = [
    0xffff_ffff_ffff_fdb5,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// Canonical element of `F_p` stored in 4 little-endian 64-bit limbs, always in `[0, p - 1]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fp(pub [u64; 4]);

impl Fp {
    pub const ZERO: Fp = Fp([0, 0, 0, 0]);
    pub const ONE: Fp = Fp([1, 0, 0, 0]);

    #[inline]
    fn gte_modulus(a: &[u64; 4]) -> bool {
        if a[3] != MODULUS[3] {
            return a[3] > MODULUS[3];
        }
        if a[2] != MODULUS[2] {
            return a[2] > MODULUS[2];
        }
        if a[1] != MODULUS[1] {
            return a[1] > MODULUS[1];
        }
        a[0] >= MODULUS[0]
    }

    #[inline]
    fn sub_modulus_unchecked(a: [u64; 4]) -> [u64; 4] {
        // Subtracting p = 2^256 - 587 mod 2^256 is identical to adding 587 mod 2^256!
        let (l0, c0) = a[0].overflowing_add(MODULUS_C);
        let (l1, c1) = a[1].overflowing_add(u64::from(c0));
        let (l2, c2) = a[2].overflowing_add(u64::from(c1));
        let (l3, _) = a[3].overflowing_add(u64::from(c2));
        [l0, l1, l2, l3]
    }

    #[inline]
    fn reduce_once(a: [u64; 4]) -> Fp {
        if Self::gte_modulus(&a) {
            Fp(Self::sub_modulus_unchecked(a))
        } else {
            Fp(a)
        }
    }

    /// Reduce a 256-bit value + small carry `hi` (< 2^32) modulo `p = 2^256 - 587`.
    #[inline]
    fn reduce_with_carry(lo: [u64; 4], hi: u64) -> Fp {
        let add_c = (hi as u128) * (MODULUS_C as u128);
        let s0 = (lo[0] as u128) + (add_c & 0xffff_ffff_ffff_ffff);
        let c0 = (s0 >> 64) + (add_c >> 64);
        let s1 = (lo[1] as u128) + c0;
        let s2 = (lo[2] as u128) + (s1 >> 64);
        let s3 = (lo[3] as u128) + (s2 >> 64);
        let ov = (s3 >> 64) as u64;
        let mut r = [s0 as u64, s1 as u64, s2 as u64, s3 as u64];
        if ov > 0 {
            let extra = ov * MODULUS_C;
            let (l0, c0) = r[0].overflowing_add(extra);
            let (l1, c1) = r[1].overflowing_add(u64::from(c0));
            let (l2, c2) = r[2].overflowing_add(u64::from(c1));
            let (l3, _) = r[3].overflowing_add(u64::from(c2));
            r = [l0, l1, l2, l3];
        }
        Self::reduce_once(r)
    }

    #[inline]
    pub fn add(self, rhs: Fp) -> Fp {
        let s0 = (self.0[0] as u128) + (rhs.0[0] as u128);
        let s1 = (self.0[1] as u128) + (rhs.0[1] as u128) + (s0 >> 64);
        let s2 = (self.0[2] as u128) + (rhs.0[2] as u128) + (s1 >> 64);
        let s3 = (self.0[3] as u128) + (rhs.0[3] as u128) + (s2 >> 64);
        let carry = (s3 >> 64) as u64;
        Self::reduce_with_carry([s0 as u64, s1 as u64, s2 as u64, s3 as u64], carry)
    }

    #[inline]
    pub fn neg(self) -> Fp {
        if self == Fp::ZERO {
            return Fp::ZERO;
        }
        let (d0, b0) = MODULUS[0].overflowing_sub(self.0[0]);
        let (t1, b1a) = MODULUS[1].overflowing_sub(self.0[1]);
        let (d1, b1b) = t1.overflowing_sub(u64::from(b0));
        let (t2, b2a) = MODULUS[2].overflowing_sub(self.0[2]);
        let (d2, b2b) = t2.overflowing_sub(u64::from(b1a || b1b));
        let (t3, _) = MODULUS[3].overflowing_sub(self.0[3]);
        let (d3, _) = t3.overflowing_sub(u64::from(b2a || b2b));
        Fp([d0, d1, d2, d3])
    }

    #[inline]
    pub fn sub(self, rhs: Fp) -> Fp {
        self.add(rhs.neg())
    }

    /// Exact 256x256 -> 512 bit schoolbook multiplication + Solinas reduction mod `2^256 - 587`.
    #[inline]
    pub fn mul(self, rhs: Fp) -> Fp {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let v = (self.0[i] as u128) * (rhs.0[j] as u128)
                    + (prod[i + j] as u128)
                    + carry;
                prod[i + j] = v as u64;
                carry = v >> 64;
            }
            prod[i + 4] = carry as u64;
        }

        // Reduce hi * 2^256 + lo == hi * 587 + lo (mod p)
        let mut acc = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = (prod[i] as u128) + (prod[i + 4] as u128) * (MODULUS_C as u128) + carry;
            acc[i] = v as u64;
            carry = v >> 64;
        }
        Self::reduce_with_carry(acc, carry as u64)
    }

    #[inline]
    pub fn cube(self) -> Fp {
        let sq = self.mul(self);
        sq.mul(self)
    }

    pub fn from_bytes_le(bytes: &[u8; 32]) -> Fp {
        let limbs = [
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ];
        Self::reduce_once(limbs)
    }

    pub fn to_bytes_le(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.0[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.0[2].to_le_bytes());
        out[24..32].copy_from_slice(&self.0[3].to_le_bytes());
        out
    }

    /// Rejection-sample a uniform element in `F_p` (rejection prob < 2^-246).
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Fp {
        loop {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            let limbs = [
                u64::from_le_bytes(b[0..8].try_into().unwrap()),
                u64::from_le_bytes(b[8..16].try_into().unwrap()),
                u64::from_le_bytes(b[16..24].try_into().unwrap()),
                u64::from_le_bytes(b[24..32].try_into().unwrap()),
            ];
            if !Self::gte_modulus(&limbs) {
                return Fp(limbs);
            }
        }
    }

    /// Deterministically derive a uniform field element from a domain-separated SHA-256 hash.
    pub fn from_hash(domain: &[u8], data: &[u8], ctr: u64) -> Fp {
        let mut attempt = 0u32;
        loop {
            let mut h = Sha256::new();
            h.update(domain);
            h.update(data);
            h.update(ctr.to_le_bytes());
            h.update(attempt.to_le_bytes());
            attempt += 1;
            let b: [u8; 32] = h.finalize().into();
            let limbs = [
                u64::from_le_bytes(b[0..8].try_into().unwrap()),
                u64::from_le_bytes(b[8..16].try_into().unwrap()),
                u64::from_le_bytes(b[16..24].try_into().unwrap()),
                u64::from_le_bytes(b[24..32].try_into().unwrap()),
            ];
            if !Self::gte_modulus(&limbs) {
                return Fp(limbs);
            }
        }
    }
}

/// Number of MiMC-256 rounds for `p = 2^256 - 587`: `ceil(log_3(p)) = 162`.
pub const MIMC_ROUNDS: usize = 162;

/// Deterministic nothing-up-my-sleeve MiMC-256 round constants derived via SHA-256.
pub fn mimc_round_constants() -> Vec<Fp> {
    (0..MIMC_ROUNDS)
        .map(|r| {
            if r == 0 {
                Fp::ZERO
            } else {
                Fp::from_hash(b"minister-mimc256-rc-v1", b"p=2^256-587", r as u64)
            }
        })
        .collect()
}

/// Plaintext MiMC-256 PRF over `F_p` (`p = 2^256 - 587`, 162 rounds, `x^3` S-box):
/// `state_0 = x; for i in 0..162: state = (state + K + c_i)^3; return state + K`.
pub fn mimc256_eval(key: Fp, x: Fp, rcs: &[Fp]) -> Fp {
    let mut s = x;
    for &c in rcs {
        let t = s.add(key).add(c);
        s = t.cube();
    }
    s.add(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_fp_arithmetic_identities() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        // Check (p - 1) + 1 == 0 and (p - 1) * (p - 1) == 1
        let pm1 = Fp([MODULUS[0] - 1, MODULUS[1], MODULUS[2], MODULUS[3]]);
        assert_eq!(pm1.add(Fp::ONE), Fp::ZERO);
        assert_eq!(pm1.mul(pm1), Fp::ONE);
        assert_eq!(pm1.neg(), Fp::ONE);

        // Check distributivity & associativity on 200 random triples
        for _ in 0..200 {
            let a = Fp::random(&mut rng);
            let b = Fp::random(&mut rng);
            let c = Fp::random(&mut rng);
            assert_eq!(a.add(b).sub(b), a);
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
            assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
        }
    }
}
