use ascon_ring_vrf::{
    COIN_BYTES, Error, Output, Proof, PublicKey, RING_SIZE, Ring, SecretKey, Statement, Suite,
};

pub struct SemaphoreRingGroup {
    pub distinct_count: usize,
    pub ring: Ring,
}

impl SemaphoreRingGroup {
    /// Builds a fixed-1024 Ascon ring VRF group from `1..=1024` distinct member public keys.
    /// Per upstream `ascon-ring-vrf` design, groups smaller than 1,024 pad spare places
    /// by repeating the last member key.
    pub fn from_members(members: &[PublicKey]) -> Result<Self, Error> {
        if members.is_empty() || members.len() > RING_SIZE {
            return Err(Error::RingSize(members.len()));
        }
        let mut padded = Vec::with_capacity(RING_SIZE);
        padded.extend_from_slice(members);
        let pad_key = *members.last().unwrap();
        padded.resize(RING_SIZE, pad_key);
        Ok(Self {
            distinct_count: members.len(),
            ring: Ring::new(&padded)?,
        })
    }
}

pub fn prove_membership(
    sk: &SecretKey,
    group: &SemaphoreRingGroup,
    scope: &[u8],
    signal: &[u8],
    suite: Suite,
    coins: &[u8; COIN_BYTES],
) -> Result<(Output, [u8; Proof::BYTES]), Error> {
    let statement = Statement {
        suite,
        ring: &group.ring,
        input: scope,
        message: signal,
    };
    let proof = sk.prove(&statement, coins)?;
    let nullifier = sk.evaluate(scope);
    Ok((nullifier, proof.to_bytes()))
}

pub fn verify_membership(
    group: &SemaphoreRingGroup,
    scope: &[u8],
    signal: &[u8],
    suite: Suite,
    expected_nullifier: &[u8; 32],
    proof_bytes: &[u8],
) -> Result<Output, Error> {
    let proof = Proof::from_bytes(proof_bytes)?;
    let statement = Statement {
        suite,
        ring: &group.ring,
        input: scope,
        message: signal,
    };
    let output = proof.verify(&statement)?;
    if output.as_bytes() != expected_nullifier {
        return Err(Error::InvalidProof);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deterministic_key(seed_byte: u8, idx: u16) -> SecretKey {
        let mut raw = [0u8; SecretKey::BYTES];
        raw[0] = seed_byte;
        raw[1..3].copy_from_slice(&idx.to_le_bytes());
        for (i, b) in raw.iter_mut().enumerate().skip(3) {
            *b = seed_byte.wrapping_mul(31).wrapping_add(i as u8).wrapping_add((idx & 0xff) as u8);
        }
        SecretKey::from_bytes(&raw)
    }

    fn deterministic_coins(tag: u8) -> [u8; COIN_BYTES] {
        let mut coins = [0u8; COIN_BYTES];
        for (i, b) in coins.iter_mut().enumerate() {
            *b = tag.wrapping_mul(17).wrapping_add((i as u8).wrapping_mul(29));
        }
        coins
    }

    #[test]
    fn valid_membership_proofs_across_ring_sizes_and_suites() {
        let scope = b"ministry:freedink:poll-2026-q4";
        let signal = b"vote:option-a";

        for &size in &[16usize, 64, 256, 1024] {
            let sks: Vec<SecretKey> = (0..size)
                .map(|i| deterministic_key(0x42, i as u16))
                .collect();
            let pks: Vec<PublicKey> = sks.iter().map(SecretKey::public_key).collect();
            let group = SemaphoreRingGroup::from_members(&pks).unwrap();
            let prover_idx = size / 2;
            let prover_sk = &sks[prover_idx];

            for suite in [Suite::Aes, Suite::Shake] {
                let coins = deterministic_coins((size & 0xff) as u8 ^ (suite as u8));
                let (nullifier, proof_bytes) =
                    prove_membership(prover_sk, &group, scope, signal, suite, &coins).unwrap();
                assert_eq!(proof_bytes.len(), Proof::BYTES);
                let verified = verify_membership(
                    &group,
                    scope,
                    signal,
                    suite,
                    nullifier.as_bytes(),
                    &proof_bytes,
                )
                .unwrap();
                assert_eq!(verified, nullifier);
            }
        }
    }

    #[test]
    fn negative_cases_all_fail_verification() {
        let sks: Vec<SecretKey> = (0..64).map(|i| deterministic_key(0x11, i)).collect();
        let pks: Vec<PublicKey> = sks.iter().map(SecretKey::public_key).collect();
        let group = SemaphoreRingGroup::from_members(&pks).unwrap();

        let scope = b"ministry:deforum:thread-42";
        let signal = b"comment-sha256:abcdef";
        let coins = deterministic_coins(0x99);
        let (nullifier, proof_bytes) =
            prove_membership(&sks[7], &group, scope, signal, Suite::Shake, &coins).unwrap();

        // 1. Wrong scope
        assert!(
            verify_membership(
                &group,
                b"ministry:deforum:thread-43",
                signal,
                Suite::Shake,
                nullifier.as_bytes(),
                &proof_bytes
            )
            .is_err()
        );

        // 2. Wrong signal (message binding)
        assert!(
            verify_membership(
                &group,
                scope,
                b"comment-sha256:tampered",
                Suite::Shake,
                nullifier.as_bytes(),
                &proof_bytes
            )
            .is_err()
        );

        // 3. Wrong nullifier
        let mut bad_null = *nullifier.as_bytes();
        bad_null[0] ^= 0x01;
        assert!(
            verify_membership(
                &group,
                scope,
                signal,
                Suite::Shake,
                &bad_null,
                &proof_bytes
            )
            .is_err()
        );

        // 4. Wrong ring (different member set)
        let mut other_pks = pks.clone();
        other_pks[0] = deterministic_key(0x77, 999).public_key();
        let other_group = SemaphoreRingGroup::from_members(&other_pks).unwrap();
        assert!(
            verify_membership(
                &other_group,
                scope,
                signal,
                Suite::Shake,
                nullifier.as_bytes(),
                &proof_bytes
            )
            .is_err()
        );

        // 5. Wrong suite
        assert!(
            verify_membership(
                &group,
                scope,
                signal,
                Suite::Aes,
                nullifier.as_bytes(),
                &proof_bytes
            )
            .is_err()
        );

        // 6. Tampered proof bytes across distinct regions
        for &offset in &[0usize, 40, 100, 2170, 2240, 2400, 4100, 4410, 4425] {
            let mut tampered = proof_bytes;
            tampered[offset] ^= 0x01;
            assert!(
                verify_membership(
                    &group,
                    scope,
                    signal,
                    Suite::Shake,
                    nullifier.as_bytes(),
                    &tampered
                )
                .is_err(),
                "tampered proof at byte {offset} unexpectedly verified"
            );
        }

        // 7. Non-member cannot prove
        let outsider = deterministic_key(0xfe, 1234);
        assert!(prove_membership(&outsider, &group, scope, signal, Suite::Shake, &coins).is_err());
    }

    #[test]
    fn ascon_vrf_and_lattice_vrf_roundtrip_and_reject_tamper() {
        // Ascon VRF
        let ask = ascon_vrf::SecretKey::from_bytes(&[7u8; ascon_vrf::SecretKey::BYTES]);
        let (aout, aproof) = ask.prove(ascon_vrf::Params::Recommended, b"scope-1");
        let abytes = aproof.to_bytes();
        let apk = ascon_vrf::PublicKey::from_bytes(&ask.public_key().to_bytes());
        assert_eq!(
            apk.verify(
                b"scope-1",
                &ascon_vrf::Proof::from_bytes(ascon_vrf::Params::Recommended, &abytes).unwrap()
            )
            .unwrap(),
            aout
        );
        assert!(apk.verify(b"scope-2", &aproof).is_err());

        // Lattice VRF
        let lsk = lattice_vrf::SecretKey::from_seed(&[3u8; 32]);
        let lpk = lattice_vrf::PublicKey::from_bytes(lsk.public_key().as_bytes()).unwrap();
        let lproof = lsk.prove(b"scope-1", &[9u8; 32]).unwrap();
        let lbytes = lproof.to_bytes();
        let parsed = lattice_vrf::Proof::from_bytes(&lbytes).unwrap();
        assert_eq!(lpk.verify(b"scope-1", &parsed).unwrap(), lsk.evaluate(b"scope-1"));
        assert!(lpk.verify(b"scope-2", &parsed).is_err());
    }
}
