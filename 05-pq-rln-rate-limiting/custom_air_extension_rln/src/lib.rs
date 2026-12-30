pub mod configs;
pub mod rln_air;

#[cfg(test)]
mod tests {
    use p3_baby_bear::BabyBear;
    use p3_field::PrimeCharacteristicRing;
    use p3_uni_stark::{Proof, prove, verify};

    use crate::configs::{
        Blake3ZkConfig, Poseidon2ZkConfig, conjectured_ldt_security_bits, make_blake3_zk_config,
        make_poseidon2_zk_config,
    };
    use crate::rln_air::{
        DIGEST_ELEMS, EXT_DEGREE, ExtensionRlnAir, RlnWitnessInput, bytes_to_digest,
        bytes_to_nonzero_ext, ext_inv_native, ext_mul_native, from_shamir_field,
        generate_rln_trace, hash_identity_commitment, hash_rate_commitment, slash_recover_secret,
        to_shamir_field,
    };

    #[test]
    fn extension_field_k8_arithmetic_and_inversion_exact() {
        let a = bytes_to_nonzero_ext(b"elem-a");
        let b = bytes_to_nonzero_ext(b"elem-b");
        let prod_explicit = ext_mul_native(&a, &b);
        let prod_p3 = from_shamir_field(to_shamir_field(&a) * to_shamir_field(&b));
        assert_eq!(prod_explicit, prod_p3);

        let a_inv = ext_inv_native(&a).expect("nonzero element must be invertible in K");
        let id = ext_mul_native(&a, &a_inv);
        assert_eq!(id[0], BabyBear::ONE);
        for c in &id[1..] {
            assert_eq!(*c, BabyBear::ZERO);
        }
        assert!(ext_inv_native(&[BabyBear::ZERO; EXT_DEGREE]).is_none());
    }

    #[test]
    fn rln_end_to_end_slashing_and_negative_tests_poseidon2_pcs() {
        assert_eq!(conjectured_ldt_security_bits(), 128);

        let s = bytes_to_nonzero_ext(b"discreetly-room-secret-alice");
        let user_message_limit: u16 = 3;
        let message_id: u16 = 2; // valid: 0 <= 2 < 3
        let ext_null = bytes_to_digest(b"room-42:epoch-1700000");
        let x1 = bytes_to_nonzero_ext(b"first message in slot 2");
        let x2 = bytes_to_nonzero_ext(b"spam second message in slot 2");
        assert_ne!(x1, x2);

        let leaf_index = 0b10101_11001_00110_10110u64;
        let in1 =
            RlnWitnessInput::build_valid(s, user_message_limit, message_id, ext_null, x1, leaf_index)
                .expect("valid input 1");
        let in2 =
            RlnWitnessInput::build_valid(s, user_message_limit, message_id, ext_null, x2, leaf_index)
                .expect("valid input 2");

        // Same (s, externalNullifier, messageId) => identical internal nullifier & Merkle root
        assert_eq!(in1.nullifier, in2.nullifier);
        assert_eq!(in1.root, in2.root);
        assert_eq!(in1.rate_commitment, in2.rate_commitment);

        let trace1 = generate_rln_trace(&in1);
        let trace2 = generate_rln_trace(&in2);
        let pis1 = in1.public_values();
        let pis2 = in2.public_values();

        // Generate and verify TWO real ZK proofs (Poseidon2 Hiding PCS)
        let p_cfg1 = make_poseidon2_zk_config(1001);
        let p_cfg2 = make_poseidon2_zk_config(1002);
        let v_cfg = make_poseidon2_zk_config(9999);

        let proof1 = prove(&p_cfg1, &ExtensionRlnAir, trace1, &pis1).expect("prove 1");
        let proof2 = prove(&p_cfg2, &ExtensionRlnAir, trace2, &pis2).expect("prove 2");

        let bytes1 = postcard::to_allocvec(&proof1).expect("serialize 1");
        let bytes2 = postcard::to_allocvec(&proof2).expect("serialize 2");
        let dec1: Proof<Poseidon2ZkConfig> = postcard::from_bytes(&bytes1).expect("decode 1");
        let dec2: Proof<Poseidon2ZkConfig> = postcard::from_bytes(&bytes2).expect("decode 2");

        verify(&v_cfg, &ExtensionRlnAir, &dec1, &pis1).expect("proof 1 must verify");
        verify(&v_cfg, &ExtensionRlnAir, &dec2, &pis2).expect("proof 2 must verify");

        // === MANDATORY END-TO-END SLASHING RECOVERY TEST ===
        let s_recovered =
            slash_recover_secret(&in1.x, &in1.y, &in2.x, &in2.y).expect("slashing recovery");
        assert_eq!(s_recovered, s, "recovered secret must exactly equal s in K");
        let id_comm_rec = hash_identity_commitment(&s_recovered);
        let rate_comm_rec = hash_rate_commitment(&id_comm_rec, user_message_limit);
        assert_eq!(
            rate_comm_rec, in1.rate_commitment,
            "H(H(s_recovered), userMessageLimit) must match Merkle leaf rateCommitment"
        );
        // Duplicate x must NOT slash (replay detection)
        assert!(slash_recover_secret(&in1.x, &in1.y, &in1.x, &in1.y).is_err());

        // === NEGATIVE TESTS ===
        // 1. Wrong Merkle root
        let mut bad_root = pis1.clone();
        bad_root[0] += BabyBear::ONE;
        assert!(verify(&v_cfg, &ExtensionRlnAir, &dec1, &bad_root).is_err());

        // 2. Tampered external nullifier
        let mut bad_ext = pis1.clone();
        bad_ext[DIGEST_ELEMS] += BabyBear::ONE;
        assert!(verify(&v_cfg, &ExtensionRlnAir, &dec1, &bad_ext).is_err());

        // 3. Tampered internal nullifier
        let mut bad_null = pis1.clone();
        bad_null[2 * DIGEST_ELEMS] += BabyBear::ONE;
        assert!(verify(&v_cfg, &ExtensionRlnAir, &dec1, &bad_null).is_err());

        // 4. Tampered y share
        let mut bad_y = pis1.clone();
        bad_y[3 * DIGEST_ELEMS + EXT_DEGREE] += BabyBear::ONE;
        assert!(verify(&v_cfg, &ExtensionRlnAir, &dec1, &bad_y).is_err());

        // 5. Tampered proof bytes
        for &offset in &[bytes1.len() / 4, bytes1.len() / 2, bytes1.len() - 4] {
            let mut tampered = bytes1.clone();
            tampered[offset] ^= 0x01;
            if let Ok(bad_proof) = postcard::from_bytes::<Proof<Poseidon2ZkConfig>>(&tampered) {
                assert!(
                    verify(&v_cfg, &ExtensionRlnAir, &bad_proof, &pis1).is_err(),
                    "tampered proof at byte {offset} unexpectedly verified"
                );
            }
        }

        // 6. Quota violation: messageId == userMessageLimit must fail AIR constraint check / verification
        let quota_bad = RlnWitnessInput::build_unchecked(
            s,
            user_message_limit,
            user_message_limit,
            ext_null,
            x1,
            leaf_index,
        );
        let quota_trace = generate_rln_trace(&quota_bad);
        let quota_pis = quota_bad.public_values();
        let quota_res = std::panic::catch_unwind(|| {
            prove(
                &make_poseidon2_zk_config(2001),
                &ExtensionRlnAir,
                quota_trace,
                &quota_pis,
            )
        });
        if let Ok(Ok(qp)) = quota_res {
            assert!(
                verify(&v_cfg, &ExtensionRlnAir, &qp, &quota_pis).is_err(),
                "messageId >= userMessageLimit proof unexpectedly verified!"
            );
        }

        // 7. Quota violation: userMessageLimit == 0 must fail AIR constraint check / verification
        let zero_lim_bad = RlnWitnessInput::build_unchecked(s, 0, 0, ext_null, x1, leaf_index);
        let zero_lim_trace = generate_rln_trace(&zero_lim_bad);
        let zero_lim_pis = zero_lim_bad.public_values();
        let zero_lim_res = std::panic::catch_unwind(|| {
            prove(
                &make_poseidon2_zk_config(2002),
                &ExtensionRlnAir,
                zero_lim_trace,
                &zero_lim_pis,
            )
        });
        if let Ok(Ok(zp)) = zero_lim_res {
            assert!(
                verify(&v_cfg, &ExtensionRlnAir, &zp, &zero_lim_pis).is_err(),
                "userMessageLimit == 0 proof unexpectedly verified!"
            );
        }

        // 8. Forbidden x == 0 in K must fail AIR constraint check / verification
        let zero_x = [BabyBear::ZERO; EXT_DEGREE];
        let zero_x_bad = RlnWitnessInput::build_unchecked(
            s,
            user_message_limit,
            0,
            ext_null,
            zero_x,
            leaf_index,
        );
        let zero_x_trace = generate_rln_trace(&zero_x_bad);
        let zero_x_pis = zero_x_bad.public_values();
        let zero_x_res = std::panic::catch_unwind(|| {
            prove(
                &make_poseidon2_zk_config(2003),
                &ExtensionRlnAir,
                zero_x_trace,
                &zero_x_pis,
            )
        });
        if let Ok(Ok(xp)) = zero_x_res {
            assert!(
                verify(&v_cfg, &ExtensionRlnAir, &xp, &zero_x_pis).is_err(),
                "x == 0 proof unexpectedly verified!"
            );
        }
    }

    #[test]
    fn rln_blake3_pcs_zk_positive_and_negative() {
        let s = bytes_to_nonzero_ext(b"discreetly-room-secret-bob");
        let ext_null = bytes_to_digest(b"room-99:epoch-42");
        let x = bytes_to_nonzero_ext(b"hello discreetly blake3 pcs");
        let input = RlnWitnessInput::build_valid(s, 5, 4, ext_null, x, 0x0_cafe).expect("valid");
        let trace = generate_rln_trace(&input);
        let pis = input.public_values();

        let p_cfg = make_blake3_zk_config(3001);
        let v_cfg = make_blake3_zk_config(9999);
        let proof = prove(&p_cfg, &ExtensionRlnAir, trace, &pis).expect("prove blake3-pcs");
        let bytes = postcard::to_allocvec(&proof).expect("serialize");
        let decoded: Proof<Blake3ZkConfig> = postcard::from_bytes(&bytes).expect("decode");
        verify(&v_cfg, &ExtensionRlnAir, &decoded, &pis).expect("verify blake3-pcs");

        let mut bad_y = pis.clone();
        bad_y[3 * DIGEST_ELEMS + EXT_DEGREE + 7] += BabyBear::ONE;
        assert!(verify(&v_cfg, &ExtensionRlnAir, &decoded, &bad_y).is_err());
    }
}
