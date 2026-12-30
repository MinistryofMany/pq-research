pub mod blake3_semaphore;
pub mod configs;
pub mod poseidon2_semaphore;

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;
    use p3_uni_stark::{Proof, prove, verify};

    use crate::blake3_semaphore::{
        Blake3SemaphoreAir, Blake3WitnessInput, generate_blake3_trace,
    };
    use crate::configs::{
        Blake3ZkConfig, Poseidon2ZkConfig, Val, make_blake3_zk_config, make_poseidon2_zk_config,
    };
    use crate::poseidon2_semaphore::{
        DIGEST_ELEMS, Poseidon2SemaphoreAir, Poseidon2WitnessInput, bytes_to_digest,
        generate_poseidon2_trace,
    };

    #[test]
    fn poseidon2_air_poseidon2_pcs_zk_positive_and_negative() {
        let sk = bytes_to_digest(b"member-secret-key-001");
        let scope = bytes_to_digest(b"ministry:freedink:poll-1");
        let signal = bytes_to_digest(b"vote:yes");
        let input = Poseidon2WitnessInput::build_valid(sk, scope, signal, 0x5_a31b);
        let trace = generate_poseidon2_trace(&input);
        let pis = input.public_values();

        let config = make_poseidon2_zk_config(42);
        let proof = prove(&config, &Poseidon2SemaphoreAir, trace, &pis)
            .expect("ZK prove must succeed");
        let bytes = postcard::to_allocvec(&proof).expect("serialize proof");

        // Positive verification (after full deserialization)
        let decoded: Proof<Poseidon2ZkConfig> =
            postcard::from_bytes(&bytes).expect("deserialize proof");
        let v_config = make_poseidon2_zk_config(999);
        verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &pis)
            .expect("valid ZK proof must verify");

        // Negative 1: wrong root
        let mut bad_root = pis.clone();
        bad_root[0] += Val::ONE;
        assert!(verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &bad_root).is_err());

        // Negative 2: wrong scope
        let mut bad_scope = pis.clone();
        bad_scope[DIGEST_ELEMS] += Val::ONE;
        assert!(verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &bad_scope).is_err());

        // Negative 3: wrong nullifier
        let mut bad_null = pis.clone();
        bad_null[2 * DIGEST_ELEMS] += Val::ONE;
        assert!(verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &bad_null).is_err());

        // Negative 4: wrong signal
        let mut bad_sig = pis.clone();
        bad_sig[3 * DIGEST_ELEMS] += Val::ONE;
        assert!(verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &bad_sig).is_err());

        // Negative 5: tampered proof bytes
        for &offset in &[0usize, 16, bytes.len() / 2, bytes.len() - 1] {
            let mut tampered = bytes.clone();
            tampered[offset] ^= 0x01;
            if let Ok(bad_proof) = postcard::from_bytes::<Proof<Poseidon2ZkConfig>>(&tampered) {
                assert!(
                    verify(&v_config, &Poseidon2SemaphoreAir, &bad_proof, &pis).is_err(),
                    "tampered byte at {offset} unexpectedly verified"
                );
            }
        }
    }

    #[test]
    fn poseidon2_air_blake3_pcs_zk_positive_and_negative() {
        let sk = bytes_to_digest(b"member-secret-key-002");
        let scope = bytes_to_digest(b"ministry:deforum:topic-7");
        let signal = bytes_to_digest(b"post:hello");
        let input = Poseidon2WitnessInput::build_valid(sk, scope, signal, 0xf_1234);
        let trace = generate_poseidon2_trace(&input);
        let pis = input.public_values();

        let config = make_blake3_zk_config(101);
        let proof = prove(&config, &Poseidon2SemaphoreAir, trace, &pis)
            .expect("ZK prove (BLAKE3 PCS) must succeed");
        let bytes = postcard::to_allocvec(&proof).expect("serialize proof");

        let decoded: Proof<Blake3ZkConfig> =
            postcard::from_bytes(&bytes).expect("deserialize proof");
        let v_config = make_blake3_zk_config(202);
        verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &pis)
            .expect("valid ZK proof (BLAKE3 PCS) must verify");

        let mut bad_null = pis.clone();
        bad_null[2 * DIGEST_ELEMS] += Val::ONE;
        assert!(verify(&v_config, &Poseidon2SemaphoreAir, &decoded, &bad_null).is_err());
    }

    #[test]
    fn blake3_air_blake3_pcs_zk_positive_and_negative() {
        let sk = *blake3::hash(b"b3-member-sk-1").as_bytes();
        let scope = *blake3::hash(b"ministry:freedink:poll-b3").as_bytes();
        let signal = *blake3::hash(b"vote:option-b").as_bytes();
        let input = Blake3WitnessInput::build_valid(sk, scope, signal, 0x3_c4d5);
        let trace = generate_blake3_trace(&input);
        let pis = input.public_values();

        let config = make_blake3_zk_config(303);
        let proof = prove(&config, &Blake3SemaphoreAir, trace, &pis)
            .expect("ZK prove (full BLAKE3 AIR + PCS) must succeed");
        let bytes = postcard::to_allocvec(&proof).expect("serialize proof");

        let decoded: Proof<Blake3ZkConfig> =
            postcard::from_bytes(&bytes).expect("deserialize proof");
        let v_config = make_blake3_zk_config(404);
        verify(&v_config, &Blake3SemaphoreAir, &decoded, &pis)
            .expect("valid full BLAKE3 ZK proof must verify");

        // Wrong root
        let mut bad_root = pis.clone();
        bad_root[0] += Val::ONE;
        assert!(verify(&v_config, &Blake3SemaphoreAir, &decoded, &bad_root).is_err());

        // Wrong scope
        let mut bad_scope = pis.clone();
        bad_scope[16] += Val::ONE;
        assert!(verify(&v_config, &Blake3SemaphoreAir, &decoded, &bad_scope).is_err());

        // Wrong nullifier
        let mut bad_null = pis.clone();
        bad_null[32] += Val::ONE;
        assert!(verify(&v_config, &Blake3SemaphoreAir, &decoded, &bad_null).is_err());

        // Wrong signal
        let mut bad_sig = pis.clone();
        bad_sig[48] += Val::ONE;
        assert!(verify(&v_config, &Blake3SemaphoreAir, &decoded, &bad_sig).is_err());

        // Tampered proof bytes
        for &offset in &[0usize, 32, bytes.len() / 2, bytes.len() - 1] {
            let mut tampered = bytes.clone();
            tampered[offset] ^= 0x01;
            if let Ok(bad_proof) = postcard::from_bytes::<Proof<Blake3ZkConfig>>(&tampered) {
                assert!(
                    verify(&v_config, &Blake3SemaphoreAir, &bad_proof, &pis).is_err(),
                    "tampered full BLAKE3 proof at {offset} unexpectedly verified"
                );
            }
        }
    }
}
