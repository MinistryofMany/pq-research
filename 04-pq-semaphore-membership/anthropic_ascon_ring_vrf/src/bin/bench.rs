use std::hint::black_box;
use std::time::{Duration, Instant};

use anthropic_ascon_ring_vrf_bench::{SemaphoreRingGroup, prove_membership, verify_membership};
use ascon_ring_vrf::{COIN_BYTES, Proof, PublicKey, SecretKey, Suite};
use vrf_primitives::{field, keccak::Xof};

fn read_vm_hwm_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

fn median_ms(mut times: Vec<Duration>) -> f64 {
    times.sort();
    times[times.len() / 2].as_secs_f64() * 1e3
}

fn make_key(idx: usize) -> SecretKey {
    let mut raw = [0u8; SecretKey::BYTES];
    let bytes = (idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes();
    raw[0..8].copy_from_slice(&bytes);
    raw[8..16].copy_from_slice(&bytes);
    raw[16..20].copy_from_slice(&bytes[0..4]);
    SecretKey::from_bytes(&raw)
}

fn make_coins(iter: usize) -> [u8; COIN_BYTES] {
    let mut coins = [0u8; COIN_BYTES];
    let mut x = (iter as u64).wrapping_add(1).wrapping_mul(0x517c_c1b7_2722_0a95);
    for chunk in coins.chunks_mut(8) {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let b = x.to_le_bytes();
        let len = chunk.len();
        chunk.copy_from_slice(&b[..len]);
    }
    coins
}

/// Measures the exact O(N) ring operations (40 B/key SHAKE128 ring hash and GF(2^128)
/// packed-key table compression used inside Constraints::new) across ring sizes up to 2^20.
fn bench_ring_table_scaling() {
    println!("=== O(N) Ring Hash + Table Compression Scaling (40 B/key) ===");
    let w = [
        0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128,
        0x1111_2222_3333_4444_5555_6666_7777_8888u128,
        0x9999_aaaa_bbbb_cccc_dddd_eeee_ffff_0001u128,
    ];
    for &n in &[16usize, 64, 256, 1024, 4096, 16384, 65536, 262144, 1_048_576] {
        // Generate synthetic 40-byte public keys (5 x u64)
        let raw_bytes: Vec<u8> = (0..n * 40).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        let iters = if n >= 262144 { 3 } else { 9 };

        let mut hash_times = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let mut xof = Xof::shake128();
            xof.absorb(&[8u8]);
            xof.absorb(&raw_bytes);
            let mut digest = [0u8; 32];
            xof.finish().squeeze(&mut digest);
            black_box(digest);
            hash_times.push(t0.elapsed());
        }

        // Table compression: 3 GF(2^128) products per member (exact cost in ring::table)
        let mut table_times = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let mut acc = 0u128;
            for chunk in raw_bytes.chunks_exact(40) {
                let k0 = u128::from_le_bytes(chunk[0..16].try_into().unwrap());
                let k1 = u128::from_le_bytes(chunk[16..32].try_into().unwrap());
                let k2 = u64::from_le_bytes(chunk[32..40].try_into().unwrap()) as u128;
                acc ^= field::mul(k0, w[0]) ^ field::mul(k1, w[1]) ^ field::mul(k2, w[2]);
            }
            black_box(acc);
            table_times.push(t0.elapsed());
        }

        // Theoretical unpadded selector proof size formula from d-ring/README.md:
        // base_witness = 1184 bits; selector bits s(N) at degree 9;
        // 11 groups * (1184 + s) bits padded to byte boundary -> delta = ceil(11 * (s - 11) / 8)
        let (sel_bits, note) = match n {
            16 => (4usize, "[2,2,2,2]"),
            64 => (6, "[2^6]"),
            256 => (8, "[2^8]"),
            1024 => (11, "[3,3,2^7] (crate)"),
            4096 => (15, "[3^6,2^3]"),
            16384 => (19, "[4^5,2^4]"),
            65536 => (23, "[4^7,2^2]"),
            262144 => (29, "[5^4,4^4,2]"),
            1_048_576 => (34, "[5^7,4^2]"),
            _ => (11, ""),
        };
        let corr_bytes = (11 * (1184 + sel_bits)).div_ceil(8);
        let unpadded_proof_bytes = 4428 - 1644 + corr_bytes;

        println!(
            "ring-scale     | N={:>7} | ring_raw={:>8.1} KB | shake_hash={:>7.3} ms | table_gf128={:>7.3} ms | unpadded_proof~={} B (sel={}b {})",
            n,
            (n * 40) as f64 / 1024.0,
            median_ms(hash_times),
            median_ms(table_times),
            unpadded_proof_bytes,
            sel_bits,
            note,
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ring_only = args.iter().any(|a| a == "--ring-only");
    let samples = if ring_only { 5usize } else { 21usize };
    let scope = b"ministry:semaphore:scope-bench";
    let signal = b"ministry:semaphore:signal-payload";

    println!("=== Anthropic 000013-pq-vrf Benchmarks ===");
    println!(
        "ascon-ring-vrf fixed ring capacity = {} keys (40 B/pk = {} B ring), Proof::BYTES = {} B",
        ascon_ring_vrf::RING_SIZE,
        ascon_ring_vrf::RING_SIZE * PublicKey::BYTES,
        Proof::BYTES,
    );
    println!();

    for &ring_size in &[16usize, 64, 256, 1024] {
        let sks: Vec<SecretKey> = (0..ring_size).map(make_key).collect();
        let pks: Vec<PublicKey> = sks.iter().map(SecretKey::public_key).collect();

        let mut ring_times = Vec::with_capacity(samples);
        let mut group_opt = None;
        for _ in 0..samples {
            let t0 = Instant::now();
            let g = SemaphoreRingGroup::from_members(&pks).unwrap();
            ring_times.push(t0.elapsed());
            group_opt = Some(g);
        }
        let group = group_opt.unwrap();

        for suite in [Suite::Aes, Suite::Shake] {
            let mut prove_times = Vec::with_capacity(samples);
            let mut verify_times = Vec::with_capacity(samples);
            let mut proof_size = 0usize;

            for i in 0..samples {
                let sk = &sks[i % ring_size];
                let coins = make_coins(i * 7 + ring_size);

                let t0 = Instant::now();
                let (nullifier, proof_bytes) =
                    prove_membership(sk, &group, scope, signal, suite, &coins).unwrap();
                prove_times.push(t0.elapsed());
                proof_size = proof_bytes.len();

                let t1 = Instant::now();
                let out = verify_membership(
                    &group,
                    scope,
                    signal,
                    suite,
                    nullifier.as_bytes(),
                    &proof_bytes,
                )
                .unwrap();
                verify_times.push(t1.elapsed());
                black_box(out);
            }

            println!(
                "ascon-ring-vrf | N={:>4} (padded 1024) | {:<5?} | ring_hash={:>6.3} ms | prove={:>7.3} ms | verify={:>7.3} ms | proof={} B",
                ring_size,
                suite,
                median_ms(ring_times.clone()),
                median_ms(prove_times),
                median_ms(verify_times),
                proof_size,
            );
        }
    }

    if let Some(hwm) = read_vm_hwm_kb() {
        println!("\nPeak RSS after ascon-ring-vrf (VmHWM): {:.2} MB ({} kB)\n", hwm as f64 / 1024.0, hwm);
    }

    if ring_only {
        return;
    }

    // Plain Ascon VRF
    {
        let sk = ascon_vrf::SecretKey::from_bytes(&[0x33u8; ascon_vrf::SecretKey::BYTES]);
        let pk = sk.public_key();
        for (params, n_samp) in [
            (ascon_vrf::Params::Recommended, 21usize),
            (ascon_vrf::Params::Fast, 21usize),
            (ascon_vrf::Params::Slow, 5usize),
        ] {
            let mut prove_times = Vec::with_capacity(n_samp);
            let mut verify_times = Vec::with_capacity(n_samp);
            let mut proof_len = 0usize;
            for i in 0..n_samp {
                let msg = format!("scope-{i}");
                let t0 = Instant::now();
                let (out, proof) = sk.prove(params, msg.as_bytes());
                let bytes = proof.to_bytes();
                prove_times.push(t0.elapsed());
                proof_len = bytes.len();

                let t1 = Instant::now();
                let parsed = ascon_vrf::Proof::from_bytes(params, &bytes).unwrap();
                let got = pk.verify(msg.as_bytes(), &parsed).unwrap();
                verify_times.push(t1.elapsed());
                assert_eq!(got, out);
            }
            println!(
                "ascon-vrf      | {:<11?} | pk={} B | prove={:>7.3} ms | verify={:>7.3} ms | proof={} B | backend={}",
                params,
                ascon_vrf::PublicKey::BYTES,
                median_ms(prove_times),
                median_ms(verify_times),
                proof_len,
                ascon_vrf::BACKEND,
            );
        }
    }

    println!();

    // Lattice VRF
    {
        let t_kg = Instant::now();
        let sk = lattice_vrf::SecretKey::from_seed(&[0x55u8; 32]);
        let kg_ms = t_kg.elapsed().as_secs_f64() * 1e3;
        let pk_bytes = sk.public_key().as_bytes().to_vec();
        let pk = lattice_vrf::PublicKey::from_bytes(&pk_bytes).unwrap();

        let lattice_samples = 9usize;
        let mut prove_times = Vec::with_capacity(lattice_samples);
        let mut verify_times = Vec::with_capacity(lattice_samples);
        let mut proof_lens = Vec::with_capacity(lattice_samples);

        for i in 0..lattice_samples {
            let msg = format!("lattice-scope-{i}");
            let mut rnd = [0u8; 32];
            rnd[0] = (i as u8).wrapping_add(1);
            let t0 = Instant::now();
            let proof = sk.prove(msg.as_bytes(), &rnd).unwrap();
            let bytes = proof.to_bytes();
            prove_times.push(t0.elapsed());
            proof_lens.push(bytes.len());

            let t1 = Instant::now();
            let parsed = lattice_vrf::Proof::from_bytes(&bytes).unwrap();
            let got = pk.verify(msg.as_bytes(), &parsed).unwrap();
            verify_times.push(t1.elapsed());
            assert_eq!(got, sk.evaluate(msg.as_bytes()));
        }
        proof_lens.sort();
        let med_len = proof_lens[proof_lens.len() / 2];
        println!(
            "lattice-vrf    | keygen={:>7.2} ms | pk={} B | prove={:>7.3} ms | verify={:>7.3} ms | proof(med)={} B (min={}, max={}) | backend={}",
            kg_ms,
            pk_bytes.len(),
            median_ms(prove_times),
            median_ms(verify_times),
            med_len,
            proof_lens[0],
            proof_lens[proof_lens.len() - 1],
            lattice_vrf::BACKEND,
        );
    }

    println!();
    bench_ring_table_scaling();

    if let Some(hwm) = read_vm_hwm_kb() {
        println!("\nPeak RSS overall (VmHWM): {:.2} MB ({} kB)", hwm as f64 / 1024.0, hwm);
    }
}
