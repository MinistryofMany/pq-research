#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "arith.h"
#include "bsig_signer.h"
#include "bsig_user.h"
#include "bsig_verify.h"
#include "random.h"
#include "randombytes.h"

static double now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}

static int cmp_double(const void *a, const void *b) {
  double da = *(const double *)a;
  double db = *(const double *)b;
  return (da > db) - (da < db);
}

static double median_ms(double *arr, size_t n) {
  qsort(arr, n, sizeof(double), cmp_double);
  return arr[n / 2];
}

static long read_vm_hwm_kb(void) {
  FILE *f = fopen("/proc/self/status", "r");
  if (!f) return -1;
  char line[256];
  long hwm = -1;
  while (fgets(line, sizeof(line), f)) {
    if (strncmp(line, "VmHWM:", 6) == 0) {
      sscanf(line + 6, "%ld", &hwm);
      break;
    }
  }
  fclose(f);
  return hwm;
}

/* Exact byte-size calculation matching Jeudy-Sanders CRYPTO 2025 parameters.py */
static void print_exact_sizes(void) {
  /* Public key: seed (32 B) + B[0..PARAM_K-1] where each B[k] is D x D polys of degree N mod Q (23 bits) */
  double pk_bits = 32.0 * 8.0 + (double)PARAM_K * PARAM_D * PARAM_D * PARAM_N * PARAM_Q_BITLEN;

  /* Move 1 (Signer -> User): tag (binary poly of degree 256, weight 5) */
  double move1_tag_bits = (double)PARAM_N; /* raw 256 bits = 32 B (or ~35 bits sparse index) */

  /* Move 2 (User -> Signer): cmt + ct (encryption to the sky) + proof_1 */
  double cmt_bits = (double)PARAM_N * PARAM_D * PARAM_Q_BITLEN;
  /* ct0 is d_e polys mod p (13 bits), ct1 is 1 poly mod p (13 bits) */
  double ct_bits = (double)(PARAM_DE + 1) * PARAM_N * PARAM_P_BITLEN;

  /* proof_1 bit-size (Gaussian entropy-coded z1,z2,z3 as in paper + uncompressed q_iss elements) */
  double p1_z1 = ceil((double)PARAM_N_ISS * PARAM_M1_ISS * (0.5 + log2(PARAM_S1_ISS)));
  double p1_z2 = ceil((double)PARAM_N_ISS * PARAM_M2_D_ISS * (0.5 + log2(PARAM_S2_ISS)));
  double p1_z3 = ceil((double)PARAM_ARP_ISS * (0.5 + log2(PARAM_S3_ISS)));
  double p1_c  = (double)PARAM_N_ISS * ceil(log2(2.0 * PARAM_RHO_ISS + 1.0));
  double p1_tA = (double)PARAM_N_ISS * PARAM_D_ISS * (PARAM_Q_ISS_BITLEN - PARAM_D_ROUND_ISS);
  double p1_hints = ceil((double)PARAM_N_ISS * PARAM_D_ISS * 2.25);
  double p1_tB = (double)PARAM_N_ISS * PARAM_ARP_DIV_N_L_ISS * PARAM_Q_ISS_BITLEN;
  double p1_f  = (double)PARAM_N_ISS * PARAM_L_ISS * PARAM_Q_ISS_BITLEN;
  double p1_t1 = (double)PARAM_N_ISS * PARAM_Q_ISS_BITLEN;
  double proof1_bits = p1_z1 + p1_z2 + p1_z3 + p1_c + p1_tA + p1_hints + p1_tB + p1_f + p1_t1;

  /* Move 3 (Signer -> User): pre_sig = (v12, v2[0..K-1], v3) */
  /* v12: D polys Gaussian s1; v2[K]: K*D polys Gaussian s2; v3: K polys Gaussian s2 */
  double s1 = sqrt(PARAM_S1SQ);
  double presig_bits = ceil((double)PARAM_N * PARAM_D * (0.5 + log2(s1)))
                     + ceil((double)PARAM_N * (PARAM_K * PARAM_D + PARAM_K) * (0.5 + log2(PARAM_S2)));

  double issuance_total_bits = move1_tag_bits + cmt_bits + ct_bits + proof1_bits + presig_bits;

  /* Final Blind Signature (bsig_t): crs_seed + w1L[2] + w2L[K] + w3L + proof_2 */
  double wL_bits = 2.0 * PARAM_N * PARAM_D * ceil(log2(2.0 * PARAM_B1))
                 + (double)PARAM_K * PARAM_N * (PARAM_D + 1) * ceil(log2(2.0 * PARAM_B2));
  double p2_z1 = ceil((double)PARAM_N_SHOW * PARAM_M1_SHOW * (0.5 + log2(PARAM_S1_SHOW)));
  double p2_z2 = ceil((double)PARAM_N_SHOW * PARAM_M2_D_SHOW * (0.5 + log2(PARAM_S2_SHOW)));
  double p2_z3 = ceil((double)PARAM_ARP_SHOW * (0.5 + log2(PARAM_S3_SHOW)));
  double p2_c  = (double)PARAM_N_SHOW * ceil(log2(2.0 * PARAM_RHO_SHOW + 1.0));
  double p2_tA = (double)PARAM_N_SHOW * PARAM_D_SHOW * (PARAM_Q_SHOW_BITLEN - PARAM_D_ROUND_SHOW);
  double p2_hints = ceil((double)PARAM_N_SHOW * PARAM_D_SHOW * 2.25);
  double p2_tB = (double)PARAM_N_SHOW * PARAM_ARP_DIV_N_L_SHOW * PARAM_Q_SHOW_BITLEN;
  double p2_f  = (double)PARAM_N_SHOW * PARAM_L_SHOW * PARAM_Q_SHOW_BITLEN;
  double p2_t1 = (double)PARAM_N_SHOW * PARAM_Q_SHOW_BITLEN;
  double proof2_bits = p2_z1 + p2_z2 + p2_z3 + p2_c + p2_tA + p2_hints + p2_tB + p2_f + p2_t1;
  double bsig_bits = CRS_SEED_BYTES * 8.0 + wL_bits + proof2_bits;

  /* Uncompressed raw fixed-width byte sizes (without Gaussian entropy coding) */
  size_t raw_pk_bytes = SEED_BYTES + (PARAM_K * PARAM_D * PARAM_D * PARAM_N * PARAM_Q_BITLEN + 7) / 8;
  size_t raw_proof1_bytes = (size_t)ceil((p1_tA + p1_hints + p1_tB + p1_f + p1_t1 + p1_c
      + (double)PARAM_N_ISS * (PARAM_M1_ISS + PARAM_M2_D_ISS) * PARAM_Q_ISS_BITLEN
      + (double)PARAM_ARP_ISS * PARAM_Q_ISS_BITLEN) / 8.0);
  size_t raw_proof2_bytes = (size_t)ceil((p2_tA + p2_hints + p2_tB + p2_f + p2_t1 + p2_c
      + (double)PARAM_N_SHOW * (PARAM_M1_SHOW + PARAM_M2_D_SHOW) * PARAM_Q_SHOW_BITLEN
      + (double)PARAM_ARP_SHOW * PARAM_Q_SHOW_BITLEN) / 8.0);

  printf("\n=== Exact Wire Size Breakdown (Jeudy-Sanders CRYPTO 2025) ===\n");
  printf("Public Key (pk)            : %.0f B (%.2f KiB) [raw=%zu B]\n", pk_bits / 8.0, pk_bits / 8192.0, raw_pk_bytes);
  printf("Issuance Rounds            : 3 moves (1.5 RTT), stateful signer (tag state + 1-use tag)\n");
  printf("  Move 1 (Signer->User tag): %.0f B (%.2f KiB)\n", move1_tag_bits / 8.0, move1_tag_bits / 8192.0);
  printf("  Move 2 (User->Signer)    : %.0f B (%.2f KiB) [cmt=%.0f B + ct=%.0f B + proof_1=%.0f B (uncompressed=%zu B)]\n",
         (cmt_bits + ct_bits + proof1_bits) / 8.0,
         (cmt_bits + ct_bits + proof1_bits) / 8192.0,
         cmt_bits / 8.0, ct_bits / 8.0, proof1_bits / 8.0, raw_proof1_bytes);
  printf("  Move 3 (Signer->User)    : %.0f B (%.2f KiB) [pre_sig]\n", presig_bits / 8.0, presig_bits / 8192.0);
  printf("Total Issuance Transcript  : %.0f B (%.2f KiB)\n", issuance_total_bits / 8.0, issuance_total_bits / 8192.0);
  printf("Final Blind Signature      : %.0f B (%.2f KiB) [crs_seed=%d B + wL=%.0f B + proof_2=%.0f B (uncompressed=%zu B)]\n",
         bsig_bits / 8.0, bsig_bits / 8192.0, CRS_SEED_BYTES, wL_bits / 8.0, proof2_bits / 8.0, raw_proof2_bytes);
}

int main(void) {
  const size_t ITERS = 5;
  double t_keygen[5], t_move1[5], t_move2_user[5], t_move2_signer_v1[5];
  double t_move3_signer[5], t_finalize_user[5], t_verify[5];

  arith_setup();
  random_init();

  printf("=== Candidate 3: Jeudy-Sanders CRYPTO 2025 Lattice Blind Signature (E2E Benchmark, N=%zu) ===\n", ITERS);

  for (size_t iter = 0; iter < ITERS; iter++) {
    sk_t sk;
    pk_t pk;
    pre_sig_t pre_sig;
    rand_t rand_val;
    ct_t ct;
    poly_p_vec_m r_e;
    proof_1_t proof_1;
    bsig_t bsig;
    poly_q tag;
    poly_q_vec_d cmt, v11, w1H[2], w2H[PARAM_K];
    poly_q_vec_k w3H;
    uint8_t state[STATE_BYTES], msg[PARAM_N / 8], crs_seed_1[CRS_SEED_BYTES];

    poly_qiss_mat_k_k A1[PARAM_D][PARAM_D], B1[PARAM_D][PARAM_K * (PARAM_D + 1)], D1[PARAM_D];
    poly_qiss_mat_k_k Ae1[PARAM_DE + 1][PARAM_ME];
    poly_qiss_vec_k cmt1[PARAM_D], ct1[PARAM_DE + 1];
    poly_qiss_vec_m1 s1_iss;

    poly_qshow_mat_k_k A2[PARAM_D][PARAM_D], B2[PARAM_D][PARAM_K * PARAM_D], A3_2[PARAM_D][PARAM_K], G2[PARAM_D];
    poly_qshow_vec_k u2[PARAM_D];
    poly_qshow_vec_m1 s1_show;

    keys_init(&pk, &sk);
    pre_sig_init(&pre_sig);
    rand_init(&rand_val);
    ct_init(&ct);
    poly_p_vec_m_init(r_e);
    proof_1_init(&proof_1);
    bsig_init(&bsig);
    poly_q_init(tag);
    poly_q_vec_d_init(cmt);
    poly_q_vec_d_init(v11);
    poly_q_vec_d_init(w1H[0]);
    poly_q_vec_d_init(w1H[1]);
    for (size_t k = 0; k < PARAM_K; k++) poly_q_vec_d_init(w2H[k]);
    poly_q_vec_k_init(w3H);

    for (size_t i = 0; i < PARAM_D; i++) {
      for (size_t j = 0; j < PARAM_D; j++) {
        poly_qiss_mat_k_k_init(A1[i][j]);
        poly_qshow_mat_k_k_init(A2[i][j]);
      }
      for (size_t j = 0; j < PARAM_K * (PARAM_D + 1); j++) poly_qiss_mat_k_k_init(B1[i][j]);
      for (size_t j = 0; j < PARAM_K * PARAM_D; j++) poly_qshow_mat_k_k_init(B2[i][j]);
      for (size_t j = 0; j < PARAM_K; j++) poly_qshow_mat_k_k_init(A3_2[i][j]);
      poly_qiss_mat_k_k_init(D1[i]);
      poly_qiss_vec_k_init(cmt1[i]);
      poly_qshow_mat_k_k_init(G2[i]);
      poly_qshow_vec_k_init(u2[i]);
    }
    for (size_t i = 0; i < PARAM_DE + 1; i++) {
      for (size_t j = 0; j < PARAM_ME; j++) poly_qiss_mat_k_k_init(Ae1[i][j]);
      poly_qiss_vec_k_init(ct1[i]);
    }
    poly_qiss_vec_m1_init(s1_iss);
    poly_qshow_vec_m1_init(s1_show);

    randombytes(state, STATE_BYTES);
    randombytes(msg, PARAM_N / 8);
    randombytes(crs_seed_1, CRS_SEED_BYTES);

    double t0 = now_ms();
    keygen(&pk, &sk);
    t_keygen[iter] = now_ms() - t0;

    /* Move 1: Signer generates stateful tag */
    t0 = now_ms();
    tag_gen(tag, state);
    t_move1[iter] = now_ms() - t0;

    /* Move 2 (User): Commit + Encrypt + Embed_1 + Prove_1 */
    t0 = now_ms();
    commit(&rand_val, cmt, tag, msg, &pk);
    encrypt(&ct, r_e, msg, &pk);
    embed_1(A1, B1, D1, Ae1, cmt1, ct1, s1_iss, &pk, cmt, &ct, tag, &rand_val, r_e, msg);
    prove_1(&proof_1, A1, B1, D1, Ae1, cmt1, ct1, s1_iss, crs_seed_1, pk.seed);
    t_move2_user[iter] = now_ms() - t0;

    /* Move 2 (Signer verifies proof_1) */
    t0 = now_ms();
    embed_1_verifier(A1, B1, D1, Ae1, cmt1, ct1, &pk, cmt, &ct, tag);
    int ok1 = verify_1(&proof_1, A1, B1, D1, Ae1, cmt1, ct1, crs_seed_1, pk.seed);
    t_move2_signer_v1[iter] = now_ms() - t0;
    if (!ok1) {
      fprintf(stderr, "FATAL: verify_1 failed!\n");
      return 1;
    }

    /* Move 3 (Signer pre-signs commitment) */
    t0 = now_ms();
    pre_sign_commitment(&pre_sig, &sk, &pk, cmt, tag);
    t_move3_signer[iter] = now_ms() - t0;

    /* User unblinds & generates final blind signature (verify pre-sig + decompose + embed_2 + prove_2) */
    t0 = now_ms();
    int ok_pre = pre_sig_verify_from_commitment(v11, tag, &pre_sig, cmt, &pk);
    if (!ok_pre) {
      fprintf(stderr, "FATAL: pre_sig_verify_from_commitment failed!\n");
      return 1;
    }
    complete_decompose(&bsig, w1H, w2H, w3H, v11, &pre_sig, &rand_val);
    embed_2(A2, B2, A3_2, G2, u2, s1_show, &pk, tag, &bsig, w1H, w2H, w3H, msg);
    prove_2(&bsig.proof_2, A2, B2, A3_2, G2, u2, s1_show, bsig.crs_seed, pk.seed);
    t_finalize_user[iter] = now_ms() - t0;

    /* Public offline verification */
    t0 = now_ms();
    int ok_ver = bsig_verify(&bsig, &pk, msg);
    t_verify[iter] = now_ms() - t0;
    if (!ok_ver) {
      fprintf(stderr, "FATAL: bsig_verify failed on valid signature!\n");
      return 1;
    }

    /* Negative check: wrong message MUST fail verification */
    uint8_t wrong_msg[PARAM_N / 8];
    memcpy(wrong_msg, msg, PARAM_N / 8);
    wrong_msg[0] ^= 0x01;
    if (bsig_verify(&bsig, &pk, wrong_msg)) {
      fprintf(stderr, "FATAL: bsig_verify accepted tampered message!\n");
      return 1;
    }

    keys_clear(&pk, &sk);
    pre_sig_clear(&pre_sig);
    rand_clear(&rand_val);
    ct_clear(&ct);
    poly_p_vec_m_clear(r_e);
    proof_1_clear(&proof_1);
    bsig_clear(&bsig);
    poly_q_clear(tag);
    poly_q_vec_d_clear(cmt);
    poly_q_vec_d_clear(v11);
    poly_q_vec_d_clear(w1H[0]);
    poly_q_vec_d_clear(w1H[1]);
    for (size_t k = 0; k < PARAM_K; k++) poly_q_vec_d_clear(w2H[k]);
    poly_q_vec_k_clear(w3H);
    for (size_t i = 0; i < PARAM_D; i++) {
      for (size_t j = 0; j < PARAM_D; j++) {
        poly_qiss_mat_k_k_clear(A1[i][j]);
        poly_qshow_mat_k_k_clear(A2[i][j]);
      }
      for (size_t j = 0; j < PARAM_K * (PARAM_D + 1); j++) poly_qiss_mat_k_k_clear(B1[i][j]);
      for (size_t j = 0; j < PARAM_K * PARAM_D; j++) poly_qshow_mat_k_k_clear(B2[i][j]);
      for (size_t j = 0; j < PARAM_K; j++) poly_qshow_mat_k_k_clear(A3_2[i][j]);
      poly_qiss_mat_k_k_clear(D1[i]);
      poly_qiss_vec_k_clear(cmt1[i]);
      poly_qshow_mat_k_k_clear(G2[i]);
      poly_qshow_vec_k_clear(u2[i]);
    }
    for (size_t i = 0; i < PARAM_DE + 1; i++) {
      for (size_t j = 0; j < PARAM_ME; j++) poly_qiss_mat_k_k_clear(Ae1[i][j]);
      poly_qiss_vec_k_clear(ct1[i]);
    }
    poly_qiss_vec_m1_clear(s1_iss);
    poly_qshow_vec_m1_clear(s1_show);
  }

  double med_kg = median_ms(t_keygen, ITERS);
  double med_m1 = median_ms(t_move1, ITERS);
  double med_m2_u = median_ms(t_move2_user, ITERS);
  double med_m2_s = median_ms(t_move2_signer_v1, ITERS);
  double med_m3_s = median_ms(t_move3_signer, ITERS);
  double med_fin = median_ms(t_finalize_user, ITERS);
  double med_ver = median_ms(t_verify, ITERS);

  printf("\n=== Median End-to-End Timings (1 thread, nice -n 19) ===\n");
  printf("Signer KeyGen                          : %8.2f ms\n", med_kg);
  printf("Move 1  (Signer tag_gen)               : %8.3f ms\n", med_m1);
  printf("Move 2  (User commit+enc+embed1+prove1): %8.2f ms\n", med_m2_u);
  printf("Move 2  (Signer embed1+verify1)        : %8.2f ms\n", med_m2_s);
  printf("Move 3  (Signer pre_sign_commitment)   : %8.2f ms\n", med_m3_s);
  printf("Finalize(User pre_ver+decomp+prove2)   : %8.2f ms\n", med_fin);
  printf("Total Blind Issuance + Unblind (User+S): %8.2f ms (User=%.2f ms, Signer=%.2f ms)\n",
         med_m1 + med_m2_u + med_m2_s + med_m3_s + med_fin,
         med_m2_u + med_fin,
         med_m1 + med_m2_s + med_m3_s);
  printf("Public Verify (bsig_verify)            : %8.2f ms\n", med_ver);
  printf("Negative Verification (tampered msg)   : REJECTED (PASS)\n");

  print_exact_sizes();

  long hwm = read_vm_hwm_kb();
  if (hwm >= 0) {
    printf("\nPeak RSS (VmHWM): %.2f MB (%ld kB)\n", (double)hwm / 1024.0, hwm);
  }

  arith_teardown();
  return 0;
}
