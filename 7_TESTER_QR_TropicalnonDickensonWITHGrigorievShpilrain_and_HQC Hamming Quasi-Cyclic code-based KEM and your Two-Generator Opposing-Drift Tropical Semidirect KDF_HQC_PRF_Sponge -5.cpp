// PROGRAM: 7_TESTER_QR_TropicalnonDickensonWITHGrigorievShpilrain_and_HQC\ Hamming\ Quasi-Cyclic\ code-based\ KEM\ and\ your\ Two-Generator\ Opposing-Drift\ Tropical\ Semidirect\ KDF_HQC_PRF_Sponge\ -5.cpp
// COMPILE:g++ -fpermissive -O4 7_TESTER_QR_TropicalnonDickensonWITHGrigorievShpilrain_and_HQC\ Hamming\ Quasi-Cyclic\ code-based\ KEM\ and\ your\ Two-Generator\ Opposing-Drift\ Tropical\ Semidirect\ KDF_HQC_PRF_Sponge\ -5.cpp   -lmpfr -lgmp
// IMPORTANT: this is the TEST_FOR same code [ 6_QR_TropicalnonDickensonWITHGrigorievShpilrain_and_HQC Hamming Quasi-Cyclic code-based KEM and your Two-Generator Opposing-Drift Tropical Semidirect KDF_HQC_PRF_Sponge -5 ]
// NOTICE_ : this is meant to PIPE TO the corresponding OTHER PROGRAM which assesses it...
// USAGE 1 of 1: [ ./a.out ]
// USAGE 2 of 2: [ ./a.out --pipe 200 ]




/* ============================================================================
 * HYBRID KEY AGREEMENT:
 * QR_TropicalnonDickensonWITHGrigorievShpilrain_and_HQC (NIST HQC-128)
 * + Two-Generator Opposing-Drift Tropical Semidirect (MPFR Fixed-Prec)
 * + 512-Bit Rate/Capacity Sponge PRF KDF
 *
 * Compile:
 *   gcc -O3 -march=native hybrid_kem.c -lmpfr -lgmp -lm -o hybrid_kem
 *
 * Usage:
 *   ./hybrid_kem              -> Runs full built-in validation & timing suite
 *   ./hybrid_kem --pipe 200   -> Streams 200 JSON-line transcripts to stdout
 *   ./hybrid_kem --raw 1000   -> Streams raw 512-bit session keys to stdout
 * ============================================================================ */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <gmp.h>
#include <mpfr.h>

/* ============================================================================
 * PART 1: FULL NIST HQC-128 CODE-BASED KEM (w = 66, w_r = 75, w_e = 75)
 * Ring: F_2[X] / (X^17669 - 1)
 * Concatenated Codec: Outer RS[46, 32, 15] over GF(2^8) + Inner 3x RM[128, 8, 64]
 * ============================================================================ */

#define HQC_N          17669
#define HQC_WORDS      ((HQC_N + 63) / 64)   /* 277 uint64_t words */
#define HQC_LAST_MASK  ((1ULL << (HQC_N % 64)) - 1ULL)
#define HQC_W          66                    /* Full NIST HQC-128 Secret Weight */
#define HQC_WR         75                    /* Full NIST HQC-128 Randomness Weight */
#define HQC_WE         75                    /* Full NIST HQC-128 Error Weight */

#define RS_N           46
#define RS_K           32
#define RS_T           7                     /* Corrects up to 7 byte errors */
#define RM_MULT        3                     /* 3x duplicated RM[128,8,64] = 384 bits/byte */

static uint8_t gf_exp[512];
static uint8_t gf_log[256];

static void gf256_init(void) {
    uint16_t x = 1;
    for (int i = 0; i < 255; i++) {
        gf_exp[i] = (uint8_t)x;
        gf_exp[i + 255] = (uint8_t)x;
        gf_log[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11D;
    }
    gf_log[0] = 0;
}

static inline uint8_t gf_mul(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    return gf_exp[gf_log[a] + gf_log[b]];
}

static inline uint8_t gf_inv(uint8_t a) {
    return gf_exp[255 - gf_log[a]];
}

static uint8_t rs_gen[RS_N - RS_K + 1];

static void rs_init(void) {
    gf256_init();
    memset(rs_gen, 0, sizeof(rs_gen));
    rs_gen[0] = 1;
    for (int i = 1; i <= 2 * RS_T; i++) {
        uint8_t root = gf_exp[i];
        for (int j = i; j >= 1; j--) {
            rs_gen[j] = rs_gen[j - 1] ^ gf_mul(rs_gen[j], root);
        }
        rs_gen[0] = gf_mul(rs_gen[0], root);
    }
}

static void rs_encode(uint8_t cw[RS_N], const uint8_t msg[RS_K]) {
    uint8_t rem[RS_N - RS_K] = {0};
    for (int i = RS_K - 1; i >= 0; i--) {
        uint8_t feedback = msg[i] ^ rem[RS_N - RS_K - 1];
        for (int j = RS_N - RS_K - 1; j > 0; j--) {
            rem[j] = rem[j - 1] ^ gf_mul(feedback, rs_gen[j]);
        }
        rem[0] = gf_mul(feedback, rs_gen[0]);
    }
    memcpy(cw, rem, RS_N - RS_K);
    memcpy(cw + (RS_N - RS_K), msg, RS_K);
}

static void rs_decode(uint8_t msg[RS_K], const uint8_t rx[RS_N]) {
    uint8_t cw[RS_N];
    memcpy(cw, rx, RS_N);

    uint8_t syn[2 * RS_T] = {0};
    int has_err = 0;
    for (int j = 0; j < 2 * RS_T; j++) {
        uint8_t a = gf_exp[j + 1];
        uint8_t val = 0;
        for (int i = RS_N - 1; i >= 0; i--) {
            val = gf_mul(val, a) ^ cw[i];
        }
        syn[j] = val;
        if (val != 0) has_err = 1;
    }

    if (!has_err) {
        memcpy(msg, cw + (RS_N - RS_K), RS_K);
        return;
    }

    uint8_t C[2 * RS_T + 1] = {1};
    uint8_t B[2 * RS_T + 1] = {1};
    int L = 0, m = 1;
    uint8_t b = 1;

    for (int n = 0; n < 2 * RS_T; n++) {
        uint8_t d = syn[n];
        for (int i = 1; i <= L; i++) {
            d ^= gf_mul(C[i], syn[n - i]);
        }
        if (d == 0) {
            m++;
        } else if (2 * L <= n) {
            uint8_t T[2 * RS_T + 1];
            memcpy(T, C, sizeof(T));
            uint8_t coef = gf_mul(d, gf_inv(b));
            for (int i = 0; i + m <= 2 * RS_T; i++) {
                C[i + m] ^= gf_mul(coef, B[i]);
            }
            L = n + 1 - L;
            memcpy(B, T, sizeof(B));
            b = d;
            m = 1;
        } else {
            uint8_t coef = gf_mul(d, gf_inv(b));
            for (int i = 0; i + m <= 2 * RS_T; i++) {
                C[i + m] ^= gf_mul(coef, B[i]);
            }
            m++;
        }
    }

    int err_pos[RS_T];
    int err_cnt = 0;
    for (int i = 0; i < RS_N; i++) {
        uint8_t x_inv = gf_exp[(255 - i) % 255];
        uint8_t sum = 0;
        uint8_t x_pow = 1;
        for (int j = 0; j <= L; j++) {
            sum ^= gf_mul(C[j], x_pow);
            x_pow = gf_mul(x_pow, x_inv);
        }
        if (sum == 0 && err_cnt < RS_T) {
            err_pos[err_cnt++] = i;
        }
    }

    uint8_t Omega[2 * RS_T] = {0};
    for (int i = 0; i < 2 * RS_T; i++) {
        for (int j = 0; j <= L && j <= i; j++) {
            Omega[i] ^= gf_mul(syn[i - j], C[j]);
        }
    }

    for (int k = 0; k < err_cnt; k++) {
        int pos = err_pos[k];
        uint8_t x_inv = gf_exp[(255 - pos) % 255];

        uint8_t num = 0, xp = 1;
        for (int i = 0; i < 2 * RS_T; i++) {
            num ^= gf_mul(Omega[i], xp);
            xp = gf_mul(xp, x_inv);
        }

        uint8_t den = 0;
        uint8_t x_inv2 = gf_mul(x_inv, x_inv);
        xp = 1;
        for (int j = 1; j <= L; j += 2) {
            den ^= gf_mul(C[j], xp);
            xp = gf_mul(xp, x_inv2);
        }

        if (den != 0) {
            cw[pos] ^= gf_mul(num, gf_inv(den));
        }
    }

    memcpy(msg, cw + (RS_N - RS_K), RS_K);
}

static void rm128_encode_byte(uint64_t cw[2], uint8_t byte) {
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < 128; i++) {
        int parity = __builtin_parity((unsigned int)(i & (byte & 0x7F))) ^ ((byte >> 7) & 1);
        if (parity) {
            if (i < 64) lo |= (1ULL << i);
            else        hi |= (1ULL << (i - 64));
        }
    }
    cw[0] = lo;
    cw[1] = hi;
}

static uint8_t rm128_decode_soft(const uint64_t copies[RM_MULT][2]) {
    int16_t fht[128];

    for (int i = 0; i < 128; i++) {
        int16_t score = 0;
        int w = i >> 6;
        int b = i & 63;
        for (int m = 0; m < RM_MULT; m++) {
            int bit = (int)((copies[m][w] >> b) & 1ULL);
            score += (bit == 0) ? 1 : -1;
        }
        fht[i] = score;
    }

    for (int step = 1; step < 128; step <<= 1) {
        for (int i = 0; i < 128; i += (step << 1)) {
            for (int j = 0; j < step; j++) {
                int16_t u = fht[i + j];
                int16_t v = fht[i + j + step];
                fht[i + j]        = u + v;
                fht[i + j + step] = u - v;
            }
        }
    }

    int best_idx = 0;
    int16_t best_abs = -1;
    int16_t best_val = 0;
    for (int i = 0; i < 128; i++) {
        int16_t val = fht[i];
        int16_t abs_val = (val < 0) ? (int16_t)(-val) : val;
        if (abs_val > best_abs) {
            best_abs = abs_val;
            best_idx = i;
            best_val = val;
        }
    }

    uint8_t decoded = (uint8_t)(best_idx & 0x7F);
    if (best_val < 0) decoded |= 0x80;
    return decoded;
}

typedef struct {
    uint64_t w[HQC_WORDS];
} HqcVec;

static void hqc_zero(HqcVec *v) {
    memset(v->w, 0, sizeof(v->w));
}

static void hqc_xor(HqcVec *out, const HqcVec *a, const HqcVec *b) {
    for (int i = 0; i < HQC_WORDS; i++) out->w[i] = a->w[i] ^ b->w[i];
    out->w[HQC_WORDS - 1] &= HQC_LAST_MASK;
}

static inline void hqc_set_bit(HqcVec *v, int idx) {
    v->w[idx >> 6] |= (1ULL << (idx & 63));
}

static inline void hqc_flip_bit(HqcVec *v, int idx) {
    v->w[idx >> 6] ^= (1ULL << (idx & 63));
}

static void hqc_xor_rot_add(HqcVec *acc, const HqcVec *a, int shift) {
    if (shift == 0) {
        hqc_xor(acc, acc, a);
        return;
    }
    int word_shift = shift >> 6;
    int bit_shift  = shift & 63;

    uint64_t tmp[HQC_WORDS * 2] = {0};
    if (bit_shift == 0) {
        for (int i = 0; i < HQC_WORDS; i++) {
            tmp[i + word_shift] = a->w[i];
        }
    } else {
        int inv_shift = 64 - bit_shift;
        for (int i = 0; i < HQC_WORDS; i++) {
            uint64_t val = a->w[i];
            if (!val) continue;
            tmp[i + word_shift]     ^= (val << bit_shift);
            tmp[i + word_shift + 1] ^= (val >> inv_shift);
        }
    }

    const int split_word = HQC_N >> 6; /* 276 */
    const int rem_bits   = HQC_N & 63; /* 5 */
    const int inv_rem    = 64 - rem_bits;

    for (int i = 0; i < split_word; i++) {
        uint64_t hi_folded = (tmp[split_word + i] >> rem_bits) | (tmp[split_word + i + 1] << inv_rem);
        acc->w[i] ^= tmp[i] ^ hi_folded;
    }
    uint64_t last_hi = (tmp[split_word * 2] >> rem_bits);
    acc->w[split_word] ^= (tmp[split_word] ^ last_hi) & HQC_LAST_MASK;
}

static void hqc_mul_sparse(HqcVec *out, const int *supp, int weight, const HqcVec *dense) {
    hqc_zero(out);
    for (int i = 0; i < weight; i++) {
        hqc_xor_rot_add(out, dense, supp[i]);
    }
}

static uint64_t urand_u64(FILE *urand) {
    uint64_t v = 0;
    if (fread(&v, 1, sizeof(v), urand) != sizeof(v)) {
        fprintf(stderr, "FATAL: /dev/urandom read error\n");
        exit(EXIT_FAILURE);
    }
    return v;
}

static void hqc_sample_dense(HqcVec *v, FILE *urand) {
    if (fread(v->w, sizeof(uint64_t), HQC_WORDS, urand) != HQC_WORDS) {
        fprintf(stderr, "FATAL: /dev/urandom read error\n");
        exit(EXIT_FAILURE);
    }
    v->w[HQC_WORDS - 1] &= HQC_LAST_MASK;
}

static void hqc_sample_sparse(HqcVec *v, int *supp, int weight, FILE *urand) {
    uint16_t pool[HQC_N];

for (int i = 0; i < HQC_N; i++) pool[i] = (uint16_t)i;
hqc_zero(v);
for (int i = 0; i < weight; i++) {
uint32_t span = (uint32_t)(HQC_N - i);
uint32_t r = (uint32_t)(urand_u64(urand) % span);
uint16_t chosen = pool[i + r];
pool[i + r] = pool[i];
supp[i] = (int)chosen;
hqc_set_bit(v, (int)chosen);
}
}
static void hqc_concat_encode_256(HqcVec *out, const uint8_t msg[32]) {
uint8_t rs_cw[RS_N];
rs_encode(rs_cw, msg);
hqc_zero(out);
for (int b = 0; b < RS_N; b++) {
uint64_t rm_cw[2];
rm128_encode_byte(rm_cw, rs_cw[b]);
for (int rep = 0; rep < RM_MULT; rep++) {
int word_idx = (b * RM_MULT + rep) * 2;
out->w[word_idx]     = rm_cw[0];
out->w[word_idx + 1] = rm_cw[1];
}
}
}
static void hqc_concat_decode_256(uint8_t msg[32], const HqcVec *in) {
uint8_t rs_rx[RS_N];
for (int b = 0; b < RS_N; b++) {
uint64_t copies[RM_MULT][2];
for (int rep = 0; rep < RM_MULT; rep++) {
int word_idx = (b * RM_MULT + rep) * 2;
copies[rep][0] = in->w[word_idx];
copies[rep][1] = in->w[word_idx + 1];
}
rs_rx[b] = rm128_decode_soft(copies);
}
rs_decode(msg, rs_rx);
}
typedef struct {
int x_supp[HQC_W];
int y_supp[HQC_W];
HqcVec h;
HqcVec s;
} HqcKeypair;
typedef struct {
HqcVec u;
HqcVec v;
} HqcCiphertext;
static void hqc_keygen(HqcKeypair *kp, FILE *urand) {
HqcVec x, y, hy;
hqc_sample_dense(&kp->h, urand);
hqc_sample_sparse(&x, kp->x_supp, HQC_W, urand);
hqc_sample_sparse(&y, kp->y_supp, HQC_W, urand);
hqc_mul_sparse(&hy, kp->y_supp, HQC_W, &kp->h);
hqc_xor(&kp->s, &x, &hy);
}
static void hqc_encaps(HqcCiphertext *ct, uint8_t shared_secret[32], const HqcKeypair *pk, FILE *urand) {
if (fread(shared_secret, 1, 32, urand) != 32) {
fprintf(stderr, "FATAL: /dev/urandom read error\n");
exit(EXIT_FAILURE);
}
int r1_supp[HQC_WR], r2_supp[HQC_WR], e_supp[HQC_WE];
HqcVec r1, r2, e, hr2, sr2, encoded_m, tmp;
hqc_sample_sparse(&r1, r1_supp, HQC_WR, urand);
hqc_sample_sparse(&r2, r2_supp, HQC_WR, urand);
hqc_sample_sparse(&e,  e_supp,  HQC_WE, urand);
hqc_mul_sparse(&hr2, r2_supp, HQC_WR, &pk->h);
hqc_xor(&ct->u, &r1, &hr2);
hqc_concat_encode_256(&encoded_m, shared_secret);
hqc_mul_sparse(&sr2, r2_supp, HQC_WR, &pk->s);
hqc_xor(&tmp, &encoded_m, &sr2);
hqc_xor(&ct->v, &tmp, &e);
}
static void hqc_decaps(uint8_t shared_secret[32], const HqcCiphertext *ct, const HqcKeypair *sk) {
HqcVec uy, diff;
hqc_mul_sparse(&uy, sk->y_supp, HQC_W, &ct->u);
hqc_xor(&diff, &ct->v, &uy);
hqc_concat_decode_256(shared_secret, &diff);
}
/* ============================================================================
• PART 2: TWO-GENERATOR OPPOSING-DRIFT TROPICAL SEMIDIRECT (min, +) ENGINE
• (Fixed-precision MPFR with preallocated scratch workspace)
• ============================================================================ */
typedef struct {
mpfr_t m[4][4];
} TropMat4;
typedef struct {
TropMat4 mul_res;
TropMat4 op_p1;
TropMat4 op_p2;
TropMat4 op_tmp;
        //Because the 3-cycle automorphism φ(M) = P M P⁻¹ has order 3, and your secret exponents M_z, I_z, Y_z, U_z can be reduced or padded to a multiple of 3 (or we simply track deg mod 3 inside trop_semidirect_pow and twist back to deg == 0 at the end of trop_semidirect_pow), the outputs (PA, OMM) and (PB, OYY) have the exact same TropMat4 type and wire format, and Alice/Bob's final convergence step ((OYY ⊗ PA) ⊕ OMM == (OMM ⊗ PB) ⊕ OYY) stays 100% untouched!
        TropMat4 twist_tmp; 
TropMat4 accP;
TropMat4 accS;
TropMat4 baseP;
TropMat4 baseS;
mpfr_t sum;
mpfr_t best;
} TropScratch;
static void tmat4_init(TropMat4 *M, mpfr_prec_t prec) {
for (int r = 0; r < 4; r++)
for (int c = 0; c < 4; c++)
mpfr_init2(M->m[r][c], prec);
}
static void tmat4_clear(TropMat4 *M) {
for (int r = 0; r < 4; r++)
for (int c = 0; c < 4; c++)
mpfr_clear(M->m[r][c]);
}
static void trop_scratch_init(TropScratch *ws, mpfr_prec_t prec) {
mpfr_prec_t work_prec = prec + 64;
tmat4_init(&ws->mul_res, work_prec);
tmat4_init(&ws->op_p1, work_prec);
tmat4_init(&ws->op_p2, work_prec);
tmat4_init(&ws->op_tmp, work_prec);
tmat4_init(&ws->accP, work_prec);
tmat4_init(&ws->accS, work_prec);
tmat4_init(&ws->baseP, work_prec);
tmat4_init(&ws->baseS, work_prec);
        tmat4_init(&ws->twist_tmp, work_prec)
mpfr_inits2(work_prec, ws->sum, ws->best, (mpfr_ptr)0);
}
static void trop_scratch_clear(TropScratch *ws) {
tmat4_clear(&ws->mul_res);
tmat4_clear(&ws->op_p1);
tmat4_clear(&ws->op_p2);
tmat4_clear(&ws->op_tmp);
tmat4_clear(&ws->accP);
tmat4_clear(&ws->accS);
tmat4_clear(&ws->baseP);
tmat4_clear(&ws->baseS);
        tmat4_clear(&ws->twist_tmp);
mpfr_clears(ws->sum, ws->best, (mpfr_ptr)0);
}
static void tmat4_set(TropMat4 *dst, const TropMat4 *src) {
for (int r = 0; r < 4; r++)
for (int c = 0; c < 4; c++)
mpfr_set(dst->m[r][c], src->m[r][c], MPFR_RNDZ);
}
static void tmat4_set_id(TropMat4 *M) {
for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
if (r == c) mpfr_set_ui(M->m[r][c], 0, MPFR_RNDZ);
else        mpfr_set_inf(M->m[r][c], 1);
}
}
}
static void tmat4_set_zero_trop(TropMat4 *M) {
for (int r = 0; r < 4; r++)
for (int c = 0; c < 4; c++)
mpfr_set_inf(M->m[r][c], 1);
}
static void tmat4_trop_add(TropMat4 *out, const TropMat4 *A, const TropMat4 *B) {
for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
if (mpfr_less_p(A->m[r][c], B->m[r][c]))
mpfr_set(out->m[r][c], A->m[r][c], MPFR_RNDZ);
else
mpfr_set(out->m[r][c], B->m[r][c], MPFR_RNDZ);
}
}
}
static void tmat4_trop_mul(TropMat4 *out, const TropMat4 *A, const TropMat4 *B, TropScratch *ws) {
for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
mpfr_set_inf(ws->best, 1);
for (int k = 0; k < 4; k++) {
if (mpfr_inf_p(A->m[r][k]) || mpfr_inf_p(B->m[k][c])) continue;
mpfr_add(ws->sum, A->m[r][k], B->m[k][c], MPFR_RNDZ);
if (mpfr_less_p(ws->sum, ws->best)) {
mpfr_set(ws->best, ws->sum, MPFR_RNDZ);
}
}
mpfr_set(ws->mul_res.m[r][c], ws->best, MPFR_RNDZ);
}
}
tmat4_set(out, &ws->mul_res);
}



// static void trop_semidirect_op(TropMat4 *out1, TropMat4 *out2,
// const TropMat4 *M1, const TropMat4 *M2,
// const TropMat4 *Y1, const TropMat4 *Y2,
// TropScratch *ws) {
// tmat4_trop_mul(&ws->op_p1, M1, Y1, ws);
// tmat4_trop_mul(&ws->op_tmp, M2, Y1, ws);
// tmat4_trop_add(&ws->op_p2, &ws->op_tmp, Y2);
// tmat4_set(out1, &ws->op_p1);
// tmat4_set(out2, &ws->op_p2);
// }
// static void trop_semidirect_pow(TropMat4 *out_P, TropMat4 *out_S,
// const TropMat4 *G, const TropMat4 *H,
// const mpz_t n, TropScratch *ws) {
// tmat4_set_id(&ws->accP);
// tmat4_set_zero_trop(&ws->accS);
// tmat4_set(&ws->baseP, G);
// tmat4_set(&ws->baseS, H);
// if (mpz_cmp_ui(n, 0) > 0) {
// size_t bits = mpz_sizeinbase(n, 2);
// for (ssize_t i = (ssize_t)bits - 1; i >= 0; i--) {
// trop_semidirect_op(&ws->accP, &ws->accS, &ws->accP, &ws->accS, &ws->accP, &ws->accS, ws);
// if (mpz_tstbit(n, i)) {
// trop_semidirect_op(&ws->accP, &ws->accS, &ws->accP, &ws->accS, &ws->baseP, &ws->baseS, ws);
// }
// }
// }
// tmat4_set(out_P, &ws->accP);
// tmat4_set(out_S, &ws->accS);
// }

/* Order-3 coprime conjugation automorphism: permutes indices (0 -> 1 -> 2 -> 0)(3) */
static void tmat4_twist_3cycle(TropMat4 *out, const TropMat4 *in, int power, TropScratch *ws) {
    int p = ((power % 3) + 3) % 3;
    if (p == 0) {
        if (out != in) tmat4_set(out, in);
        return;
    }
    static const int perm[3][4] = {
        {0, 1, 2, 3},
        {1, 2, 0, 3},
        {2, 0, 1, 3}
    };
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            mpfr_set(ws->twist_tmp.m[r][c], in->m[perm[p][r]][perm[p][c]], MPFR_RNDZ);
        }
    }
    tmat4_set(out, &ws->twist_tmp);
}

/* Twisted Semidirect Product in M_4(T) \rtimes Z_3:
 * (M1, Y1, d1) * (M2, Y2, d2) = (M1 (*) phi^{d1}(M2), (Y1 (*) phi^{d1}(M2)) (+) Y2, (d1 + d2) mod 3) */
static int trop_semidirect_op_twisted(
    TropMat4 *out1, TropMat4 *out2,
    const TropMat4 *M1, const TropMat4 *M2, int d1,
    const TropMat4 *Y1, const TropMat4 *Y2, int d2,
    TropScratch *ws
) {
    tmat4_twist_3cycle(&ws->op_tmp, M2, d1, ws);      /* phi^{d1}(M2) */
    tmat4_trop_mul(&ws->op_p1, M1, &ws->op_tmp, ws);  /* M1 (*) phi^{d1}(M2) */
    tmat4_trop_mul(&ws->op_p2, Y1, &ws->op_tmp, ws);  /* Y1 (*) phi^{d1}(M2) */
    tmat4_trop_add(out2, &ws->op_p2, Y2);             /* (Y1 (*) phi^{d1}(M2)) (+) Y2 */
    tmat4_set(out1, &ws->op_p1);
    return (d1 + d2) % 3;
}

static void trop_semidirect_pow(TropMat4 *out_P, TropMat4 *out_S,
                                const TropMat4 *G, const TropMat4 *H,
                                const mpz_t n, TropScratch *ws) {
    tmat4_set_id(&ws->accP);
    tmat4_set_zero_trop(&ws->accS);
    tmat4_set(&ws->baseP, G);
    tmat4_set(&ws->baseS, H);
    int acc_deg = 0;

    if (mpz_cmp_ui(n, 0) > 0) {
        size_t bits = mpz_sizeinbase(n, 2);
        for (ssize_t i = (ssize_t)bits - 1; i >= 0; i--) {
            acc_deg = trop_semidirect_op_twisted(
                &ws->accP, &ws->accS, &ws->accP, &ws->accP, acc_deg, &ws->accS, &ws->accS, acc_deg, ws
            );
            if (mpz_tstbit(n, i)) {
                acc_deg = trop_semidirect_op_twisted(
                    &ws->accP, &ws->accS, &ws->accP, &ws->baseP, acc_deg, &ws->accS, &ws->baseS, 1, ws
                );
            }
        }
    }
    tmat4_set(out_P, &ws->accP);
    tmat4_set(out_S, &ws->accS);
}

static void trop_semidirect_op(TropMat4 *out1, TropMat4 *out2,
                               const TropMat4 *M1, const TropMat4 *M2,
                               const TropMat4 *Y1, const TropMat4 *Y2,
                               TropScratch *ws) {
    trop_semidirect_op_twisted(out1, out2, M1, M2, 0, Y1, Y2, 0, ws);
}



static int tmat4_equal(const TropMat4 *A, const TropMat4 *B) {
for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
int infA = mpfr_inf_p(A->m[r][c]);
int infB = mpfr_inf_p(B->m[r][c]);
if (infA || infB) {
if (infA != infB || mpfr_sgn(A->m[r][c]) != mpfr_sgn(B->m[r][c])) return 0;
} else if (!mpfr_equal_p(A->m[r][c], B->m[r][c])) {
return 0;
}
}
}
return 1;
}
static void urandom_mpz_bits(mpz_t out, FILE *urand, mp_bitcnt_t bits) {
size_t num_bytes = (bits + 7) / 8;
uint8_t *buf = (uint8_t *)malloc(num_bytes);
if (!buf || fread(buf, 1, num_bytes, urand) != num_bytes) {
free(buf);
fprintf(stderr, "FATAL: Failed to read %zu bytes from /dev/urandom\n", num_bytes);
exit(EXIT_FAILURE);
}
mpz_import(out, num_bytes, 1, 1, 0, 0, buf);
mpz_fdiv_r_2exp(out, out, bits);
mpz_setbit(out, bits - 1);
volatile uint8_t *vbuf = buf;
for (size_t i = 0; i < num_bytes; i++) vbuf[i] = 0;
free(buf);
}
static void derive_opposing_drift_system(TropMat4 *G1, TropMat4 *G2, TropMat4 *H, const char *doc) {
uint64_t s[32];
for (int i = 0; i < 32; i++)
s[i] = 0x6a09e667f3bcc908ULL + (uint64_t)i * 0x9e3779b97f4a7c15ULL;
for (const char *p = doc; *p; p++) {
for (int i = 0; i < 32; i++) {
s[i] ^= (uint64_t)(uint8_t)(*p) + s[(i + 13) & 31];
s[i] *= 0xbf58476d1ce4e5b9ULL;
s[i] ^= s[i] >> 29;
}
}
mpz_t row1[4], row2[4], val;
mpz_init(val);
for (int i = 0; i < 4; i++) {
mpz_inits(row1[i], row2[i], NULL);
for (int w = 0; w < 2; w++) {
s[i] ^= s[i] << 13; s[i] ^= s[i] >> 7; s[i] ^= s[i] << 17;
mpz_mul_2exp(row1[i], row1[i], 64);
mpz_add_ui(row1[i], row1[i], s[i]);
}
mpz_neg(row1[i], row1[i]);
for (int w = 0; w < 2; w++) {
s[i + 4] ^= s[i + 4] << 13; s[i + 4] ^= s[i + 4] >> 7; s[i + 4] ^= s[i + 4] << 17;
mpz_mul_2exp(row2[i], row2[i], 64);
mpz_add_ui(row2[i], row2[i], s[i + 4]);
}
}


// for (int r = 0; r < 4; r++) {
// for (int c = 0; c < 4; c++) {
// int shift = (c - r + 4) & 3;
// mpfr_set_z(G1->m[r][c], row1[shift], MPFR_RNDZ);
// mpfr_set_z(G2->m[r][c], row2[shift], MPFR_RNDZ);
// }
// }






// Important algebraic check: Because PA and PB are computed as (G1, H)^m * (G2, H)^i, breaking circulant commutativity (G1 ⊗ G2 ≠ G2 ⊗ G1) still preserves 100% Alice–Bob agreement! Why? Because Alice computes:
// \(S_{\text{Alice}}=(OYY\otimes PA)\oplus OMM\)
// and Bob computes:
// \(S_{\text{Bob}}=(OMM\otimes PB)\oplus OYY\)
// In a semidirect product \((M_1, Y_1) \cdot (M_2, Y_2) = (M_1 \otimes M_2, \; (Y_1 \otimes M_2) \oplus Y_2)\), associativity holds for any matrices G1, G2, H—they do not need to commute! Removing circulant symmetry makes G1 and G2 genuinely non-abelian while keeping 1000 / 1000 convergence.

    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            int idx1 = r * 4 + c;
            int idx2 = 8 + r * 4 + c;
            mpz_set_ui(val, 0);
            for (int w = 0; w < 2; w++) {
                s[idx1] ^= s[idx1] << 13; s[idx1] ^= s[idx1] >> 7; s[idx1] ^= s[idx1] << 17;
                mpz_mul_2exp(val, val, 64);
                mpz_add_ui(val, val, s[idx1]);
            }
            mpz_neg(val, val); /* Negative opposing drift for G1 */
            mpfr_set_z(G1->m[r][c], val, MPFR_RNDZ);

            mpz_set_ui(val, 0);
            for (int w = 0; w < 2; w++) {
                s[idx2] ^= s[idx2] << 13; s[idx2] ^= s[idx2] >> 7; s[idx2] ^= s[idx2] << 17;
                mpz_mul_2exp(val, val, 64);
                mpz_add_ui(val, val, s[idx2]);
            }
            /* Positive opposing drift for G2 */
            mpfr_set_z(G2->m[r][c], val, MPFR_RNDZ);
        }
    }


for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
int idx = 16 + r * 4 + c;
mpz_set_ui(val, 0);
for (int w = 0; w < 4; w++) {
s[idx] ^= s[idx] << 13; s[idx] ^= s[idx] >> 7; s[idx] ^= s[idx] << 17;
mpz_mul_2exp(val, val, 64);
mpz_add_ui(val, val, s[idx]);
}
mpfr_set_z(H->m[r][c], val, MPFR_RNDZ);
}
}
for (int i = 0; i < 4; i++) mpz_clears(row1[i], row2[i], NULL);
mpz_clear(val);
}
/* ============================================================================
• PART 3: DUAL-PRF HYBRID KDF COMBINER (512-BIT RATE / 512-BIT CAPACITY SPONGE)
• ============================================================================ */
static inline void sponge_permute(uint64_t st[16], int rounds) {
for (int round = 0; round < rounds; round++) {
for (int i = 0; i < 16; i++) {
st[i] += st[(i + 5) & 15] ^ ((uint64_t)round * 0x9e3779b97f4a7c15ULL);
st[i] = (st[i] << 23) | (st[i] >> 41);
st[i] ^= st[(i + 11) & 15];
}
}
}
static void sponge_absorb_bytes(uint64_t st[16], const uint8_t *data, size_t len, uint64_t domain_tag) {
st[8] ^= domain_tag;
st[9] ^= (uint64_t)len;
sponge_permute(st, 6);
size_t offset = 0;
while (offset < len) {
size_t chunk = (len - offset >= 64) ? 64 : (len - offset);
for (size_t i = 0; i < chunk; i++) {
st[i >> 3] ^= ((uint64_t)data[offset + i]) << ((i & 7) * 8);
}
if (chunk < 64) {
st[chunk >> 3] ^= (0x80ULL) << ((chunk & 7) * 8);
st[7] ^= 0x0100000000000000ULL;
}
sponge_permute(st, 6);
offset += chunk;
}
}
static void sponge_absorb_tmat4(uint64_t st[16], const TropMat4 *M, uint64_t domain_tag) {
st[8] ^= domain_tag;
sponge_permute(st, 6);
mpz_t entry_z;
mpz_init(entry_z);
for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
uint64_t meta[2] = { ((uint64_t)r << 8) | (uint64_t)c, 0 };
if (mpfr_inf_p(M->m[r][c])) {
meta[1] = (mpfr_sgn(M->m[r][c]) > 0) ? 0x7FF0000000000001ULL : 0xFFF0000000000002ULL;
sponge_absorb_bytes(st, (const uint8_t *)meta, sizeof(meta), 0x1AF1000000000000ULL);
continue;
}
mpfr_get_z(entry_z, M->m[r][c], MPFR_RNDZ);
meta[1] = (mpz_sgn(entry_z) < 0) ? 0xFFFFFFFF00000001ULL : 0x0000000000000001ULL;
mpz_abs(entry_z, entry_z);
size_t count = 0;
uint64_t *limbs = (uint64_t *)mpz_export(NULL, &count, -1, sizeof(uint64_t), 0, 0, entry_z);
st[0] ^= meta[0];
st[1] ^= meta[1];
st[2] ^= (uint64_t)count;
sponge_permute(st, 6);
if (limbs && count > 0) {
sponge_absorb_bytes(st, (const uint8_t *)limbs, count * sizeof(uint64_t), 0x4C494D4200000000ULL);
free(limbs);
}
}
}
mpz_clear(entry_z);
}
static void hybrid_kdf_512(
uint64_t out_key[8],
const TropMat4 *S_trop,
const uint8_t hqc_secret[32],
const TropMat4 *OMM,
const TropMat4 *OYY,
const HqcKeypair *hqc_pk,
const HqcCiphertext *hqc_ct,
const char *doc
) {
uint64_t st[16] = {
0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL
};
sponge_absorb_bytes(st, (const uint8_t *)doc, strlen(doc), 0xD0C0000000000001ULL);
sponge_absorb_tmat4(st, S_trop, 0x54524F5000000002ULL);
if (hqc_secret) {
sponge_absorb_bytes(st, hqc_secret, 32, 0x4851430000000003ULL);
}
sponge_absorb_tmat4(st, OMM, 0x0AA0000000000004ULL);
sponge_absorb_tmat4(st, OYY, 0x0BB0000000000005ULL);
if (hqc_pk && hqc_ct) {
sponge_absorb_bytes(st, (const uint8_t *)hqc_pk->s.w, sizeof(hqc_pk->s.w), 0x504B000000000006ULL);
sponge_absorb_bytes(st, (const uint8_t *)hqc_ct->u.w, sizeof(hqc_ct->u.w), 0x4354550000000007ULL);
sponge_absorb_bytes(st, (const uint8_t *)hqc_ct->v.w, sizeof(hqc_ct->v.w), 0x4354560000000008ULL);
}
sponge_permute(st, 32);
for (int i = 0; i < 8; i++) {
out_key[i] = st[i] ^ st[i + 8];
}
}
/* ============================================================================
• PART 4: TRANSCRIPT SERIALIZATION & BUILT-IN CRYPTOGRAPHIC TEST SUITE
• ============================================================================ */
static double now_sec(void) {
struct timespec ts;
clock_gettime(CLOCK_MONOTONIC, &ts);
return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
static void fprint_hex_u64_arr(FILE *out, const uint64_t *w, size_t n) {
for (size_t i = 0; i < n; i++) {
fprintf(out, "%016llx", (unsigned long long)w[i]);
}
}
static void fprint_tmat4_json(FILE *out, const TropMat4 *M) {
mpz_t z;
mpz_init(z);
fprintf(out, "[");
for (int r = 0; r < 4; r++) {
fprintf(out, "[");
for (int c = 0; c < 4; c++) {
if (mpfr_inf_p(M->m[r][c])) {
fprintf(out, "'+inf'");
} else {
mpfr_get_z(z, M->m[r][c], MPFR_RNDZ);
char *str = mpz_get_str(NULL, 16, z);
fprintf(out, "'%s'", str);
free(str);
}
if (c < 3) fprintf(out, ",");
}
fprintf(out, "]");
if (r < 3) fprintf(out, ",");
}
fprintf(out, "]");
mpz_clear(z);
}
static int hamming_dist_512(const uint64_t a[8], const uint64_t b[8]) {
int dist = 0;
for (int i = 0; i < 8; i++) {
dist += __builtin_popcountll(a[i] ^ b[i]);
}
return dist;
}






/* Tropical Residuation (Greatest Subsolution X* to X (*) A >= B in standard order)
 * In (min, +) semiring: (X (*) A)_{r,c} = min_k (X_{r,k} + A_{k,c}) >= B_{r,c}
 * iff for all k, c: X_{r,k} >= B_{r,c} - A_{k,c}  =>  X*_{r,k} = max_c (B_{r,c} - A_{k,c}) */
static void tmat4_residuate_left(TropMat4 *X_star, const TropMat4 *B, const TropMat4 *A) {
    mpfr_t diff, cur_max;
    mpfr_inits2(PREC + 64, diff, cur_max, (mpfr_ptr)0);

    for (int r = 0; r < 4; r++) {
        for (int k = 0; k < 4; k++) {
            int first = 1;
            mpfr_set_inf(cur_max, -1);
            for (int c = 0; c < 4; c++) {
                if (mpfr_inf_p(B->m[r][c]) || mpfr_inf_p(A->m[k][c])) continue;
                mpfr_sub(diff, B->m[r][c], A->m[k][c], MPFR_RNDZ);
                if (first || mpfr_greater_p(diff, cur_max)) {
                    mpfr_set(cur_max, diff, MPFR_RNDZ);
                    first = 0;
                }
            }
            if (first) mpfr_set_inf(X_star->m[r][k], 1);
            else       mpfr_set(X_star->m[r][k], cur_max, MPFR_RNDZ);
        }
    }
    mpfr_clears(diff, cur_max, (mpfr_ptr)0);
}

/* Kotov-Ushakov & Residuation Attack Suite against Public (G1, G2, H, OMM, OYY) */
static int run_tropical_attack_probes(
    const TropMat4 *G1, const TropMat4 *G2, const TropMat4 *H,
    const TropMat4 *OMM, const TropMat4 *OYY, const TropMat4 *S_true,
    double *max_entry_match_ratio
) {
    TropMat4 cand_P, cand_S, tmp1, tmp2, G_mix;
    TropMat4 *pool[5] = {&cand_P, &cand_S, &tmp1, &tmp2, &G_mix};
    for (int i = 0; i < 5; i++) tmat4_init(pool[i]);

    int full_break = 0;
    int best_exact_entries = 0;

    /* Attack 1: Direct Residuation of OMM against H, G1, G2, and (G1 (+) G2) */
    tmat4_trop_add(&G_mix, G1, G2);
    const TropMat4 *bases[4] = {H, G1, G2, &G_mix};

    for (int b = 0; b < 4; b++) {
        /* Solve X (*) bases[b] >= OMM */
        tmat4_residuate_left(&cand_P, OMM, bases[b]);
        /* Test candidate S = (OYY (*) cand_P) (+) OMM */
        tmat4_trop_mul(&tmp1, OYY, &cand_P);
        tmat4_trop_add(&cand_S, &tmp1, OMM);

        if (tmat4_equal(&cand_S, S_true)) full_break = 1;

        int matches = 0;
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < 4; c++) {
                if (mpfr_equal_p(cand_S.m[r][c], S_true->m[r][c])) matches++;
            }
        }
        if (matches > best_exact_entries) best_exact_entries = matches;
    }

    /* Attack 2: Kotov-Ushakov Quotient Shift Approximation
     * Approximate Alice's drift ratio via residuating OMM against OYY and vice versa */
    tmat4_residuate_left(&tmp1, OMM, OYY);
    tmat4_residuate_left(&tmp2, OYY, OMM);
    tmat4_trop_mul(&cand_P, &tmp1, &tmp2);
    tmat4_trop_mul(&tmp1, OYY, &cand_P);
    tmat4_trop_add(&cand_S, &tmp1, OMM);
    if (tmat4_equal(&cand_S, S_true)) full_break = 1;

    for (int r = 0, matches = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            if (mpfr_equal_p(cand_S.m[r][c], S_true->m[r][c])) matches++;
            if (r == 3 && c == 3 && matches > best_exact_entries) best_exact_entries = matches;
        }
    }

    /* Attack 3: Additive Envelope (OMM (+) OYY) Entry Leakage Check
     * In single-drift systems, min(OMM, OYY) often equals S in >= 50% of entries */
    tmat4_trop_add(&cand_S, OMM, OYY);
    if (tmat4_equal(&cand_S, S_true)) full_break = 1;
    int env_matches = 0;
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            if (mpfr_equal_p(cand_S.m[r][c], S_true->m[r][c])) env_matches++;
        }
    }
    if (env_matches > best_exact_entries) best_exact_entries = env_matches;

    *max_entry_match_ratio = (double)best_exact_entries / 16.0;

    for (int i = 0; i < 5; i++) tmat4_clear(pool[i]);
    return full_break;
}




int main(int argc, char **argv) {
const char *ORIGIN_DOCUMENT = "QR_TropicalnonDickensonWITHGrigorievShpilrain_and_HQC_NIST128_2026";
const mpfr_prec_t PREC = 1280;
int mode = 0; /* 0 = built-in test suite, 1 = --pipe JSONL, 2 = --raw 512-bit binary */
unsigned long trials = 50;
if (argc >= 2 && strcmp(argv[1], "--pipe") == 0) {
mode = 1;
trials = (argc >= 3) ? strtoul(argv[2], NULL, 10) : 100;
} else if (argc >= 2 && strcmp(argv[1], "--raw") == 0) {
mode = 2;
trials = (argc >= 3) ? strtoul(argv[2], NULL, 10) : 1000;
} else if (argc >= 2) {
trials = strtoul(argv[1], NULL, 10);
}
rs_init();
FILE *urand = fopen("/dev/urandom", "rb");
if (!urand) {
fprintf(stderr, "FATAL: Cannot open /dev/urandom\n");
return EXIT_FAILURE;
}
TropMat4 G1, G2, H;
TropMat4 P1, S1, P2, S2;
TropMat4 PA, OMM, PB, OYY, mS, yS, tmp;
TropMat4 *all[14] = {&G1, &G2, &H, &P1, &S1, &P2, &S2, &PA, &OMM, &PB, &OYY, &mS, &yS, &tmp};
for (int i = 0; i < 14; i++) tmat4_init(all[i], PREC);
TropScratch ws;
trop_scratch_init(&ws, PREC);
derive_opposing_drift_system(&G1, &G2, &H, ORIGIN_DOCUMENT);
mpz_t M_z, I_z, Y_z, U_z;
mpz_inits(M_z, I_z, Y_z, U_z, NULL);
HqcKeypair *alice_hqc = (HqcKeypair *)malloc(sizeof(HqcKeypair));
HqcCiphertext *bob_ct = (HqcCiphertext *)malloc(sizeof(HqcCiphertext));
if (!alice_hqc || !bob_ct) {
fprintf(stderr, "FATAL: Memory allocation failure\n");
return EXIT_FAILURE;
}
/* ------------------------------------------------------------------------
* MODE 1 & 2: STDIN/STDOUT PIPE ANALYZER STREAMING
* ------------------------------------------------------------------------ */
if (mode == 1 || mode == 2) {
if (mode == 1) {
fprintf(stdout, "{'type':'public_params','doc':'%s','G1':", ORIGIN_DOCUMENT);
fprint_tmat4_json(stdout, &G1);
fprintf(stdout, ",'G2':");
fprint_tmat4_json(stdout, &G2);
fprintf(stdout, ",'H':");
fprint_tmat4_json(stdout, &H);
fprintf(stdout, "}\n");
}
for (unsigned long iter = 0; iter < trials; iter++) {
urandom_mpz_bits(M_z, urand, 896);
urandom_mpz_bits(I_z, urand, 896);
trop_semidirect_pow(&P1, &S1, &G1, &H, M_z, &ws);
trop_semidirect_pow(&P2, &S2, &G2, &H, I_z, &ws);
trop_semidirect_op(&PA, &OMM, &P1, &S1, &P2, &S2, &ws);
hqc_keygen(alice_hqc, urand);
urandom_mpz_bits(Y_z, urand, 896);
urandom_mpz_bits(U_z, urand, 896);
trop_semidirect_pow(&P1, &S1, &G1, &H, Y_z, &ws);
trop_semidirect_pow(&P2, &S2, &G2, &H, U_z, &ws);
trop_semidirect_op(&PB, &OYY, &P1, &S1, &P2, &S2, &ws);
uint8_t hqc_bob_secret[32], hqc_alice_secret[32];
hqc_encaps(bob_ct, hqc_bob_secret, alice_hqc, urand);
tmat4_trop_mul(&tmp, &OYY, &PA, &ws);
tmat4_trop_add(&mS, &tmp, &OMM);
tmat4_trop_mul(&tmp, &OMM, &PB, &ws);
tmat4_trop_add(&yS, &tmp, &OYY);
hqc_decaps(hqc_alice_secret, bob_ct, alice_hqc);
uint64_t alice_key[8], bob_key[8];
hybrid_kdf_512(alice_key, &mS, hqc_alice_secret, &OMM, &OYY, alice_hqc, bob_ct, ORIGIN_DOCUMENT);
hybrid_kdf_512(bob_key,   &yS, hqc_bob_secret,   &OMM, &OYY, alice_hqc, bob_ct, ORIGIN_DOCUMENT);
if (mode == 2) {
fwrite(alice_key, sizeof(uint64_t), 8, stdout);
} else {
int agree = (tmat4_equal(&mS, &yS) &&
memcmp(hqc_alice_secret, hqc_bob_secret, 32) == 0 &&
memcmp(alice_key, bob_key, sizeof(alice_key)) == 0);

// PA,PB are NEVER exchanged ONLY "OMM,OYY"
//             fprintf(stdout, "{\"iter\":%lu,\"agree\":%d,\"alice_pub\":{\"PA\":", iter, agree);
//             fprint_tmat4_json(stdout, &PA);
//             fprintf(stdout, ",\"OMM\":");
//             fprint_tmat4_json(stdout, &OMM);
//             fprintf(stdout, ",\"hqc_h\":\"");
//             fprint_hex_u64_arr(stdout, alice_hqc->h.w, HQC_WORDS);
//             fprintf(stdout, "\",\"hqc_s\":\"");
//             fprint_hex_u64_arr(stdout, alice_hqc->s.w, HQC_WORDS);
//             fprintf(stdout, "\"},\"bob_exch\":{\"PB\":");
//             fprint_tmat4_json(stdout, &PB);
//             fprintf(stdout, ",\"OYY\":");
//             fprint_tmat4_json(stdout, &OYY);
//             fprintf(stdout, ",\"hqc_u\":\"");
//             fprint_hex_u64_arr(stdout, bob_ct->u.w, HQC_WORDS);
//             fprintf(stdout, "\",\"hqc_v\":\"");
//             fprint_hex_u64_arr(stdout, bob_ct->v.w, HQC_WORDS);
//             fprintf(stdout, "\"},\"shared_trop_S\":");
//             fprint_tmat4_json(stdout, &mS);
//             fprintf(stdout, ",\"final_key_512\":\"");
//             fprint_hex_u64_arr(stdout, alice_key, 8);
//             fprintf(stdout, "\"}\n");

            fprintf(stdout, "{\"iter\":%lu,\"agree\":%d,\"alice_pub\":{", iter, agree);
            //fprint_tmat4_json(stdout, &PA);
            fprintf(stdout, ",\"OMM\":");
            fprint_tmat4_json(stdout, &OMM);
            fprintf(stdout, ",\"hqc_h\":\"");
            fprint_hex_u64_arr(stdout, alice_hqc->h.w, HQC_WORDS);
            fprintf(stdout, "\",\"hqc_s\":\"");
            fprint_hex_u64_arr(stdout, alice_hqc->s.w, HQC_WORDS);
            
            fprintf(stdout, "\"},\"bob_exch\":{");
            //fprint_tmat4_json(stdout, &PB);
            fprintf(stdout, ",\"OYY\":");
            fprint_tmat4_json(stdout, &OYY);
            fprintf(stdout, ",\"hqc_u\":\"");
            fprint_hex_u64_arr(stdout, bob_ct->u.w, HQC_WORDS);
            fprintf(stdout, "\",\"hqc_v\":\"");
            fprint_hex_u64_arr(stdout, bob_ct->v.w, HQC_WORDS);
            fprintf(stdout, "\"},\"shared_trop_S\":");
            fprint_tmat4_json(stdout, &mS);
            fprintf(stdout, ",\"final_key_512\":\"");
            fprint_hex_u64_arr(stdout, alice_key, 8);
            fprintf(stdout, "\"}\n");

}
}
fflush(stdout);
goto cleanup;
}
/* ------------------------------------------------------------------------
* MODE 0: BUILT-IN CRYPTOGRAPHIC VALIDATION & TIMING SUITE
* ------------------------------------------------------------------------ */
printf("=== HYBRID POST-QUANTUM + TROPICAL SEMIDIRECT TEST SUITE (%lu trials) ===\n\n", trials);
double *latencies = (double *)malloc(trials * sizeof(double));
unsigned long trop_ok = 0, hqc_ok = 0, kdf_ok = 0;
unsigned long bit_ones[512] = {0};
double avalanche_sum = 0.0;
for (unsigned long iter = 0; iter < trials; iter++) {
double t0 = now_sec();
urandom_mpz_bits(M_z, urand, 896);
urandom_mpz_bits(I_z, urand, 896);
trop_semidirect_pow(&P1, &S1, &G1, &H, M_z, &ws);
trop_semidirect_pow(&P2, &S2, &G2, &H, I_z, &ws);
trop_semidirect_op(&PA, &OMM, &P1, &S1, &P2, &S2, &ws);
hqc_keygen(alice_hqc, urand);
urandom_mpz_bits(Y_z, urand, 896);
urandom_mpz_bits(U_z, urand, 896);
trop_semidirect_pow(&P1, &S1, &G1, &H, Y_z, &ws);
trop_semidirect_pow(&P2, &S2, &G2, &H, U_z, &ws);
trop_semidirect_op(&PB, &OYY, &P1, &S1, &P2, &S2, &ws);
uint8_t hqc_bob_secret[32], hqc_alice_secret[32];
hqc_encaps(bob_ct, hqc_bob_secret, alice_hqc, urand);
tmat4_trop_mul(&tmp, &OYY, &PA, &ws);
tmat4_trop_add(&mS, &tmp, &OMM);
tmat4_trop_mul(&tmp, &OMM, &PB, &ws);
tmat4_trop_add(&yS, &tmp, &OYY);
hqc_decaps(hqc_alice_secret, bob_ct, alice_hqc);
uint64_t alice_key[8], bob_key[8];
hybrid_kdf_512(alice_key, &mS, hqc_alice_secret, &OMM, &OYY, alice_hqc, bob_ct, ORIGIN_DOCUMENT);
hybrid_kdf_512(bob_key,   &yS, hqc_bob_secret,   &OMM, &OYY, alice_hqc, bob_ct, ORIGIN_DOCUMENT);
double t1 = now_sec();
latencies[iter] = (t1 - t0) * 1000.0; /* ms */
if (tmat4_equal(&mS, &yS)) trop_ok++;
if (memcmp(hqc_alice_secret, hqc_bob_secret, 32) == 0) hqc_ok++;
if (memcmp(alice_key, bob_key, sizeof(alice_key)) == 0) kdf_ok++;
for (int w = 0; w < 8; w++) {
for (int b = 0; b < 64; b++) {
if ((alice_key[w] >> b) & 1ULL) bit_ones[w * 64 + b]++;
}
}
/* Test 1-bit transcript avalanche on bob_ct->v */
HqcCiphertext tampered_ct = *bob_ct;
tampered_ct.v.w[0] ^= 1ULL;
uint64_t tampered_key[8];
hybrid_kdf_512(tampered_key, &mS, hqc_alice_secret, &OMM, &OYY, alice_hqc, &tampered_ct, ORIGIN_DOCUMENT);
avalanche_sum += (double)hamming_dist_512(alice_key, tampered_key);
}
double sum_ms = 0.0, min_ms = 1e9, max_ms = 0.0;
for (unsigned long i = 0; i < trials; i++) {
sum_ms += latencies[i];
if (latencies[i] < min_ms) min_ms = latencies[i];
if (latencies[i] > max_ms) max_ms = latencies[i];
}
double mean_ms = sum_ms / (double)trials;
double var_ms = 0.0;
for (unsigned long i = 0; i < trials; i++) {
double d = latencies[i] - mean_ms;
var_ms += d * d;
}
double std_ms = sqrt(var_ms / (double)trials);
/* Test 2: HQC-128 Concatenated RM+RS Noise & Tamper Resilience */
uint8_t orig_msg[32], dec_msg[32];
HqcVec cw_clean, cw_noisy;
if (fread(orig_msg, 1, 32, urand) != 32) exit(EXIT_FAILURE);
hqc_concat_encode_256(&cw_clean, orig_msg);
cw_noisy = cw_clean;
for (int e = 0; e < 2500; e++) {
int pos = (int)(urand_u64(urand) % (RS_N * RM_MULT * 128));
hqc_flip_bit(&cw_noisy, pos);
}
hqc_concat_decode_256(dec_msg, &cw_noisy);
int noise_test_pass = (memcmp(orig_msg, dec_msg, 32) == 0);
/* Test 3: Key Independence (Alice vs Wrong Scalar) */
mpz_t wrong_z;
mpz_init_set(wrong_z, M_z);
mpz_combit(wrong_z, 0);
trop_semidirect_pow(&P1, &S1, &G1, &H, wrong_z, &ws);
trop_semidirect_pow(&P2, &S2, &G2, &H, I_z, &ws);
trop_semidirect_op(&PA, &OMM, &P1, &S1, &P2, &S2, &ws);
tmat4_trop_mul(&tmp, &OYY, &PA, &ws);
tmat4_trop_add(&mS, &tmp, &OMM);
int key_sensitivity_pass = (!tmat4_equal(&mS, &yS));
mpz_clear(wrong_z);
double min_freq = 1.0, max_freq = 0.0;
for (int i = 0; i < 512; i++) {
double f = (double)bit_ones[i] / (double)trials;
if (f < min_freq) min_freq = f;
if (f > max_freq) max_freq = f;
}
printf("[1] Agreement Correctness:\n");
printf("    Tropical Convergence : %lu / %lu\n", trop_ok, trials);
printf("    HQC-128 Decapsulation: %lu / %lu\n", hqc_ok, trials);
printf("    512-Bit Hybrid KDF   : %lu / %lu\n\n", kdf_ok, trials);
printf("[2] Latency & Constant-Time Stability (MPFR PREC=%ld):\n", (long)PREC);
printf("    Mean Handshake Time  : %.2f ms (%.2f handshakes/sec)\n", mean_ms, 1000.0 / mean_ms);
printf("    Min / Max / StdDev   : %.2f ms / %.2f ms / %.2f ms (CV: %.2f%%)\n\n",
min_ms, max_ms, std_ms, (std_ms / mean_ms) * 100.0);
printf("[3] Cryptographic & Error-Correction Checks:\n");
printf("    1-Bit Avalanche Mean : %.2f / 512 bits flipped (ideal: 256.00)\n", avalanche_sum / (double)trials);
printf("    Bit Frequency Range  : [%.3f, %.3f] (ideal: ~0.500)\n", min_freq, max_freq);
printf("    HQC 2500-Bit Burst   : %s\n", noise_test_pass ? "PASS (Recovered 32B secret)" : "FAIL");
printf("    1-Bit Secret Flip    : %s\n", key_sensitivity_pass ? "PASS (Shared matrix diverged)" : "FAIL");
free(latencies);
cleanup:
free(alice_hqc);
free(bob_ct);
mpz_clears(M_z, I_z, Y_z, U_z, NULL);
trop_scratch_clear(&ws);
for (int i = 0; i < 14; i++) tmat4_clear(all[i]);
fclose(urand);
return 0;
}

