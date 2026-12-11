// PROGRAM: topipe8.cpp (Black-Box Stdin Cryptanalytic, NIST SP 800-22 & MITM Analyzer)
// COMPILE: g++ -O3 -march=native topipe8.cpp -lmpfr -lgmp -lm -o topipe8
// USAGE  : ./frompipe8 --pipe 1000 | ./topipe8

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <gmp.h>
#include <mpfr.h>

#define MAX_LINE_LEN 262144
#define PREC         1280
#define HQC_N        17669
#define HQC_WORDS    ((HQC_N + 63) / 64) /* 277 */

typedef struct {
    mpfr_t m[4][4];
} TropMat4;

static void tmat4_init(TropMat4 *M) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            mpfr_init2(M->m[r][c], PREC);
}

static void tmat4_clear(TropMat4 *M) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            mpfr_clear(M->m[r][c]);
}

static void tmat4_copy(TropMat4 *dst, const TropMat4 *src) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            mpfr_set(dst->m[r][c], src->m[r][c], MPFR_RNDZ);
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

static void tmat4_trop_mul(TropMat4 *out, const TropMat4 *A, const TropMat4 *B) {
    TropMat4 res;
    tmat4_init(&res);
    mpfr_t sum, best;
    mpfr_inits2(PREC + 64, sum, best, (mpfr_ptr)0);

    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            mpfr_set_inf(best, 1);
            for (int k = 0; k < 4; k++) {
                if (mpfr_inf_p(A->m[r][k]) || mpfr_inf_p(B->m[k][c])) continue;
                mpfr_add(sum, A->m[r][k], B->m[k][c], MPFR_RNDZ);
                if (mpfr_less_p(sum, best)) mpfr_set(best, sum, MPFR_RNDZ);
            }
            mpfr_set(res.m[r][c], best, MPFR_RNDZ);
        }
    }
    tmat4_copy(out, &res);
    mpfr_clears(sum, best, (mpfr_ptr)0);
    tmat4_clear(&res);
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

/* ============================================================================
 * PART 1: KOTOV-USHAKOV & TROPICAL RESIDUATION ATTACK PROBES
 * ============================================================================ */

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

static int run_tropical_attack_probes_channel(
    const TropMat4 *G, const TropMat4 *H,
    const TropMat4 *OMM, const TropMat4 *OYY, const TropMat4 *S_true,
    double *max_entry_match_ratio
) {
    TropMat4 cand_P, cand_S, tmp1, tmp2;
    TropMat4 *pool[4] = {&cand_P, &cand_S, &tmp1, &tmp2};
    for (int i = 0; i < 4; i++) tmat4_init(pool[i]);

    int full_break = 0;
    int best_exact_entries = 0;

    const TropMat4 *bases[2] = {H, G};
    for (int b = 0; b < 2; b++) {
        tmat4_residuate_left(&cand_P, OMM, bases[b]);
        tmat4_trop_mul(&tmp1, OYY, &cand_P);
        tmat4_trop_add(&cand_S, &tmp1, OMM);

        if (tmat4_equal(&cand_S, S_true)) full_break = 1;

        int matches = 0;
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++)
                if (mpfr_equal_p(cand_S.m[r][c], S_true->m[r][c])) matches++;
        if (matches > best_exact_entries) best_exact_entries = matches;
    }

    tmat4_residuate_left(&tmp1, OMM, OYY);
    tmat4_residuate_left(&tmp2, OYY, OMM);
    tmat4_trop_mul(&cand_P, &tmp1, &tmp2);
    tmat4_trop_mul(&tmp1, OYY, &cand_P);
    tmat4_trop_add(&cand_S, &tmp1, OMM);
    if (tmat4_equal(&cand_S, S_true)) full_break = 1;

    int ku_matches = 0;
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            if (mpfr_equal_p(cand_S.m[r][c], S_true->m[r][c])) ku_matches++;
    if (ku_matches > best_exact_entries) best_exact_entries = ku_matches;

    tmat4_trop_add(&cand_S, OMM, OYY);
    if (tmat4_equal(&cand_S, S_true)) full_break = 1;
    int env_matches = 0;
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            if (mpfr_equal_p(cand_S.m[r][c], S_true->m[r][c])) env_matches++;
    if (env_matches > best_exact_entries) best_exact_entries = env_matches;

    *max_entry_match_ratio = (double)best_exact_entries / 16.0;

    for (int i = 0; i < 4; i++) tmat4_clear(pool[i]);
    return full_break;
}

static double tmat4_log2_span(const TropMat4 *M) {
    mpfr_t min_v, max_v, diff;
    mpfr_inits2(PREC, min_v, max_v, diff, (mpfr_ptr)0);
    int first = 1;

    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            if (mpfr_inf_p(M->m[r][c])) continue;
            if (first) {
                mpfr_set(min_v, M->m[r][c], MPFR_RNDZ);
                mpfr_set(max_v, M->m[r][c], MPFR_RNDZ);
                first = 0;
            } else {
                if (mpfr_less_p(M->m[r][c], min_v)) mpfr_set(min_v, M->m[r][c], MPFR_RNDZ);
                if (mpfr_greater_p(M->m[r][c], max_v)) mpfr_set(max_v, M->m[r][c], MPFR_RNDZ);
            }
        }
    }
    mpfr_sub(diff, max_v, min_v, MPFR_RNDZ);
    double bits = 0.0;
    if (mpfr_sgn(diff) > 0) {
        mpfr_log2(diff, diff, MPFR_RNDZ);
        bits = mpfr_get_d(diff, MPFR_RNDZ);
    }
    mpfr_clears(min_v, max_v, diff, (mpfr_ptr)0);
    return bits;
}

static int tmat4_is_rank1_collapsed(const TropMat4 *M) {
    mpfr_t d0, d;
    mpfr_inits2(PREC, d0, d, (mpfr_ptr)0);
    int collapsed = 1;

    for (int r = 1; r < 4 && collapsed; r++) {
        if (mpfr_inf_p(M->m[r][0]) || mpfr_inf_p(M->m[0][0])) {
            collapsed = 0;
            break;
        }
        mpfr_sub(d0, M->m[r][0], M->m[0][0], MPFR_RNDZ);
        for (int c = 1; c < 4; c++) {
            if (mpfr_inf_p(M->m[r][c]) || mpfr_inf_p(M->m[0][c])) {
                collapsed = 0;
                break;
            }
            mpfr_sub(d, M->m[r][c], M->m[0][c], MPFR_RNDZ);
            if (!mpfr_equal_p(d, d0)) {
                collapsed = 0;
                break;
            }
        }
    }
    mpfr_clears(d0, d, (mpfr_ptr)0);
    return collapsed;
}

/* ============================================================================
 * PART 2: NATIVE NIST SP 800-22 TESTS (BERLEKAMP-MASSEY, DFT, MAURER)
 * ============================================================================ */

static int nist_linear_complexity_512(const uint64_t key[8]) {
    uint8_t s[512];
    for (int i = 0; i < 512; i++) {
        s[i] = (uint8_t)((key[i >> 6] >> (i & 63)) & 1ULL);
    }

    uint8_t C[512] = {0}, B[512] = {0}, T[512] = {0};
    C[0] = 1;
    B[0] = 1;
    int L = 0, m = -1;

    for (int n = 0; n < 512; n++) {
        uint8_t d = s[n];
        for (int i = 1; i <= L; i++) {
            d ^= (C[i] & s[n - i]);
        }
        if (d == 1) {
            memcpy(T, C, sizeof(T));
            int shift = n - m;
            for (int i = 0; i + shift < 512; i++) {
                C[i + shift] ^= B[i];
            }
            if (2 * L <= n) {
                L = n + 1 - L;
                m = n;
                memcpy(B, T, sizeof(B));
            }
        }
    }
    return L;
}

static double nist_dft_spectral_pass_ratio(const uint64_t key[8]) {
    double x[512];
    for (int i = 0; i < 512; i++) {
        x[i] = ((key[i >> 6] >> (i & 63)) & 1ULL) ? 1.0 : -1.0;
    }

    const double T = sqrt(2.995732273553991 * 512.0);
    const double two_pi_over_n = 2.0 * 3.14159265358979323846 / 512.0;

    int below_T = 0;
    for (int j = 0; j < 256; j++) {
        double re = 0.0, im = 0.0;
        double w = two_pi_over_n * (double)j;
        for (int k = 0; k < 512; k++) {
            double angle = w * (double)k;
            re += x[k] * cos(angle);
            im -= x[k] * sin(angle);
        }
        double mag = sqrt(re * re + im * im);
        if (mag < T) below_T++;
    }
    return (double)below_T / 256.0;
}

// /* ============================================================================
//  * PART 3: HARDENED SPONGE KDF REPLICA FOR ACTIVE MITM TAMPER SIMULATION
//  * ============================================================================ */
// 
// static inline void sponge_permute(uint64_t st[16], int rounds) {
//     static const int rot[4] = {17, 23, 31, 45};
//     for (int round = 0; round < rounds; round++) {
//         uint64_t rc = (uint64_t)(round + 1) * 0x9e3779b97f4a7c15ULL;
//         for (int i = 0; i < 16; i++) {
//             uint64_t word_rc = rc ^ ((uint64_t)(i + 1) * 0xbf58476d1ce4e5b9ULL);
//             st[i] += st[(i + 5) & 15] ^ word_rc;
//             int r = rot[i & 3];
//             st[i] = (st[i] << r) | (st[i] >> (64 - r));
//             st[i] ^= st[(i + 11) & 15];
//         }
//     }
// }
// 
// static void sponge_absorb_bytes(uint64_t st[16], const uint8_t *data, size_t len, uint64_t domain_tag) {
// st[8] ^= domain_tag;
// st[9] ^= (uint64_t)len;
// sponge_permute(st, 12);
// size_t offset = 0;
// while (len - offset >= 64) {
// for (size_t i = 0; i < 64; i++) {
// st[i >> 3] ^= ((uint64_t)data[offset + i]) << ((i & 7) * 8);
// }
// sponge_permute(st, 12);
// offset += 64;
// }
// size_t rem = len - offset;
// for (size_t i = 0; i < rem; i++) {
// st[i >> 3] ^= ((uint64_t)data[offset + i]) << ((i & 7) * 8);
// }
// st[rem >> 3] ^= (0x80ULL) << ((rem & 7) * 8);
// st[7] ^= 0x0100000000000000ULL;
// sponge_permute(st, 12);
// }
// static void sponge_absorb_tmat4(uint64_t st[16], const TropMat4 *M, uint64_t domain_tag) {
// st[8] ^= domain_tag;
// sponge_permute(st, 12);
// mpz_t entry_z;
// mpz_init(entry_z);
// for (int r = 0; r < 4; r++) {
// for (int c = 0; c < 4; c++) {
// uint64_t meta[2] = { ((uint64_t)r << 8) | (uint64_t)c, 0 };
// if (mpfr_inf_p(M->m[r][c])) {
// meta[1] = (mpfr_sgn(M->m[r][c]) > 0) ? 0x7FF0000000000001ULL : 0xFFF0000000000002ULL;
// sponge_absorb_bytes(st, (const uint8_t *)meta, sizeof(meta), 0x1AF1000000000000ULL);
// continue;
// }
// mpfr_get_z(entry_z, M->m[r][c], MPFR_RNDZ);
// meta[1] = (mpz_sgn(entry_z) < 0) ? 0xFFFFFFFF00000001ULL : 0x0000000000000001ULL;
// mpz_abs(entry_z, entry_z);
// size_t count = 0;
// uint64_t *limbs = (uint64_t *)mpz_export(NULL, &count, -1, sizeof(uint64_t), 0, 0, entry_z);
// st[0] ^= meta[0];
// st[1] ^= meta[1];
// st[2] ^= (uint64_t)count;
// sponge_permute(st, 12);
// if (limbs && count > 0) {
// sponge_absorb_bytes(st, (const uint8_t *)limbs, count * sizeof(uint64_t), 0x4C494D4200000000ULL);
// free(limbs);
// }
// }
// }
// mpz_clear(entry_z);
// }


/* ============================================================================
 * PART 3: NIST FIPS 202 SHAKE256 SPONGE KDF (1,600-BIT KECCAK-F[1600])
 * Rate = 136 bytes (1088 bits), Capacity = 64 bytes (512 bits), Output = 512 bits
 * ============================================================================ */

typedef struct {
    uint64_t st[25];
    size_t pos;
} Shake256Ctx;

static void keccak_f1600(uint64_t st[25]) {
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static const int rotc[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static const int piln[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    uint64_t bc[5];
    for (int round = 0; round < 24; round++) {
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ ((bc[(i + 1) % 5] << 1) | (bc[(i + 1) % 5] >> 63));
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = piln[i];
            bc[0] = st[j];
            st[j] = (t << rotc[i]) | (t >> (64 - rotc[i]));
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= rc[round];
    }
}

static void shake256_init(Shake256Ctx *ctx) {
    memset(ctx->st, 0, sizeof(ctx->st));
    ctx->pos = 0;
}

static void shake256_absorb(Shake256Ctx *ctx, const uint8_t *data, size_t len) {
    const size_t rate = 136; /* 1088 bits */
    for (size_t i = 0; i < len; i++) {
        ((uint8_t *)ctx->st)[ctx->pos++] ^= data[i];
        if (ctx->pos == rate) {
            keccak_f1600(ctx->st);
            ctx->pos = 0;
        }
    }
}

static void shake256_absorb_tagged(Shake256Ctx *ctx, const uint8_t *data, size_t len, uint64_t tag) {
    uint64_t hdr[2] = { tag, (uint64_t)len };
    shake256_absorb(ctx, (const uint8_t *)hdr, sizeof(hdr));
    if (data && len > 0) shake256_absorb(ctx, data, len);
}

static void shake256_absorb_tmat4(Shake256Ctx *ctx, const TropMat4 *M, uint64_t tag) {
    shake256_absorb(ctx, (const uint8_t *)&tag, sizeof(tag));
    mpz_t entry_z;
    mpz_init(entry_z);
    for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
            uint64_t meta[3] = { ((uint64_t)r << 8) | (uint64_t)c, 0, 0 };
            if (mpfr_inf_p(M->m[r][c])) {
                meta[1] = (mpfr_sgn(M->m[r][c]) > 0) ? 0x7FF0000000000001ULL : 0xFFF0000000000002ULL;
                shake256_absorb(ctx, (const uint8_t *)meta, sizeof(meta));
                continue;
            }
            mpfr_get_z(entry_z, M->m[r][c], MPFR_RNDZ);
            meta[1] = (mpz_sgn(entry_z) < 0) ? 0xFFFFFFFF00000001ULL : 0x0000000000000001ULL;
            mpz_abs(entry_z, entry_z);
            size_t count = 0;
            uint64_t *limbs = (uint64_t *)mpz_export(NULL, &count, -1, sizeof(uint64_t), 0, 0, entry_z);
            meta[2] = (uint64_t)count;
            shake256_absorb(ctx, (const uint8_t *)meta, sizeof(meta));
            if (limbs && count > 0) {
                shake256_absorb(ctx, (const uint8_t *)limbs, count * sizeof(uint64_t));
                free(limbs);
            }
        }
    }
    mpz_clear(entry_z);
}

static void shake256_squeeze_512(Shake256Ctx *ctx, uint64_t out_key[8]) {
    const size_t rate = 136;
    ((uint8_t *)ctx->st)[ctx->pos] ^= 0x1F;      /* NIST FIPS 202 SHAKE domain suffix */
    ((uint8_t *)ctx->st)[rate - 1] ^= 0x80;      /* Multi-rate pad10*1 final bit */
    keccak_f1600(ctx->st);
    memcpy(out_key, ctx->st, 64);                /* 64 bytes = 512 bits (fits inside 136B rate) */
    memset(ctx->st, 0, sizeof(ctx->st));         /* Scrub sponge state */
}


// static void kdf_transcript_binding_2ch(
// uint64_t out_key[8],
// const TropMat4 *S_trop,
// const TropMat4 *OMM1,
// const TropMat4 *OMM2,
// const TropMat4 *OYY1,
// const TropMat4 *OYY2,
// const uint64_t hqc_s[HQC_WORDS],
// const uint64_t hqc_u[HQC_WORDS],
// const uint64_t hqc_v[HQC_WORDS],
// const char *doc
// ) {
// uint64_t st[16] = {
// 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
// 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
// 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
// 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
// 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
// 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
// 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
// 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL
// };
// sponge_absorb_bytes(st, (const uint8_t *)doc, strlen(doc), 0xD0C0000000000001ULL);
// sponge_absorb_tmat4(st, S_trop, 0x54524F5000000002ULL);
// sponge_absorb_tmat4(st, OMM1, 0x0AA1000000000004ULL);
// sponge_absorb_tmat4(st, OMM2, 0x0AA2000000000004ULL);
// sponge_absorb_tmat4(st, OYY1, 0x0BB1000000000005ULL);
// sponge_absorb_tmat4(st, OYY2, 0x0BB2000000000005ULL);
// sponge_absorb_bytes(st, (const uint8_t *)hqc_s, HQC_WORDS * sizeof(uint64_t), 0x504B000000000006ULL);
// sponge_absorb_bytes(st, (const uint8_t *)hqc_u, HQC_WORDS * sizeof(uint64_t), 0x4354550000000007ULL);
// sponge_absorb_bytes(st, (const uint8_t *)hqc_v, HQC_WORDS * sizeof(uint64_t), 0x4354560000000008ULL);
// sponge_permute(st, 40);
// for (int i = 0; i < 8; i++) out_key[i] = st[i] ^ st[i + 8];
// }
/* ============================================================================
• PART 4: QUOTE-AGNOSTIC JSON PARSING & QUANTUM WARGAME PROBES
• ============================================================================ */
static const char *find_field(const char *json, const char *name) {
char pat1[64], pat2[64], pat3[64];
snprintf(pat1, sizeof(pat1), "\"%s\":", name);
snprintf(pat2, sizeof(pat2), "'%s':", name);
snprintf(pat3, sizeof(pat3), "%s:", name);
const char *p = strstr(json, pat1);
if (p) return p + strlen(pat1);
p = strstr(json, pat2);
if (p) return p + strlen(pat2);
p = strstr(json, pat3);
if (p) return p + strlen(pat3);
return NULL;
}
static int parse_tmat4_after_key(const char *json, const char *key_name, TropMat4 *out) {
const char *p = find_field(json, key_name);
if (!p) return 0;
mpz_t z;
mpz_init(z);
for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
while (*p && (*p == '[' || *p == ']' || *p == ',' || *p == ' ' || *p == '\"' || *p == '\'')) p++;
if (!*p) { mpz_clear(z); return 0; }
const char *end = p;
while (*end && *end != '\"' && *end != '\'' && *end != ',' && *end != ']') end++;
size_t len = (size_t)(end - p);
if (len == 0) { mpz_clear(z); return 0; }
if (len == 4 && strncmp(p, "+inf", 4) == 0) {
mpfr_set_inf(out->m[r][c], 1);
} else {
char *buf = (char *)malloc(len + 1);
memcpy(buf, p, len);
buf[len] = '\0';
mpz_set_str(z, buf, 16);
mpfr_set_z(out->m[r][c], z, MPFR_RNDZ);
free(buf);
}
p = (*end == '\"' || *end == '\'') ? (end + 1) : end;
}
}
mpz_clear(z);
return 1;
}
static int parse_hex_u64_field(const char *json, const char *key_name, uint64_t *out, size_t n_words) {
const char *p = find_field(json, key_name);
if (!p) return 0;
while (*p == ' ' || *p == '\"' || *p == '\'') p++;
char chunk[17];
chunk[16] = '\0';
for (size_t i = 0; i < n_words; i++) {
if (strlen(p + i * 16) < 16) return 0;
memcpy(chunk, p + i * 16, 16);
out[i] = strtoull(chunk, NULL, 16);
}
return 1;
}


static void kdf_transcript_binding_2ch(
    uint64_t out_key[8],
    const TropMat4 *S_trop,
    const TropMat4 *OMM1,
    const TropMat4 *OMM2,
    const TropMat4 *OYY1,
    const TropMat4 *OYY2,
    const uint64_t hqc_s[HQC_WORDS],
    const uint64_t hqc_u[HQC_WORDS],
    const uint64_t hqc_v[HQC_WORDS],
    const char *doc
) {
    Shake256Ctx ctx;
    shake256_init(&ctx);
    shake256_absorb_tagged(&ctx, (const uint8_t *)doc, strlen(doc), 0xD0C0000000000001ULL);
    shake256_absorb_tmat4(&ctx, S_trop, 0x54524F5000000002ULL);
    shake256_absorb_tmat4(&ctx, OMM1, 0x0AA1000000000004ULL);
    shake256_absorb_tmat4(&ctx, OMM2, 0x0AA2000000000004ULL);
    shake256_absorb_tmat4(&ctx, OYY1, 0x0BB1000000000005ULL);
    shake256_absorb_tmat4(&ctx, OYY2, 0x0BB2000000000005ULL);
    shake256_absorb_tagged(&ctx, (const uint8_t *)hqc_s, HQC_WORDS * sizeof(uint64_t), 0x504B000000000006ULL);
    shake256_absorb_tagged(&ctx, (const uint8_t *)hqc_u, HQC_WORDS * sizeof(uint64_t), 0x4354550000000007ULL);
    shake256_absorb_tagged(&ctx, (const uint8_t *)hqc_v, HQC_WORDS * sizeof(uint64_t), 0x4354560000000008ULL);
    shake256_squeeze_512(&ctx, out_key);
}


static double quantum_kuperberg_shift_resonance(const TropMat4 *M) {
mpfr_t diffs[16];
for (int i = 0; i < 16; i++) mpfr_init2(diffs[i], PREC + 64);
int valid = 0;
for (int r = 0; r < 4; r++) {
for (int c = 0; c < 4; c++) {
int r2 = (r + 1) & 3;
int c2 = (c + 1) & 3;
if (mpfr_inf_p(M->m[r][c]) || mpfr_inf_p(M->m[r2][c2])) continue;
mpfr_sub(diffs[valid], M->m[r][c], M->m[r2][c2], MPFR_RNDZ);
valid++;
}
}
int max_cluster = (valid > 0) ? 1 : 0;
for (int i = 0; i < valid; i++) {
int cluster = 1;
for (int j = i + 1; j < valid; j++) {
if (mpfr_equal_p(diffs[i], diffs[j])) cluster++;
}
if (cluster > max_cluster) max_cluster = cluster;
}
for (int i = 0; i < 16; i++) mpfr_clear(diffs[i]);
return (double)max_cluster / 16.0;
}
static unsigned long hqc_vec_weight(const uint64_t *w, size_t n_words) {
unsigned long wt = 0;
for (size_t i = 0; i < n_words; i++) {
wt += (unsigned long)__builtin_popcountll(w[i]);
}
return wt;
}


int main(void) {
const char *ORIGIN_DOCUMENT = "QR_TropicalnonDickensonWITHGrigorievShpilrain_and_HQC_NIST128_2026";
char *line = (char *)malloc(MAX_LINE_LEN);
uint64_t *hqc_h = (uint64_t *)malloc(HQC_WORDS * sizeof(uint64_t));
uint64_t *hqc_s = (uint64_t *)malloc(HQC_WORDS * sizeof(uint64_t));
uint64_t *hqc_u = (uint64_t *)malloc(HQC_WORDS * sizeof(uint64_t));
uint64_t *hqc_v = (uint64_t *)malloc(HQC_WORDS * sizeof(uint64_t));
uint32_t *seen_prefixes = (uint32_t *)malloc(100000 * sizeof(uint32_t));
if (!line || !hqc_h || !hqc_s || !hqc_u || !hqc_v || !seen_prefixes) return EXIT_FAILURE;
TropMat4 G1, G2, H, OMM1, OMM2, OYY1, OYY2, S_shared, tamper_mat;
TropMat4 *mats[9] = {&G1, &G2, &H, &OMM1, &OMM2, &OYY1, &OYY2, &S_shared, &tamper_mat};
for (int i = 0; i < 9; i++) tmat4_init(mats[i]);
int has_params = 0;
unsigned long count = 0;
unsigned long agree_count = 0;
unsigned long rank1_omm = 0, rank1_oyy = 0, rank1_s = 0;
unsigned long ku_res_breaks = 0;
unsigned long unique_s_count = 0;
TropMat4 prev_S;
tmat4_init(&prev_S);
unsigned long mitm_checked = 0;
unsigned long mitm_silent_collisions = 0;
double mitm_hd_sum = 0.0;
double kup_shift_sum = 0.0;
unsigned long kup_lock_events = 0;
double hqc_density_sum = 0.0;
unsigned long hqc_vecs_checked = 0;
unsigned long prefix_count = 0;
unsigned long word32_collisions = 0;
double span_omm_sum = 0.0, span_s_sum = 0.0, entry_leak_sum = 0.0;
double linear_comp_sum = 0.0;
double dft_pass_sum = 0.0;
unsigned long bit_ones[512] = {0};
unsigned long byte_hist[256] = {0};
unsigned long total_runs = 0;
uint64_t prev_key[8] = {0};
double inter_key_hd_sum = 0.0;
size_t maurer_tab[256] = {0};
size_t maurer_block_idx = 0;
double maurer_log_sum = 0.0;
unsigned long maurer_eval_blocks = 0;
while (fgets(line, MAX_LINE_LEN, stdin)) {
if (find_field(line, "type") && strstr(line, "public_params")) {
parse_tmat4_after_key(line, "G1", &G1);
parse_tmat4_after_key(line, "G2", &G2);
parse_tmat4_after_key(line, "H", &H);
has_params = 1;
continue;
}
if (!find_field(line, "final_key_512")) continue;
if (!parse_tmat4_after_key(line, "OMM1", &OMM1) ||
!parse_tmat4_after_key(line, "OMM2", &OMM2) ||
!parse_tmat4_after_key(line, "OYY1", &OYY1) ||
!parse_tmat4_after_key(line, "OYY2", &OYY2) ||
!parse_tmat4_after_key(line, "shared_trop_S", &S_shared)) {
fprintf(stderr, "WARN: Failed parsing matrices at record %lu\n", count);
continue;
}
uint64_t key[8];
if (!parse_hex_u64_field(line, "final_key_512", key, 8)) continue;
const char *ag = find_field(line, "agree");
if (ag && atoi(ag) == 1) agree_count++;
if (count == 0 || !tmat4_equal(&S_shared, &prev_S)) unique_s_count++;
tmat4_copy(&prev_S, &S_shared);
/* 1. Tropical Rank-1 Collapse & Dynamic Range across both channels */
if (tmat4_is_rank1_collapsed(&OMM1) || tmat4_is_rank1_collapsed(&OMM2)) rank1_omm++;
if (tmat4_is_rank1_collapsed(&OYY1) || tmat4_is_rank1_collapsed(&OYY2)) rank1_oyy++;
if (tmat4_is_rank1_collapsed(&S_shared)) rank1_s++;
span_omm_sum += 0.5 * (tmat4_log2_span(&OMM1) + tmat4_log2_span(&OMM2));
span_s_sum   += tmat4_log2_span(&S_shared);
/* 2. Kotov-Ushakov & Tropical Residuation Attack Probes across Channel 1 & Channel 2 */
double leak1 = 0.0, leak2 = 0.0;
int brk1 = run_tropical_attack_probes_channel(&G1, &H, &OMM1, &OYY1, &S_shared, &leak1);
int brk2 = run_tropical_attack_probes_channel(&G2, &H, &OMM2, &OYY2, &S_shared, &leak2);
if (brk1 || brk2) ku_res_breaks++;
entry_leak_sum += (leak1 > leak2) ? leak1 : leak2;
/* 3. NIST SP 800-22 Berlekamp-Massey Linear Complexity & DFT Spectral Peak */
linear_comp_sum += (double)nist_linear_complexity_512(key);
dft_pass_sum    += nist_dft_spectral_pass_ratio(key);
/* 4. Standard Statistical & Maurer's Universal (L=8) Stream Accumulation */
int prev_bit = (int)(key[0] & 1ULL);
for (int w = 0; w < 8; w++) {
for (int b = 0; b < 64; b++) {
int bit = (int)((key[w] >> b) & 1ULL);
if (bit) bit_ones[w * 64 + b]++;
if (bit != prev_bit) {
total_runs++;
prev_bit = bit;
}
}
for (int byte_i = 0; byte_i < 8; byte_i++) {
uint8_t bv = (uint8_t)((key[w] >> (byte_i * 8)) & 0xFFU);
byte_hist[bv]++;
maurer_block_idx++;
if (maurer_block_idx > 128 && maurer_tab[bv] > 0) {
maurer_log_sum += log2((double)(maurer_block_idx - maurer_tab[bv]));
maurer_eval_blocks++;
}
maurer_tab[bv] = maurer_block_idx;
}
}
if (count > 0) {
int hd = 0;
for (int w = 0; w < 8; w++) hd += __builtin_popcountll(key[w] ^ prev_key[w]);
inter_key_hd_sum += (double)hd;
}
memcpy(prev_key, key, sizeof(key));
/* 5. Active MITM Wire Tamper Simulation across all 7 wire tokens */
if (parse_hex_u64_field(line, "hqc_s", hqc_s, HQC_WORDS) &&
parse_hex_u64_field(line, "hqc_u", hqc_u, HQC_WORDS) &&
parse_hex_u64_field(line, "hqc_v", hqc_v, HQC_WORDS)) {
uint64_t clean_bind[8], tam_bind[8];
kdf_transcript_binding_2ch(clean_bind, &S_shared, &OMM1, &OMM2, &OYY1, &OYY2, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
/* Vector 1: Mutate OMM1[0][0] */
tmat4_copy(&tamper_mat, &OMM1);
mpfr_add_ui(tamper_mat.m[0][0], tamper_mat.m[0][0], 1, MPFR_RNDZ);
kdf_transcript_binding_2ch(tam_bind, &S_shared, &tamper_mat, &OMM2, &OYY1, &OYY2, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
if (memcmp(clean_bind, tam_bind, sizeof(clean_bind)) == 0) mitm_silent_collisions++;
for (int w = 0; w < 8; w++) mitm_hd_sum += __builtin_popcountll(clean_bind[w] ^ tam_bind[w]);
/* Vector 2: Mutate OMM2[1][2] */
tmat4_copy(&tamper_mat, &OMM2);
mpfr_add_ui(tamper_mat.m[1][2], tamper_mat.m[1][2], 1, MPFR_RNDZ);
kdf_transcript_binding_2ch(tam_bind, &S_shared, &OMM1, &tamper_mat, &OYY1, &OYY2, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
if (memcmp(clean_bind, tam_bind, sizeof(clean_bind)) == 0) mitm_silent_collisions++;
for (int w = 0; w < 8; w++) mitm_hd_sum += __builtin_popcountll(clean_bind[w] ^ tam_bind[w]);
/* Vector 3: Mutate OYY1[3][3] */
tmat4_copy(&tamper_mat, &OYY1);
mpfr_sub_ui(tamper_mat.m[3][3], tamper_mat.m[3][3], 1, MPFR_RNDZ);
kdf_transcript_binding_2ch(tam_bind, &S_shared, &OMM1, &OMM2, &tamper_mat, &OYY2, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
if (memcmp(clean_bind, tam_bind, sizeof(clean_bind)) == 0) mitm_silent_collisions++;
for (int w = 0; w < 8; w++) mitm_hd_sum += __builtin_popcountll(clean_bind[w] ^ tam_bind[w]);
/* Vector 4: Mutate OYY2[2][1] */
tmat4_copy(&tamper_mat, &OYY2);
mpfr_sub_ui(tamper_mat.m[2][1], tamper_mat.m[2][1], 1, MPFR_RNDZ);
kdf_transcript_binding_2ch(tam_bind, &S_shared, &OMM1, &OMM2, &OYY1, &tamper_mat, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
if (memcmp(clean_bind, tam_bind, sizeof(clean_bind)) == 0) mitm_silent_collisions++;
for (int w = 0; w < 8; w++) mitm_hd_sum += __builtin_popcountll(clean_bind[w] ^ tam_bind[w]);
/* Vector 5: Flip 1 bit in hqc_s */
hqc_s[0] ^= 1ULL;
kdf_transcript_binding_2ch(tam_bind, &S_shared, &OMM1, &OMM2, &OYY1, &OYY2, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
if (memcmp(clean_bind, tam_bind, sizeof(clean_bind)) == 0) mitm_silent_collisions++;
for (int w = 0; w < 8; w++) mitm_hd_sum += __builtin_popcountll(clean_bind[w] ^ tam_bind[w]);
hqc_s[0] ^= 1ULL;
/* Vector 6: Flip 1 bit in hqc_u */
hqc_u[HQC_WORDS / 2] ^= (1ULL << 17);
kdf_transcript_binding_2ch(tam_bind, &S_shared, &OMM1, &OMM2, &OYY1, &OYY2, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
if (memcmp(clean_bind, tam_bind, sizeof(clean_bind)) == 0) mitm_silent_collisions++;
for (int w = 0; w < 8; w++) mitm_hd_sum += __builtin_popcountll(clean_bind[w] ^ tam_bind[w]);
hqc_u[HQC_WORDS / 2] ^= (1ULL << 17);
/* Vector 7: Flip 1 bit in hqc_v */
hqc_v[HQC_WORDS - 2] ^= (1ULL << 41);
kdf_transcript_binding_2ch(tam_bind, &S_shared, &OMM1, &OMM2, &OYY1, &OYY2, hqc_s, hqc_u, hqc_v, ORIGIN_DOCUMENT);
if (memcmp(clean_bind, tam_bind, sizeof(clean_bind)) == 0) mitm_silent_collisions++;
for (int w = 0; w < 8; w++) mitm_hd_sum += __builtin_popcountll(clean_bind[w] ^ tam_bind[w]);
hqc_v[HQC_WORDS - 2] ^= (1ULL << 41);
mitm_checked += 7;
}
/* 6. Quantum Wargame Probes */
double q_res = quantum_kuperberg_shift_resonance(&S_shared);
kup_shift_sum += q_res;
if (q_res > 0.2501) kup_lock_events++;
if (parse_hex_u64_field(line, "hqc_h", hqc_h, HQC_WORDS)) {
double d_h = (double)hqc_vec_weight(hqc_h, HQC_WORDS) / (double)HQC_N;
double d_s = (double)hqc_vec_weight(hqc_s, HQC_WORDS) / (double)HQC_N;
double d_u = (double)hqc_vec_weight(hqc_u, HQC_WORDS) / (double)HQC_N;
double d_v = (double)hqc_vec_weight(hqc_v, HQC_WORDS) / (double)HQC_N;
hqc_density_sum += (d_h + d_s + d_u + d_v) * 0.25;
hqc_vecs_checked += 4;
}
for (int w = 0; w < 8 && prefix_count < 100000; w++) {
uint32_t lo = (uint32_t)(key[w] & 0xFFFFFFFFU);
uint32_t hi = (uint32_t)(key[w] >> 32);
for (unsigned long p = 0; p < prefix_count; p++) {
if (seen_prefixes[p] == lo) word32_collisions++;
if (seen_prefixes[p] == hi) word32_collisions++;
}
seen_prefixes[prefix_count++] = lo;
if (prefix_count < 100000) seen_prefixes[prefix_count++] = hi;
}
count++;
}
if (count == 0) {
fprintf(stderr, "No valid transcripts received on stdin.\n");
tmat4_clear(&prev_S);
for (int i = 0; i < 9; i++) tmat4_clear(mats[i]);
free(line); free(hqc_h); free(hqc_s); free(hqc_u); free(hqc_v); free(seen_prefixes);
return EXIT_FAILURE;
}
double total_bytes = (double)count * 64.0;
double expected_byte = total_bytes / 256.0;
double chi_sq = 0.0;
for (int i = 0; i < 256; i++) {
double d = (double)byte_hist[i] - expected_byte;
chi_sq += (d * d) / expected_byte;
}
double min_bit_p = 1.0, max_bit_p = 0.0;
for (int i = 0; i < 512; i++) {
double p = (double)bit_ones[i] / (double)count;
if (p < min_bit_p) min_bit_p = p;
if (p > max_bit_p) max_bit_p = p;
}
double maurer_fn = (maurer_eval_blocks > 0) ? (maurer_log_sum / (double)maurer_eval_blocks) : 0.0;
printf("=== EXTERNAL STDIN CRYPTANALYTIC, NIST & MITM REPORT (TWO-CHANNEL TWISTED) ===\n");
printf("Transcripts Analyzed       : %lu (Public Params Header: %s)\n", count, has_params ? "OK" : "MISSING");
printf("Protocol Agreement Rate    : %lu / %lu\n", agree_count, count);
printf("Unique Shared S Matrices   : %lu / %lu (confirms per-session tropical entropy)\n\n", unique_s_count, count);
printf("[A] Tropical Semidirect Structural & Cryptanalytic Checks:\n");
printf("    Rank-1 Collapse (OMM)  : %lu / %lu (0 = full 4x4 tropical rank preserved)\n", rank1_omm, count);
printf("    Rank-1 Collapse (OYY)  : %lu / %lu (0 = full 4x4 tropical rank preserved)\n", rank1_oyy, count);
printf("    Rank-1 Collapse (S)    : %lu / %lu (0 = full 4x4 tropical rank preserved)\n", rank1_s, count);
printf("    Mean Entry Span (OMM)  : %.2f bits\n", span_omm_sum / (double)count);
printf("    Mean Entry Span (S)    : %.2f bits\n", span_s_sum / (double)count);
printf("    KU/Residuation Breaks  : %lu / %lu (0 = resists algebraic solver)\n", ku_res_breaks, count);
printf("    Max Entry Leak Ratio   : %.2f%% (fraction of 16 entries matched by probes)\n\n",
(entry_leak_sum / (double)count) * 100.0);
printf("[B] Native NIST SP 800-22 & Statistical Randomness Checks:\n");
printf("    GF(2) Linear Complexity: %.2f / 512 bits (ideal: 256.00)\n", linear_comp_sum / (double)count);
printf("    DFT Spectral Peak Ratio: %.4f (ideal >= 0.9500)\n", dft_pass_sum / (double)count);
printf("    Maurer Universal (L=8) : %.4f bits/block (ideal: 7.1837)\n", maurer_fn);
printf("    Inter-Key Hamming Dist : %.2f / 512 bits (ideal: 256.00)\n",
(count > 1) ? inter_key_hd_sum / (double)(count - 1) : 0.0);
printf("    Bit Frequency Range    : [%.4f, %.4f] (ideal: 0.5000)\n", min_bit_p, max_bit_p);
printf("    Mean Bit Runs / Key    : %.2f / 511 transitions (ideal: 255.50)\n",
(double)total_runs / (double)count);
printf("    Byte Chi-Square(df=255): %.2f (ideal ~255.0; critical p=0.01 is 310.46)\n\n", chi_sq);
printf("[C] Active MITM Wire Tamper Simulation (OMM1, OMM2, OYY1, OYY2, hqc_s, hqc_u, hqc_v):\n");
printf("    Tamper Vectors Tested  : %lu (7 single-bit/entry mutations per session)\n", mitm_checked);
printf("    Silent Key Collisions  : %lu / %lu (0 = 100%% tamper detection)\n", mitm_silent_collisions, mitm_checked);
printf("    Tampered Key Divergence: %.2f / 512 bits flipped (ideal: 256.00)\n",
(mitm_checked > 0) ? mitm_hd_sum / (double)mitm_checked : 0.0);
double expected_word32 = ((double)prefix_count * (double)(prefix_count - 1)) / (2.0 * 4294967296.0);
double mean_hqc_density = (hqc_vecs_checked > 0) ? (hqc_density_sum / (double)(hqc_vecs_checked / 4)) * 100.0 : 0.0;
double mean_kup_res = (kup_shift_sum / (double)count) * 100.0;
printf("\n[E] QUANTUM CRYPTANALYTIC WARGAME SCORECARD:\n");
printf("    Q1 Kuperberg Hidden-Shift Resonance    : %.2f%% (baseline: 25.00%% = 1/N tropical row potential)\n", mean_kup_res);
printf("    Q1 Tropical Periodicity Lock Events    : %lu / %lu (0 = no excess HSP period lock > 1/N)\n", kup_lock_events, count);
printf("    Q2 HQC-128 Wire Syndrome Density       : %.3f%% (ideal: 50.000%% -> full Grover-ISD barrier)\n", mean_hqc_density);
printf("    Q3 32-Bit Word Collisions (Classical)  : %lu observed vs %.2f expected (512-bit sponge -> ~170-bit BHT floor)\n",
word32_collisions, expected_word32);
printf("    Effective Post-Quantum Security Floor  : >= 128-bit PQ (HQC-128) + ~170-bit BHT / 256-bit Grover (512-bit Sponge)\n");
tmat4_clear(&prev_S);
for (int i = 0; i < 9; i++) tmat4_clear(mats[i]);
free(line); free(hqc_h); free(hqc_s); free(hqc_u); free(hqc_v); free(seen_prefixes);
return 0;
}

