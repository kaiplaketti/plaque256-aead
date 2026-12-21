#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <omp.h>

typedef uint32_t W;

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};

static const int ORDER[16] = {
    1, 6, 11, 12, 5, 10, 15, 0,
    9, 14, 3, 4, 13, 2, 7, 8
};

static const int INV_ORDER[16] = {
    7, 0, 13, 10, 11, 4, 1, 14,
    15, 8, 5, 2, 3, 12, 9, 6
};

static const int ORDER_A[16] = {
    5, 14, 7, 12, 9, 2, 11, 0,
    13, 6, 15, 4, 1, 10, 3, 8
};

static const int INV_ORDER_A[16] = {
    7, 12, 5, 14, 11, 0, 9, 2,
    15, 4, 13, 6, 3, 8, 1, 10
};

#define PHI32 0x9E3779B9u

static inline W ror32(W v, unsigned i) {
    return (v >> i) | (v << ((0u - i) & 31u));
}

#define DEFINE_CAND(C, ROUTE_A, ROR16, PREMIX)                                        \
static void perm_fwd_##C(W s[16], int rounds) {                                       \
    if (PREMIX) {                                                                     \
        for (int k = 0; k < 8; k++) s[k] += ror32(s[k + 8], 13);                      \
    }                                                                                 \
    for (int r = 0; r < rounds; r++) {                                                \
        for (int j = 0; j < 4; j++) {                                                 \
            W *p = s + 4 * j;                                                         \
            W rc = (W)(65 + 4 * r + j);                                               \
            W k = T_TAB[r & 7] + PHI32 * rc;                                          \
            p[0] ^= p[3] ^ rc;                                                        \
            p[1] += ror32(k + p[0] + p[3], ((p[0] ^ rc) * PHI32) >> 27);              \
            if (ROR16) p[2] = ror32(p[2], 16) ^ p[1];                                 \
            else       p[2] ^= p[1];                                                  \
            p[3] ^= ror32(k + p[2] + p[0], ((p[2] ^ rc) * PHI32) >> 27);              \
        }                                                                             \
        W tmp[16];                                                                    \
        const int *ord = ROUTE_A ? ORDER_A : ORDER;                                   \
        for (int i = 0; i < 16; i++) tmp[i] = s[ord[i]];                              \
        memcpy(s, tmp, 64);                                                           \
    }                                                                                 \
}                                                                                     \
                                                                                      \
static void perm_inv_##C(W s[16], int rounds) {                                       \
    const int *inv = ROUTE_A ? INV_ORDER_A : INV_ORDER;                               \
    for (int r = rounds - 1; r >= 0; r--) {                                           \
        W tmp[16];                                                                    \
        for (int i = 0; i < 16; i++) tmp[i] = s[inv[i]];                              \
        memcpy(s, tmp, 64);                                                           \
        for (int j = 0; j < 4; j++) {                                                 \
            W *p = s + 4 * j;                                                         \
            W rc = (W)(65 + 4 * r + j);                                               \
            W k = T_TAB[r & 7] + PHI32 * rc;                                          \
            p[3] ^= ror32(k + p[2] + p[0], ((p[2] ^ rc) * PHI32) >> 27);              \
            if (ROR16) p[2] = ror32(p[2] ^ p[1], 16);                                 \
            else       p[2] ^= p[1];                                                  \
            p[1] -= ror32(k + p[0] + p[3], ((p[0] ^ rc) * PHI32) >> 27);              \
            p[0] ^= p[3] ^ rc;                                                        \
        }                                                                             \
    }                                                                                 \
    if (PREMIX) {                                                                     \
        for (int k = 0; k < 8; k++) s[k] -= ror32(s[k + 8], 13);                      \
    }                                                                                 \
}

DEFINE_CAND(base, 0, 0, 0)
DEFINE_CAND(a,    1, 0, 0)
DEFINE_CAND(b,    0, 1, 0)
DEFINE_CAND(c,    0, 0, 1)

typedef void (*perm_fn)(W[16], int);

static perm_fn fwd_fns[4] = {perm_fwd_base, perm_fwd_a, perm_fwd_b, perm_fwd_c};
static perm_fn inv_fns[4] = {perm_inv_base, perm_inv_a, perm_inv_b, perm_inv_c};
static const char *cand_names[4] = {
    "V2_base (Koe 161 V2 + current P)",
    "V2_A    (V2 + asymmetric P', P'^4=id)",
    "V2_B    (V2 + ROR(c,16) ^ b' in step 3)",
    "V2_C    (V2_base + init ARX pre-mix w_k+=ROR(w_{k+8},13))"
};

static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static int run_roundtrip(uint64_t trials) {
    int any_fail = 0;
    printf("=== 1. ROUND-TRIP INVERTIBILITY (%llu random states per candidate, r=1..12) ===\n",
           (unsigned long long)trials);
    for (int c = 0; c < 4; c++) {
        uint64_t fails = 0;
        #pragma omp parallel for reduction(+:fails)
        for (uint64_t i = 0; i < trials; i++) {
            uint64_t seed = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)c * 1000003ULL + i);
            W orig[16], st[16];
            for (int k = 0; k < 16; k++) orig[k] = st[k] = (W)splitmix64(&seed);
            int r = 1 + (int)(i % 12);
            fwd_fns[c](st, r);
            inv_fns[c](st, r);
            if (memcmp(orig, st, 64) != 0) fails++;
        }
        printf("  %-54s: %llu mismatches / %llu\n", cand_names[c],
               (unsigned long long)fails, (unsigned long long)trials);
        if (fails) any_fail = 1;
    }
    printf("\n");
    fflush(stdout);
    return any_fail;
}

static void run_sac(int trials) {
    double thr = 4.5 / (2.0 * sqrt((double)trials));
    printf("=== 2. SAC / AVALANCHE PROGRESSION (%d random states x 512 input bits, r=1..4, 4.5s=%.6f) ===\n",
           trials, thr);
    fflush(stdout);
    for (int c = 0; c < 4; c++) {
        printf("  Candidate %s:\n", cand_names[c]);
        for (int r = 1; r <= 4; r++) {
            double ts = omp_get_wtime();
            static uint64_t total[512 * 512];
            memset(total, 0, sizeof(total));
            #pragma omp parallel
            {
                uint32_t *lcnt = (uint32_t *)calloc(512 * 512, sizeof(uint32_t));
                uint64_t seed = 0xA5A5A5A512345678ULL ^ ((uint64_t)c * 1000033ULL + (uint64_t)r * 7919 + (uint64_t)omp_get_thread_num() * 104729);
                #pragma omp for schedule(static)
                for (int t = 0; t < trials; t++) {
                    W in[16], base_out[16], flip[16], out[16];
                    for (int k = 0; k < 16; k++) in[k] = (W)splitmix64(&seed);
                    memcpy(base_out, in, 64);
                    fwd_fns[c](base_out, r);
                    for (int b = 0; b < 512; b++) {
                        memcpy(flip, in, 64);
                        flip[b >> 5] ^= 1u << (b & 31);
                        memcpy(out, flip, 64);
                        fwd_fns[c](out, r);
                        for (int w = 0; w < 16; w++) {
                            W d = base_out[w] ^ out[w];
                            while (d) {
                                unsigned bit = (unsigned)__builtin_ctz(d);
                                lcnt[b * 512 + w * 32 + bit]++;
                                d &= d - 1;
                            }
                        }
                    }
                }
                #pragma omp critical
                for (int idx = 0; idx < 512 * 512; idx++)
                    total[idx] += lcnt[idx];
                free(lcnt);
            }
            long double sum_p = 0.0L;
            double max_abs = 0.0, worst_p = 0.0;
            int worst_in = 0, worst_out = 0, over = 0;
            for (int b = 0; b < 512; b++) {
                for (int k = 0; k < 512; k++) {
                    double p = (double)total[b * 512 + k] / (double)trials;
                    double bias = fabs(p - 0.5);
                    sum_p += (long double)total[b * 512 + k];
                    if (bias > max_abs) { max_abs = bias; worst_p = p; worst_in = b; worst_out = k; }
                    if (bias > thr) over++;
                }
            }
            double mean_p = (double)(sum_p / ((long double)512.0L * 512.0L * (long double)trials));
            printf("    r=%d: mean_p=%.6f | max|p-0.5|=%.5f (p=%.5f, in=b%d -> out=b%d) | over 4.5s: %d/262144 (%.1fs)\n",
                   r, mean_p, max_abs, worst_p, worst_in, worst_out, over, omp_get_wtime() - ts);
            fflush(stdout);
        }
    }
    printf("\n");
}

static void run_cube(int d) {
    printf("=== 3. CUBE / INTEGRAL ZERO-SUM TEST (d=%d, 16 cubes, r=1..3) ===\n", d);
    fflush(stdout);
    for (int c = 0; c < 4; c++) {
        printf("  Candidate %s:\n", cand_names[c]);
        for (int r = 1; r <= 3; r++) {
            double ts = omp_get_wtime();
            int zero_cubes = 0;
            #pragma omp parallel for reduction(+:zero_cubes) schedule(dynamic)
            for (int cube = 0; cube < 16; cube++) {
                uint64_t seed = 0xABCDEF0123456789ULL ^ ((uint64_t)c * 10000019ULL + (uint64_t)r * 777 + cube);
                W base[16], cur[16], st[16], acc[16] = {0};
                for (int k = 0; k < 16; k++) base[k] = (W)splitmix64(&seed);
                int bits[24];
                for (int b = 0; b < d; b++) bits[b] = (cube * 29 + b * 21) % 512;

                memcpy(st, base, 64);
                fwd_fns[c](st, r);
                for (int k = 0; k < 16; k++) acc[k] ^= st[k];
                memcpy(cur, base, 64);
                for (uint32_t mask = 1; mask < (1u << d); mask++) {
                    unsigned b = (unsigned)__builtin_ctz(mask);
                    cur[bits[b] >> 5] ^= 1u << (bits[b] & 31);
                    memcpy(st, cur, 64);
                    fwd_fns[c](st, r);
                    for (int k = 0; k < 16; k++) acc[k] ^= st[k];
                }
                int all_zero = 1;
                for (int k = 0; k < 16; k++) if (acc[k] != 0) all_zero = 0;
                if (all_zero) zero_cubes++;
            }
            printf("    r=%d: zero sums %2d / 16 (%.1f s)\n", r, zero_cubes, omp_get_wtime() - ts);
            fflush(stdout);
        }
    }
    printf("\n");
}

static void run_boomerang(uint64_t N) {
    const W delta = 0x80000000u;
    double exp_word = (double)N / 4294967296.0;
    printf("=== 4. WORDWISE BOOMERANG (N=%llu pairs, w0 ^= 0x80000000, r=4..5, expected=%.4f/word, sum16=%.3f) ===\n",
           (unsigned long long)N, exp_word, 16.0 * exp_word);
    fflush(stdout);
    for (int c = 0; c < 4; c++) {
        for (int r = 4; r <= 5; r++) {
            double ts = omp_get_wtime();
            uint64_t whits[16] = {0};
            #pragma omp parallel
            {
                uint64_t lhits[16] = {0};
                uint64_t seed = 0xFEDCBA9876543210ULL ^ ((uint64_t)c * 10000339ULL + (uint64_t)omp_get_thread_num() * 13001 + r * 97);
                #pragma omp for schedule(static)
                for (uint64_t i = 0; i < N; i++) {
                    W p1[16], p2[16];
                    for (int k = 0; k < 16; k++) p1[k] = p2[k] = (W)splitmix64(&seed);
                    p2[0] ^= delta;
                    fwd_fns[c](p1, r);
                    fwd_fns[c](p2, r);
                    p1[0] ^= delta;
                    p2[0] ^= delta;
                    inv_fns[c](p1, r);
                    inv_fns[c](p2, r);
                    if ((p1[0] ^ p2[0]) == delta) lhits[0]++;
                    for (int w = 1; w < 16; w++) {
                        if ((p1[w] ^ p2[w]) == 0u) lhits[w]++;
                    }
                }
                #pragma omp critical
                for (int w = 0; w < 16; w++) whits[w] += lhits[w];
            }
            uint64_t total = 0, max_w = 0;
            int max_idx = 0;
            for (int w = 0; w < 16; w++) {
                total += whits[w];
                if (whits[w] > max_w) { max_w = whits[w]; max_idx = w; }
            }
            printf("  %-54s r=%d: total=%llu max=w%d:%llu (%.1fs)\n",
                   cand_names[c], r, (unsigned long long)total, max_idx, (unsigned long long)max_w,
                   omp_get_wtime() - ts);
            printf("    ");
            for (int w = 0; w < 16; w++) printf(" w%d=%llu", w, (unsigned long long)whits[w]);
            printf("\n");
            fflush(stdout);
        }
    }
    printf("\n");
}

int main(int argc, char **argv) {
    int fast = (argc > 1 && strcmp(argv[1], "--fast") == 0);
    uint64_t rt_trials = fast ? 10000ULL : 1000000ULL;
    int sac_trials = fast ? 1000 : 100000;
    uint64_t boom_n = fast ? 1000000ULL : 500000000ULL;

    double t0 = omp_get_wtime();
    printf("Experiment 162: Early-Diffusion Candidates (%d OpenMP threads)%s\n\n",
           omp_get_max_threads(), fast ? " [FAST smoke test]" : "");
    if (run_roundtrip(rt_trials)) {
        printf("FATAL: Round-trip inversion failed!\n");
        return 1;
    }
    run_sac(sac_trials);
    run_cube(20);
    run_cube(24);
    run_boomerang(boom_n);
    double dt = omp_get_wtime() - t0;
    printf("Experiment 162 complete! Total time: %.1f s (%.2f h)\n", dt, dt / 3600.0);
    return 0;
}
