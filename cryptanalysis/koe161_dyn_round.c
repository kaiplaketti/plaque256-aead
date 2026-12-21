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

#define PHI32 0x9E3779B9u

static inline W ror32(W v, unsigned i) {
    return (v >> i) | (v << ((0u - i) & 31u));
}

static inline W dyn_k(int r, W rc) {
    return T_TAB[r & 7] + PHI32 * rc;
}

#define DEFINE_VARIANT(V, VAR)                                                        \
static inline W L_##V(int r, int j, W x, W z) {                                       \
    W rc = (W)(65 + 4 * r + j);                                                       \
    if (VAR == 0) {                                                                   \
        return ror32(T_TAB[r & 7], (x * PHI32) >> 27);                                \
    }                                                                                 \
    return ror32(dyn_k(r, rc) + x + z, ((x ^ rc) * PHI32) >> 27);                     \
}                                                                                     \
                                                                                      \
static void perm_fwd_##V(W s[16], int rounds) {                                       \
    for (int r = 0; r < rounds; r++) {                                                \
        for (int j = 0; j < 4; j++) {                                                 \
            W *p = s + 4 * j;                                                         \
            W rc = (W)(65 + 4 * r + j);                                               \
            p[0] ^= p[3] ^ rc;                                                        \
            if (VAR == 0) {                                                           \
                p[1] += L_##V(r, j, p[0], 0);                                         \
                p[2] ^= p[1];                                                         \
                p[3] ^= L_##V(r, j, p[2], 0);                                         \
            } else if (VAR == 1) {                                                    \
                p[1] += L_##V(r, j, p[0], 0);                                         \
                p[2] ^= p[1];                                                         \
                p[3] ^= L_##V(r, j, p[2], 0);                                         \
            } else {                                                                  \
                p[1] += L_##V(r, j, p[0], p[3]);                                      \
                p[2] ^= p[1];                                                         \
                p[3] ^= L_##V(r, j, p[2], p[0]);                                      \
            }                                                                         \
        }                                                                             \
        W tmp[16];                                                                    \
        for (int i = 0; i < 16; i++) tmp[i] = s[ORDER[i]];                            \
        memcpy(s, tmp, 64);                                                           \
    }                                                                                 \
}                                                                                     \
                                                                                      \
static void perm_inv_##V(W s[16], int rounds) {                                       \
    for (int r = rounds - 1; r >= 0; r--) {                                           \
        W tmp[16];                                                                    \
        for (int i = 0; i < 16; i++) tmp[i] = s[INV_ORDER[i]];                        \
        memcpy(s, tmp, 64);                                                           \
        for (int j = 0; j < 4; j++) {                                                 \
            W *p = s + 4 * j;                                                         \
            W rc = (W)(65 + 4 * r + j);                                               \
            if (VAR == 0) {                                                           \
                p[3] ^= L_##V(r, j, p[2], 0);                                         \
                p[2] ^= p[1];                                                         \
                p[1] -= L_##V(r, j, p[0], 0);                                         \
            } else if (VAR == 1) {                                                    \
                p[3] ^= L_##V(r, j, p[2], 0);                                         \
                p[2] ^= p[1];                                                         \
                p[1] -= L_##V(r, j, p[0], 0);                                         \
            } else {                                                                  \
                p[3] ^= L_##V(r, j, p[2], p[0]);                                      \
                p[2] ^= p[1];                                                         \
                p[1] -= L_##V(r, j, p[0], p[3]);                                      \
            }                                                                         \
            p[0] ^= p[3] ^ rc;                                                        \
        }                                                                             \
    }                                                                                 \
}

DEFINE_VARIANT(v0, 0)
DEFINE_VARIANT(v1, 1)
DEFINE_VARIANT(v2, 2)

typedef void (*perm_fn)(W[16], int);

static perm_fn fwd_fns[3] = {perm_fwd_v0, perm_fwd_v1, perm_fwd_v2};
static perm_fn inv_fns[3] = {perm_inv_v0, perm_inv_v1, perm_inv_v2};
static const char *var_names[3] = {
    "V0 (v0.1.0 baseline)",
    "V1 (round/row-keyed dynamic base + round in rotation)",
    "V2 (cross-coupled z + round/row-keyed dynamic base)"
};

static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static int run_roundtrip(uint64_t trials) {
    int any_fail = 0;
    printf("=== 1. ROUND-TRIP INVERTIBILITY (%llu random states per variant, r=1..12) ===\n",
           (unsigned long long)trials);
    for (int v = 0; v < 3; v++) {
        uint64_t fails = 0;
        #pragma omp parallel for reduction(+:fails)
        for (uint64_t i = 0; i < trials; i++) {
            uint64_t seed = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)v * 1000003ULL + i);
            W orig[16], st[16];
            for (int k = 0; k < 16; k++) orig[k] = st[k] = (W)splitmix64(&seed);
            int r = 1 + (int)(i % 12);
            fwd_fns[v](st, r);
            inv_fns[v](st, r);
            if (memcmp(orig, st, 64) != 0) fails++;
        }
        printf("  %-58s: %llu mismatches / %llu\n", var_names[v],
               (unsigned long long)fails, (unsigned long long)trials);
        if (fails) any_fail = 1;
    }
    printf("\n");
    fflush(stdout);
    return any_fail;
}

static void run_cube(int d) {
    printf("=== 2. CUBE / INTEGRAL ZERO-SUM TEST (d=%d, 16 cubes, r=1..4) ===\n", d);
    fflush(stdout);
    for (int v = 0; v < 3; v++) {
        printf("  Variant %s:\n", var_names[v]);
        for (int r = 1; r <= 4; r++) {
            double ts = omp_get_wtime();
            int zero_cubes = 0;
            #pragma omp parallel for reduction(+:zero_cubes) schedule(dynamic)
            for (int c = 0; c < 16; c++) {
                uint64_t seed = 0xABCDEF0123456789ULL ^ ((uint64_t)v * 10000019ULL + (uint64_t)r * 777 + c);
                W base[16], cur[16], st[16], acc[16] = {0};
                for (int k = 0; k < 16; k++) base[k] = (W)splitmix64(&seed);
                int bits[24];
                for (int b = 0; b < d; b++) bits[b] = (c * 29 + b * 21) % 512;

                memcpy(st, base, 64);
                fwd_fns[v](st, r);
                for (int k = 0; k < 16; k++) acc[k] ^= st[k];
                memcpy(cur, base, 64);
                for (uint32_t mask = 1; mask < (1u << d); mask++) {
                    unsigned b = (unsigned)__builtin_ctz(mask);
                    cur[bits[b] >> 5] ^= 1u << (bits[b] & 31);
                    memcpy(st, cur, 64);
                    fwd_fns[v](st, r);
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

static void run_diffusion(uint64_t N) {
    const W phi_inv = 0x144cbc89u;
    double thr = 4.5 / (2.0 * sqrt((double)N));
    printf("=== 3. DIFFERENTIAL & PARITY DIFFUSION (N=%llu pairs, b[0]+=0x144cbc89, 4.5s=%.7f) ===\n",
           (unsigned long long)N, thr);
    fflush(stdout);
    for (int v = 0; v < 3; v++) {
        printf("  Variant %s:\n", var_names[v]);
        for (int r = 4; r <= 6; r++) {
            double ts = omp_get_wtime();
            uint64_t bit_cnt[512] = {0};
            uint64_t par55[16] = {0}, paraa[16] = {0};
            #pragma omp parallel
            {
                uint64_t lbit[512] = {0}, l55[16] = {0}, laa[16] = {0};
                uint64_t seed = 0x7766554433221100ULL ^ ((uint64_t)v * 1000033ULL + (uint64_t)omp_get_thread_num() * 12347 + r * 53);
                #pragma omp for schedule(static)
                for (uint64_t i = 0; i < N; i++) {
                    W a[16], b[16];
                    for (int k = 0; k < 16; k++) a[k] = b[k] = (W)splitmix64(&seed);
                    b[0] += phi_inv;
                    fwd_fns[v](a, r);
                    fwd_fns[v](b, r);
                    for (int w = 0; w < 16; w++) {
                        W d = a[w] ^ b[w];
                        for (int bit = 0; bit < 32; bit++) lbit[w * 32 + bit] += (d >> bit) & 1u;
                        l55[w] += (uint64_t)__builtin_parity(d & 0x55555555u);
                        laa[w] += (uint64_t)__builtin_parity(d & 0xaaaaaaaau);
                    }
                }
                #pragma omp critical
                {
                    for (int k = 0; k < 512; k++) bit_cnt[k] += lbit[k];
                    for (int w = 0; w < 16; w++) { par55[w] += l55[w]; paraa[w] += laa[w]; }
                }
            }
            double max_b = 0.0, max_p55 = 0.0, max_paa = 0.0;
            int over_b = 0, over_p = 0;
            for (int k = 0; k < 512; k++) {
                double val = fabs((double)bit_cnt[k] / (double)N - 0.5);
                if (val > max_b) max_b = val;
                if (val > thr) over_b++;
            }
            for (int w = 0; w < 16; w++) {
                double v55 = fabs((double)par55[w] / (double)N - 0.5);
                double vaa = fabs((double)paraa[w] / (double)N - 0.5);
                if (v55 > max_p55) max_p55 = v55;
                if (vaa > max_paa) max_paa = vaa;
                if (v55 > thr) over_p++;
                if (vaa > thr) over_p++;
            }
            printf("    r=%d: max_bit=%.6f (%3d/512) | max_par55=%.6f | max_parAA=%.6f (par over=%2d/32) (%.1fs)\n",
                   r, max_b, over_b, max_p55, max_paa, over_p, omp_get_wtime() - ts);
            fflush(stdout);
        }
    }
    printf("\n");
}

static void run_boomerang(uint64_t N) {
    const W delta = 0x80000000u;
    double exp_word = (double)N / 4294967296.0;
    printf("=== 4. WORDWISE BOOMERANG (N=%llu pairs, w0 ^= 0x80000000, r=5..8, expected=%.4f/word) ===\n",
           (unsigned long long)N, exp_word);
    fflush(stdout);
    for (int v = 0; v < 3; v++) {
        for (int r = 5; r <= 8; r++) {
            double ts = omp_get_wtime();
            uint64_t whits[16] = {0};
            #pragma omp parallel
            {
                uint64_t lhits[16] = {0};
                uint64_t seed = 0xFEDCBA9876543210ULL ^ ((uint64_t)v * 10000339ULL + (uint64_t)omp_get_thread_num() * 13001 + r * 97);
                #pragma omp for schedule(static)
                for (uint64_t i = 0; i < N; i++) {
                    W p1[16], p2[16];
                    for (int k = 0; k < 16; k++) p1[k] = p2[k] = (W)splitmix64(&seed);
                    p2[0] ^= delta;
                    fwd_fns[v](p1, r);
                    fwd_fns[v](p2, r);
                    p1[0] ^= delta;
                    p2[0] ^= delta;
                    inv_fns[v](p1, r);
                    inv_fns[v](p2, r);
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
            printf("  %-58s r=%d: total=%llu max=w%d:%llu (%.1fs)\n",
                   var_names[v], r, (unsigned long long)total, max_idx, (unsigned long long)max_w,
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
    int cube_d = fast ? 16 : 24;
    uint64_t diff_n = fast ? 1000000ULL : 200000000ULL;
    uint64_t boom_n = fast ? 1000000ULL : 1000000000ULL;

    double t0 = omp_get_wtime();
    printf("Experiment 161: Dynamic Round Function Variants (%d OpenMP threads)%s\n\n",
           omp_get_max_threads(), fast ? " [FAST smoke test]" : "");
    if (run_roundtrip(rt_trials)) {
        printf("FATAL: Round-trip inversion failed!\n");
        return 1;
    }
    run_cube(cube_d);
    run_diffusion(diff_n);
    run_boomerang(boom_n);
    double dt = omp_get_wtime() - t0;
    printf("Experiment 161 complete! Total time: %.1f s (%.2f h)\n", dt, dt / 3600.0);
    return 0;
}
