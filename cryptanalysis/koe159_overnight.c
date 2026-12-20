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
    1, 6, 11, 12,
    5, 10, 15, 0,
    9, 14, 3, 4,
    13, 2, 7, 8
};

static const int INV_ORDER[16] = {
    7, 0, 13, 10,
    11, 4, 1, 14,
    15, 8, 5, 2,
    3, 12, 9, 6
};

static inline W lookup(W t, W x) {
    W m = x * 0x9E3779B9u;
    unsigned i = m >> 27;
    return (t >> i) | (t << ((0u - i) & 31u));
}

static void perm_fwd(W s[16], int rounds) {
    for (int r = 0; r < rounds; r++) {
        W t = T_TAB[r];
        for (int j = 0; j < 4; j++) {
            W *p = s + 4 * j;
            p[0] ^= p[3] ^ (W)(65 + 4 * r + j);
            p[1] += lookup(t, p[0]);
            p[2] ^= p[1];
            p[3] ^= lookup(t, p[2]);
        }
        W tmp[16];
        for (int i = 0; i < 16; i++) tmp[i] = s[ORDER[i]];
        memcpy(s, tmp, 64);
    }
}

static void perm_inv(W s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        W tmp[16];
        for (int i = 0; i < 16; i++) tmp[i] = s[INV_ORDER[i]];
        memcpy(s, tmp, 64);
        W t = T_TAB[r];
        for (int j = 0; j < 4; j++) {
            W *p = s + 4 * j;
            p[3] ^= lookup(t, p[2]);
            p[2] ^= p[1];
            p[1] -= lookup(t, p[0]);
            p[0] ^= p[3] ^ (W)(65 + 4 * r + j);
        }
    }
}

static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

// 1. Deep cube test (d = 28 -> 2^28 = 268.4M inputs / cube, 16 cubes / round count)
void run_deep_cube(void) {
    printf("=== 1. DEEP CUBE TEST (d = 28, 16 cubes / round count, r=5..8) ===\n");
    fflush(stdout);
    for (int r = 5; r <= 8; r++) {
        double ts = omp_get_wtime();
        int zero_cubes = 0;
        #pragma omp parallel for reduction(+:zero_cubes) schedule(dynamic)
        for (int c = 0; c < 16; c++) {
            uint64_t seed = 0xCAFEBABE12345678ULL ^ ((uint64_t)r * 1009 + c);
            W base[16], acc[16] = {0};
            for (int k = 0; k < 16; k++) base[k] = (W)splitmix64(&seed);

            int bits[28];
            for (int b = 0; b < 28; b++) bits[b] = (c * 37 + b * 19) % 512;

            for (uint32_t mask = 0; mask < (1u << 28); mask++) {
                W st[16];
                memcpy(st, base, 64);
                for (int b = 0; b < 28; b++) {
                    if ((mask >> b) & 1u) st[bits[b] >> 5] ^= (1u << (bits[b] & 31));
                }
                perm_fwd(st, r);
                for (int k = 0; k < 16; k++) acc[k] ^= st[k];
            }
            int all_zero = 1;
            for (int k = 0; k < 16; k++) if (acc[k] != 0) all_zero = 0;
            if (all_zero) zero_cubes++;
        }
        printf("  r=%d: zero sums %2d / 16 (%.1f s) -> %s\n", r, zero_cubes, omp_get_wtime() - ts,
               zero_cubes == 0 ? "Algebraic degree > 28 (OK)" : "LOW DEGREE DETECTED");
        fflush(stdout);
    }
    printf("\n");
}

// 2. 2-billion-pair Phi^-1 lattice and linear-mask differential (r = 6..8)
void run_deep_lattice(void) {
    const W deltas[4] = {0x80000000u, 0x144113d9u, 0x04220181u, 0x55555555u};
    const int is_add[4] = {0, 1, 1, 0};
    const char *names[4] = {
        "MSB XOR (0x80000000)",
        "Phi^-1 ADD e=1 (0x144113d9)",
        "Phi^-1 ADD e=6 (0x04220181)",
        "Alternating mask XOR (0x55555555)"
    };
    const uint64_t N = 2000000000ULL; // 2 billion pairs per test
    double thr = 4.5 / (2.0 * sqrt((double)N));

    printf("=== 2. 2-BILLION-PAIR PHI^-1 LATTICE & MASK DIFFERENTIAL (4.5s threshold=%.7f) ===\n", thr);
    fflush(stdout);

    for (int t = 0; t < 4; t++) {
        printf("  Test: %s\n", names[t]);
        fflush(stdout);
        for (int r = 6; r <= 8; r++) {
            double ts = omp_get_wtime();
            uint64_t cnt[512] = {0};
            #pragma omp parallel
            {
                uint64_t lcnt[512] = {0};
                uint64_t seed = 0x11223344AABBCCDDULL ^ ((uint64_t)omp_get_thread_num() * 10007 + r * 41 + t);
                #pragma omp for
                for (uint64_t i = 0; i < N; i++) {
                    W a[16], b[16];
                    for (int k = 0; k < 16; k++) a[k] = b[k] = (W)splitmix64(&seed);
                    if (is_add[t]) b[0] += deltas[t];
                    else           b[0] ^= deltas[t];
                    perm_fwd(a, r);
                    perm_fwd(b, r);
                    for (int w = 0; w < 16; w++) {
                        W d = a[w] ^ b[w];
                        for (int bit = 0; bit < 32; bit++) lcnt[w * 32 + bit] += (d >> bit) & 1u;
                    }
                }
                #pragma omp critical
                for (int k = 0; k < 512; k++) cnt[k] += lcnt[k];
            }
            double max_bias = 0.0;
            int over = 0;
            for (int k = 0; k < 512; k++) {
                double bias = fabs((double)cnt[k] / (double)N - 0.5);
                if (bias > max_bias) max_bias = bias;
                if (bias > thr) over++;
            }
            printf("    r=%d: max |p-0.5| = %.7f | over threshold: %d/512 (%.1f s)\n",
                   r, max_bias, over, omp_get_wtime() - ts);
            fflush(stdout);
        }
    }
    printf("\n");
}

// 3. 2-billion-pair boomerang test (r = 6..8, tracks w0 and words w1..w15)
void run_deep_boomerang(void) {
    const uint64_t N = 2000000000ULL;
    printf("=== 3. 2-BILLION-PAIR BOOMERANG TEST (r=6..8, expected / word = %.2f) ===\n",
           (double)N / 4294967296.0);
    fflush(stdout);

    for (int r = 6; r <= 8; r++) {
        double ts = omp_get_wtime();
        uint64_t hits_w0 = 0;
        uint64_t hits_any = 0;
        #pragma omp parallel reduction(+:hits_w0, hits_any)
        {
            uint64_t seed = 0xDEADBEEF87654321ULL ^ ((uint64_t)omp_get_thread_num() * 8191 + r);
            #pragma omp for
            for (uint64_t i = 0; i < N; i++) {
                W p1[16], p2[16];
                for (int k = 0; k < 16; k++) p1[k] = p2[k] = (W)splitmix64(&seed);
                p2[0] ^= 0x80000000u;
                perm_fwd(p1, r);
                perm_fwd(p2, r);
                p1[0] ^= 0x80000000u;
                p2[0] ^= 0x80000000u;
                perm_inv(p1, r);
                perm_inv(p2, r);
                if ((p1[0] ^ p2[0]) == 0x80000000u) hits_w0++;
                for (int w = 1; w < 16; w++) {
                    if ((p1[w] ^ p2[w]) == 0u) hits_any++;
                }
            }
        }
        printf("  r=%d: w0 hits = %llu | other words (w1..w15) total = %llu (%.1f s)\n",
               r, (unsigned long long)hits_w0, (unsigned long long)hits_any, omp_get_wtime() - ts);
        fflush(stdout);
    }
}

int main(void) {
    double t0 = omp_get_wtime();
    printf("Experiment 159 overnight run started (%d OpenMP threads)\n\n", omp_get_max_threads());
    fflush(stdout);
    run_deep_cube();
    run_deep_lattice();
    run_deep_boomerang();
    printf("\nOvernight run complete! Total time: %.1f s (%.2f h)\n",
           omp_get_wtime() - t0, (omp_get_wtime() - t0) / 3600.0);
    return 0;
}
