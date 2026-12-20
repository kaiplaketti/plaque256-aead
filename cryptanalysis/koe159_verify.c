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

// 1. Positive cube control (r = 1..5, d = 24)
void run_cube_control(void) {
    printf("=== 1. POSITIVE CUBE CONTROL (d = 24, r=1..5) ===\n");
    for (int r = 1; r <= 5; r++) {
        int zero_cubes = 0;
        #pragma omp parallel for reduction(+:zero_cubes)
        for (int c = 0; c < 16; c++) {
            uint64_t seed = 0xABCDEF0123456789ULL ^ ((uint64_t)r * 777 + c);
            W base[16], acc[16] = {0};
            for (int k = 0; k < 16; k++) base[k] = (W)splitmix64(&seed);
            int bits[24];
            for (int b = 0; b < 24; b++) bits[b] = (c * 29 + b * 21) % 512;

            for (uint32_t mask = 0; mask < (1u << 24); mask++) {
                W st[16];
                memcpy(st, base, 64);
                for (int b = 0; b < 24; b++) {
                    if ((mask >> b) & 1u) st[bits[b] >> 5] ^= (1u << (bits[b] & 31));
                }
                perm_fwd(st, r);
                for (int k = 0; k < 16; k++) acc[k] ^= st[k];
            }
            int all_zero = 1;
            for (int k = 0; k < 16; k++) if (acc[k] != 0) all_zero = 0;
            if (all_zero) zero_cubes++;
        }
        printf("  r=%d: zero sums %2d / 16\n", r, zero_cubes);
    }
    printf("\n");
}

// 2. Exact Phi^-1 (0x144cbc89) + output parities (0x55555555 & 0xaaaaaaaa)
void run_exact_lattice_and_parity(void) {
    W check = 0x9E3779B9u * 0x144cbc89u;
    const uint64_t N = 500000000ULL; // 500M pairs
    double thr = 4.5 / (2.0 * sqrt((double)N));

    printf("=== 2. EXACT PHI^-1 (0x144cbc89, check=%u) & OUTPUT PARITIES "
           "(500M pairs, threshold=%.6f) ===\n", check, thr);

    for (int r = 5; r <= 8; r++) {
        uint64_t bit_cnt[512] = {0};
        uint64_t par55[16] = {0}, paraa[16] = {0};

        #pragma omp parallel
        {
            uint64_t lbit[512] = {0}, l55[16] = {0}, laa[16] = {0};
            uint64_t seed = 0x7766554433221100ULL ^ ((uint64_t)omp_get_thread_num() * 12347 + r * 53);
            #pragma omp for
            for (uint64_t i = 0; i < N; i++) {
                W a[16], b[16];
                for (int k = 0; k < 16; k++) a[k] = b[k] = (W)splitmix64(&seed);
                b[0] += 0x144cbc89u; // Exact phi^-1 mod 2^32 (e = 1)
                perm_fwd(a, r);
                perm_fwd(b, r);
                for (int w = 0; w < 16; w++) {
                    W d = a[w] ^ b[w];
                    for (int bit = 0; bit < 32; bit++) lbit[w * 32 + bit] += (d >> bit) & 1u;
                    l55[w] += (uint64_t)(__builtin_parity(d & 0x55555555u));
                    laa[w] += (uint64_t)(__builtin_parity(d & 0xaaaaaaaau));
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
            double v = fabs((double)bit_cnt[k] / (double)N - 0.5);
            if (v > max_b) max_b = v;
            if (v > thr) over_b++;
        }
        for (int w = 0; w < 16; w++) {
            double v55 = fabs((double)par55[w] / (double)N - 0.5);
            double vaa = fabs((double)paraa[w] / (double)N - 0.5);
            if (v55 > max_p55) max_p55 = v55;
            if (vaa > max_paa) max_paa = vaa;
            if (v55 > thr) over_p++;
            if (vaa > thr) over_p++;
        }
        printf("  r=%d: max_bit=%.6f (%d/512) | max_par55=%.6f | max_parAA=%.6f (par over=%d/32)\n",
               r, max_b, over_b, max_p55, max_paa, over_p);
    }
    printf("\n");
}

// 3. Wordwise boomerang breakdown (r = 6, 7, 8 + random control, 1B pairs)
void run_wordwise_boomerang(void) {
    const uint64_t N = 1000000000ULL; // 1 billion pairs (expected = 0.233 / word)
    printf("=== 3. WORDWISE BOOMERANG & RANDOM CONTROL (1B pairs, expected = %.2f / word) ===\n",
           (double)N / 4294967296.0);

    for (int mode = 0; mode < 4; mode++) {
        int r = (mode < 3) ? (6 + mode) : 8;
        int random_ctrl = (mode == 3);
        uint64_t whits[16] = {0};

        #pragma omp parallel
        {
            uint64_t lhits[16] = {0};
            uint64_t seed = 0xFEDCBA9876543210ULL ^ ((uint64_t)omp_get_thread_num() * 13001 + mode * 97);
            #pragma omp for
            for (uint64_t i = 0; i < N; i++) {
                W p1[16], p2[16];
                for (int k = 0; k < 16; k++) p1[k] = p2[k] = (W)splitmix64(&seed);
                p2[0] ^= 0x80000000u;
                perm_fwd(p1, r);
                perm_fwd(p2, r);
                if (random_ctrl) {
                    for (int k = 0; k < 16; k++) {
                        p1[k] = (W)splitmix64(&seed);
                        p2[k] = (W)splitmix64(&seed);
                    }
                } else {
                    p1[0] ^= 0x80000000u;
                    p2[0] ^= 0x80000000u;
                }
                perm_inv(p1, r);
                perm_inv(p2, r);
                if ((p1[0] ^ p2[0]) == 0x80000000u) lhits[0]++;
                for (int w = 1; w < 16; w++) {
                    if ((p1[w] ^ p2[w]) == 0u) lhits[w]++;
                }
            }
            #pragma omp critical
            for (int w = 0; w < 16; w++) whits[w] += lhits[w];
        }

        if (random_ctrl) printf("  Random control (expected ~0.23/word):\n   ");
        else             printf("  r=%d (expected ~0.23/word):\n   ", r);
        for (int w = 0; w < 16; w++) {
            printf(" w%d=%llu", w, (unsigned long long)whits[w]);
        }
        printf("\n");
    }
}

int main(void) {
    double t0 = omp_get_wtime();
    run_cube_control();
    run_exact_lattice_and_parity();
    run_wordwise_boomerang();
    printf("\nDone! Total time: %.1f s\n", omp_get_wtime() - t0);
    return 0;
}
