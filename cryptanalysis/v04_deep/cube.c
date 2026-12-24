/* PLAQUE-256 v0.4.0 deep battery, test 2: row-aligned cubes (d = 24) and the
 * exact empirical algebraic degree (cryptanalysis/V04_DEEP_AUDIT.md section 0.3).
 * SPDX-License-Identifier: MIT
 *
 *   cube R      16 structures x 8 random constants, d = 24 active bits all in
 *               one row j: structure s -> row j = s / 4, layout (s / 2) % 2
 *               (0: 12 bits in c_j + 12 bits in d_j, 1: 12 in a_j + 12 in b_j),
 *               position s % 2 (0: bits 20..31, 1: bits 0..11).  The cube sum
 *               (XOR of P_R over the 2^24 points) gives 512 superpoly values
 *               per constant.  Per structure: C = number of the 512 output
 *               bits whose cube sum is the same for all 8 constants
 *               (null Bin(512, 2^-7)) and the balance z of the 4096 sums.
 *   anf R       exact ANF degree by the Moebius transform: d = 1..16 active
 *               bits in row j (j = 0..3), bit i in word 4j + (i mod 4) at
 *               position i / 4 (placement "lo") or 5 + 8 (i / 4) ("spread"),
 *               4 random constants each, so 32 structures x 512 output bits per
 *               (R, d).  Degree of an output bit = largest |u| with ANF
 *               coefficient 1 (-1: the zero function).
 *   thresholds  prints the locked thresholds.
 *   --dump      vectors for check_ref.py.
 *
 * RNG streams: cube 0x4355<<48 | R<<16 | s<<8 | c;
 *              anf  0x414E<<48 | R<<16 | d<<8 | j<<4 | p<<2 | c.
 */
#include "common.h"

#define CUBE_FAMILY (16.0 * 3)     /* structures x R = 3, 4, 5 (R = 2 control) */
#define ANF_FAMILY (16.0 * 2)      /* d = 1..16 x R = 3, 4 (R = 1, 2 control) */
#define ANF_TRIALS (512 * 32)

static void thresholds(void) {
    printf("cube: family %.0f, constant-bit count flag C >= %d (Bin(512, 2^-7), mean 4); balance flag |z| > %.3f\n",
           CUBE_FAMILY, binom_upper_k(CUBE_FAMILY, 512, ldexp(1, -7), ALPHA), bonf_z(CUBE_FAMILY));
    printf("anf: family %.0f, per (R, d) flag if #(bit, structure) with degree <= d-2 >= k (null p = 2^-(d+1), %d trials):\n",
           ANF_FAMILY, ANF_TRIALS);
    for (int d = 1; d <= 16; d++)
        printf("  d=%2d k=%d (null mean %.3g)\n", d, binom_upper_k(ANF_FAMILY, ANF_TRIALS, ldexp(1, -(d + 1)), ALPHA),
               ANF_TRIALS * ldexp(1, -(d + 1)));
}

static int run_cube(int R) {
    int kC = binom_upper_k(CUBE_FAMILY, 512, ldexp(1, -7), ALPHA);
    double zt = bonf_z(CUBE_FAMILY);
    int ctrl = R < 3, flags = 0;
    printf("# cube R=%d d=24 %s  flag C >= %d or |z| > %.3f\n", R, ctrl ? "(control)" : "(tested)", kC, zt);
    double t0 = omp_get_wtime();
    for (int s = 0; s < 16; s++) {
        int j = s / 4, lay = (s / 2) % 2, pos = s % 2;
        int w1 = 4 * j + (lay ? 0 : 2), w2 = 4 * j + (lay ? 1 : 3), base = pos ? 0 : 20;
        U64 sums[8][8];
        int zero_all = 0, const_all = 0, ones = 0, zero_c[8];
        for (int c = 0; c < 8; c++) {
            U64 q[8]; rnd_u64((0x4355ULL << 48) | ((U64)R << 16) | ((U64)s << 8) | (U64)c, 0, q, 8);
            W k0[16]; memcpy(k0, q, 64);
            k0[w1] &= ~(0xfffu << base); k0[w2] &= ~(0xfffu << base);
            U64 acc[8] = {0};
#pragma omp parallel
            {
                U64 la[8] = {0};
#pragma omp for schedule(static)
                for (U64 x = 0; x < (1ULL << 24); x++) {
                    W t[16]; memcpy(t, k0, 64);
                    t[w1] |= (W)(x & 0xfff) << base; t[w2] |= (W)(x >> 12) << base;
                    perm(t, R);
                    U64 *tq = (U64 *)t;
                    for (int i = 0; i < 8; i++) la[i] ^= tq[i];
                }
#pragma omp critical
                for (int i = 0; i < 8; i++) acc[i] ^= la[i];
            }
            memcpy(sums[c], acc, 64);
            zero_c[c] = 0;
            for (int i = 0; i < 8; i++) { ones += __builtin_popcountll(acc[i]); zero_c[c] += 64 - __builtin_popcountll(acc[i]); }
        }
        for (int i = 0; i < 8; i++) {
            U64 a1 = ~0ULL, o1 = 0;
            for (int c = 0; c < 8; c++) { a1 &= sums[c][i]; o1 |= sums[c][i]; }
            zero_all += 64 - __builtin_popcountll(o1);
            const_all += 64 - __builtin_popcountll(o1) + __builtin_popcountll(a1);
        }
        double z = zbit((U64)ones, 4096);
        int f = (const_all >= kC) + (fabs(z) > zt);
        if (!ctrl) flags += f;
        printf("struct %2d row %d %s %s: const_bits %3d zero_all8 %3d ones %4d/4096 z %+.2f  zero bits per constant:",
               s, j, lay ? "ab" : "cd", pos ? "lo" : "hi", const_all, zero_all, ones, z);
        for (int c = 0; c < 8; c++) printf(" %d", zero_c[c]);
        printf("%s\n", f ? "  FLAG" : "");
    }
    printf("# R=%d flagged structures %d%s (%.1f s)\n", R, flags, ctrl ? " (control, not counted)" : "", omp_get_wtime() - t0);
    return 0;
}

static int run_anf(int R) {
    int ctrl = R < 3, flags = 0;
    printf("# anf R=%d %s (32 structures x 512 bits per d)\n", R, ctrl ? "(control)" : "(tested)");
    double t0 = omp_get_wtime();
    for (int d = 1; d <= 16; d++) {
        int k = binom_upper_k(ANF_FAMILY, ANF_TRIALS, ldexp(1, -(d + 1)), ALPHA);
        int hist[18] = {0};   /* degree + 1 */
#pragma omp parallel
        {
            U64 *tab = malloc(sizeof(U64) * 8 * ((size_t)1 << d));
            int lh[18] = {0};
#pragma omp for schedule(dynamic, 1)
            for (int st = 0; st < 32; st++) {
                int j = st / 8, p = (st / 4) % 2, c = st % 4;
                U64 q[8]; rnd_u64((0x414EULL << 48) | ((U64)R << 16) | ((U64)d << 8) | ((U64)j << 4) | ((U64)p << 2) | (U64)c, 0, q, 8);
                W k0[16]; memcpy(k0, q, 64);
                int wi[16], bi[16];
                for (int i = 0; i < d; i++) {
                    wi[i] = 4 * j + i % 4; bi[i] = p ? 5 + 8 * (i / 4) : i / 4;
                    k0[wi[i]] &= ~(1u << bi[i]);
                }
                for (U64 x = 0; x < (1ULL << d); x++) {
                    W t[16]; memcpy(t, k0, 64);
                    for (int i = 0; i < d; i++) if ((x >> i) & 1) t[wi[i]] |= 1u << bi[i];
                    perm(t, R);
                    memcpy(tab + 8 * x, t, 64);
                }
                for (int i = 0; i < d; i++)
                    for (U64 x = 0; x < (1ULL << d); x++)
                        if ((x >> i) & 1) for (int l = 0; l < 8; l++) tab[8 * x + l] ^= tab[8 * (x ^ (1ULL << i)) + l];
                U64 dm[17][8]; memset(dm, 0, sizeof dm);
                for (U64 x = 0; x < (1ULL << d); x++) {
                    int pc = __builtin_popcountll(x);
                    for (int l = 0; l < 8; l++) dm[pc][l] |= tab[8 * x + l];
                }
                for (int b = 0; b < 512; b++) {
                    int deg = -1;
                    for (int pc = d; pc >= 0; pc--) if ((dm[pc][b / 64] >> (b % 64)) & 1) { deg = pc; break; }
                    lh[deg + 1]++;
                }
            }
#pragma omp critical
            for (int i = 0; i < 18; i++) hist[i] += lh[i];
            free(tab);
        }
        int mn = 99, mx = -2; double mean = 0; int low = 0;
        for (int i = 0; i < 18; i++) if (hist[i]) {
            int deg = i - 1;
            if (deg < mn) mn = deg;
            if (deg > mx) mx = deg;
            mean += (double)deg * hist[i];
            if (deg <= d - 2) low += hist[i];
        }
        mean /= ANF_TRIALS;
        int f = low >= k;
        if (!ctrl) flags += f;
        printf("d=%2d min %2d max %2d mean %6.3f full(deg=d) %5d/%d  deg<=d-2 %5d (flag >= %d)%s  hist[-1..d]:",
               d, mn, mx, mean, hist[d + 1], ANF_TRIALS, low, k, f ? " FLAG" : "");
        for (int i = 0; i <= d + 1; i++) printf(" %d", hist[i]);
        printf("\n");
    }
    printf("# R=%d flagged (R, d) cells %d%s (%.1f s)\n", R, flags, ctrl ? " (control, not counted)" : "", omp_get_wtime() - t0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "thresholds")) { thresholds(); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "cube")) return run_cube(atoi(argv[2]));
    if (argc >= 3 && !strcmp(argv[1], "anf")) return run_anf(atoi(argv[2]));
    fprintf(stderr, "usage: %s cube R | anf R | thresholds | --dump\n", argv[0]);
    return 2;
}
