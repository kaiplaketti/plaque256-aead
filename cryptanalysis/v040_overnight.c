/* PLAQUE-256 v0.4.0 overnight statistics on the raw map119 permutation.
 * SPDX-License-Identifier: MIT
 *
 * Port of cryptanalysis/v030_overnight.c (branch v0.3-dev, 9adf43c) to the
 * final v0.4.0 permutation (candidate V04_Y2, SPEC.md section 2,
 * ref/plaque256_ref.py). The three tests, statistics and seeding are those
 * of v030_overnight.c; the row update, the default seed and the lowest
 * round count (4 instead of 5) change:
 *   - g2_best routing ORDER = {7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9},
 *     new[i] = old[ORDER[i]], and its inverse for perm_inv;
 *   - countdown round order: perm_fwd runs r = rounds-1 .. 0,
 *     perm_inv runs r = 0 .. rounds-1 (so a reduced R-round permutation
 *     is the last R rounds of the full one, as in cpu_boom.c);
 *   - rc = 65 + 4r + j, k = T_TAB[r & 7] + 0x9E3779B9 * rc,
 *     a += ror32(k + d + c, ((d + c + rc) * PHI) >> 27),
 *     b += ror32(k + a + d, ((a ^ rc) * PHI) >> 27),
 *     c += rev32(b) + a,
 *     d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27).
 *
 * Tests (round counts 4..8 in all three):
 *   1. cube sums, dimension d = 28, C cubes per round count;
 *   2. phi^-1 lattice / mask differentials on word w0, N pairs each;
 *   3. MSB boomerang (delta and nabla in w0), N quartets: w0 return
 *      (q1[0] ^ q2[0] == 0x80000000) and zero hits q1[w] ^ q2[w] == 0 for
 *      w = 1..15.
 *
 * Every input is a counter-based SplitMix64 function of the 64-bit base
 * seed, the test, the round count and the pair or cube index, so results do
 * not depend on the OpenMP thread count or schedule. The base seed is
 * printed in hex at the top of the report; `--seed 0x<hex>` repeats a run.
 *
 * Build and run from the repository root:
 *   gcc -O3 -march=native -fopenmp cryptanalysis/v040_overnight.c -lm \
 *       -o cryptanalysis/v040_overnight
 *   ./cryptanalysis/v040_overnight [--pairs N] [--cubes C]
 *                                  [--seed 0x<64-bit hex> | --seed random]
 * Defaults: --pairs 2000000000 --cubes 16 --seed 0x7630343000000159.
 *
 * These are statistical tests at the stated sample sizes, not a security
 * proof.
 */
#include <errno.h>
#include <math.h>
#include <omp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

typedef uint32_t W;
typedef uint64_t U64;

#define PHI 0x9E3779B9u
#define CUBE_DIM 28
#ifndef R_MIN
#define R_MIN 4      /* override only for positive-control builds */
#endif
#ifndef R_MAX
#define R_MAX 8
#endif
#define DEFAULT_PAIRS 2000000000ULL
#define DEFAULT_CUBES 16
#define DEFAULT_SEED 0x7630343000000159ULL   /* "v040" || 0x00000159 */

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};

static const int ORDER[16] = {7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9};
static int INV_ORDER[16];

static inline W ror32(W v, unsigned i) {
    i &= 31u;
    return (v >> i) | (v << ((0u - i) & 31u));
}

static inline W rev32(W v) {
    return (v >> 24) | ((v >> 8) & 0xff00u) | ((v << 8) & 0xff0000u) | (v << 24);
}

static void perm_fwd(W s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        for (int j = 0; j < 4; j++) {
            W rc = (W)(65 + 4 * r + j);
            W k = T_TAB[r & 7] + PHI * rc;
            W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
            a += ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
            b += ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
            c += rev32(b) + a;
            d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
            s[4 * j] = a; s[4 * j + 1] = b; s[4 * j + 2] = c; s[4 * j + 3] = d;
        }
        W t[16];
        for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
        memcpy(s, t, sizeof t);
    }
}

static void perm_inv(W s[16], int rounds) {
    for (int r = 0; r < rounds; r++) {
        W t[16];
        for (int i = 0; i < 16; i++) t[i] = s[INV_ORDER[i]];
        memcpy(s, t, sizeof t);
        for (int j = 0; j < 4; j++) {
            W rc = (W)(65 + 4 * r + j);
            W k = T_TAB[r & 7] + PHI * rc;
            W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
            d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
            c -= rev32(b) + a;
            b -= ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
            a -= ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
            s[4 * j] = a; s[4 * j + 1] = b; s[4 * j + 2] = c; s[4 * j + 3] = d;
        }
    }
}

/* SplitMix64: output n of the generator seeded with x is mix64(x + n*G). */
#define GOLDEN 0x9E3779B97F4A7C15ULL
static inline U64 mix64(U64 z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Stream key for (test, variant, rounds). */
static U64 stream_key(U64 base, unsigned test, unsigned variant, unsigned rounds) {
    U64 tag = ((U64)test << 48) | ((U64)variant << 32) | (U64)rounds;
    return mix64(base ^ mix64(tag + GOLDEN));
}

/* 16 random words for item i of stream sk. */
static inline void fill_state(W s[16], U64 sk, U64 i) {
    for (int k = 0; k < 8; k++) {
        U64 v = mix64(sk + (i * 8 + (U64)k + 1) * GOLDEN);
        s[2 * k] = (W)v;
        s[2 * k + 1] = (W)(v >> 32);
    }
}

/* ---- statistics -------------------------------------------------------- */

/* Two-sided normal tail P(|Z| > z). */
static double norm_tail2(double z) { return erfc(z / sqrt(2.0)); }

/* Median of max_{1..m} |Z| for m independent standard normals. */
static double median_max_absz(int m) {
    double lo = 0.0, hi = 10.0;
    for (int it = 0; it < 200; it++) {
        double mid = 0.5 * (lo + hi);
        double cdf = pow(1.0 - norm_tail2(mid), (double)m);
        if (cdf < 0.5) lo = mid; else hi = mid;
    }
    return 0.5 * (lo + hi);
}

/* Poisson upper tail P(X >= k) for mean lam (0 if below double range). */
static double poisson_sf(U64 k, double lam) {
    if (k == 0) return 1.0;
    if ((double)k <= lam) {                    /* 1 - cdf is accurate here */
        double term = exp(-lam), cdf = 0.0;
        for (U64 x = 0; x < k; x++) { cdf += term; term *= lam / (double)(x + 1); }
        return cdf >= 1.0 ? 0.0 : 1.0 - cdf;
    }
    double lt = -lam + (double)k * log(lam) - lgamma((double)k + 1.0);
    double term = exp(lt), sf = 0.0;           /* sum the tail upwards */
    for (U64 x = k; term > 0.0 && term > sf * 1e-17; x++) {
        sf += term;
        term *= lam / (double)(x + 1);
    }
    return sf;
}

/* ---- self-tests -------------------------------------------------------- */

/* Expected outputs of ref/plaque256_ref.py permute(bytes(range(64)), R):
 *   python3 -B -c "import sys; sys.path.insert(0,'ref');
 *     from plaque256_ref import permute; from struct import unpack;
 *     print(unpack('<16I', permute(bytes(range(64)), R)))"            */
static const W REF4[16] = {
    0x8450388bu, 0x067f1978u, 0x6eaeaf80u, 0xc8881414u, 0x1f3229f4u, 0xc99d6a21u,
    0xff713b14u, 0x62f87197u, 0x72a0eb8du, 0x4b4e6cf0u, 0x00d7b35eu, 0xa31d2a54u,
    0xd3d97018u, 0x98db0196u, 0x73f76efcu, 0x179c68d6u};
static const W REF5[16] = {
    0xeeae10c3u, 0x3cf3856eu, 0x0531a09eu, 0xd13fd789u, 0x1de2fb27u, 0xf6f60494u,
    0x31a40651u, 0x9b09b3beu, 0x31835214u, 0xf9e36369u, 0xce4858d5u, 0xeddbdd03u,
    0xd4de999du, 0xcb8cbc8au, 0xc2a0bf3bu, 0x0d67bc53u};
static const W REF8[16] = {
    0xca6c8a62u, 0xe38e4855u, 0x3e497767u, 0xb4494290u, 0x33c6d3bau, 0x0859d968u,
    0x8507bddfu, 0xb087481du, 0x4dd43379u, 0x749d5811u, 0x72eff924u, 0x50ac3287u,
    0xdca55a01u, 0x0713e11eu, 0x07ea703au, 0xb95b07a5u};

static int self_test(U64 base) {
    int ok = 1;
    const W *ref[3] = {REF4, REF5, REF8};
    const int rr[3] = {4, 5, 8};
    for (int t = 0; t < 3; t++) {
        W s[16];
        for (int i = 0; i < 16; i++)
            s[i] = (W)(4 * i) | (W)(4 * i + 1) << 8 | (W)(4 * i + 2) << 16 | (W)(4 * i + 3) << 24;
        perm_fwd(s, rr[t]);
        int m = memcmp(s, ref[t], sizeof s) == 0;
        printf("  perm_fwd(bytes(range(64)), %d) == ref/plaque256_ref.py : %s\n",
               rr[t], m ? "PASS" : "FAIL");
        ok &= m;
    }
    const U64 trials = 1000000;
    U64 bad = 0;
    U64 sk = stream_key(base, 0, 0, 8);
    for (U64 i = 0; i < trials; i++) {
        W s[16], x[16];
        fill_state(s, sk, i);
        memcpy(x, s, sizeof s);
        perm_fwd(x, 8);
        perm_inv(x, 8);
        if (memcmp(x, s, sizeof s) != 0) bad++;
    }
    printf("  perm_inv(perm_fwd(s, 8), 8) == s for %llu random states : %s (%llu mismatches)\n",
           (unsigned long long)trials, bad ? "FAIL" : "PASS", (unsigned long long)bad);
    return ok && bad == 0;
}

/* ---- 1. cube sums ------------------------------------------------------ */

static void run_cube(U64 base, int ncubes) {
    const double cells = 512.0 * ncubes;
    printf("=== 1. CUBE SUMS (d = %d, %d cubes per round count, r = %d..%d) ===\n",
           CUBE_DIM, ncubes, R_MIN, R_MAX);
    printf("  null (random permutation): P(all 512 sum bits zero) = 2^-512 per cube;\n"
           "  zero sum bits ~ Bin(%.0f, 0.5): mean %.1f, sd %.2f\n",
           cells, cells / 2, sqrt(cells) / 2);
    fflush(stdout);
    const int split = 10;                      /* 2^10 chunks of 2^18 inputs */
    const int low = CUBE_DIM - split;
    for (int r = R_MIN; r <= R_MAX; r++) {
        double ts = omp_get_wtime();
        int zero_cubes = 0;
        U64 zero_bits_total = 0;
        U64 sk = stream_key(base, 1, 0, (unsigned)r);
        for (int c = 0; c < ncubes; c++) {
            W basest[16];
            fill_state(basest, sk, (U64)c);
            int bits[CUBE_DIM];
            for (int b = 0; b < CUBE_DIM; b++) bits[b] = (c * 37 + b * 19) % 512;
            W acc[16] = {0};
            #pragma omp parallel
            {
                W lacc[16] = {0};
                #pragma omp for schedule(dynamic, 4)
                for (int h = 0; h < (1 << split); h++) {
                    W cur[16];
                    memcpy(cur, basest, sizeof cur);
                    for (int b = 0; b < split; b++)
                        if ((h >> b) & 1) cur[bits[low + b] >> 5] ^= 1u << (bits[low + b] & 31);
                    /* Gray-code walk over the low bits */
                    for (uint32_t i = 0; i < (1u << low); i++) {
                        if (i) {
                            int b = __builtin_ctz(i);
                            cur[bits[b] >> 5] ^= 1u << (bits[b] & 31);
                        }
                        W st[16];
                        memcpy(st, cur, sizeof st);
                        perm_fwd(st, r);
                        for (int k = 0; k < 16; k++) lacc[k] ^= st[k];
                    }
                }
                #pragma omp critical
                for (int k = 0; k < 16; k++) acc[k] ^= lacc[k];
            }
            int ones = 0;
            for (int k = 0; k < 16; k++) ones += __builtin_popcount(acc[k]);
            zero_bits_total += (U64)(512 - ones);
            if (ones == 0) zero_cubes++;
        }
        double z = ((double)zero_bits_total - cells / 2) / (sqrt(cells) / 2);
        printf("  r=%d: all-zero sums %d / %d | zero sum bits %llu / %.0f (z = %+.2f) (%.1f s)\n",
               r, zero_cubes, ncubes, (unsigned long long)zero_bits_total, cells, z,
               omp_get_wtime() - ts);
        fflush(stdout);
    }
    printf("\n");
}

/* ---- 2. phi^-1 lattice and mask differentials -------------------------- */

static U64 SPREAD[256];   /* bit b of x -> byte b of SPREAD[x] */

static void run_lattice(U64 base, U64 N) {
    const W deltas[4] = {0x80000000u, 0x144113d9u, 0x04220181u, 0x55555555u};
    const int is_add[4] = {0, 1, 1, 0};
    const char *names[4] = {
        "MSB XOR (0x80000000)",
        "Phi^-1 ADD e=1 (0x144113d9)",
        "Phi^-1 ADD e=6 (0x04220181)",
        "Alternating mask XOR (0x55555555)"
    };
    const double sd = 0.5 / sqrt((double)N);
    const double thr = 4.5 * sd;
    const double exp_over = 512.0 * norm_tail2(4.5);
    const double med_max = median_max_absz(512) * sd;
    printf("=== 2. PHI^-1 LATTICE AND MASK DIFFERENTIALS (N = %llu pairs, r = %d..%d) ===\n",
           (unsigned long long)N, R_MIN, R_MAX);
    printf("  sd of p per bit = 0.5/sqrt(N) = %.7f; threshold 4.5 sd = %.7f\n", sd, thr);
    printf("  null: expected bits over threshold = 512 * P(|Z|>4.5) = %.4f; "
           "median of max |p-0.5| over 512 bits = %.7f\n", exp_over, med_max);
    fflush(stdout);
    for (int t = 0; t < 4; t++) {
        printf("  Test: %s\n", names[t]);
        fflush(stdout);
        for (int r = R_MIN; r <= R_MAX; r++) {
            double ts = omp_get_wtime();
            U64 cnt[512] = {0};
            U64 sk = stream_key(base, 2, (unsigned)t, (unsigned)r);
            #pragma omp parallel
            {
                U64 lcnt[512] = {0};
                U64 acc8[64];          /* 16 words x 4 bytes, 8 bit-counters each */
                memset(acc8, 0, sizeof acc8);
                int pending = 0;
                #pragma omp for schedule(static)
                for (U64 i = 0; i < N; i++) {
                    W a[16], b[16];
                    fill_state(a, sk, i);
                    memcpy(b, a, sizeof b);
                    if (is_add[t]) b[0] += deltas[t];
                    else           b[0] ^= deltas[t];
                    perm_fwd(a, r);
                    perm_fwd(b, r);
                    for (int w = 0; w < 16; w++) {
                        W d = a[w] ^ b[w];
                        acc8[4 * w + 0] += SPREAD[d & 0xFF];
                        acc8[4 * w + 1] += SPREAD[(d >> 8) & 0xFF];
                        acc8[4 * w + 2] += SPREAD[(d >> 16) & 0xFF];
                        acc8[4 * w + 3] += SPREAD[d >> 24];
                    }
                    if (++pending == 255) {
                        for (int q = 0; q < 64; q++)
                            for (int y = 0; y < 8; y++) lcnt[q * 8 + y] += (acc8[q] >> (8 * y)) & 0xFF;
                        memset(acc8, 0, sizeof acc8);
                        pending = 0;
                    }
                }
                for (int q = 0; q < 64; q++)
                    for (int y = 0; y < 8; y++) lcnt[q * 8 + y] += (acc8[q] >> (8 * y)) & 0xFF;
                #pragma omp critical
                for (int k = 0; k < 512; k++) cnt[k] += lcnt[k];
            }
            double max_bias = 0.0;
            int over = 0, argmax = 0;
            for (int k = 0; k < 512; k++) {
                double bias = fabs((double)cnt[k] / (double)N - 0.5);
                if (bias > max_bias) { max_bias = bias; argmax = k; }
                if (bias > thr) over++;
            }
            printf("    r=%d: max |p-0.5| = %.7f (%.2f sd, w%d bit %d) | over threshold: %d/512 (%.1f s)\n",
                   r, max_bias, max_bias / sd, argmax / 32, argmax % 32, over, omp_get_wtime() - ts);
            fflush(stdout);
        }
    }
    printf("\n");
}

/* ---- 3. boomerang ------------------------------------------------------ */

static void run_boomerang(U64 base, U64 N) {
    const double lam1 = (double)N / 4294967296.0;
    const double lam15 = 15.0 * lam1;
    printf("=== 3. MSB BOOMERANG (delta = nabla = 0x80000000 in w0, N = %llu quartets, r = %d..%d) ===\n",
           (unsigned long long)N, R_MIN, R_MAX);
    printf("  null: expected w0 returns = N/2^32 = %.4f; expected zero hits w1..w15 total = 15N/2^32 = %.4f;\n"
           "  full return (all 16 words) = N/2^512; p = Poisson P(X >= observed)\n", lam1, lam15);
    fflush(stdout);
    for (int r = R_MIN; r <= R_MAX; r++) {
        double ts = omp_get_wtime();
        U64 hits_w0 = 0, hits_any = 0, full = 0;
        U64 per_word[16] = {0};
        U64 sk = stream_key(base, 3, 0, (unsigned)r);
        #pragma omp parallel
        {
            U64 lw[16] = {0};
            U64 lh0 = 0, lfull = 0;
            #pragma omp for schedule(static)
            for (U64 i = 0; i < N; i++) {
                W q1[16], q2[16];
                fill_state(q1, sk, i);
                memcpy(q2, q1, sizeof q2);
                q2[0] ^= 0x80000000u;
                perm_fwd(q1, r);
                perm_fwd(q2, r);
                q1[0] ^= 0x80000000u;
                q2[0] ^= 0x80000000u;
                perm_inv(q1, r);
                perm_inv(q2, r);
                int ret = (q1[0] ^ q2[0]) == 0x80000000u;
                int zeros = 0;
                lh0 += (U64)ret;
                for (int w = 1; w < 16; w++) {
                    int z = (q1[w] ^ q2[w]) == 0u;
                    lw[w] += (U64)z;
                    zeros += z;
                }
                lfull += (U64)(ret && zeros == 15);
            }
            #pragma omp critical
            {
                hits_w0 += lh0;
                full += lfull;
                for (int w = 1; w < 16; w++) per_word[w] += lw[w];
            }
        }
        U64 wmax = 0;
        int wmaxi = 1;
        for (int w = 1; w < 16; w++) {
            hits_any += per_word[w];
            if (per_word[w] > wmax) { wmax = per_word[w]; wmaxi = w; }
        }
        printf("  r=%d: w0 returns = %llu (p = %.3g) | zero hits w1..w15 total = %llu (p = %.3g), "
               "max word w%d = %llu (p = %.3g) | full returns = %llu (%.1f s)\n",
               r, (unsigned long long)hits_w0, poisson_sf(hits_w0, lam1),
               (unsigned long long)hits_any, poisson_sf(hits_any, lam15),
               wmaxi, (unsigned long long)wmax, poisson_sf(wmax, lam1),
               (unsigned long long)full, omp_get_wtime() - ts);
        fflush(stdout);
    }
    printf("\n");
}

/* ---- main -------------------------------------------------------------- */

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s [--pairs N] [--cubes C] [--seed 0x<hex> | --seed random]\n"
            "  defaults: --pairs %llu --cubes %d --seed 0x%016llx\n",
            argv0, (unsigned long long)DEFAULT_PAIRS, DEFAULT_CUBES,
            (unsigned long long)DEFAULT_SEED);
}

static int parse_u64(const char *s, U64 *out) {
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno || end == s || *end != '\0' || s[0] == '-') return 0;
    *out = (U64)v;
    return 1;
}

int main(int argc, char **argv) {
    U64 N = DEFAULT_PAIRS, seed = DEFAULT_SEED, cubes = DEFAULT_CUBES;
    const char *seed_src = "default (fixed)";
    for (int i = 1; i < argc; i++) {
        if (i + 1 >= argc) { usage(argv[0]); return 2; }
        if (strcmp(argv[i], "--pairs") == 0) {
            if (!parse_u64(argv[++i], &N) || N == 0) { usage(argv[0]); return 2; }
        } else if (strcmp(argv[i], "--cubes") == 0) {
            if (!parse_u64(argv[++i], &cubes) || cubes == 0 || cubes > 4096) { usage(argv[0]); return 2; }
        } else if (strcmp(argv[i], "--seed") == 0) {
            const char *v = argv[++i];
            if (strcmp(v, "random") == 0) {
                if (getrandom(&seed, sizeof seed, 0) != (ssize_t)sizeof seed) {
                    perror("getrandom");
                    return 2;
                }
                seed_src = "random (getrandom, OS entropy)";
            } else {
                if (!parse_u64(v, &seed)) { usage(argv[0]); return 2; }
                seed_src = "given";
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    for (int i = 0; i < 16; i++) INV_ORDER[ORDER[i]] = i;
    for (int x = 0; x < 256; x++) {
        U64 v = 0;
        for (int b = 0; b < 8; b++) if ((x >> b) & 1) v |= (U64)1 << (8 * b);
        SPREAD[x] = v;
    }

    double t0 = omp_get_wtime();
    printf("PLAQUE-256 v0.4.0 overnight run (cryptanalysis/v040_overnight.c)\n");
    printf("  permutation   : v0.4.0 map119 (V04_Y2 row), g2_best ORDER = {");
    for (int i = 0; i < 16; i++) printf("%d%s", ORDER[i], i < 15 ? "," : "}\n");
    printf("  round order   : fwd r = rounds-1..0, inv r = 0..rounds-1; rc = 65+4r+j; "
           "k = T_TAB[r&7] + 0x9E3779B9*rc\n");
    printf("  base seed     : 0x%016llx  [%s]  (repeat with --seed 0x%016llx)\n",
           (unsigned long long)seed, seed_src, (unsigned long long)seed);
    printf("  pairs N       : %llu (lattice per test and round count; boomerang quartets per round count)\n",
           (unsigned long long)N);
    printf("  cubes         : %llu per round count, d = %d (2^%d inputs per cube)\n",
           (unsigned long long)cubes, CUBE_DIM, CUBE_DIM);
    printf("  round counts  : %d..%d in all three tests\n", R_MIN, R_MAX);
    printf("  OpenMP threads: %d (results do not depend on it)\n\n", omp_get_max_threads());

    printf("=== 0. SELF-TEST ===\n");
    if (!self_test(seed)) {
        printf("SELF-TEST FAILED: aborting before the heavy loops.\n");
        return 1;
    }
    printf("\n");
    fflush(stdout);

    run_cube(seed, (int)cubes);
    run_lattice(seed, N);
    run_boomerang(seed, N);
    double tt = omp_get_wtime() - t0;
    printf("Run complete. Base seed 0x%016llx. Total time: %.1f s (%.2f h)\n",
           (unsigned long long)seed, tt, tt / 3600.0);
    return 0;
}
