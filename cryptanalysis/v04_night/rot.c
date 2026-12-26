/* cryptanalysis/v04_night/rot.c - rotational test on the V04_Y2 permutation.
 *
 * For random x (16 words, SplitMix64 from SEED) and t in {1,2,4,8,16,31}:
 *   y = ROTL_t(x) word-wise,  D = P_R(y) XOR ROTL_t(P_R(x)).
 * For each of the 512 bits, n0 = #{D bit = 0} over N pairs and
 * z = (2*n0 - N)/sqrt(N). Per R the 3072 cells (512 bits x 6 t) are tested
 * with the locked threshold |z| > 4.654 (two-sided Bonferroni, alpha 0.01).
 * Also counted: output words with D word == 0 (null expectation 16 N 2^-32).
 * R = 0 is the positive control (D = 0 always).
 * Build: gcc -O3 -march=native -fopenmp rot.c -lm -o rot
 * Run:   ./rot [log2N=26] [Rmax=6]
 */
#include <math.h>
#include <omp.h>
#include <stdio.h>
#include <stdlib.h>
#include "common.h"

#define SEED 0x7630346e00000002ULL   /* fixed in PREREG.md */
#define THR 4.654
static const int TS[6] = {1, 2, 4, 8, 16, 31};

static inline W rotl(W v, int t) { return (v << t) | (v >> (32 - t)); }

int main(int argc, char **argv) {
    init_order();
    int lg = argc > 1 ? atoi(argv[1]) : 26, Rmax = argc > 2 ? atoi(argv[2]) : 6;
    U64 N = 1ULL << lg;
    if (!ref_check()) { printf("reference check FAIL\n"); return 1; }
    printf("rot.c seed 0x%016llx N 2^%d threads %d threshold %.3f\n", (unsigned long long)SEED, lg, omp_get_max_threads(), THR);
    printf("reference check PASS\n");
    for (int R = 0; R <= Rmax; R++) {
        double t0 = omp_get_wtime();
        int flagged = 0; double maxz_all = 0;
        printf("R=%d\n", R);
        for (int ti = 0; ti < 6; ti++) {
            int t = TS[ti];
            U64 cnt[512] = {0}, wz = 0;
            #pragma omp parallel
            {
                U64 lc[512] = {0}, lwz = 0;
                #pragma omp for schedule(static)
                for (U64 i = 0; i < N; i++) {
                    W x[16], y[16];
                    U64 key = SEED ^ ((U64)R << 56) ^ ((U64)t << 48);
                    for (int k = 0; k < 8; k++) { U64 v = mix64(key + (i * 8 + k + 1) * GOLDEN); x[2*k] = (W)v; x[2*k+1] = (W)(v >> 32); }
                    for (int k = 0; k < 16; k++) y[k] = rotl(x[k], t);
                    perm_fwd(x, R); perm_fwd(y, R);
                    for (int k = 0; k < 16; k++) {
                        W d = y[k] ^ rotl(x[k], t);
                        lwz += d == 0;
                        W nd = ~d;
                        for (int b = 0; b < 32; b++) lc[32*k + b] += (nd >> b) & 1;
                    }
                }
                #pragma omp critical
                { for (int b = 0; b < 512; b++) cnt[b] += lc[b]; wz += lwz; }
            }
            double mz = 0; int fl = 0, arg = 0;
            for (int b = 0; b < 512; b++) {
                double z = (2.0 * (double)cnt[b] - (double)N) / sqrt((double)N);
                if (fabs(z) > THR) fl++;
                if (fabs(z) > mz) { mz = fabs(z); arg = b; }
            }
            flagged += fl; if (mz > maxz_all) maxz_all = mz;
            printf("  t=%2d flagged %3d/512 max|z| %9.3f at w%d bit %d zero-words %llu\n",
                   t, fl, mz, arg / 32, arg % 32, (unsigned long long)wz);
        }
        printf("  R=%d: %d/3072 cells flagged, max|z| %.3f, %s, %.1f s\n", R, flagged, maxz_all,
               flagged ? "FLAGGED" : "clear", omp_get_wtime() - t0);
        fflush(stdout);
    }
    return 0;
}
