/* Test 2: systematic linear scan of the reduced permutation.
 * SPDX-License-Identifier: MIT
 *
 * Mask set (input side and output side alike), 528 masks:
 *   0..511   single bit t (word t >> 5, bit t & 31)
 *   512..527 word triple: bits {0, 24, 31} of word w (mask 0x81000001)
 * For every pair (alpha, beta) of the 528 x 528 = 278,784 mask pairs the
 * harness counts agreements of alpha . x and beta . P_R(x) over the same
 * N uniform inputs x (stream "LINS" | R), so every mask pair has N samples.
 * corr = 2 * agree / N - 1, z = corr * sqrt(N).
 * Locked threshold: two-sided Bonferroni over 278,784 tests per R,
 * family alpha = 0.01: |z| > 5.510.
 *
 * Build: gcc -O3 -march=native -fopenmp cryptanalysis/v04_extra/linscan.c -lm -o build/v04x_linscan
 * Run:   build/v04x_linscan <Y2|V03> <R> [log2 N]   (default log2 N = 24)  or --dump
 */
#include "common.h"
#include <math.h>
#include <omp.h>

#define NM 528
#define BLK 16                 /* 64-bit words per block: 1024 samples */
#define ZTHR 5.510

static inline void transpose_block(W in[1024][16], U64 out[NM][BLK]) {
    /* out[t][q] bit p = bit t of sample 64q + p; triples are derived */
    memset(out, 0, sizeof(U64) * NM * BLK);
    for (int q = 0; q < BLK; q++)
        for (int p = 0; p < 64; p++) {
            W *s = in[64 * q + p];
            for (int w = 0; w < 16; w++) {
                W v = s[w];
                while (v) {
                    int b = __builtin_ctz(v); v &= v - 1;
                    out[32 * w + b][q] |= 1ULL << p;
                }
            }
        }
    for (int w = 0; w < 16; w++)
        for (int q = 0; q < BLK; q++)
            out[512 + w][q] = out[32 * w][q] ^ out[32 * w + 24][q] ^ out[32 * w + 31][q];
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc < 3) { fprintf(stderr, "usage: %s <Y2|V03> <R> [log2N] | --dump\n", argv[0]); return 2; }
    int var = !strcmp(argv[1], "V03") ? VAR_V03 : VAR_Y2;
    int R = atoi(argv[2]);
    int lg = argc > 3 ? atoi(argv[3]) : 24;
    U64 N = 1ULL << lg, nblk = N / 1024;
    U64 stream = 0x4C494E5300000000ULL | (U64)R | ((U64)var << 8);
    static unsigned int acc[NM][NM];
    memset(acc, 0, sizeof acc);
    #pragma omp parallel
    {
        unsigned int (*loc)[NM] = calloc(NM, sizeof *loc);
        W (*xin)[16] = malloc(sizeof(W[16]) * 1024), (*yout)[16] = malloc(sizeof(W[16]) * 1024);
        U64 (*XB)[BLK] = malloc(sizeof(U64[BLK]) * NM), (*YB)[BLK] = malloc(sizeof(U64[BLK]) * NM);
        #pragma omp for schedule(dynamic, 4)
        for (U64 bk = 0; bk < nblk; bk++) {
            for (int n = 0; n < 1024; n++) {
                rnd_state(stream, bk * 1024 + n, xin[n]);
                memcpy(yout[n], xin[n], 64);
                perm(var, yout[n], R);
            }
            transpose_block(xin, XB);
            transpose_block(yout, YB);
            for (int i = 0; i < NM; i++)
                for (int j = 0; j < NM; j++) {
                    unsigned int dis = 0;
                    for (int q = 0; q < BLK; q++) dis += __builtin_popcountll(XB[i][q] ^ YB[j][q]);
                    loc[i][j] += dis;
                }
        }
        #pragma omp critical
        for (int i = 0; i < NM; i++) for (int j = 0; j < NM; j++) acc[i][j] += loc[i][j];
        free(loc); free(xin); free(yout); free(XB); free(YB);
    }
    /* acc = disagreements; corr = 1 - 2 dis / N */
    double best = 0, sq = sqrt((double)N); int bi = 0, bj = 0; long nexc = 0;
    double best_cls[4] = {0}; int bci[4] = {0}, bcj[4] = {0};
    for (int i = 0; i < NM; i++)
        for (int j = 0; j < NM; j++) {
            double corr = 1.0 - 2.0 * acc[i][j] / (double)N, z = fabs(corr) * sq;
            int cls = (i >= 512) * 2 + (j >= 512);
            if (z > ZTHR) nexc++;
            if (z > best) { best = z; bi = i; bj = j; }
            if (z > best_cls[cls]) { best_cls[cls] = z; bci[cls] = i; bcj[cls] = j; }
        }
    #define MNAME(m, buf) ((m) < 512 ? (sprintf(buf, "w%d.b%d", (m) >> 5, (m) & 31), buf) : (sprintf(buf, "w%d.{0,24,31}", (m) - 512), buf))
    char b1[32], b2[32];
    double cb = 1.0 - 2.0 * acc[bi][bj] / (double)N;
    printf("linscan variant=%s R=%d seed=0x%llx N=2^%d masks=%d pairs=%d threads=%d\n",
           var == VAR_Y2 ? "V04_Y2" : "V03", R, (unsigned long long)g_seed, lg, NM, NM * NM, omp_get_max_threads());
    printf("max |z| = %.3f  corr = %+.6e  in %s  out %s  | exceed |z|>%.3f: %ld\n",
           best, cb, MNAME(bi, b1), MNAME(bj, b2), ZTHR, nexc);
    const char *cn[4] = {"bit->bit", "bit->triple", "triple->bit", "triple->triple"};
    for (int c = 0; c < 4; c++) {
        double cc = 1.0 - 2.0 * acc[bci[c]][bcj[c]] / (double)N;
        printf("  %-15s max |z| = %.3f  corr = %+.6e  in %s  out %s\n", cn[c], best_cls[c], cc,
               MNAME(bci[c], b1), MNAME(bcj[c], b2));
    }
    /* null check: for a random function sum z^2 / pairs ~ 1 */
    double s2 = 0;
    for (int i = 0; i < NM; i++) for (int j = 0; j < NM; j++) {
        double corr = 1.0 - 2.0 * acc[i][j] / (double)N; s2 += corr * corr * N;
    }
    printf("mean z^2 over all pairs = %.4f (about 1 for no bias)\n", s2 / (NM * NM));
    return 0;
}
