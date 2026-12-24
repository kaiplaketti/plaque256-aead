/* Test 1: GF(2) rank scan of output differences (empirical Pr = 1 relations).
 * SPDX-License-Identifier: MIT
 *
 * For an input difference D and N base points x_n (shared by all D), let
 * e_n = P_R(x_n) ^ P_R(x_n ^ D). The affine span of {e_n} has dimension
 * rank{e_n ^ e_0 : n = 1..N-1}; def = 512 - rank is the number of
 * independent GF(2) relations u . e = const that hold in all N pairs.
 * With N = 640 pairs a random 512-bit function gives def > 0 with
 * probability about 2^-127 per D, so every def > 0 is reported.
 * Flagged D are re-run on 4096 fresh base points (stream 2) and the
 * deficiency there is reported as def_confirm.
 *
 * Difference sets (all of them, in this order):
 *   bit1  : 512 single bits
 *   bit2  : 130,816 pairs of distinct bits
 *   msb   : 65,535 nonempty subsets S of the 16 words, D[w] = 0x80000000 for w in S
 *   lsb   : 65,535 nonempty subsets S, D[w] = 0x00000001 for w in S
 *
 * Build: gcc -O3 -march=native -fopenmp cryptanalysis/v04_extra/rank4.c -o build/v04x_rank4
 * Run:   build/v04x_rank4 <Y2|V03> <R> [--flagged PATH]    (or --dump)
 */
#include "common.h"
#include <omp.h>

#define NPTS 640
#define NCONF 4096
#define STREAM_PTS 0x52414E4B00000001ULL   /* "RANK" | 1 */
#define STREAM_CONF 0x52414E4B00000002ULL  /* "RANK" | 2 */

static int VAR, RR;
static W (*X)[16], (*Y)[16];

/* rank of the affine span of the rows given by diff index generator */
typedef struct { U64 b[512][8]; unsigned char has[512]; int rank; } Basis;
static int insert(Basis *B, U64 v[8]) {
    for (int w = 7; w >= 0; w--) {
        while (v[w]) {
            int bit = 63 - __builtin_clzll(v[w]);
            int p = 64 * w + bit;
            if (!B->has[p]) {
                memcpy(B->b[p], v, 64); B->has[p] = 1; B->rank++;
                return 1;
            }
            for (int t = 0; t <= w; t++) v[t] ^= B->b[p][t];
        }
    }
    return 0;
}

static void diff_of(int cat, long idx, W D[16]) {
    memset(D, 0, 64);
    if (cat == 0) { D[idx >> 5] ^= 1u << (idx & 31); }
    else if (cat == 1) {           /* idx -> (i < j) in lexicographic order */
        long i = 0, rem = idx;
        while (rem >= 511 - i) { rem -= 511 - i; i++; }
        long j = i + 1 + rem;
        D[i >> 5] ^= 1u << (i & 31); D[j >> 5] ^= 1u << (j & 31);
    } else {
        W m = cat == 2 ? 0x80000000u : 1u;
        long S = idx + 1;
        for (int w = 0; w < 16; w++) if (S >> w & 1) D[w] = m;
    }
}
static const long CAT_N[4] = {512, 130816, 65535, 65535};
static const char *CAT_NAME[4] = {"bit1", "bit2", "msb", "lsb"};

static int deficiency(const W D[16], int npts, U64 stream, W (*xs)[16], W (*ys)[16], Basis *B) {
    memset(B->has, 0, sizeof B->has); B->rank = 0;
    U64 e0[8];
    for (int n = 0; n < npts && B->rank < 512; n++) {
        W x[16], y[16];
        if (xs) { memcpy(x, xs[n], 64); memcpy(y, ys[n], 64); }
        else { rnd_state(stream, (U64)n, x); memcpy(y, x, 64); perm(VAR, y, RR); }
        for (int i = 0; i < 16; i++) x[i] ^= D[i];
        perm(VAR, x, RR);
        U64 e[8];
        for (int t = 0; t < 8; t++) e[t] = ((U64)(x[2 * t] ^ y[2 * t])) | ((U64)(x[2 * t + 1] ^ y[2 * t + 1]) << 32);
        if (n == 0) { memcpy(e0, e, 64); continue; }
        for (int t = 0; t < 8; t++) e[t] ^= e0[t];
        insert(B, e);
    }
    return 512 - B->rank;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc < 3) { fprintf(stderr, "usage: %s <Y2|V03> <R> [--flagged PATH] | --dump\n", argv[0]); return 2; }
    VAR = !strcmp(argv[1], "V03") ? VAR_V03 : VAR_Y2;
    RR = atoi(argv[2]);
    const char *fpath = NULL;
    for (int i = 3; i + 1 < argc; i++) if (!strcmp(argv[i], "--flagged")) fpath = argv[i + 1];
    FILE *ff = fpath ? fopen(fpath, "w") : NULL;
    if (ff) fprintf(ff, "cat idx D(w0..w15) def def_confirm\n");

    X = malloc(sizeof(W[16]) * NPTS); Y = malloc(sizeof(W[16]) * NPTS);
    for (int n = 0; n < NPTS; n++) { rnd_state(STREAM_PTS, n, X[n]); memcpy(Y[n], X[n], 64); perm(VAR, Y[n], RR); }

    printf("rank4 variant=%s R=%d seed=0x%llx npts=%d nconf=%d threads=%d\n",
           VAR == VAR_Y2 ? "V04_Y2" : "V03", RR, (unsigned long long)g_seed, NPTS, NCONF, omp_get_max_threads());
    printf("%-5s %8s %8s %8s %8s %10s\n", "cat", "n_diff", "n_def>0", "max_def", "sum_def", "n_conf>0");
    long tot_flag = 0;
    for (int cat = 0; cat < 4; cat++) {
        long nd = CAT_N[cat], nflag = 0, sumdef = 0, nconf = 0; int maxdef = 0;
        long hist[513] = {0};
        #pragma omp parallel
        {
            Basis *B = malloc(sizeof(Basis));
            #pragma omp for schedule(dynamic, 64) reduction(+:nflag, sumdef, nconf) reduction(max:maxdef)
            for (long idx = 0; idx < nd; idx++) {
                W D[16]; diff_of(cat, idx, D);
                int def = deficiency(D, NPTS, 0, X, Y, B);
                if (def > 0) {
                    int dc = deficiency(D, NCONF, STREAM_CONF, NULL, NULL, B);
                    nflag++; sumdef += def; if (def > maxdef) maxdef = def;
                    if (dc > 0) nconf++;
                    #pragma omp critical
                    {
                        hist[def]++;
                        if (ff) {
                            fprintf(ff, "%s %ld", CAT_NAME[cat], idx);
                            for (int w = 0; w < 16; w++) fprintf(ff, " %08x", D[w]);
                            fprintf(ff, " %d %d\n", def, dc);
                        }
                    }
                }
            }
            free(B);
        }
        tot_flag += nflag;
        printf("%-5s %8ld %8ld %8d %8ld %10ld\n", CAT_NAME[cat], nd, nflag, maxdef, sumdef, nconf);
        if (nflag) {
            printf("      def histogram:");
            for (int d = 1; d <= 512; d++) if (hist[d]) printf(" %d:%ld", d, hist[d]);
            printf("\n");
        }
        fflush(stdout);
    }
    printf("total D with def>0: %ld\n", tot_flag);
    if (ff) fclose(ff);
    return 0;
}
