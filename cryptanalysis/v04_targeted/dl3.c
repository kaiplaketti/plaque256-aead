/* Test 1: targeted weight-3 parity / differential-linear scan.
 * SPDX-License-Identifier: MIT
 *
 * The last round of V04_Y2 gives c'[0] = c[0] ^ rev32(b')[0] ^ a'[0]
 * = c[0] ^ b'[24] ^ a'[0] exactly (bit 0 of an addition has no carry in).
 * For an input difference D and pairs (x, x ^ D), e = P_R(x) ^ P_R(x ^ D),
 * the harness measures the correlation of 17 output masks of e, with the
 * output positions of row j's a', b', c' after the routing
 * (output word i holds row word ORDER[i]):
 *   T_j  = a'_j[0] ^ b'_j[24] ^ c'_j[0]     (j = 0..3)
 *   CA_j = c'_j[0] ^ a'_j[0],  CB_j = c'_j[0] ^ b'_j[24],  BA_j = b'_j[24] ^ a'_j[0]
 *   ALL  = T_0 ^ T_1 ^ T_2 ^ T_3
 * Input differences, 514: all 512 single bits (indices 0..511; the 16
 * single-word MSB and the 16 single-word LSB differences are bits 32w+31
 * and 32w and are part of this set), plus MSB16 (0x80000000 in all 16
 * words, index 512) and LSB16 (0x00000001 in all 16 words, index 513).
 * corr = 2 * zeros / N - 1, z = corr * sqrt(N).
 * Locked: Bonferroni over 514 x 17 = 8,738 tests per R at alpha = 0.01
 * (two-sided): |z| > 4.865. R = 3 is the positive control (N = 2^20):
 * |corr| = 1 is expected there. R = 4, 5, 6: N = 2^23. The 5 largest |z|
 * of each R = 4..6 are re-run on a fresh stream with N = 2^26; a candidate
 * is confirmed when the fresh z has the same sign and |z| > 3.090
 * (Bonferroni over 5 at alpha = 0.01).
 *
 * Build: gcc -O3 -march=native -fopenmp cryptanalysis/v04_targeted/dl3.c -lm -o build/v04t_dl3
 * Run:   build/v04t_dl3 <R> <log2N> [--confirm log2Nc]   or --dump
 */
#include "common.h"
#include <math.h>
#include <omp.h>

#define ND 514
#define NMASK 17
#define ZTHR 4.865
#define ZCONF 3.090

static int POS[16];                  /* POS[row word] = output word index */
static const char *MNAME[NMASK] = {"T0", "T1", "T2", "T3", "CA0", "CA1", "CA2", "CA3",
                                   "CB0", "CB1", "CB2", "CB3", "BA0", "BA1", "BA2", "BA3", "ALL"};

static void diff_of(int d, W D[16]) {
    memset(D, 0, 64);
    if (d < 512) D[d >> 5] = 1u << (d & 31);
    else for (int w = 0; w < 16; w++) D[w] = d == 512 ? 0x80000000u : 1u;
}
static void dname(int d, char *buf) {
    if (d < 512) sprintf(buf, "w%d.b%d", d >> 5, d & 31);
    else sprintf(buf, d == 512 ? "MSB16" : "LSB16");
}

/* parities of the 17 masks of e, packed in bits 0..16 */
static inline unsigned masks_of(const W e[16]) {
    unsigned out = 0, all = 0;
    for (int j = 0; j < 4; j++) {
        unsigned a = e[POS[4 * j]] & 1, b = e[POS[4 * j + 1]] >> 24 & 1, c = e[POS[4 * j + 2]] & 1;
        unsigned t = a ^ b ^ c;
        out |= t << j; out |= (c ^ a) << (4 + j); out |= (c ^ b) << (8 + j); out |= (b ^ a) << (12 + j);
        all ^= t;
    }
    return out | all << 16;
}

static void run(int R, int d, U64 N, U64 stream, U64 zeros[NMASK]) {
    W D[16]; diff_of(d, D);
    U64 z[NMASK] = {0};
    #pragma omp parallel
    {
        U64 lz[NMASK] = {0};
        #pragma omp for schedule(static)
        for (U64 n = 0; n < N; n++) {
            W x[16], y[16];
            rnd_words(stream, n, x, 16);
            for (int i = 0; i < 16; i++) y[i] = x[i] ^ D[i];
            perm(x, R); perm(y, R);
            for (int i = 0; i < 16; i++) x[i] ^= y[i];
            unsigned m = masks_of(x);
            for (int k = 0; k < NMASK; k++) lz[k] += !(m >> k & 1);
        }
        #pragma omp critical
        for (int k = 0; k < NMASK; k++) z[k] += lz[k];
    }
    memcpy(zeros, z, sizeof z);
}

typedef struct { double z, corr; int d, k; } Cand;
static int cmpc(const void *a, const void *b) {
    double x = fabs(((const Cand *)a)->z), y = fabs(((const Cand *)b)->z); return x < y ? 1 : x > y ? -1 : 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc < 3) { fprintf(stderr, "usage: %s <R> <log2N> [--confirm log2Nc] | --dump\n", argv[0]); return 2; }
    for (int i = 0; i < 16; i++) POS[ORDER[i]] = i;
    int R = atoi(argv[1]), lg = atoi(argv[2]), lgc = 0;
    if (argc > 4 && !strcmp(argv[3], "--confirm")) lgc = atoi(argv[4]);
    U64 N = 1ULL << lg;
    printf("dl3 V04_Y2 R=%d seed=0x%llx N=2^%d diffs=%d masks=%d tests=%d zthr=%.3f threads=%d\n",
           R, (unsigned long long)g_seed, lg, ND, NMASK, ND * NMASK, ZTHR, omp_get_max_threads());
    printf("output positions (row j: a', b', c' -> word):");
    for (int j = 0; j < 4; j++) printf("  r%d: w%d w%d w%d", j, POS[4 * j], POS[4 * j + 1], POS[4 * j + 2]);
    printf("\n");
    static Cand c[ND * NMASK];
    int nexc = 0, nfull = 0;
    double best[NMASK] = {0}; int bestd[NMASK] = {0}; double bestc[NMASK] = {0};
    for (int d = 0; d < ND; d++) {
        U64 zr[NMASK];
        run(R, d, N, 0x444C3300000000ULL | (U64)R << 16 | (U64)d, zr);
        for (int k = 0; k < NMASK; k++) {
            double corr = 2.0 * zr[k] / (double)N - 1.0, z = corr * sqrt((double)N);
            c[d * NMASK + k] = (Cand){z, corr, d, k};
            if (fabs(z) > ZTHR) nexc++;
            if (fabs(corr) == 1.0) nfull++;
            if (fabs(z) > fabs(best[k])) { best[k] = z; bestd[k] = d; bestc[k] = corr; }
        }
    }
    printf("exceed |z|>%.3f: %d of %d; |corr| = 1 exactly: %d\n", ZTHR, nexc, ND * NMASK, nfull);
    char b[32];
    printf("per mask: strongest difference\n");
    for (int k = 0; k < NMASK; k++) {
        dname(bestd[k], b);
        printf("  %-4s z=%+10.3f corr=%+.6e diff=%s\n", MNAME[k], best[k], bestc[k], b);
    }
    qsort(c, ND * NMASK, sizeof(Cand), cmpc);
    printf("top 10:\n");
    for (int i = 0; i < 10; i++) { dname(c[i].d, b); printf("  %2d %-4s %-8s z=%+10.3f corr=%+.6e\n", i + 1, MNAME[c[i].k], b, c[i].z, c[i].corr); }
    if (R == 3) {
        /* list the |corr| = 1 items per mask for the control */
        int per[NMASK] = {0};
        for (int i = 0; i < ND * NMASK; i++) if (fabs(c[i].corr) == 1.0) per[c[i].k]++;
        printf("|corr| = 1 count per mask:");
        for (int k = 0; k < NMASK; k++) printf(" %s:%d", MNAME[k], per[k]);
        printf("\n");
    }
    if (lgc) {
        U64 Nc = 1ULL << lgc;
        printf("confirm top 5 on fresh stream, N=2^%d, zconf=%.3f (same sign)\n", lgc, ZCONF);
        int nconf = 0;
        for (int i = 0; i < 5; i++) {
            U64 zr[NMASK];
            run(R, c[i].d, Nc, 0x434F4E4600000000ULL | (U64)R << 16 | (U64)c[i].d, zr);
            double corr = 2.0 * zr[c[i].k] / (double)Nc - 1.0, z = corr * sqrt((double)Nc);
            int ok = fabs(z) > ZCONF && (z > 0) == (c[i].z > 0);
            nconf += ok;
            dname(c[i].d, b);
            printf("  %d %-4s %-8s scan z=%+8.3f  fresh z=%+8.3f corr=%+.6e  %s\n", i + 1, MNAME[c[i].k], b,
                   c[i].z, z, corr, ok ? "CONFIRMED" : "not confirmed");
        }
        printf("confirmed: %d / 5\n", nconf);
    }
    return 0;
}
