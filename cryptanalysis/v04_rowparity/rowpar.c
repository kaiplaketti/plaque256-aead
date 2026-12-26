/* cryptanalysis/v04_rowparity/rowpar.c
 * R = 1 row-parity correlation of the V04_Y2 row (v04_gpu2 LIN R = 1 control):
 * input mask a0^b0^c0 of row j, output bit b'0 of the same row.
 * Splits the samples by the two data-dependent rotation counts
 *   n1 = ((d + c + rc) * PHI) >> 27   (update of a)
 *   n2 = ((a' ^ rc) * PHI) >> 27      (update of b)
 * and counts agreements per case. Hypothesis (PREREG.md): if n1 = n2 = 0 then
 * b'0 = a0 ^ b0 ^ c0 exactly, so corr ~ P(n1 = 0, n2 = 0).
 * Usage: rowpar LOG2N            (one run, all four rows of round index r = 0)
 * Build: gcc -O2 -fopenmp -o rowpar rowpar.c */
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "../v04_night/common.h"

#define SEED 0x7630347200000001ULL

static inline void sample(U64 key, U64 i, W *a, W *b, W *c, W *d) {
    U64 x = mix64(key + (2 * i) * GOLDEN), y = mix64(key + (2 * i + 1) * GOLDEN);
    *a = (W)x; *b = (W)(x >> 32); *c = (W)y; *d = (W)(y >> 32);
}

int main(int argc, char **argv) {
    int lg = argc > 1 ? atoi(argv[1]) : 32;
    U64 N = 1ULL << lg;
    init_order();
    printf("ref_check REF4/REF5/REF8: %s\n", ref_check() ? "PASS" : "FAIL");

    /* Consistency: own row computation = word ORDER^-1(4j+1) of perm_fwd(s, 1). */
    int bad = 0;
    for (U64 i = 0; i < 65536; i++) {
        W s[16], t[16];
        for (int w = 0; w < 8; w++) {
            U64 x = mix64(0x7630347200000000ULL + (8 * i + w) * GOLDEN);
            s[2 * w] = (W)x; s[2 * w + 1] = (W)(x >> 32);
        }
        memcpy(t, s, sizeof s);
        perm_fwd(t, 1);
        for (int j = 0; j < 4; j++) {
            W rc = 65 + j, k = T_TAB[0] + PHI * rc;
            W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
            a += ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
            b += ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
            bad += t[INV_ORDER[4 * j + 1]] != b;
        }
    }
    printf("row b' vs perm_fwd(s,1) word ORDER^-1(4j+1), 65536 states x 4 rows: %s\n",
           bad ? "FAIL" : "PASS");
    for (int j = 0; j < 4; j++)
        printf("  row %d: b' is output word w%d\n", j, INV_ORDER[4 * j + 1]);

    for (int j = 0; j < 4; j++) {
        W rc = 65 + j, k = T_TAB[0] + PHI * rc;
        U64 key = mix64(SEED ^ (U64)j);
        U64 cnt[4][2] = {{0}};
        #pragma omp parallel
        {
            U64 lc[4][2] = {{0}};
            #pragma omp for schedule(static)
            for (long long ii = 0; ii < (long long)N; ii++) {
                W a, b, c, d;
                sample(key, (U64)ii, &a, &b, &c, &d);
                W in = (a ^ b ^ c) & 1;
                unsigned n1 = ((d + c + rc) * PHI) >> 27;
                W a2 = a + ror32(k + d + c, n1);
                unsigned n2 = ((a2 ^ rc) * PHI) >> 27;
                W b2 = b + ror32(k + a2 + d, n2);
                int cs = ((n1 == 0) << 1) | (n2 == 0);
                lc[cs][in == (b2 & 1)]++;
            }
            #pragma omp critical
            for (int q = 0; q < 4; q++) { cnt[q][0] += lc[q][0]; cnt[q][1] += lc[q][1]; }
        }
        U64 agree = 0;
        for (int q = 0; q < 4; q++) agree += cnt[q][1];
        double corr = (2.0 * agree - (double)N) / (double)N;
        printf("row %d (rc %u): N=2^%d corr %+.4e z %+.3f\n", j, rc, lg, corr, corr * sqrt((double)N));
        static const char *nm[4] = {"n1!=0,n2!=0", "n1!=0,n2=0 ", "n1=0, n2!=0", "n1=0, n2=0 "};
        double pred = 0;
        for (int q = 0; q < 4; q++) {
            U64 m = cnt[q][0] + cnt[q][1];
            double p = (double)m / (double)N;
            double cc = m ? (2.0 * cnt[q][1] - (double)m) / (double)m : 0;
            printf("   %s: count %llu P %.4e cond corr %+.4e (z %+.3f) mismatches %llu\n",
                   nm[q], (unsigned long long)m, p, cc, cc * sqrt((double)m),
                   (unsigned long long)cnt[q][0]);
            if (q == 3) pred = p;
        }
        printf("   corr - P(n1=0,n2=0) = %+.4e (%.3f sigma of corr)\n", corr - pred,
               (corr - pred) * sqrt((double)N));
    }
    return 0;
}
