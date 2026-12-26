/* cryptanalysis/v04_lintrail/lincheck.c
 * Measures corr = E[(-1)^(IN.x ^ OUT.P_R(x))] on the real V04_Y2 permutation
 * (perm_fwd of ../v04_night/common.h) for one trail found by lintrail.py.
 * x uniform from SplitMix64, key mix64(SEED ^ R).
 * Usage: lincheck R LOG2N IN0..IN15 OUT0..OUT15   (hex words)
 * Build: gcc -O2 -fopenmp -o lincheck lincheck.c -lm */
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "../v04_night/common.h"

#define SEED 0x7630347400000002ULL

static inline int par32(W x) { return __builtin_parity(x); }

int main(int argc, char **argv) {
    if (argc != 35) { fprintf(stderr, "usage: lincheck R LOG2N IN[16] OUT[16]\n"); return 2; }
    int R = atoi(argv[1]), lg = atoi(argv[2]);
    W in[16], out[16];
    for (int i = 0; i < 16; i++) { in[i] = (W)strtoul(argv[3 + i], 0, 16); out[i] = (W)strtoul(argv[19 + i], 0, 16); }
    init_order();
    printf("ref_check REF4/REF5/REF8: %s\n", ref_check() ? "PASS" : "FAIL");
    U64 N = 1ULL << lg, key = mix64(SEED ^ (U64)R), agree = 0;
    #pragma omp parallel for reduction(+:agree) schedule(static)
    for (long long ii = 0; ii < (long long)N; ii++) {
        W s[16]; int p = 0;
        for (int w = 0; w < 8; w++) {
            U64 x = mix64(key + (8 * (U64)ii + w) * GOLDEN);
            s[2 * w] = (W)x; s[2 * w + 1] = (W)(x >> 32);
        }
        for (int i = 0; i < 16; i++) p ^= par32(s[i] & in[i]);
        perm_fwd(s, R);
        for (int i = 0; i < 16; i++) p ^= par32(s[i] & out[i]);
        agree += !p;
    }
    double corr = (2.0 * (double)agree - (double)N) / (double)N;
    printf("LINCHECK R=%d N=2^%d corr %+.6e log2|corr| %.3f z %+.3f\n", R, lg, corr,
           corr != 0 ? log2(fabs(corr)) : -INFINITY, corr * sqrt((double)N));
    return 0;
}
