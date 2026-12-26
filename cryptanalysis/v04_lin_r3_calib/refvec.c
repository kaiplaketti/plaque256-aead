/* cryptanalysis/v04_lin_r3_calib/refvec.c - C99 reference states for the GPU
 * self-test: perm_fwd (../v04_night/common.h) of state t, t = 0..NS-1, for
 * R = 1..5, 8. State 0 is bytes(range(64)); state t >= 1 is SplitMix64 words
 * mix64(SEED + (8t + w) * GOLDEN), w = 0..7 (low word first).
 * Output: one line per (R, t): "R t w0 .. w15" (hex).
 * Build: gcc -O2 -o refvec refvec.c */
#include <stdio.h>
#include "../v04_night/common.h"
#define SEED 0x7630346300000003ULL
#define NS 64
int main(void) {
    init_order();
    if (!ref_check()) { printf("ref_check FAIL\n"); return 1; }
    const int RR[6] = {1, 2, 3, 4, 5, 8};
    for (int q = 0; q < 6; q++)
        for (int t = 0; t < NS; t++) {
            W s[16];
            if (t == 0) for (int i = 0; i < 16; i++) s[i] = (W)(4*i) | ((W)(4*i+1) << 8) | ((W)(4*i+2) << 16) | ((W)(4*i+3) << 24);
            else for (int w = 0; w < 8; w++) { U64 x = mix64(SEED + (8 * (U64)t + w) * GOLDEN); s[2*w] = (W)x; s[2*w+1] = (W)(x >> 32); }
            perm_fwd(s, RR[q]);
            printf("%d %d", RR[q], t);
            for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
            printf("\n");
        }
    return 0;
}
