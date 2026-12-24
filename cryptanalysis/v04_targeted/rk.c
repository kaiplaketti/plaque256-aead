/* Test 3: related-key and key-nonce differences through step(0x71) and the tag.
 * SPDX-License-Identifier: MIT
 *
 * Pairs: (K, N) and (K ^ dK, N ^ dN) with K, N uniform per pair (stream
 * "RKEY" | a | difference). Measured: S1 = state after premix and
 * step(0x71) (512 bits) and the tag of seal(K, N, "", "") (256 bits, the
 * output of step(0x76)), both with a rounds per step.
 * Differences (352), in this order:
 *   0..255   HW1 key: dK = bit i of the key (key word i >> 5, bit i & 31)
 *   256..319 key-nonce: dK = bit b of key word 12 + t, dN = bit (b - 13) mod 32
 *            of nonce word t (state word 4 + t), t = 0, 1, b = 0..31: the
 *            nonce bit that premix (w[4+t] += ror32(w[12+t], 13)) puts on
 *            the same position as the key bit
 *   320..351 two key words with the same difference: dK_i = dK_j = v,
 *            v in {0x80000000, 0x00000001} x 16 word pairs (i, j):
 *            (i, i+1 mod 8) i = 0..7, (i, i+4) i = 0..3, (i, i+2) i = 0..3
 * Rounds a = 2 (positive control), 3, 4, 5 and 8 (profile normal); the
 * magic "PLQ4-n08" is kept for every a. N = 2^17 pairs per difference.
 * Per bit, z = (2 ones - N) / sqrt(N) of the output difference bit.
 * Locked thresholds per a: |z| > 5.505 (two-sided Bonferroni over
 * 352 x 768 = 270,336 bits at alpha = 0.01); a word zero collision
 * (dw == 0 for an S1 word or a tag word) is flagged when it occurs >= 3 times
 * for one (difference, word)
 * (expected N / 2^32 = 3.1e-5; Poisson tail P(>= 3) ~ 5e-15).
 *
 * Build: gcc -O3 -march=native -fopenmp cryptanalysis/v04_targeted/rk.c -lm -o build/v04t_rk
 * Run:   build/v04t_rk <a> [log2N]   or --dump
 */
#include "common.h"
#include <math.h>
#include <omp.h>

#define NDIFF 352
#define ZTHR 5.505
#define ZCOL 3

static void diff_of(int d, W dK[8], W dN[3], char *name) {
    memset(dK, 0, 32); memset(dN, 0, 12);
    if (d < 256) { dK[d >> 5] = 1u << (d & 31); sprintf(name, "K.w%d.b%d", d >> 5, d & 31); return; }
    if (d < 320) {
        int t = (d - 256) >> 5, b = (d - 256) & 31;
        dK[4 + t] = 1u << b;                  /* key word 4+t is state word 12+t */
        dN[t] = 1u << ((b - 13 + 32) & 31);
        sprintf(name, "KN.w%d.b%d/n%d.b%d", 12 + t, b, 4 + t, (b - 13 + 32) & 31);
        return;
    }
    int e = d - 320, v = e >> 4, p = e & 15, i, j;
    if (p < 8) { i = p; j = (p + 1) & 7; } else if (p < 12) { i = p - 8; j = i + 4; } else { i = p - 12; j = i + 2; }
    W val = v ? 1u : 0x80000000u;
    dK[i] = dK[j] = val;
    sprintf(name, "KK.%d,%d=%08x", i, j, val);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc < 2) { fprintf(stderr, "usage: %s <a> [log2N] | --dump\n", argv[0]); return 2; }
    int a = atoi(argv[1]), lg = argc > 2 ? atoi(argv[2]) : 17;
    U64 N = 1ULL << lg;
    double sN = sqrt((double)N);
    printf("rk V04_Y2 a=%d seed=0x%llx N=2^%d diffs=%d bits=768 tests=%d zthr=%.3f zero-collision flag >= %d threads=%d\n",
           a, (unsigned long long)g_seed, lg, NDIFF, NDIFF * 768, ZTHR, ZCOL, omp_get_max_threads());
    printf("%-22s | %9s %-6s | %9s %-6s | %6s %6s | %s\n", "difference", "S1max|z|", "bit", "TAGmax|z|", "bit",
           "S1zero", "TGzero", "flag");
    int nflag = 0, nz_exc = 0; long tot_zero = 0;
    double worst[3] = {0}; char wname[3][40] = {"", "", ""};
    for (int d = 0; d < NDIFF; d++) {
        W dK[8], dN[3]; char name[40];
        diff_of(d, dK, dN, name);
        long c1[512] = {0}, ct[256] = {0}, zc1[16] = {0}, zct[8] = {0};
        U64 stream = 0x524B455900000000ULL | (U64)a << 16 | (U64)d;
        #pragma omp parallel
        {
            long l1[512] = {0}, lt[256] = {0}, lz1[16] = {0}, lzt[8] = {0};
            #pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                W kn[12], K0[8], K1[8], N0[3], N1[3], s0[16], s1[16], t0[8], t1[8];
                rnd_words(stream, n, kn, 12);
                for (int i = 0; i < 8; i++) { K0[i] = kn[i]; K1[i] = kn[i] ^ dK[i]; }
                for (int i = 0; i < 3; i++) { N0[i] = kn[8 + i]; N1[i] = kn[8 + i] ^ dN[i]; }
                init_s1(K0, N0, a, s0); init_s1(K1, N1, a, s1);
                tag_empty(K0, s0, a, t0); tag_empty(K1, s1, a, t1);
                for (int i = 0; i < 16; i++) {
                    W e = s0[i] ^ s1[i];
                    lz1[i] += e == 0;
                    for (; e; e &= e - 1) l1[32 * i + __builtin_ctz(e)]++;
                }
                for (int i = 0; i < 8; i++) {
                    W e = t0[i] ^ t1[i];
                    lzt[i] += e == 0;
                    for (; e; e &= e - 1) lt[32 * i + __builtin_ctz(e)]++;
                }
            }
            #pragma omp critical
            {
                for (int i = 0; i < 512; i++) c1[i] += l1[i];
                for (int i = 0; i < 256; i++) ct[i] += lt[i];
                for (int i = 0; i < 16; i++) zc1[i] += lz1[i];
                for (int i = 0; i < 8; i++) zct[i] += lzt[i];
            }
        }
        double m1 = 0, mt = 0; int b1 = 0, bt = 0;
        for (int i = 0; i < 512; i++) { double z = fabs(2.0 * c1[i] - (double)N) / sN; if (z > m1) { m1 = z; b1 = i; } }
        for (int i = 0; i < 256; i++) { double z = fabs(2.0 * ct[i] - (double)N) / sN; if (z > mt) { mt = z; bt = i; } }
        long s1z = 0, tz = 0; int zexc = 0;
        for (int i = 0; i < 16; i++) { s1z += zc1[i]; zexc += zc1[i] >= ZCOL; }
        for (int i = 0; i < 8; i++) { tz += zct[i]; zexc += zct[i] >= ZCOL; }
        tot_zero += s1z + tz; nz_exc += zexc > 0;
        int flag = m1 > ZTHR || mt > ZTHR || zexc > 0;
        nflag += flag;
        int g = d < 256 ? 0 : d < 320 ? 1 : 2;
        double mk = m1 > mt ? m1 : mt;
        if (mk > worst[g]) { worst[g] = mk; snprintf(wname[g], 40, "%s", name); }
        char bs1[16], bst[16];
        sprintf(bs1, "w%d.%d", b1 >> 5, b1 & 31); sprintf(bst, "t%d.%d", bt >> 5, bt & 31);
        printf("%-22s | %9.3f %-6s | %9.3f %-6s | %6ld %6ld | %s", name, m1, bs1, mt, bst, s1z, tz, flag ? "FLAG" : "-");
        if (zexc) {
            printf(" zero words:");
            for (int i = 0; i < 16; i++) if (zc1[i] >= ZCOL) printf(" S1.w%d=%ld", i, zc1[i]);
            for (int i = 0; i < 8; i++) if (zct[i] >= ZCOL) printf(" T.w%d=%ld", i, zct[i]);
        }
        printf("\n");
        fflush(stdout);
    }
    printf("summary a=%d: flagged %d / %d (by |z| or zero words), differences with zero-word flag %d, total zero words %ld\n",
           a, nflag, NDIFF, nz_exc, tot_zero);
    const char *gn[3] = {"HW1 key", "key-nonce", "two key words"};
    for (int g = 0; g < 3; g++) printf("  %-14s max |z| = %.3f (%s)\n", gn[g], worst[g], wname[g]);
    return 0;
}
