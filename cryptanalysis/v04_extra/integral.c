/* Test 3: integral / saturation on the reduced permutation, and extreme keys.
 * SPDX-License-Identifier: MIT
 *
 * Part A (integral). For R, word w (0..15), size s (8 or 16) and position
 * (lo: bits 0..s-1, hi: bits 32-s..31) a structure is 2^s inputs that take
 * every value on the s active bits of word w; all other 512 - s bits are a
 * random constant. The XOR sum of the 2^s outputs is a 512-bit vector. A
 * bit is "balanced" when its sum is 0 in all T = 32 structures (fresh
 * constants each). For a random permutation a bit passes with probability
 * 2^-32, so the locked flag is: any balanced bit at R >= 3. R = 1, 2 are
 * positive controls. Also reported: the largest number of zero sums out of
 * 32 for any bit (Bin(32, 1/2) over 512 bits; Bonferroni over the 512 bits
 * of one cell at alpha = 0.01 gives a limit of 29 of 32).
 *
 * Part B (extreme keys, full 8-round profile "normal"). For every key in
 * the locked list and 2^20 counter nonces n = 0..2^20-1 (nonce = n as 12
 * little-endian bytes), the harness computes S1 = the state after premix
 * and step(0x71), and the tag of seal(key, nonce, "", "") (the output of
 * step(0x76)). It counts the ones of each of the 512 S1 bits and 256 tag
 * bits, z = (2 c - N) / sqrt(N), and also equal-word pairs inside S1 and
 * equal 64-bit tag prefixes across nonces. Locked thresholds: two-sided
 * Bonferroni over (number of keys) x 768 bits at family alpha = 0.01;
 * equal-word pairs >= 5 per key (expected N * 120 / 2^32 = 0.029);
 * any 64-bit tag-prefix collision (expected N^2 / 2^65 = 3e-8).
 *
 * Build: gcc -O3 -march=native -fopenmp cryptanalysis/v04_extra/integral.c -lm -o build/v04x_integral
 * Run:   build/v04x_integral integral | build/v04x_integral keys | --dump
 */
#include "common.h"
#include <math.h>
#include <omp.h>

#define T_STRUCT 32
#define STREAM_INT 0x494E544700000000ULL   /* "INTG" */
#define STREAM_KEY 0x4B45595300000000ULL   /* "KEYS" */
#define EQW_FLAG 5   /* Poisson(0.03) tail P(>= 5) ~ 2e-10 per key */

static void run_integral(void) {
    printf("integral variant=V04_Y2 seed=0x%llx T=%d threads=%d\n", (unsigned long long)g_seed, T_STRUCT,
           omp_get_max_threads());
    printf("%2s %4s %2s %3s | %9s %12s\n", "R", "word", "s", "pos", "balanced", "max_zero/32");
    for (int R = 1; R <= 5; R++) {
        long flagged_cells = 0, tot_bal = 0; int worst = 0;
        for (int s = 8; s <= 16; s += 8)
            for (int pos = 0; pos < 2; pos++)
                for (int w = 0; w < 16; w++) {
                    int zcount[512] = {0};
                    #pragma omp parallel for schedule(dynamic, 1)
                    for (int t = 0; t < T_STRUCT; t++) {
                        W base[16], sum[16] = {0};
                        U64 cell = ((U64)R << 24) | ((U64)s << 16) | ((U64)pos << 8) | (U64)w;
                        rnd_state(STREAM_INT | cell, (U64)t, base);
                        int sh = pos ? 32 - s : 0;
                        W am = (s == 32 ? 0xFFFFFFFFu : ((1u << s) - 1)) << sh;
                        base[w] &= ~am;
                        for (W v = 0; v < (1u << s); v++) {
                            W x[16]; memcpy(x, base, 64);
                            x[w] |= v << sh;
                            perm(VAR_Y2, x, R);
                            for (int i = 0; i < 16; i++) sum[i] ^= x[i];
                        }
                        #pragma omp critical
                        for (int b = 0; b < 512; b++) if (!(sum[b >> 5] >> (b & 31) & 1)) zcount[b]++;
                    }
                    int bal = 0, mz = 0;
                    for (int b = 0; b < 512; b++) { if (zcount[b] == T_STRUCT) bal++; if (zcount[b] > mz) mz = zcount[b]; }
                    if (mz > worst) worst = mz;
                    tot_bal += bal; if (bal) flagged_cells++;
                    printf("%2d %4d %2d %3s | %9d %12d\n", R, w, s, pos ? "hi" : "lo", bal, mz);
                }
        printf("R=%d summary: cells with balanced bits %ld / 64, balanced bits total %ld, max zero-sum count %d/32\n",
               R, flagged_cells, tot_bal, worst);
        fflush(stdout);
    }
}

/* ---- extreme keys -------------------------------------------------------- */
#define MAXK 512
static uint8_t KEYS[MAXK][32];
static char KNAME[MAXK][40];
static int NK;
static void addkey(const uint8_t k[32], const char *name) {
    memcpy(KEYS[NK], k, 32); snprintf(KNAME[NK], 40, "%s", name); NK++;
}
static void build_keys(void) {
    uint8_t k[32]; char nm[40];
    memset(k, 0x00, 32); addkey(k, "zero");
    memset(k, 0xFF, 32); addkey(k, "ones");
    for (int b = 0; b < 256; b++) {               /* HW 1 */
        memset(k, 0, 32); k[b >> 3] = 1 << (b & 7); snprintf(nm, 40, "hw1.bit%d", b); addkey(k, nm);
    }
    for (int b = 0; b < 256; b += 8) {            /* HW 255 (complements), every 8th bit */
        memset(k, 0xFF, 32); k[b >> 3] ^= 1 << (b & 7); snprintf(nm, 40, "hw255.bit%d", b); addkey(k, nm);
    }
    for (int i = 0; i < 32; i++) {                /* HW 2, seeded pairs */
        int b1 = (int)(rnd(STREAM_KEY | 2, 2 * i) & 255), b2 = (int)(rnd(STREAM_KEY | 2, 2 * i + 1) & 255);
        if (b2 == b1) b2 = (b1 + 1) & 255;
        memset(k, 0, 32); k[b1 >> 3] |= 1 << (b1 & 7); k[b2 >> 3] |= 1 << (b2 & 7);
        snprintf(nm, 40, "hw2.%d.%d", b1, b2); addkey(k, nm);
    }
    const W words[] = {0x00000001u, 0x80000000u, 0x80000001u, 0x55555555u, 0xAAAAAAAAu, 0x01010101u,
                       0x9E3779B9u, 0x0000FFFFu, 0xFFFF0000u, 0x00000080u};
    for (unsigned i = 0; i < sizeof words / sizeof *words; i++) {   /* 8 equal words */
        for (int t = 0; t < 8; t++) st32(k + 4 * t, words[i]);
        snprintf(nm, 40, "rep32.%08x", words[i]); addkey(k, nm);
    }
    for (int i = 0; i < 8; i++) {                 /* 8 equal random words */
        W x = (W)rnd(STREAM_KEY | 3, i);
        for (int t = 0; t < 8; t++) st32(k + 4 * t, x);
        snprintf(nm, 40, "rep32.rnd%08x", x); addkey(k, nm);
    }
    const uint8_t bytes[] = {0x01, 0x80, 0x55, 0xAA, 0x0F, 0xF0, 0x71, 0x76};
    for (unsigned i = 0; i < sizeof bytes; i++) {  /* repeated byte */
        memset(k, bytes[i], 32); snprintf(nm, 40, "rep8.%02x", bytes[i]); addkey(k, nm);
    }
    for (int i = 0; i < 4; i++) {                 /* A || A with random 128-bit A */
        for (int t = 0; t < 16; t++) k[t] = k[16 + t] = (uint8_t)rnd(STREAM_KEY | 4, 16 * i + t);
        snprintf(nm, 40, "rep128.%d", i); addkey(k, nm);
    }
    for (int i = 0; i < 16; i++) {                /* random control keys */
        for (int t = 0; t < 32; t++) k[t] = (uint8_t)rnd(STREAM_KEY | 5, 32 * i + t);
        snprintf(nm, 40, "random.%d", i); addkey(k, nm);
    }
}

static int cmp64(const void *a, const void *b) {
    U64 x = *(const U64 *)a, y = *(const U64 *)b; return x < y ? -1 : x > y;
}

static void run_keys(int lgN) {
    build_keys();
    U64 N = 1ULL << lgN;
    double m = (double)NK * 768.0;
    /* two-sided Bonferroni z for family alpha 0.01: solve erfc(z / sqrt 2) = 0.01 / m */
    double target = 0.01 / m, lo = 0, hi = 20;
    for (int it = 0; it < 200; it++) { double mid = (lo + hi) / 2; if (erfc(mid / sqrt(2.0)) > target) lo = mid; else hi = mid; }
    double zthr = lo;
    printf("keys profile=normal(8 rounds) seed=0x%llx keys=%d N=2^%d nonces/key tests=%.0f zthr=%.3f threads=%d\n",
           (unsigned long long)g_seed, NK, lgN, m, zthr, omp_get_max_threads());
    printf("%-18s | %8s %5s | %8s %5s | %6s %6s\n", "key", "S1max|z|", "bit", "TAGmax|z|", "bit", "S1eqw", "tagcol");
    int nflag = 0; double worst = 0, worst_ctrl = 0, worst_ext = 0;
    U64 *pref = malloc(sizeof(U64) * N);
    for (int ki = 0; ki < NK; ki++) {
        long c1[512] = {0}, ct[256] = {0}, eqw = 0;
        #pragma omp parallel
        {
            long l1[512] = {0}, lt[256] = {0}, leq = 0;
            #pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                uint8_t nonce[12] = {0}, tag[32]; W s1[16];
                for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(n >> (8 * i));
                init_s1(KEYS[ki], nonce, 8, s1);
                tag_empty(KEYS[ki], s1, 8, tag);
                for (int i = 0; i < 16; i++) for (W v = s1[i]; v; v &= v - 1) l1[32 * i + __builtin_ctz(v)]++;
                for (int i = 0; i < 32; i++) for (unsigned v = tag[i]; v; v &= v - 1) lt[8 * i + __builtin_ctz(v)]++;
                for (int i = 0; i < 16; i++) for (int j = i + 1; j < 16; j++) leq += s1[i] == s1[j];
                U64 p = 0; for (int i = 0; i < 8; i++) p |= (U64)tag[i] << (8 * i);
                pref[n] = p;
            }
            #pragma omp critical
            {
                for (int b = 0; b < 512; b++) c1[b] += l1[b];
                for (int b = 0; b < 256; b++) ct[b] += lt[b];
                eqw += leq;
            }
        }
        qsort(pref, N, sizeof(U64), cmp64);
        long col = 0; for (U64 n = 1; n < N; n++) col += pref[n] == pref[n - 1];
        double m1 = 0, mt = 0; int b1 = 0, bt = 0, sq = 0;
        double sN = sqrt((double)N);
        for (int b = 0; b < 512; b++) { double z = fabs(2.0 * c1[b] - (double)N) / sN; if (z > m1) { m1 = z; b1 = b; } }
        for (int b = 0; b < 256; b++) { double z = fabs(2.0 * ct[b] - (double)N) / sN; if (z > mt) { mt = z; bt = b; } }
        (void)sq;
        double mk = m1 > mt ? m1 : mt;
        int flag = mk > zthr || eqw >= EQW_FLAG || col > 0;
        nflag += flag;
        if (mk > worst) worst = mk;
        if (!strncmp(KNAME[ki], "random", 6)) { if (mk > worst_ctrl) worst_ctrl = mk; }
        else if (mk > worst_ext) worst_ext = mk;
        printf("%-18s | %8.3f %5d | %8.3f %5d | %6ld %6ld%s\n", KNAME[ki], m1, b1, mt, bt, eqw, col, flag ? "  FLAG" : "");
        fflush(stdout);
    }
    free(pref);
    printf("summary: keys=%d flagged=%d max|z| all=%.3f extreme=%.3f random-control=%.3f zthr=%.3f\n",
           NK, nflag, worst, worst_ext, worst_ctrl, zthr);
    printf("expected equal-word pairs per key: N*120/2^32 = %.4f; expected 64-bit tag-prefix collisions: N^2/2^65 = %.2e\n",
           (double)N * 120 / 4294967296.0, (double)N * N / 36893488147419103232.0);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "integral")) { run_integral(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "keys")) { run_keys(argc > 2 ? atoi(argv[2]) : 20); return 0; }
    if (argc > 1 && !strcmp(argv[1], "--dump-keys")) {
        build_keys();
        for (int i = 0; i < NK; i++) { printf("%s ", KNAME[i]); for (int t = 0; t < 32; t++) printf("%02x", KEYS[i][t]); printf("\n"); }
        return 0;
    }
    fprintf(stderr, "usage: %s integral | keys [log2N] | --dump | --dump-keys\n", argv[0]);
    return 2;
}
