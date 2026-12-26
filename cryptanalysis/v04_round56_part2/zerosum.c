/* PLAQUE-256 v0.4.0 round 5-6 part 2, test C2: structural inside-out
 * zero-sum for 6-8 rounds (PREREG.md section C2).  SPDX-License-Identifier: MIT
 *
 * R = Rb + Rf.  The middle state is a random constant whose d cube bits (all
 * in row 0) are enumerated.  Input side X: the rounds r = R-1 .. R-Rb of P_R
 * are inverted (round_inv r = R-Rb, ..., R-1); output side Y = rounds
 * r = R-Rb-1 .. 0 applied to the middle state, so Y = P_R(X).  A zero-sum
 * is XOR over the 2^d points of X (and of Y) being 0.
 *
 * Placements (row 0, words a=0 b=1 c=2 d=3):
 *   0..7   one word w = p/2, bits 0..d-1 ("lo", p even) or 32-d..31 ("hi")
 *   8..11  ab-lo, ab-hi, cd-lo, cd-hi: d/2 bits in each of the two words
 *
 *   pilot      d = 16, 20, 24, every placement, T = 8 constants: number of
 *              input-side bits with a zero sum on all 8 constants for Rb = 3
 *              (inverse rounds r = 0..2) and output-side bits for Rf = 3
 *              (rounds r = 2..0).  Chosen
 *              placement per d: max of min(back3, fwd3), then max sum, then
 *              lowest index.  Prints "CHOSEN d p".
 *   main d p   T = 32 constants; splits (2,2) control, (3,3), (3,4), (4,4):
 *              bits with a zero sum on all 32 constants (per side), fully zero
 *              words, and the GF(2) kernel dimension of the 32 x 16 matrix of
 *              bit-0 sums (bit-0 parity zero-sums).
 *   thresholds | --dump
 * RNG streams: pilot 0x50494C4F<<32 | d<<16 | p<<8 | c;  main 0x5A53<<48 | d<<24 | p<<16 | split<<8 | c.
 */
#include "common.h"

#define TM 32
#define FAM_BITS (3.0 * 3 * 2 * 512)
#define FAM_PAR (3.0 * 3 * 2)

static const char *PN[12] = {"a-lo", "a-hi", "b-lo", "b-hi", "c-lo", "c-hi", "d-lo", "d-hi",
                             "ab-lo", "ab-hi", "cd-lo", "cd-hi"};
/* active bit list */
static int place(int p, int d, int wi[24], int bi[24]) {
    if (p < 8) {
        int w = p / 2, hi = p & 1;
        for (int i = 0; i < d; i++) { wi[i] = w; bi[i] = hi ? 32 - d + i : i; }
    } else {
        int w0 = p < 10 ? 0 : 2, hi = p & 1, h = d / 2;
        for (int i = 0; i < d; i++) { wi[i] = w0 + (i >= h); int k = i % h; bi[i] = hi ? 32 - h + k : k; }
    }
    return d;
}
static double kernel_null(int T, int n) {     /* P(rank < n) for a random T x n GF(2) matrix */
    double p = 1; for (int i = 0; i < n; i++) p *= 1 - ldexp(1, i - T); return 1 - p;
}
static void thresholds(void) {
    printf("C2 bits: family %.0f (3 d x 3 tested splits x 2 sides x 512), flag: any bit with zero sum on all %d constants (null 2^-%d per bit, expected %.2g)\n",
           FAM_BITS, TM, TM, FAM_BITS * ldexp(1, -TM));
    printf("C2 bit-0 parity: family %.0f sides, flag: kernel dimension >= 1 of the %d x 16 bit-0 sum matrix (null %.3g per side, family %.3g)\n",
           FAM_PAR, TM, kernel_null(TM, 16), FAM_PAR * kernel_null(TM, 16));
}

/* one structure: XOR sums of the input side and output side */
static void cube(int d, int p, int Rb, int Rf, U64 stream, U64 c, W sin[16], W sout[16]) {
    int R = Rb + Rf, wi[24], bi[24];
    place(p, d, wi, bi);
    U64 q[8]; rnd_u64(stream, c, q, 8);
    W k0[16]; memcpy(k0, q, 64);
    for (int i = 0; i < d; i++) k0[wi[i]] &= ~(1u << bi[i]);
    W ai[16] = {0}, ao[16] = {0};
#pragma omp parallel
    {
        W li[16] = {0}, lo[16] = {0};
#pragma omp for schedule(static)
        for (U64 x = 0; x < (1ULL << d); x++) {
            W m[16]; memcpy(m, k0, 64);
            for (int i = 0; i < d; i++) m[wi[i]] |= (W)((x >> i) & 1) << bi[i];
            W y[16]; memcpy(y, m, 64);
            for (int r = R - Rb; r <= R - 1; r++) round_inv(m, r);
            for (int r = R - Rb - 1; r >= 0; r--) round_fwd(y, r);
            for (int w = 0; w < 16; w++) { li[w] ^= m[w]; lo[w] ^= y[w]; }
        }
#pragma omp critical
        for (int w = 0; w < 16; w++) { ai[w] ^= li[w]; ao[w] ^= lo[w]; }
    }
    memcpy(sin, ai, 64); memcpy(sout, ao, 64);
}
static int popc16(const W s[16]) { int n = 0; for (int w = 0; w < 16; w++) n += __builtin_popcount(s[w]); return n; }

static int run_pilot(void) {
    double t0 = omp_get_wtime();
    for (int d = 16; d <= 24; d += 4) {
        int best = -1, bmin = -1, bsum = -1;
        for (int p = 0; p < 12; p++) {
            W ob[16], of[16];   /* OR of sums over constants: bit balanced iff 0 */
            memset(ob, 0, 64); memset(of, 0, 64);
            for (int c = 0; c < 8; c++) {
                W si[16], so[16], t1[16], t2[16];
                U64 st = (0x50494C4FULL << 32) | ((U64)d << 16) | ((U64)p << 8);
                cube(d, p, 3, 0, st, (U64)c, si, t1);      /* R = 3: input side = 3 inverse rounds (r = 0..2) */
                cube(d, p, 0, 3, st ^ 1, (U64)c, t2, so);  /* output side = 3 forward rounds (r = 2..0) */
                for (int w = 0; w < 16; w++) { ob[w] |= si[w]; of[w] |= so[w]; }
            }
            int back = 512 - popc16(ob), fwd = 512 - popc16(of), mn = back < fwd ? back : fwd;
            printf("pilot d=%d p=%2d %-5s back3 %3d fwd3 %3d\n", d, p, PN[p], back, fwd);
            if (mn > bmin || (mn == bmin && back + fwd > bsum)) { best = p; bmin = mn; bsum = back + fwd; }
        }
        printf("CHOSEN %d %d %s (min %d, sum %d)\n", d, best, PN[best], bmin, bsum);
    }
    printf("# pilot %.1f s\n", omp_get_wtime() - t0);
    return 0;
}

static int rank16(const uint16_t *rows, int n) {
    uint16_t a[64]; memcpy(a, rows, (size_t)n * sizeof *a);
    int r = 0;
    for (int b = 15; b >= 0 && r < n; b--) {
        int piv = -1; for (int i = r; i < n; i++) if ((a[i] >> b) & 1) { piv = i; break; }
        if (piv < 0) continue;
        uint16_t t = a[piv]; a[piv] = a[r]; a[r] = t;
        for (int i = 0; i < n; i++) if (i != r && ((a[i] >> b) & 1)) a[i] ^= a[r];
        r++;
    }
    return r;
}

static int run_main(int d, int p) {
    static const int SP[4][2] = {{2, 2}, {3, 3}, {3, 4}, {4, 4}};
    printf("# main d=%d placement %d (%s), T=%d\n", d, p, PN[p], TM);
    int flags = 0;
    for (int s = 0; s < 4; s++) {
        int Rb = SP[s][0], Rf = SP[s][1];
        double t0 = omp_get_wtime();
        W ori[16] = {0}, oro[16] = {0};
        uint16_t b0i[TM], b0o[TM];
        int zi = 0, zo = 0;
        for (int c = 0; c < TM; c++) {
            W si[16], so[16];
            U64 st = (0x5A53ULL << 48) | ((U64)d << 24) | ((U64)p << 16) | ((U64)s << 8);
            cube(d, p, Rb, Rf, st, (U64)c, si, so);
            b0i[c] = b0o[c] = 0;
            for (int w = 0; w < 16; w++) {
                ori[w] |= si[w]; oro[w] |= so[w];
                b0i[c] |= (uint16_t)((si[w] & 1u) << w); b0o[c] |= (uint16_t)((so[w] & 1u) << w);
            }
            zi += 512 - popc16(si); zo += 512 - popc16(so);
        }
        int bi = 512 - popc16(ori), bo = 512 - popc16(oro), wzi = 0, wzo = 0, both = 0;
        for (int w = 0; w < 16; w++) {
            wzi += ori[w] == 0; wzo += oro[w] == 0;
            both += __builtin_popcount(~ori[w] & ~oro[w]);
        }
        int ki = 16 - rank16(b0i, TM), ko = 16 - rank16(b0o, TM);
        int ctrl = s == 0;
        int f = (bi > 0) + (bo > 0) + (ki > 0) + (ko > 0);
        if (!ctrl) flags += f;
        printf("split %d+%d (R=%d)%s: balanced bits in %d out %d both %d; zero words in %d out %d; "
               "bit-0 parity kernel in %d out %d; mean zero bits per structure in %.1f out %.1f (null 256)%s (%.1f s)\n",
               Rb, Rf, Rb + Rf, ctrl ? " [control]" : "", bi, bo, both, wzi, wzo, ki, ko,
               zi / (double)TM, zo / (double)TM, f && !ctrl ? "  FLAG" : "", omp_get_wtime() - t0);
    }
    printf("# d=%d flagged %d (tested splits)\n", d, flags);
    return 0;
}

/* inside-out consistency: Y == P_R(X) for every split used */
static void selftest(void) {
    static const int SP[6][2] = {{2, 2}, {3, 3}, {3, 4}, {4, 4}, {3, 0}, {0, 3}};
    for (int s = 0; s < 6; s++)
        for (int n = 0; n < 64; n++) {
            U64 q[8]; rnd_u64(0xD8D8D8D8ULL, (U64)(s * 64 + n), q, 8);
            W m[16], y[16]; memcpy(m, q, 64); memcpy(y, q, 64);
            int Rb = SP[s][0], R = SP[s][0] + SP[s][1];
            for (int r = R - Rb; r <= R - 1; r++) round_inv(m, r);
            for (int r = R - Rb - 1; r >= 0; r--) round_fwd(y, r);
            perm(m, R);
            if (memcmp(m, y, 64)) { fprintf(stderr, "inside-out mismatch\n"); exit(3); }
        }
}

int main(int argc, char **argv) {
    selftest();
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "thresholds")) { thresholds(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "pilot")) return run_pilot();
    if (argc >= 4 && !strcmp(argv[1], "main")) return run_main(atoi(argv[2]), atoi(argv[3]));
    fprintf(stderr, "usage: %s pilot | main d p | thresholds | --dump\n", argv[0]);
    return 2;
}
