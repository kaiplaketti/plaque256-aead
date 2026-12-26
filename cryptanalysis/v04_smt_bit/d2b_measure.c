/* PLAQUE-256 v0.4.0 SAT/SMT battery, test D2b: empirical probability of the
 * D2a trails' (input, output) differences (PREREG.md D2b).
 * SPDX-License-Identifier: MIT
 *
 * Input: TRAIL lines  "TRAIL name R w din[16] dout[16] amounts[12R]"
 * (amounts by step s = 0..R-1 (round r = R-1-s), row j, rotation 1..3).
 * For every trail, N = 2^24 random x (stream 0x4442<<48 | trail << 8):
 *   real   P_R(x) ^ P_R(x ^ din) == dout on the real V04_Y2;
 *   fixrot the same on the fixed-rotation variant (rotation amounts = the
 *          trail's, constants rc, k as in V04_Y2): positive control for the
 *          LM model, expected about 2^-w or more;
 *   ideq   real pairs whose 12R rotation indices are equal for x and x ^ din.
 * Usage: d2b_measure TRAILFILE | --dump
 */
#include "common.h"

#define NLOG 24

static inline void row_fix(W p[4], W rc, W k, const int am[3]) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    a += ror32(k + d + c, (unsigned)am[0]);
    b += ror32(k + a + d, (unsigned)am[1]);
    c += rev32(b) + a;
    d ^= ror32(k + c + a, (unsigned)am[2]);
    p[0] = a; p[1] = b; p[2] = c; p[3] = d;
}
static inline void perm_fix(W s[16], int R, const int *am) {
    W t[16];
    for (int st = 0; st < R; st++) {
        int r = R - 1 - st;
        for (int j = 0; j < 4; j++) row_fix(s + 4 * j, rc_of(r, j), k_of(r, j), am + 12 * st + 3 * j);
        for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
        memcpy(s, t, sizeof t);
    }
}
/* real permutation recording the indices */
static inline void perm_idx(W s[16], int R, unsigned char *ix) {
    W t[16];
    for (int st = 0; st < R; st++) {
        int r = R - 1 - st;
        for (int j = 0; j < 4; j++) {
            W *p = s + 4 * j, rc = rc_of(r, j), k = k_of(r, j);
            W a = p[0], b = p[1], c = p[2], d = p[3];
            unsigned i1 = ((d + c + rc) * PHI) >> 27;
            a += ror32(k + d + c, i1);
            unsigned i2 = ((a ^ rc) * PHI) >> 27;
            b += ror32(k + a + d, i2);
            c += rev32(b) + a;
            unsigned i3 = ((c ^ rc) * PHI) >> 27;
            d ^= ror32(k + c + a, i3);
            p[0] = a; p[1] = b; p[2] = c; p[3] = d;
            ix[12 * st + 3 * j] = (unsigned char)i1; ix[12 * st + 3 * j + 1] = (unsigned char)i2;
            ix[12 * st + 3 * j + 2] = (unsigned char)i3;
        }
        for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
        memcpy(s, t, sizeof t);
    }
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc < 2) { fprintf(stderr, "usage: %s TRAILFILE | --dump\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "r");
    if (!f) { perror(argv[1]); return 2; }
    char *line = malloc(1 << 16);
    int nt = 0;
    double t0 = omp_get_wtime();
    /* self-check: the fixed-rotation variant with the real indices of x equals perm */
    for (int n = 0; n < 1000; n++) {
        U64 q[8]; rnd_u64(0x44420000ULL, (U64)n, q, 8);
        W x[16], y[16]; unsigned char ix[60]; int am[60];
        memcpy(x, q, 64); memcpy(y, q, 64);
        int R = 1 + n % 5;
        perm_idx(x, R, ix);
        for (int i = 0; i < 12 * R; i++) am[i] = ix[i];
        perm_fix(y, R, am);
        W z[16]; memcpy(z, q, 64); perm(z, R);
        if (memcmp(x, y, 64) || memcmp(x, z, 64)) { fprintf(stderr, "self-check failed\n"); return 3; }
    }
    printf("# self-check: fixed-rotation variant with real indices == perm, and perm_idx == perm: 1000 / 1000\n");
    while (fgets(line, 1 << 16, f)) {
        if (strncmp(line, "TRAIL ", 6)) continue;
        char name[64]; int R, w, off, n;
        if (sscanf(line + 6, "%63s %d %d%n", name, &R, &w, &off) != 3) return 2;
        char *p = line + 6 + off;
        W din[16], dout[16]; int am[60];
        for (int i = 0; i < 16; i++) { unsigned v; sscanf(p, " %x%n", &v, &n); din[i] = v; p += n; }
        for (int i = 0; i < 16; i++) { unsigned v; sscanf(p, " %x%n", &v, &n); dout[i] = v; p += n; }
        for (int i = 0; i < 12 * R; i++) { sscanf(p, " %d%n", &am[i], &n); p += n; }
        U64 stream = (0x4442ULL << 48) | ((U64)nt << 8), hr = 0, hf = 0, he = 0, N = 1ULL << NLOG;
#pragma omp parallel for schedule(static) reduction(+ : hr, hf, he)
        for (U64 i = 0; i < N; i++) {
            U64 q[8]; rnd_u64(stream, i, q, 8);
            W x[16], y[16], u[16], v[16]; unsigned char ix[60], iy[60];
            memcpy(x, q, 64);
            for (int k = 0; k < 16; k++) y[k] = x[k] ^ din[k];
            memcpy(u, x, 64); memcpy(v, y, 64);
            perm_idx(x, R, ix); perm_idx(y, R, iy);
            int okr = 1, oke = !memcmp(ix, iy, (size_t)(12 * R));
            for (int k = 0; k < 16; k++) okr &= (x[k] ^ y[k]) == dout[k];
            perm_fix(u, R, am); perm_fix(v, R, am);
            int okf = 1;
            for (int k = 0; k < 16; k++) okf &= (u[k] ^ v[k]) == dout[k];
            hr += okr; hf += okf; he += oke;
        }
        double lr = hr ? log2((double)hr / N) : -INFINITY, lf = hf ? log2((double)hf / N) : -INFINITY;
        printf("%s R=%d LM weight %d: real %llu / 2^%d (log2 %.2f), fixed-rotation %llu (log2 %.2f), "
               "all indices equal %llu (log2 %.2f)\n", name, R, w, (unsigned long long)hr, NLOG, lr,
               (unsigned long long)hf, lf, (unsigned long long)he, he ? log2((double)he / N) : -INFINITY);
        fflush(stdout);
        nt++;
    }
    printf("# %d trails, %.1f s\n", nt, omp_get_wtime() - t0);
    return 0;
}
