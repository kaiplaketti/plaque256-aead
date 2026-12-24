/* Test 2: empirical DDT of one V04_Y2 row and calibration of word classes.
 * SPDX-License-Identifier: MIT
 *
 * Part A (DDT), N = 2^26 samples per input class. A sample is a uniform row
 * state (a, b, c, d) and a uniform row position (r, j), r = 0..7, j = 0..3
 * (the round constants rc, k of the 8-round profile). Input classes (40):
 *   single word w in {a, b, c, d} x {M = 0x80000000, L = 0x00000001,
 *     Gf = one fixed random difference per (class, word), Gr = a fresh
 *     random difference per sample}                                  (16)
 *   word pairs {w1, w2} (6) x {MM, LL, GfGf, GrGr}                    (24)
 * (Gf and Gr exclude 0 and 0x80000000.) Reported per class: for every
 * output word P(dw = 0), P(dw = M); and, for M, L and Gf classes, the
 * largest probability of one 128-bit output difference and of one 32-bit
 * difference per output word (marginal DDT maximum), with the value.
 *
 * Part B (calibration table), N = 2^24 samples per input class pattern:
 * all 80 nonzero patterns in {0, M, G}^4, M exact, G a fresh uniform
 * difference (not 0, not M) per sample and word. The table of output
 * class patterns (81 per input) is written to the --table file for the
 * post-hoc MILP calibration (milp_calib.py).
 *
 * Descriptive measurement; no hypothesis test. A zero count is reported
 * with the 99 % upper bound -ln(0.01) / N = 4.61 / N.
 *
 * Build: gcc -O3 -march=native -fopenmp cryptanalysis/v04_targeted/ddt.c -lm -o build/v04t_ddt
 * Run:   build/v04t_ddt ddt [log2N] | build/v04t_ddt table [log2N] --table PATH | --dump
 */
#include "common.h"
#include <math.h>
#include <omp.h>

static const char WN[4] = {'a', 'b', 'c', 'd'};

static inline W g_of(U64 x) {          /* nonzero, not MSB */
    W g = (W)x;
    if (g == 0 || g == 0x80000000u) g = (W)(x >> 32) | 1u;
    if (g == 0x80000000u) g = 1u;
    return g;
}
static inline int cls(W x) { return x == 0 ? 0 : x == 0x80000000u ? 1 : 2; }

typedef struct { int w[2], nw; int type; } Class;   /* type 0 M, 1 L, 2 Gf, 3 Gr */
static const char *TN[4] = {"M", "L", "Gf", "Gr"};

static inline void sample(U64 stream, U64 n, W in[4], int *r, int *j) {
    U64 x0 = rnd(stream, 4 * n), x1 = rnd(stream, 4 * n + 1), x2 = rnd(stream, 4 * n + 2);
    in[0] = (W)x0; in[1] = (W)(x0 >> 32); in[2] = (W)x1; in[3] = (W)(x1 >> 32);
    *r = (int)(x2 & 7); *j = (int)(x2 >> 3 & 3);
}
static inline void out_diff(const W in[4], const W D[4], int r, int j, W e[4]) {
    W p[4], q[4];
    for (int i = 0; i < 4; i++) { p[i] = in[i]; q[i] = in[i] ^ D[i]; }
    row_y2(p, rc_of(r, j), k_of(r, j)); row_y2(q, rc_of(r, j), k_of(r, j));
    for (int i = 0; i < 4; i++) e[i] = p[i] ^ q[i];
}

static void radix64(U64 *a, U64 *t, U64 n) {
    for (int sh = 0; sh < 64; sh += 16) {
        static U64 cnt[65537];
        memset(cnt, 0, sizeof cnt);
        for (U64 i = 0; i < n; i++) cnt[(a[i] >> sh & 0xFFFF) + 1]++;
        for (int i = 0; i < 65536; i++) cnt[i + 1] += cnt[i];
        for (U64 i = 0; i < n; i++) t[cnt[a[i] >> sh & 0xFFFF]++] = a[i];
        memcpy(a, t, n * sizeof(U64));
    }
}
static U64 max_run(const U64 *a, U64 n, U64 *val) {
    U64 best = 0, run = 0;
    for (U64 i = 0; i < n; i++) {
        run = (i && a[i] == a[i - 1]) ? run + 1 : 1;
        if (run > best) { best = run; *val = a[i]; }
    }
    return best;
}
static inline U64 h128(const W e[4]) {
    return mix64(((U64)e[1] << 32 | e[0]) ^ 0x5555555555555555ULL) ^ mix64(((U64)e[3] << 32 | e[2]) + GOLDEN);
}

static void run_ddt(int lg) {
    U64 N = 1ULL << lg;
    Class C[40]; int nc = 0;
    for (int w = 0; w < 4; w++) for (int t = 0; t < 4; t++) C[nc++] = (Class){{w, -1}, 1, t};
    for (int w1 = 0; w1 < 4; w1++) for (int w2 = w1 + 1; w2 < 4; w2++)
        for (int t = 0; t < 4; t++) C[nc++] = (Class){{w1, w2}, 2, t};
    U64 *H = malloc(N * sizeof(U64)), *T = malloc(N * sizeof(U64));
    if (!H || !T) { fprintf(stderr, "out of memory\n"); exit(1); }
    printf("ddt V04_Y2 row seed=0x%llx N=2^%d per class, (r, j) uniform over r = 0..7, j = 0..3, threads=%d\n",
           (unsigned long long)g_seed, lg, omp_get_max_threads());
    printf("99%% upper bound for a zero count: %.3e (2^%.2f)\n", 4.605 / N, log2(4.605 / N));
    for (int ci = 0; ci < nc; ci++) {
        Class *c = &C[ci];
        U64 stream = 0x4444540000000000ULL | (U64)ci << 8;
        W Df[4] = {0};
        for (int k = 0; k < c->nw; k++)
            Df[c->w[k]] = c->type == 0 ? 0x80000000u : c->type == 1 ? 1u : g_of(rnd(stream ^ 0xF1F1, (U64)k));
        if (c->type == 2 && c->nw == 2) Df[c->w[1]] = Df[c->w[0]];   /* GfGf: same difference in both words */
        U64 z[4] = {0}, m[4] = {0}, pat[81] = {0};
        #pragma omp parallel
        {
            U64 lz[4] = {0}, lm[4] = {0}, lp[81] = {0};
            #pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                W in[4], D[4], e[4]; int r, j;
                sample(stream, n, in, &r, &j);
                memcpy(D, Df, sizeof D);
                if (c->type == 3) {
                    U64 g = rnd(stream, 4 * n + 3);
                    D[c->w[0]] = g_of(g);
                    if (c->nw == 2) D[c->w[1]] = g_of(mix64(g));
                }
                out_diff(in, D, r, j, e);
                int p = 0;
                for (int i = 0; i < 4; i++) { lz[i] += e[i] == 0; lm[i] += e[i] == 0x80000000u; p = 3 * p + cls(e[i]); }
                lp[p]++;
                H[n] = h128(e);
            }
            #pragma omp critical
            { for (int i = 0; i < 4; i++) { z[i] += lz[i]; m[i] += lm[i]; } for (int i = 0; i < 81; i++) pat[i] += lp[i]; }
        }
        char nm[16];
        if (c->nw == 1) sprintf(nm, "%c:%s", WN[c->w[0]], TN[c->type]);
        else sprintf(nm, "%c%c:%s%s", WN[c->w[0]], WN[c->w[1]], TN[c->type], TN[c->type]);
        printf("\nclass %-8s D = %08x %08x %08x %08x%s\n", nm, Df[0], Df[1], Df[2], Df[3], c->type == 3 ? " (Gr: fresh per sample)" : "");
        for (int i = 0; i < 4; i++)
            printf("  out %c': P(0) = %.6e (%10llu)   P(M) = %.6e (%10llu)\n", WN[i], (double)z[i] / N,
                   (unsigned long long)z[i], (double)m[i] / N, (unsigned long long)m[i]);
        /* top 3 output class patterns */
        int idx[81]; for (int i = 0; i < 81; i++) idx[i] = i;
        for (int a = 0; a < 81; a++) for (int b = a + 1; b < 81; b++) if (pat[idx[b]] > pat[idx[a]]) { int t = idx[a]; idx[a] = idx[b]; idx[b] = t; }
        printf("  top output class patterns:");
        for (int a = 0; a < 3 && pat[idx[a]]; a++) {
            int p = idx[a]; char s[5] = {0};
            for (int i = 3; i >= 0; i--) { s[i] = ".MG"[p % 3]; p /= 3; }
            printf("  %s %.4e", s, (double)pat[idx[a]] / N);
        }
        printf("\n");
        if (c->type == 3) { printf("  (no DDT maximum for Gr: the input difference is not fixed)\n"); continue; }
        U64 hv = 0;
        radix64(H, T, N);
        U64 best = max_run(H, N, &hv);
        /* find the 128-bit value of the top hash */
        W top[4] = {0};
        for (U64 n = 0; n < N; n++) {
            W in[4], e[4]; int r, j;
            sample(stream, n, in, &r, &j);
            out_diff(in, Df, r, j, e);
            if (h128(e) == hv) { memcpy(top, e, sizeof top); break; }
        }
        printf("  max P(128-bit out diff) = %.6e = 2^%.3f  (%llu)  value %08x %08x %08x %08x\n",
               (double)best / N, log2((double)best / N), (unsigned long long)best, top[0], top[1], top[2], top[3]);
        for (int i = 0; i < 4; i++) {
            #pragma omp parallel for schedule(static)
            for (U64 n = 0; n < N; n++) {
                W in[4], e[4]; int r, j;
                sample(stream, n, in, &r, &j);
                out_diff(in, Df, r, j, e);
                H[n] = e[i];
            }
            radix64(H, T, N);
            U64 v = 0, b = max_run(H, N, &v);
            printf("  marginal %c': max P = %.6e = 2^%.3f  value %08llx\n", WN[i], (double)b / N, log2((double)b / N),
                   (unsigned long long)v);
        }
        fflush(stdout);
    }
    free(H); free(T);
}

static void run_table(int lg, const char *path) {
    U64 N = 1ULL << lg;
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(1); }
    fprintf(f, "# V04_Y2 row class transition counts, N = 2^%d per input pattern, seed 0x%llx\n", lg, (unsigned long long)g_seed);
    fprintf(f, "# in out count  (classes . M G for a b c d)\n");
    printf("table V04_Y2 row seed=0x%llx N=2^%d per input pattern, 80 patterns, threads=%d\n",
           (unsigned long long)g_seed, lg, omp_get_max_threads());
    for (int ip = 1; ip < 81; ip++) {
        int ic[4], p = ip;
        for (int i = 3; i >= 0; i--) { ic[i] = p % 3; p /= 3; }
        U64 stream = 0x5441424C00000000ULL | (U64)ip << 8;
        U64 pat[81] = {0};
        #pragma omp parallel
        {
            U64 lp[81] = {0};
            #pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                W in[4], D[4], e[4]; int r, j;
                sample(stream, n, in, &r, &j);
                U64 g = rnd(stream, 4 * n + 3);
                for (int i = 0; i < 4; i++) {
                    D[i] = ic[i] == 0 ? 0 : ic[i] == 1 ? 0x80000000u : g_of(g);
                    g = mix64(g + GOLDEN);
                }
                out_diff(in, D, r, j, e);
                int q = 0;
                for (int i = 0; i < 4; i++) q = 3 * q + cls(e[i]);
                lp[q]++;
            }
            #pragma omp critical
            for (int i = 0; i < 81; i++) pat[i] += lp[i];
        }
        char si[5] = {0};
        for (int i = 0; i < 4; i++) si[i] = ".MG"[ic[i]];
        int nz = 0;
        for (int op = 0; op < 81; op++) if (pat[op]) {
            char so[5] = {0}; int q = op;
            for (int i = 3; i >= 0; i--) { so[i] = ".MG"[q % 3]; q /= 3; }
            fprintf(f, "%s %s %llu\n", si, so, (unsigned long long)pat[op]);
            nz++;
        }
        printf("  in %s: %d output patterns seen\n", si, nz);
    }
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "ddt")) { run_ddt(argc > 2 ? atoi(argv[2]) : 26); return 0; }
    if (argc > 1 && !strcmp(argv[1], "table")) {
        const char *p = NULL; int lg = 24;
        for (int i = 2; i < argc; i++) { if (!strcmp(argv[i], "--table") && i + 1 < argc) p = argv[++i]; else lg = atoi(argv[i]); }
        if (!p) { fprintf(stderr, "--table PATH required\n"); return 2; }
        run_table(lg, p); return 0;
    }
    fprintf(stderr, "usage: %s ddt [log2N] | table [log2N] --table PATH | --dump\n", argv[0]);
    return 2;
}
