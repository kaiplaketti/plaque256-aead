/* PLAQUE-256 v0.4.0 deep battery, test 4: row symmetry, invariant subspaces,
 * cycles, and the PractRand stream (cryptanalysis/V04_DEEP_AUDIT.md section 0.5).
 * SPDX-License-Identifier: MIT
 *
 * Symmetric state: row 0 == row 1 == row 2 == row 3 (rows are words 4j..4j+3).
 * Starts: the zero state, the all-ones state and 1024 random symmetric states
 * (row (a, b, c, d) from stream 0x5359<<48, index i).
 *
 *   sym           R = 1..4: one application of P_R to each start; Hamming
 *                 distance of the 6 row pairs of the output (null Bin(128, 1/2)).
 *   cycle R [lgL] iterate x <- P_R(x) up to L = 2^lgL times (default 2^20)
 *                 from each start; record a return to the start (cycle length
 *                 <= L, a fixed point is length 1), any iterate that is
 *                 symmetric again, and any iterate with two equal rows.
 *   stream R BYTES  the PractRand stream: identical to `v04_redteam stream`
 *                 (CRYPTANALYSIS.md 9.3): block = P_R(w), w[i] = 0x9e3779b9 (i+1)
 *                 + 0x1234567, 64-bit counter in w0, w1; deterministic.
 *   thresholds    prints the locked thresholds.
 *   --dump        vectors for check_ref.py.
 */
#include "common.h"

#define NSTART 1026
#define SYM_FAMILY (4.0 * NSTART * 6)

static void start_state(int i, W s[16]) {
    W row[4];
    if (i == 0) memset(row, 0, sizeof row);
    else if (i == 1) memset(row, 0xff, sizeof row);
    else { U64 q[2]; rnd_u64(0x5359ULL << 48, (U64)(i - 2), q, 2); memcpy(row, q, 16); }
    for (int j = 0; j < 4; j++) memcpy(s + 4 * j, row, 16);
}
static inline int row_hd(const W s[16], int j1, int j2) {
    int h = 0;
    for (int i = 0; i < 4; i++) h += __builtin_popcount(s[4 * j1 + i] ^ s[4 * j2 + i]);
    return h;
}
static inline int rows_eq(const W s[16], int j1, int j2) { return memcmp(s + 4 * j1, s + 4 * j2, 16) == 0; }
static const int RP[6][2] = {{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}};

static void thresholds(void) {
    int h = binom_lower_h(SYM_FAMILY, 128, 0.5, ALPHA / 2);
    printf("sym: family %.0f row-pair distances (R = 1..4), flag HD <= %d or HD >= %d (two-sided alpha 0.01)\n",
           SYM_FAMILY, h, 128 - h);
    printf("cycle: any return to the start within L, any symmetric iterate, any iterate with two equal rows is flagged\n"
           "       (null probabilities about L * 2^-512, L * 2^-384 and 6 L * 2^-128 per start)\n");
}

static int run_sym(void) {
    int h = binom_lower_h(SYM_FAMILY, 128, 0.5, ALPHA / 2), flags = 0;
    printf("# sym: %d starts, flag HD <= %d or >= %d\n", NSTART, h, 128 - h);
    for (int R = 1; R <= 4; R++) {
        int mn = 999, mx = -1, eq = 0, allsym = 0, over = 0; double sum = 0;
        int hist[129] = {0};
        for (int i = 0; i < NSTART; i++) {
            W s[16]; start_state(i, s);
            perm(s, R);
            int e = 1;
            for (int p = 0; p < 6; p++) {
                int d = row_hd(s, RP[p][0], RP[p][1]);
                hist[d]++; sum += d;
                if (d < mn) mn = d;
                if (d > mx) mx = d;
                eq += d == 0; over += d <= h || d >= 128 - h;
                e &= d == 0;
            }
            allsym += e;
            if (i < 2) {
                printf("R=%d %s state: row-pair HD", R, i ? "ones" : "zero");
                for (int p = 0; p < 6; p++) printf(" %d", row_hd(s, RP[p][0], RP[p][1]));
                printf("\n");
            }
        }
        flags += over;
        double mean = sum / (NSTART * 6.0), var = 0;
        for (int d = 0; d <= 128; d++) var += hist[d] * (d - mean) * (d - mean);
        var /= NSTART * 6.0;
        printf("R=%d: row-pair HD min %d max %d mean %.3f sd %.3f (null 64, 5.657); equal row pairs %d, symmetric outputs %d, flagged %d\n",
               R, mn, mx, mean, sqrt(var), eq, allsym, over);
    }
    printf("# sym flagged %d\n", flags);
    return 0;
}

static int run_cycle(int R, int lgL) {
    U64 L = 1ULL << lgL;
    U64 ncyc = 0, nsym = 0, neq = 0;
    double t0 = omp_get_wtime();
#pragma omp parallel for schedule(dynamic, 4) reduction(+ : ncyc, nsym, neq)
    for (int i = 0; i < NSTART; i++) {
        W s0[16], s[16]; start_state(i, s0); memcpy(s, s0, 64);
        for (U64 t = 1; t <= L; t++) {
            perm(s, R);
            if (memcmp(s, s0, 64) == 0) {
                ncyc++;
#pragma omp critical
                printf("start %d: returns after %llu applications%s\n", i, (unsigned long long)t, t == 1 ? " (fixed point)" : "");
                break;
            }
            int e01 = rows_eq(s, 0, 1), e23 = rows_eq(s, 2, 3);
            if (e01 | e23 | rows_eq(s, 0, 2) | rows_eq(s, 0, 3) | rows_eq(s, 1, 2) | rows_eq(s, 1, 3)) {
                neq++;
                int sym = e01 && e23 && rows_eq(s, 0, 2);
                nsym += sym;
#pragma omp critical
                printf("start %d: iterate %llu has equal rows%s\n", i, (unsigned long long)t, sym ? " (symmetric)" : "");
            }
        }
    }
    printf("# cycle R=%d L=2^%d starts %d: returns %llu, symmetric iterates %llu, iterates with equal rows %llu, flagged %llu (%.1f s)\n",
           R, lgL, NSTART, (unsigned long long)ncyc, (unsigned long long)nsym, (unsigned long long)neq,
           (unsigned long long)(ncyc + neq), omp_get_wtime() - t0);
    return 0;
}

static int run_stream(int R, U64 total) {
    setvbuf(stdout, 0, _IOFBF, 1 << 20);
    U64 done = 0, counter = 0;
    while (done < total) {
        W st[16];
        for (int i = 0; i < 16; i++) st[i] = 0x9e3779b9u * (W)(i + 1) + 0x1234567u;
        st[0] = (W)counter; st[1] = (W)(counter >> 32);
        perm(st, R);
        U64 n = total - done < 64 ? total - done : 64;
        if (fwrite(st, 1, (size_t)n, stdout) != n) return 0;
        done += n; counter++;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "thresholds")) { thresholds(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "sym")) return run_sym();
    if (argc >= 3 && !strcmp(argv[1], "cycle")) return run_cycle(atoi(argv[2]), argc > 3 ? atoi(argv[3]) : 20);
    if (argc >= 4 && !strcmp(argv[1], "stream")) return run_stream(atoi(argv[2]), strtoull(argv[3], 0, 10));
    fprintf(stderr, "usage: %s sym | cycle R [lgL] | stream R BYTES | thresholds | --dump\n", argv[0]);
    return 2;
}
