/* PLAQUE-256 v0.4.0 deep battery, test 1: targeted (0, 0, M, M) chaining
 * differential and boomerang (cryptanalysis/V04_DEEP_AUDIT.md section 0.2).
 * SPDX-License-Identifier: MIT
 *
 * Differences (M = 0x80000000 in words c_j = 4j+2 and d_j = 4j+3):
 *   0..3   one row j = 0..3:  (0, 0, M, M) in row j
 *   4..9   two rows j1 < j2:  (01) (02) (03) (12) (13) (23)
 *
 *   chain R [log2N]   N pairs x, x ^ D per difference (default 2^23):
 *                     (a) count of output words w with dw == 0, 16 words;
 *                     (b) 512 output-difference bit counts -> z.
 *   boom R [log2N]    N quartets per (alpha, delta), alpha, delta in the 10
 *                     differences (100 configurations):
 *                     y1 = P(x1), y2 = P(x1 ^ alpha), x3 = P^-1(y1 ^ delta),
 *                     x4 = P^-1(y2 ^ delta); r = x3 ^ x4 ^ alpha.
 *                     Counts: r == 0 (full return), r_w == 0 per word,
 *                     512 bits of r -> z.
 *   thresholds        prints the locked thresholds.
 *   --dump            vectors for check_ref.py.
 *
 * RNG streams: chain 0x4348<<48 | R<<16 | d;  boom 0x424F<<48 | R<<16 | cfg.
 */
#include "common.h"

#define NDIFF 10
static const int PAIRS[6][2] = {{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}};
static void diff_of(int d, W D[16]) {
    memset(D, 0, 64);
    if (d < 4) { D[4 * d + 2] = D[4 * d + 3] = 0x80000000u; return; }
    for (int t = 0; t < 2; t++) { int j = PAIRS[d - 4][t]; D[4 * j + 2] = D[4 * j + 3] = 0x80000000u; }
}
static const char *diff_name(int d) {
    static const char *n[NDIFF] = {"r0", "r1", "r2", "r3", "r01", "r02", "r03", "r12", "r13", "r23"};
    return n[d];
}

/* families (tested rounds only; R = 2 and boomerang R = 2, 3 are controls) */
#define CHAIN_ZW_CELLS (10.0 * 4 * 16)       /* R = 3..6 */
#define CHAIN_BIT_CELLS (10.0 * 4 * 512)
#define BOOM_ZW_CELLS (100.0 * 3 * 16)       /* R = 4..6 */
#define BOOM_BIT_CELLS (100.0 * 3 * 512)

static void thresholds(int lg) {
    double lam = ldexp(1.0, lg - 32);
    printf("N = 2^%d, alpha = %.2f per family\n", lg, ALPHA);
    printf("chain zero words: cells %.0f, Poisson lambda %.3g, flag count >= %d\n",
           CHAIN_ZW_CELLS, lam, poisson_k(CHAIN_ZW_CELLS, lam));
    printf("chain bits: cells %.0f, flag |z| > %.3f\n", CHAIN_BIT_CELLS, bonf_z(CHAIN_BIT_CELLS));
    printf("boomerang zero words: cells %.0f, flag count >= %d\n", BOOM_ZW_CELLS, poisson_k(BOOM_ZW_CELLS, lam));
    printf("boomerang bits: cells %.0f, flag |z| > %.3f\n", BOOM_BIT_CELLS, bonf_z(BOOM_BIT_CELLS));
    printf("boomerang full return: flag count >= 1 (null 2^-512 per quartet)\n");
}

static int run_chain(int R, int lg) {
    U64 N = 1ULL << lg;
    double lam = ldexp(1.0, lg - 32);
    int kzw = poisson_k(CHAIN_ZW_CELLS, lam);
    double zt = bonf_z(CHAIN_BIT_CELLS);
    int ctrl = R < 3;
    printf("# chain R=%d N=2^%d %s  zero-word flag >= %d, bit flag |z| > %.3f\n",
           R, lg, ctrl ? "(control)" : "(tested)", kzw, zt);
    int flags = 0;
    double t0 = omp_get_wtime();
    for (int d = 0; d < NDIFF; d++) {
        W D[16]; diff_of(d, D);
        U64 zw[16] = {0}, cnt[512] = {0};
        U64 stream = (0x4348ULL << 48) | ((U64)R << 16) | (U64)d;
#pragma omp parallel
        {
            BS bs; bs_init(&bs, 8);
            U64 lz[16] = {0};
#pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                U64 q[8]; rnd_u64(stream, n, q, 8);
                W x[16], y[16]; memcpy(x, q, 64);
                for (int i = 0; i < 16; i++) y[i] = x[i] ^ D[i];
                perm(x, R); perm(y, R);
                W o[16];
                for (int i = 0; i < 16; i++) { o[i] = x[i] ^ y[i]; lz[i] += o[i] == 0; }
                bs_add(&bs, (U64 *)o);
            }
#pragma omp critical
            { bs_merge(&bs, cnt); for (int i = 0; i < 16; i++) zw[i] += lz[i]; }
        }
        double mz = 0; int mb = 0, nex = 0, nconst = 0;
        for (int b = 0; b < 512; b++) {
            double z = zbit(cnt[b], N);
            if (fabs(z) > fabs(mz)) { mz = z; mb = b; }
            nex += fabs(z) > zt;
            nconst += cnt[b] == 0 || cnt[b] == N;
        }
        int zwf = 0; U64 zwt = 0;
        for (int i = 0; i < 16; i++) { zwf += zw[i] >= (U64)kzw; zwt += zw[i]; }
        printf("diff %-3s zero_words_total %llu words_flagged %d  bits_over %d  bits_prob1 %d  max|z| %.3f (w%d b%d)\n",
               diff_name(d), (unsigned long long)zwt, zwf, nex, nconst, fabs(mz), mb / 32, mb % 32);
        printf("  zero words:");
        for (int i = 0; i < 16; i++) printf(" %llu", (unsigned long long)zw[i]);
        printf("\n");
        if (nex && nex <= 64) {
            printf("  over:");
            for (int b = 0; b < 512; b++) { double z = zbit(cnt[b], N); if (fabs(z) > zt) printf(" w%d.b%d:%+.1f", b / 32, b % 32, z); }
            printf("\n");
        }
        if (!ctrl) flags += zwf + nex;
    }
    printf("# R=%d flagged cells %d%s (%.1f s)\n", R, flags, ctrl ? " (control, not counted)" : "", omp_get_wtime() - t0);
    return 0;
}

static int run_boom(int R, int lg) {
    U64 N = 1ULL << lg;
    double lam = ldexp(1.0, lg - 32);
    int kzw = poisson_k(BOOM_ZW_CELLS, lam);
    double zt = bonf_z(BOOM_BIT_CELLS);
    int ctrl = R < 4;
    printf("# boom R=%d N=2^%d %s  zero-word flag >= %d, bit flag |z| > %.3f, full return flag >= 1\n",
           R, lg, ctrl ? "(control)" : "(tested)", kzw, zt);
    int flags = 0; double gmax = 0; int gcfg = -1, gbit = 0;
    U64 gfull = 0, gzw = 0;
    double t0 = omp_get_wtime();
    for (int cfg = 0; cfg < NDIFF * NDIFF; cfg++) {
        int ia = cfg / NDIFF, id = cfg % NDIFF;
        W A[16], Dl[16]; diff_of(ia, A); diff_of(id, Dl);
        U64 zw[16] = {0}, cnt[512] = {0}, full = 0;
        U64 stream = (0x424FULL << 48) | ((U64)R << 16) | (U64)cfg;
#pragma omp parallel
        {
            BS bs; bs_init(&bs, 8);
            U64 lz[16] = {0}, lf = 0;
#pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                U64 q[8]; rnd_u64(stream, n, q, 8);
                W x1[16], x2[16]; memcpy(x1, q, 64);
                for (int i = 0; i < 16; i++) x2[i] = x1[i] ^ A[i];
                perm(x1, R); perm(x2, R);
                for (int i = 0; i < 16; i++) { x1[i] ^= Dl[i]; x2[i] ^= Dl[i]; }
                perm_inv(x1, R); perm_inv(x2, R);
                W r[16]; W orr = 0;
                for (int i = 0; i < 16; i++) { r[i] = x1[i] ^ x2[i] ^ A[i]; lz[i] += r[i] == 0; orr |= r[i]; }
                lf += orr == 0;
                bs_add(&bs, (U64 *)r);
            }
#pragma omp critical
            { bs_merge(&bs, cnt); for (int i = 0; i < 16; i++) zw[i] += lz[i]; full += lf; }
        }
        double mz = 0; int mb = 0, nex = 0, nconst = 0, zwf = 0; U64 zwt = 0;
        for (int b = 0; b < 512; b++) {
            double z = zbit(cnt[b], N);
            if (fabs(z) > fabs(mz)) { mz = z; mb = b; }
            nex += fabs(z) > zt; nconst += cnt[b] == 0;
        }
        for (int i = 0; i < 16; i++) { zwf += zw[i] >= (U64)kzw; zwt += zw[i]; }
        if (fabs(mz) > gmax) { gmax = fabs(mz); gcfg = cfg; gbit = mb; }
        gfull += full; gzw += zwt;
        int f = zwf + nex + (full > 0);
        if (!ctrl) flags += f;
        printf("cfg a=%-3s d=%-3s full_return %llu zero_words %llu words_flagged %d bits_over %d bits_return_prob1 %d max|z| %.3f (w%d b%d)\n",
                   diff_name(ia), diff_name(id), (unsigned long long)full, (unsigned long long)zwt, zwf, nex,
               nconst, fabs(mz), mb / 32, mb % 32);
    }
    printf("# R=%d full returns %llu, zero words %llu, max|z| %.3f (a=%s d=%s w%d b%d), flagged cells %d%s (%.1f s)\n",
           R, (unsigned long long)gfull, (unsigned long long)gzw, gmax, diff_name(gcfg / NDIFF), diff_name(gcfg % NDIFF),
           gbit / 32, gbit % 32, flags, ctrl ? " (control, not counted)" : "", omp_get_wtime() - t0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "thresholds")) { thresholds(argc > 2 ? atoi(argv[2]) : 23); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "chain")) return run_chain(atoi(argv[2]), argc > 3 ? atoi(argv[3]) : 23);
    if (argc >= 3 && !strcmp(argv[1], "boom")) return run_boom(atoi(argv[2]), argc > 3 ? atoi(argv[3]) : 23);
    fprintf(stderr, "usage: %s chain R [log2N] | boom R [log2N] | thresholds | --dump\n", argv[0]);
    return 2;
}
