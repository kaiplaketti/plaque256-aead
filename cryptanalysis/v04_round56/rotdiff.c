/* PLAQUE-256 v0.4.0 round 5-6 battery, test A: fixed-rotation (RC5/RC6-style)
 * low-bit and first-round cancellation differences (PREREG.md section A).
 * SPDX-License-Identifier: MIT
 *
 * Input differences (216):
 *   0..127    XOR, one bit: word w = d / 8 (0..15), bit b = d % 8 (0..7)
 *   128..215  modular, two words of row j (j = 0..3), delta in
 *             {1, 2, 4, 8, 16, 0x80000000}, kind
 *               cd+-: c + delta, d - delta  (d + c unchanged: a' and both
 *                     round-1 indices i1 = ((d+c+rc)PHI)>>27, i2 = i(a') unchanged)
 *               cd-+: c - delta, d + delta  (same)
 *               ab+-: a + delta, b - delta  (d + c unchanged: i1 unchanged)
 *               ab-+: a - delta, b + delta  (same)
 *             for delta = 0x80000000 +- coincide, so only cd+- and ab+- are kept:
 *             4 x (5 x 4 + 2) = 88.
 *
 *   scan R [log2N]          N pairs per difference (default 2^23):
 *                           (a) 512 output-difference bits -> z,
 *                           (b) dw == 0 per output word,
 *                           (c) Pr[index equal] for the 12 rotation indices of
 *                               each of the first 3 executed rounds (diagnostic).
 *                           Prints the top 5 |z| as "TOP R d bit z".
 *   confirm R d:bit:z ...   A3: N = 2^26 pairs on an independent stream; a
 *                           candidate is confirmed if sign(z') = sign(z) and
 *                           |z'| > bonf_z(15).
 *   confirmzw R m d:w ...   zero-word cells (only if any were flagged): N = 2^26,
 *                           confirmed if count >= poisson_k(m, 2^-6).
 *   thresholds | --dump
 *
 * RNG streams: scan 0x5244<<48 | R<<16 | d;  confirm 0x434F4E46<<32 | R<<24 | d<<9 | bit;
 *              confirmzw 0x435A<<48 | R<<16 | d<<4 | w.
 */
#include "common.h"

#define NDIFF 216
#define FAM_BITS (216.0 * 512)
#define FAM_ZW (216.0 * 16)
#define NCONF 15.0

static const W DELTAS[6] = {1, 2, 4, 8, 16, 0x80000000u};
typedef struct { int xr, w, b, row, kind; W delta; char name[32]; } Diff;
static Diff DF[NDIFF];

static void make_diffs(void) {
    int n = 0;
    for (int w = 0; w < 16; w++)
        for (int b = 0; b < 8; b++) {
            Diff *d = &DF[n++]; memset(d, 0, sizeof *d);
            d->xr = 1; d->w = w; d->b = b;
            snprintf(d->name, sizeof d->name, "x:w%d.b%d", w, b);
        }
    static const char *KN[4] = {"cd+-", "cd-+", "ab+-", "ab-+"};
    for (int j = 0; j < 4; j++)
        for (int di = 0; di < 6; di++)
            for (int k = 0; k < 4; k++) {
                if (DELTAS[di] == 0x80000000u && (k == 1 || k == 3)) continue;
                Diff *d = &DF[n++]; memset(d, 0, sizeof *d);
                d->row = j; d->kind = k; d->delta = DELTAS[di];
                snprintf(d->name, sizeof d->name, "m:r%d.%s.%x", j, KN[k], DELTAS[di]);
            }
    if (n != NDIFF) { fprintf(stderr, "diff count %d\n", n); exit(3); }
}
static inline void apply_diff(const Diff *d, const W x[16], W y[16]) {
    memcpy(y, x, 64);
    if (d->xr) { y[d->w] ^= 1u << d->b; return; }
    W *r = y + 4 * d->row, D = d->delta;
    switch (d->kind) {
    case 0: r[2] += D; r[3] -= D; break;
    case 1: r[2] -= D; r[3] += D; break;
    case 2: r[0] += D; r[1] -= D; break;
    default: r[0] -= D; r[1] += D; break;
    }
}

/* perm with the rotation indices of the first 3 executed rounds recorded:
 * idx[t][3j + {0,1,2}] = (i1, i2, i3) of row j in executed round t. */
static inline void perm_idx(W s[16], int rounds, uint8_t idx[3][12]) {
    int t = 0;
    for (int r = rounds - 1; r >= 0; r--, t++) {
        W o[16];
        for (int j = 0; j < 4; j++) {
            W rc = rc_of(r, j), k = k_of(r, j);
            W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
            unsigned i1 = ((d + c + rc) * PHI) >> 27;
            a += ror32(k + d + c, i1);
            unsigned i2 = ((a ^ rc) * PHI) >> 27;
            b += ror32(k + a + d, i2);
            c += rev32(b) + a;
            unsigned i3 = ((c ^ rc) * PHI) >> 27;
            d ^= ror32(k + c + a, i3);
            s[4 * j] = a; s[4 * j + 1] = b; s[4 * j + 2] = c; s[4 * j + 3] = d;
            if (t < 3) { idx[t][3 * j] = (uint8_t)i1; idx[t][3 * j + 1] = (uint8_t)i2; idx[t][3 * j + 2] = (uint8_t)i3; }
        }
        for (int i = 0; i < 16; i++) o[i] = s[ORDER[i]];
        memcpy(s, o, 64);
    }
}
static void selftest(void) {
    for (int R = 1; R <= 12; R++)
        for (int n = 0; n < 64; n++) {
            U64 q[8]; rnd_u64(0xD7D7D7D7ULL, (U64)(R * 64 + n), q, 8);
            W a[16], b[16]; memcpy(a, q, 64); memcpy(b, q, 64);
            uint8_t idx[3][12];
            perm(a, R); perm_idx(b, R, idx);
            if (memcmp(a, b, 64)) { fprintf(stderr, "perm_idx != perm\n"); exit(3); }
        }
}

static void thresholds(int lg) {
    printf("A (a) bits: family per R %.0f (216 differences x 512 bits), flag |z| > %.3f\n", FAM_BITS, bonf_z(FAM_BITS));
    printf("A (b) zero words: family per R %.0f, Poisson lambda 2^%d, flag count >= %d\n", FAM_ZW, lg - 32,
           poisson_k(FAM_ZW, ldexp(1, lg - 32)));
    printf("A3 confirmation: 15 candidates (top 5 per R = 4, 5, 6), N = 2^26, same sign and |z'| > %.3f\n", bonf_z(NCONF));
}

static int run_scan(int R, int lg) {
    U64 N = 1ULL << lg;
    double zt = bonf_z(FAM_BITS);
    int kzw = poisson_k(FAM_ZW, ldexp(1, lg - 32));
    printf("# scan R=%d N=2^%d %s bit flag |z| > %.3f, zero-word flag >= %d\n", R, lg,
           R == 2 ? "(pipeline control)" : R == 3 ? "(positive control)" : "(tested)", zt, kzw);
    double top_z[5] = {0}; int top_d[5] = {0}, top_b[5] = {0};
    int nover = 0, nzwf = 0;
    double t0 = omp_get_wtime();
    for (int di = 0; di < NDIFF; di++) {
        const Diff *D = &DF[di];
        U64 stream = (0x5244ULL << 48) | ((U64)R << 16) | (U64)di;
        U64 cnt[512] = {0}, zw[16] = {0}, eq[36] = {0};
#pragma omp parallel
        {
            BS bs; bs_init(&bs, 8);
            U64 lz[16] = {0}, le[36] = {0};
#pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                U64 q[8]; rnd_u64(stream, n, q, 8);
                W x[16], y[16]; memcpy(x, q, 64);
                apply_diff(D, x, y);
                uint8_t ix[3][12] = {{0}}, iy[3][12] = {{0}};
                perm_idx(x, R, ix); perm_idx(y, R, iy);
                W o[16];
                for (int i = 0; i < 16; i++) { o[i] = x[i] ^ y[i]; lz[i] += o[i] == 0; }
                for (int t = 0; t < 3; t++) for (int i = 0; i < 12; i++) le[12 * t + i] += ix[t][i] == iy[t][i];
                bs_add(&bs, (U64 *)o);
            }
#pragma omp critical
            { bs_merge(&bs, cnt); for (int i = 0; i < 16; i++) zw[i] += lz[i]; for (int i = 0; i < 36; i++) eq[i] += le[i]; }
        }
        double mz = 0; int mb = 0, over = 0, p1 = 0, zwf = 0; U64 zwt = 0;
        for (int b = 0; b < 512; b++) {
            double z = zbit(cnt[b], N);
            if (fabs(z) > fabs(mz)) { mz = z; mb = b; }
            over += fabs(z) > zt; p1 += cnt[b] == 0 || cnt[b] == N;
            /* top 5 over all (d, bit) */
            int pos = -1;
            for (int t = 0; t < 5; t++) if (fabs(z) > fabs(top_z[t])) { pos = t; break; }
            if (pos >= 0) {
                for (int t = 4; t > pos; t--) { top_z[t] = top_z[t - 1]; top_d[t] = top_d[t - 1]; top_b[t] = top_b[t - 1]; }
                top_z[pos] = z; top_d[pos] = di; top_b[pos] = b;
            }
        }
        for (int i = 0; i < 16; i++) { zwt += zw[i]; zwf += zw[i] >= (U64)kzw; }
        nover += over; nzwf += zwf;
        printf("diff %3d %-18s max|z| %8.3f (w%d.b%d) over %3d prob1 %3d zero_words %llu flagged %d | idx-eq",
               di, D->name, fabs(mz), mb / 32, mb % 32, over, p1, (unsigned long long)zwt, zwf);
        for (int t = 0; t < 3; t++) {
            if (t >= R) { printf(" r%d n/a;", t + 1); continue; }
            double mn = 1, mx = 0, avg = 0; int one = 0;
            for (int i = 0; i < 12; i++) {
                double f = (double)eq[12 * t + i] / (double)N;
                avg += f / 12; if (f < mn) mn = f; if (f > mx) mx = f; one += eq[12 * t + i] == N;
            }
            printf(" r%d avg %.4f min %.4f max %.4f eq1 %d;", t + 1, avg, mn, mx, one);
        }
        printf("\n");
        if (zwf) {
            printf("  zero words:");
            for (int i = 0; i < 16; i++) if (zw[i] >= (U64)kzw) printf(" w%d:%llu", i, (unsigned long long)zw[i]);
            printf("\n");
        }
    }
    for (int t = 0; t < 5; t++) printf("TOP %d %d %d %+.3f %s w%d.b%d\n", R, top_d[t], top_b[t], top_z[t],
                                       DF[top_d[t]].name, top_b[t] / 32, top_b[t] % 32);
    printf("# R=%d bits over %d, zero-word cells flagged %d%s (%.1f s)\n", R, nover, nzwf,
           R == 2 ? " (pipeline control)" : R == 3 ? " (positive control)" : "", omp_get_wtime() - t0);
    return 0;
}

static int run_confirm(int R, int nc, char **cs) {
    U64 N = 1ULL << 26;
    double zt = bonf_z(NCONF);
    int conf = 0;
    printf("# confirm R=%d N=2^26: same sign and |z'| > %.3f\n", R, zt);
    for (int c = 0; c < nc; c++) {
        int di, bit; double z0;
        if (sscanf(cs[c], "%d:%d:%lf", &di, &bit, &z0) != 3) { fprintf(stderr, "bad candidate %s\n", cs[c]); return 2; }
        U64 stream = (0x434F4E46ULL << 32) | ((U64)R << 24) | ((U64)di << 9) | (U64)bit;
        U64 ones = 0;
        const Diff *D = &DF[di];
#pragma omp parallel for schedule(static) reduction(+ : ones)
        for (U64 n = 0; n < N; n++) {
            U64 q[8]; rnd_u64(stream, n, q, 8);
            W x[16], y[16]; memcpy(x, q, 64);
            apply_diff(D, x, y);
            perm(x, R); perm(y, R);
            ones += ((x[bit / 32] ^ y[bit / 32]) >> (bit % 32)) & 1;
        }
        double z = zbit(ones, N);
        int ok = (z > 0) == (z0 > 0) && fabs(z) > zt;
        conf += ok;
        printf("cand %-18s w%d.b%d z_scan %+.3f z_confirm %+.3f %s\n", D->name, bit / 32, bit % 32, z0, z,
               ok ? "CONFIRMED" : "not confirmed");
    }
    printf("# R=%d confirmed %d / %d\n", R, conf, nc);
    return 0;
}

static int run_confirmzw(int R, int m, int nc, char **cs) {
    U64 N = 1ULL << 26;
    int k = poisson_k((double)m, ldexp(1, -6)), conf = 0;
    printf("# confirmzw R=%d N=2^26 m=%d: confirmed if count >= %d\n", R, m, k);
    for (int c = 0; c < nc; c++) {
        int di, w;
        if (sscanf(cs[c], "%d:%d", &di, &w) != 2) return 2;
        U64 stream = (0x435AULL << 48) | ((U64)R << 16) | ((U64)di << 4) | (U64)w, hits = 0;
        const Diff *D = &DF[di];
#pragma omp parallel for schedule(static) reduction(+ : hits)
        for (U64 n = 0; n < N; n++) {
            U64 q[8]; rnd_u64(stream, n, q, 8);
            W x[16], y[16]; memcpy(x, q, 64);
            apply_diff(D, x, y);
            perm(x, R); perm(y, R);
            hits += x[w] == y[w];
        }
        conf += hits >= (U64)k;
        printf("cell %s w%d: %llu %s\n", D->name, w, (unsigned long long)hits, hits >= (U64)k ? "CONFIRMED" : "not confirmed");
    }
    printf("# R=%d zero-word cells confirmed %d / %d\n", R, conf, nc);
    return 0;
}

int main(int argc, char **argv) {
    make_diffs(); selftest();
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "thresholds")) { thresholds(argc > 2 ? atoi(argv[2]) : 23); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "list")) { for (int i = 0; i < NDIFF; i++) printf("%d %s\n", i, DF[i].name); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "scan")) return run_scan(atoi(argv[2]), argc > 3 ? atoi(argv[3]) : 23);
    if (argc >= 3 && !strcmp(argv[1], "confirm")) return run_confirm(atoi(argv[2]), argc - 3, argv + 3);
    if (argc >= 4 && !strcmp(argv[1], "confirmzw")) return run_confirmzw(atoi(argv[2]), atoi(argv[3]), argc - 4, argv + 4);
    fprintf(stderr, "usage: %s scan R [log2N] | confirm R d:bit:z ... | confirmzw R m d:w ... | thresholds | list | --dump\n", argv[0]);
    return 2;
}
