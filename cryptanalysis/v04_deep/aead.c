/* PLAQUE-256 v0.4.0 deep battery, test 3: full multi-block AEAD differential,
 * nonce-misuse and domain-separation audit (cryptanalysis/V04_DEEP_AUDIT.md
 * section 0.4).  SPDX-License-Identifier: MIT
 *
 * All packets have 128-byte AD and 128-byte PT (4 blocks each) unless stated;
 * R rounds per step, magic "PLQ4-n08" (R = 8 is the profile "normal").
 * Output layout (U64 words): CT0 = q0..3, CT1 = q4..7, CT2 = q8..11,
 * CT3 = q12..15, tag = q16..19.
 *
 *   diff R [log2N]     3a: for src in {AD block 0, PT block 0} and every bit
 *                      b = 0..255, N pairs (default 2^18) with fresh random
 *                      key, nonce, AD, PT; the pair differs in that bit only.
 *                      AD: z of the 1280 bits of dCT0..dCT3 || dtag.
 *                      PT: z of the 1024 bits of dCT1..dCT3 || dtag
 *                      (dCT0 = dPT exactly, checked, not tested).
 *                      Plus 64-bit and full tag collisions within pairs.
 *   misuse R [log2N]   3b: 32 bit positions p_k = 8k + (k mod 8) of PT block 0;
 *                      per position one fixed (key, nonce, AD) reused for all N
 *                      pairs (PT, PT ^ e_p), PT fresh per pair.  z of the
 *                      1024 bits of dCT1..dCT3 || dtag and of the 1024 bits of
 *                      CT1..CT3 || tag of the first message; 64-bit tag
 *                      collisions among all 2N tags; CT0 ^ PT0 constant and
 *                      dCT0 = dPT (the expected keystream reuse) are counted.
 *   domain R [log2N]   3c: same key and nonce, tags A vs B:
 *                        adpt     AD = X, PT = ""  vs  AD = "", PT = X (|X| = 128)
 *                        swap     AD = X, PT = Y   vs  AD = Y, PT = X
 *                        magic    "PLQ4-n08" vs "PLQ4-x12", both R rounds
 *                        profiles (R = 8 only) normal (8, n08) vs extra_safe (12, x12)
 *                        self     (control rounds R < 4 only) A = B: pipeline check,
 *                                 the diagonal and keystream bits must all flag
 *                      z of all 256 x 256 bit pairs (A_i xor B_j), of the 512
 *                      tag bits of A and B, and (swap, magic, profiles) of the
 *                      1024 bits of the keystream difference (CT ^ PT)_A ^ (CT ^ PT)_B;
 *                      64-bit tag collisions A = B.
 *   thresholds         prints the locked thresholds.
 *   --dump             vectors for check_ref.py.
 *
 * RNG streams: diff 0x4144<<48 | R<<16 | src<<8 | b;  misuse 0x4D49<<48 | R<<16 | k
 * (fixed values at index 0 of stream ^ 1<<40);  domain 0x444F<<48 | R<<16 | t.
 */
#include "common.h"

#define NS 38   /* U64 per sample: key 4, nonce 2 (12 bytes used), AD 16, PT 16 */
#define FAM_DIFF (3.0 * 256 * (1280 + 1024))
#define FAM_MISUSE (3.0 * 32 * 2048)
#define DOM_CELLS_ADPT (65536.0 + 512)
#define DOM_CELLS_KS (65536.0 + 512 + 1024)
#define FAM_DOMAIN (2 * (DOM_CELLS_ADPT + 2 * DOM_CELLS_KS) + (DOM_CELLS_ADPT + 3 * DOM_CELLS_KS))

static void thresholds(void) {
    printf("3a diff: family %.0f (R = 4, 5, 8), flag |z| > %.3f; any 64-bit tag collision flagged\n", FAM_DIFF, bonf_z(FAM_DIFF));
    printf("3b misuse: family %.0f, flag |z| > %.3f; any 64-bit tag collision flagged\n", FAM_MISUSE, bonf_z(FAM_MISUSE));
    printf("3c domain: family %.0f, flag |z| > %.3f; any 64-bit tag collision flagged\n", FAM_DOMAIN, bonf_z(FAM_DOMAIN));
}

static const char *loc(int b) {
    static __thread char buf[32];
    int w = b / 64;
    if (w < 16) snprintf(buf, sizeof buf, "CT%d.bit%d", w / 4, b % 256);
    else snprintf(buf, sizeof buf, "tag.bit%d", b - 1024);
    return buf;
}

static void seal128(const U64 *smp, const U8 *ad, const U8 *pt, int R, const char *mg, U64 out[20]) {
    seal_b((const U8 *)smp, (const U8 *)(smp + 4), ad, 128, pt, 128, R, mg, (U8 *)out, (U8 *)(out + 16));
}

static int run_diff(int R, int lg) {
    U64 N = 1ULL << lg;
    double zt = bonf_z(FAM_DIFF);
    int ctrl = R < 4, flags = 0;
    printf("# diff R=%d N=2^%d %s flag |z| > %.3f\n", R, lg, ctrl ? "(control)" : "(tested)", zt);
    double t0 = omp_get_wtime();
    for (int src = 0; src < 2; src++) {
        double smax = 0; int sb = 0, sbit = 0, sover = 0; U64 scol = 0, sct0bad = 0;
        int lo = src ? 256 : 0;    /* first analysed bit */
        for (int b = 0; b < 256; b++) {
            U64 stream = (0x4144ULL << 48) | ((U64)R << 16) | ((U64)src << 8) | (U64)b;
            U64 cnt[1280] = {0}, col64 = 0, colf = 0, ct0bad = 0;
#pragma omp parallel
            {
                BS bs; bs_init(&bs, 20);
                U64 lc = 0, lf = 0, lb = 0;
#pragma omp for schedule(static)
                for (U64 n = 0; n < N; n++) {
                    U64 s[NS]; rnd_u64(stream, n, s, NS);
                    U64 a2[16], p2[16];
                    memcpy(a2, s + 6, 128); memcpy(p2, s + 22, 128);
                    if (src) p2[b / 64] ^= 1ULL << (b % 64); else a2[b / 64] ^= 1ULL << (b % 64);
                    U64 o1[20], o2[20], d[20];
                    seal128(s, (U8 *)(s + 6), (U8 *)(s + 22), R, MAGIC_N08, o1);
                    seal128(s, (U8 *)a2, (U8 *)p2, R, MAGIC_N08, o2);
                    for (int i = 0; i < 20; i++) d[i] = o1[i] ^ o2[i];
                    lc += d[16] == 0;
                    lf += (d[16] | d[17] | d[18] | d[19]) == 0;
                    if (src) { U64 e = 0; for (int i = 0; i < 4; i++) e |= d[i] ^ (s[22 + i] ^ p2[i]); lb += e != 0; }
                    bs_add(&bs, d);
                }
#pragma omp critical
                { bs_merge(&bs, cnt); col64 += lc; colf += lf; ct0bad += lb; }
            }
            double mz = 0; int mb = 0, nex = 0;
            for (int i = lo; i < 1280; i++) {
                double z = zbit(cnt[i], N);
                if (fabs(z) > fabs(mz)) { mz = z; mb = i; }
                nex += fabs(z) > zt;
            }
            printf("%s bit %3d: max|z| %.3f (%s) over %d tag64_coll %llu tag_coll %llu%s\n", src ? "PT0" : "AD0", b,
                   fabs(mz), loc(mb), nex, (unsigned long long)col64, (unsigned long long)colf,
                   src && ct0bad ? "  dCT0 != dPT!" : "");
            if (fabs(mz) > smax) { smax = fabs(mz); sb = b; sbit = mb; }
            sover += nex; scol += col64; sct0bad += ct0bad;
        }
        if (!ctrl) flags += sover + (int)scol;
        printf("# R=%d src %s: max|z| %.3f (input bit %d, %s), over %d, tag64 collisions %llu%s\n", R, src ? "PT0" : "AD0",
               smax, sb, loc(sbit), sover, (unsigned long long)scol,
               src ? (sct0bad ? ", dCT0 != dPT seen" : ", dCT0 == dPT in every pair") : "");
    }
    printf("# R=%d flagged %d%s (%.1f s)\n", R, flags, ctrl ? " (control, not counted)" : "", omp_get_wtime() - t0);
    return 0;
}

static int cmpu64(const void *a, const void *b) {
    U64 x = *(const U64 *)a, y = *(const U64 *)b;
    return x < y ? -1 : x > y;
}

static int run_misuse(int R, int lg) {
    U64 N = 1ULL << lg;
    double zt = bonf_z(FAM_MISUSE);
    int ctrl = R < 4, flags = 0;
    printf("# misuse R=%d N=2^%d %s flag |z| > %.3f\n", R, lg, ctrl ? "(control)" : "(tested)", zt);
    double t0 = omp_get_wtime();
    U64 *tags = malloc(sizeof(U64) * 2 * N);
    double gmax = 0; int gk = 0, gb = 0;
    for (int k = 0; k < 32; k++) {
        int p = 8 * k + (k % 8);
        U64 stream = (0x4D49ULL << 48) | ((U64)R << 16) | (U64)k;
        U64 fix[NS]; rnd_u64(stream ^ (1ULL << 40), 0, fix, NS);
        U64 cnt[2048] = {0}, col = 0, ksbad = 0, ct0bad = 0;
        U64 ks0[4];
        {   /* keystream of block 0 for this (key, nonce, AD) */
            U64 z[16] = {0}, o[20];
            seal128(fix, (U8 *)(fix + 6), (U8 *)z, R, MAGIC_N08, o);
            memcpy(ks0, o, 32);
        }
#pragma omp parallel
        {
            BS bs; bs_init(&bs, 32);
            U64 lc = 0, lk = 0, lb = 0;
#pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                U64 pt[16]; rnd_u64(stream, n, pt, 16);
                U64 p2[16]; memcpy(p2, pt, 128); p2[p / 64] ^= 1ULL << (p % 64);
                U64 o1[20], o2[20], v[32];
                seal128(fix, (U8 *)(fix + 6), (U8 *)pt, R, MAGIC_N08, o1);
                seal128(fix, (U8 *)(fix + 6), (U8 *)p2, R, MAGIC_N08, o2);
                for (int i = 0; i < 16; i++) { v[i] = o1[4 + i] ^ o2[4 + i]; v[16 + i] = o1[4 + i]; }
                U64 e = 0, f = 0;
                for (int i = 0; i < 4; i++) { e |= (o1[i] ^ pt[i]) ^ ks0[i]; f |= (o1[i] ^ o2[i]) ^ (pt[i] ^ p2[i]); }
                lk += e != 0; lb += f != 0;
                lc += o1[16] == o2[16];
                tags[2 * n] = o1[16]; tags[2 * n + 1] = o2[16];
                bs_add(&bs, v);
            }
#pragma omp critical
            { bs_merge(&bs, cnt); col += lc; ksbad += lk; ct0bad += lb; }
        }
        qsort(tags, 2 * N, sizeof(U64), cmpu64);
        U64 allcol = 0;
        for (U64 i = 1; i < 2 * N; i++) allcol += tags[i] == tags[i - 1];
        double mz = 0; int mb = 0, nex = 0;
        for (int i = 0; i < 2048; i++) {
            double z = zbit(cnt[i], N);
            if (fabs(z) > fabs(mz)) { mz = z; mb = i; }
            nex += fabs(z) > zt;
        }
        printf("pos %2d (PT0 bit %3d): max|z| %.3f (%s %s) over %d tag64_coll_pairs %llu tag64_coll_all %llu ks0_const_violations %llu dCT0!=dPT %llu\n",
               k, p, fabs(mz), mb < 1024 ? "diff" : "raw", loc(1024 * 0 + 256 + (mb % 1024)), nex,
               (unsigned long long)col, (unsigned long long)allcol, (unsigned long long)ksbad, (unsigned long long)ct0bad);
        if (fabs(mz) > gmax) { gmax = fabs(mz); gk = k; gb = mb; }
        if (!ctrl) flags += nex + (int)allcol;
    }
    free(tags);
    printf("# R=%d max|z| %.3f (pos %d, %s %s), flagged %d%s (%.1f s)\n", R, gmax, gk, gb < 1024 ? "diff" : "raw",
           loc(256 + gb % 1024), flags, ctrl ? " (control, not counted)" : "", omp_get_wtime() - t0);
    return 0;
}

static int run_domain(int R, int lg) {
    U64 N = 1ULL << lg;
    double zt = bonf_z(FAM_DOMAIN);
    int ctrl = R < 4, flags = 0;
    static const char *TN[5] = {"adpt", "swap", "magic", "profiles", "self"};
    printf("# domain R=%d N=2^%d %s flag |z| > %.3f\n", R, lg, ctrl ? "(control)" : "(tested)", zt);
    double t0 = omp_get_wtime();
    for (int t = 0; t < 5; t++) {
        if (t == 3 && R != 8) continue;
        if (t == 4 && !ctrl) continue;
        U64 stream = (0x444FULL << 48) | ((U64)R << 16) | (U64)t;
        U64 *cross = calloc(256 * 256, sizeof(U64));   /* #(A_i & B_j) */
        U64 ma[256] = {0}, mbm[256] = {0}, ks[1024] = {0}, col = 0;
#pragma omp parallel
        {
            BS row[256]; for (int i = 0; i < 256; i++) bs_init(&row[i], 4);
            BS mar; bs_init(&mar, 8);
            BS kb; bs_init(&kb, 16);
            U64 lc = 0;
#pragma omp for schedule(static)
            for (U64 n = 0; n < N; n++) {
                U64 s[NS]; rnd_u64(stream, n, s, NS);
                const U8 *key = (const U8 *)s, *nonce = (const U8 *)(s + 4);
                const U8 *X = (const U8 *)(s + 6), *Y = (const U8 *)(s + 22);
                U64 ca[16], cb[16], ta[4], tb[4];
                switch (t) {
                case 0:
                    seal_b(key, nonce, X, 128, 0, 0, R, MAGIC_N08, 0, (U8 *)ta);
                    seal_b(key, nonce, 0, 0, X, 128, R, MAGIC_N08, (U8 *)ca, (U8 *)tb);
                    break;
                case 1:
                    seal_b(key, nonce, X, 128, Y, 128, R, MAGIC_N08, (U8 *)ca, (U8 *)ta);
                    seal_b(key, nonce, Y, 128, X, 128, R, MAGIC_N08, (U8 *)cb, (U8 *)tb);
                    for (int i = 0; i < 16; i++) { ca[i] ^= s[22 + i]; cb[i] ^= s[6 + i]; }   /* keystreams */
                    break;
                case 2:
                    seal_b(key, nonce, X, 128, Y, 128, R, MAGIC_N08, (U8 *)ca, (U8 *)ta);
                    seal_b(key, nonce, X, 128, Y, 128, R, MAGIC_X12, (U8 *)cb, (U8 *)tb);
                    break;
                case 4:   /* pipeline check: A = B, everything must flag */
                    seal_b(key, nonce, X, 128, Y, 128, R, MAGIC_N08, (U8 *)ca, (U8 *)ta);
                    memcpy(cb, ca, 128); memcpy(tb, ta, 32);
                    break;
                default:
                    seal_b(key, nonce, X, 128, Y, 128, 8, MAGIC_N08, (U8 *)ca, (U8 *)ta);
                    seal_b(key, nonce, X, 128, Y, 128, 12, MAGIC_X12, (U8 *)cb, (U8 *)tb);
                    break;
                }
                for (int i = 0; i < 256; i++)
                    if ((ta[i / 64] >> (i % 64)) & 1) bs_add(&row[i], tb);
                U64 m[8]; memcpy(m, ta, 32); memcpy(m + 4, tb, 32);
                bs_add(&mar, m);
                if (t) { U64 d[16]; for (int i = 0; i < 16; i++) d[i] = ca[i] ^ cb[i]; bs_add(&kb, d); }
                lc += ta[0] == tb[0];
            }
#pragma omp critical
            {
                for (int i = 0; i < 256; i++) bs_merge(&row[i], cross + 256 * i);
                U64 mm[512] = {0}; bs_merge(&mar, mm);
                for (int i = 0; i < 256; i++) { ma[i] += mm[i]; mbm[i] += mm[256 + i]; }
                bs_merge(&kb, ks);
                col += lc;
            }
        }
        double cmax = 0; int ci = 0, cj = 0, cover = 0, diag_over = 0; double dmax = 0;
        for (int i = 0; i < 256; i++)
            for (int j = 0; j < 256; j++) {
                U64 neq = ma[i] + mbm[j] - 2 * cross[256 * i + j];
                double z = ((double)N - 2.0 * (double)neq) / sqrt((double)N);
                if (fabs(z) > cmax) { cmax = fabs(z); ci = i; cj = j; }
                cover += fabs(z) > zt;
                if (i == j) { if (fabs(z) > dmax) dmax = fabs(z); diag_over += fabs(z) > zt; }
            }
        double mmax = 0; int mover = 0;
        for (int i = 0; i < 256; i++) {
            double za = zbit(ma[i], N), zb = zbit(mbm[i], N);
            if (fabs(za) > mmax) mmax = fabs(za);
            if (fabs(zb) > mmax) mmax = fabs(zb);
            mover += (fabs(za) > zt) + (fabs(zb) > zt);
        }
        double kmax = 0; int kbit = 0, kover = 0;
        if (t) for (int i = 0; i < 1024; i++) {
            double z = zbit(ks[i], N);
            if (fabs(z) > kmax) { kmax = fabs(z); kbit = i; }
            kover += fabs(z) > zt;
        }
        int f = cover + mover + kover + (int)col;
        if (!ctrl) flags += f;
        printf("%-8s cross max|z| %.3f (A%d,B%d) over %d; diagonal (dtag) max|z| %.3f over %d; marginals max|z| %.3f over %d; ",
               TN[t], cmax, ci, cj, cover, dmax, diag_over, mmax, mover);
        if (t) printf("keystream diff max|z| %.3f (%s) over %d; ", kmax, loc(kbit), kover);
        printf("tag64 collisions %llu%s\n", (unsigned long long)col, f ? "  FLAG" : "");
        free(cross);
    }
    printf("# R=%d flagged %d%s (%.1f s)\n", R, flags, ctrl ? " (control, not counted)" : "", omp_get_wtime() - t0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 2 && !strcmp(argv[1], "thresholds")) { thresholds(); return 0; }
    int lg = argc > 3 ? atoi(argv[3]) : 18;
    if (argc >= 3 && !strcmp(argv[1], "diff")) return run_diff(atoi(argv[2]), lg);
    if (argc >= 3 && !strcmp(argv[1], "misuse")) return run_misuse(atoi(argv[2]), lg);
    if (argc >= 3 && !strcmp(argv[1], "domain")) return run_domain(atoi(argv[2]), lg);
    fprintf(stderr, "usage: %s diff|misuse|domain R [log2N] | thresholds | --dump\n", argv[0]);
    return 2;
}
