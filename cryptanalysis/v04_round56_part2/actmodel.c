/* PLAQUE-256 v0.4.0 round 5-6 part 2, test C1 engine 2: activity-set model
 * (miss-in-the-middle with exact relational propagation of word-activity
 * masks) and its empirical verification.  PREREG.md section C1.
 * SPDX-License-Identifier: MIT
 *
 * A state is the SET of possible 16-bit activity masks (bit w = word w has a
 * nonzero XOR difference), stored as a 65 536-bit bitset.  One round:
 * row j's nibble n is replaced by every o in T[n] (logs/C1_rowtable.txt from
 * rowtable.py), rows one after another (exact relational image), then the
 * g2_best routing new[i] = old[ORDER[i]].  Backward uses Ti[o] = {n : o in T[n]}.
 * reach_R(p) = image of {p} after R rounds;  (p, q) is impossible for R rounds
 * iff q not in reach_R(p) (equivalently F_t(p) and B_{R-t}(q) are disjoint).
 *
 *   rowcheck TABLE [log2N]   empirical check of T: for every nonzero input
 *                            nibble, N row evaluations (random words, random
 *                            nonzero differences in the active words, sample i
 *                            uses type i mod 4: random, random, one random bit,
 *                            0x80000000; round
 *                            constants of r = 0..11, j = 0..3): every observed
 *                            output nibble must be in T (violations), and the
 *                            observed set is printed (tightness).
 *   search TABLE SEL         inputs: all 39 203 masks with 1..8 active words.
 *                            Per R = 5..8: impossible nonzero outputs; rate
 *                            analysis (inputs inside w0..w7): impossible outputs
 *                            inside w0..w7 (capacity difference 0) and
 *                            impossible observable rate patterns (projection
 *                            mask & 0xff over the reach set, capacity free).
 *                            Writes the verification selection SEL.
 *   verify TABLE SEL         for every selected forward state F_t(p), backward
 *                            state B_s(q) and end-to-end item: 10^6 pairs on the
 *                            real permutation; a pair whose activity mask is not
 *                            in the predicted set (or, end to end, reaches an
 *                            impossible output) is a violation.  Mutation
 *                            control: the 20 first forward states with their
 *                            most frequent observed mask removed must flag.
 *   --dump
 * RNG streams: rowcheck 0x5243<<48 | n;  verify 0x5646<<48 | kind<<44 | R<<36 | t<<32 | mask.
 */
#include "common.h"

#define NB 1024              /* 65536 bits */
#define NVER 1000000ULL
typedef struct { U64 b[NB]; } Set;
static uint16_t T[16], TI[16];
static uint16_t PM[65536], PMI[65536];

static int load_table(const char *path) {
    FILE *f = fopen(path, "r"); if (!f) { perror(path); return -1; }
    char line[512]; int n = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned i, m;
        if (sscanf(line, "T %u %x", &i, &m) == 2 && i < 16) { T[i] = (uint16_t)m; n++; }
    }
    fclose(f);
    memset(TI, 0, sizeof TI);
    for (int i = 0; i < 16; i++) for (int o = 0; o < 16; o++) if ((T[i] >> o) & 1) TI[o] |= (uint16_t)(1u << i);
    for (unsigned m = 0; m < 65536; m++) {
        unsigned p = 0, q = 0;
        for (int i = 0; i < 16; i++) { p |= ((m >> ORDER[i]) & 1u) << i; q |= ((m >> i) & 1u) << ORDER[i]; }
        PM[m] = (uint16_t)p; PMI[m] = (uint16_t)q;
    }
    return n == 16 ? 0 : -1;
}
static inline void set_clear(Set *s) { memset(s->b, 0, sizeof s->b); }
static inline void set_add(Set *s, unsigned m) { s->b[m >> 6] |= 1ULL << (m & 63); }
static inline int set_has(const Set *s, unsigned m) { return (s->b[m >> 6] >> (m & 63)) & 1; }
static U64 set_count(const Set *s) { U64 c = 0; for (int i = 0; i < NB; i++) c += __builtin_popcountll(s->b[i]); return c; }
static int set_disjoint(const Set *a, const Set *b) { for (int i = 0; i < NB; i++) if (a->b[i] & b->b[i]) return 0; return 1; }

/* one round forward (dir 0) or backward (dir 1): in -> out, tmp scratch */
static void step(const Set *in, Set *out, Set *tmp, int dir) {
    const uint16_t *TT = dir ? TI : T;
    Set *a = tmp, *b = out;
    if (dir) {   /* backward: inverse routing first */
        set_clear(a);
        for (int i = 0; i < NB; i++) { U64 v = in->b[i]; while (v) { int k = __builtin_ctzll(v); v &= v - 1; set_add(a, PMI[64 * i + k]); } }
    } else memcpy(a->b, in->b, sizeof a->b);
    for (int j = 0; j < 4; j++) {
        set_clear(b);
        for (int i = 0; i < NB; i++) {
            U64 v = a->b[i];
            while (v) {
                int k = __builtin_ctzll(v); v &= v - 1;
                unsigned m = 64u * (unsigned)i + (unsigned)k, n = (m >> (4 * j)) & 15u, base = m & ~(15u << (4 * j));
                unsigned os = TT[n];
                while (os) { unsigned o = (unsigned)__builtin_ctz(os); os &= os - 1; set_add(b, base | (o << (4 * j))); }
            }
        }
        Set *t = a; a = b; b = t;
    }
    if (dir) { if (a != out) memcpy(out->b, a->b, sizeof out->b); }
    else {
        set_clear(b);
        for (int i = 0; i < NB; i++) { U64 v = a->b[i]; while (v) { int k = __builtin_ctzll(v); v &= v - 1; set_add(b, PM[64 * i + k]); } }
        if (b != out) memcpy(out->b, b->b, sizeof out->b);
    }
}
/* image of {m0} after t rounds in direction dir */
static void reach(unsigned m0, int t, int dir, Set *out) {
    Set *x = malloc(sizeof(Set)), *y = malloc(sizeof(Set));
    set_clear(out); set_add(out, m0);
    for (int r = 0; r < t; r++) { step(out, x, y, dir); memcpy(out->b, x->b, sizeof out->b); }
    free(x); free(y);
}

/* ---- rowcheck ---------------------------------------------------------------- */
static int run_rowcheck(int lg) {
    U64 N = 1ULL << lg; int viol = 0;
    printf("# rowcheck N=2^%d per nonzero input nibble (bit h = word h of the row: a, b, c, d)\n", lg);
    for (unsigned n = 1; n < 16; n++) {
        U64 seen[16] = {0};
#pragma omp parallel
        {
            U64 ls[16] = {0};
#pragma omp for schedule(static)
            for (U64 i = 0; i < N; i++) {
                U64 q[4]; rnd_u64((0x5243ULL << 48) | n, i, q, 4);
                W x[4] = {(W)q[0], (W)(q[0] >> 32), (W)q[1], (W)(q[1] >> 32)}, y[4];
                for (int h = 0; h < 4; h++) {
                    W dlt = 0;
                    if ((n >> h) & 1) {
                        U64 z = q[2 + h / 2];
                        switch (i & 3) {   /* difference type: random, random, one random bit, MSB */
                        case 2: dlt = 1u << ((z >> (8 * h)) & 31); break;
                        case 3: dlt = 0x80000000u; break;
                        default: dlt = (W)(z >> (32 * (h % 2))); if (!dlt) dlt = 1;
                        }
                    }
                    y[h] = x[h] ^ dlt;
                }
                int r = (int)((q[3] >> 40) % 12), j = (int)((q[3] >> 48) % 4);
                row_y2(x, rc_of(r, j), k_of(r, j)); row_y2(y, rc_of(r, j), k_of(r, j));
                unsigned o = 0; for (int h = 0; h < 4; h++) o |= (unsigned)((x[h] ^ y[h]) != 0) << h;
                ls[o]++;
            }
#pragma omp critical
            for (int o = 0; o < 16; o++) seen[o] += ls[o];
        }
        unsigned obs = 0; int v = 0;
        for (int o = 0; o < 16; o++) if (seen[o]) { obs |= 1u << o; if (!((T[n] >> o) & 1)) v++; }
        viol += v;
        printf("in %2u: T %04x observed %04x violations %d  counts:", n, T[n], obs, v);
        for (int o = 0; o < 16; o++) if ((T[n] >> o) & 1) printf(" %d:%llu", o, (unsigned long long)seen[o]);
        printf("\n");
    }
    printf("# rowcheck violations %d\n", viol);
    return 0;
}

/* ---- search -------------------------------------------------------------------- */
#define RMIN 5
#define RMAX 8
static int run_search(const char *selpath) {
    static unsigned inputs[40000]; int ni = 0;
    for (unsigned m = 1; m < 65536; m++) { int pc = __builtin_popcount(m); if (pc >= 1 && pc <= 8) inputs[ni++] = m; }
    printf("# search: %d input masks (1..8 active words), R = %d..%d\n", ni, RMIN, RMAX);
    /* per input and R: impossible outputs (nonzero), with <= 8 words, rate stats */
    static U64 imp[40000][RMAX + 1], imp8[40000][RMAX + 1];
    static int rimp[40000][RMAX + 1], robs[40000][RMAX + 1], satd[40000];
    double t0 = omp_get_wtime();
#pragma omp parallel
    {
        Set *s = malloc(sizeof(Set)), *x = malloc(sizeof(Set)), *y = malloc(sizeof(Set));
#pragma omp for schedule(dynamic, 16)
        for (int k = 0; k < ni; k++) {
            set_clear(s); set_add(s, inputs[k]);
            satd[k] = 99;
            for (int r = 1; r <= RMAX; r++) {
                if (satd[k] == 99) {
                    step(s, x, y, 0); memcpy(s->b, x->b, sizeof s->b);
                    if (set_count(s) == 65535 && !set_has(s, 0)) satd[k] = r;
                }
                if (r < RMIN) continue;
                U64 c = 0, c8 = 0;
                int ri = 0, ro = 0;
                unsigned char proj[256] = {0};
                for (unsigned m = 1; m < 65536; m++) {
                    if (!set_has(s, m)) { c++; if (__builtin_popcount(m) <= 8) c8++; if (m < 256) ri++; }
                    else proj[m & 255] = 1;
                }
                for (int r8 = 0; r8 < 256; r8++) ro += !proj[r8];
                imp[k][r] = c; imp8[k][r] = c8; rimp[k][r] = ri; robs[k][r] = ro;
            }
        }
        free(s); free(x); free(y);
    }
    int hist[100] = {0};
    for (int k = 0; k < ni; k++) hist[satd[k]]++;
    printf("# saturation depth (reach = all 65535 nonzero masks) histogram:");
    for (int d = 0; d < 100; d++) if (hist[d]) printf(" %s%d:%d", d == 99 ? ">" : "", d == 99 ? RMAX : d, hist[d]);
    printf("  (%.1f s)\n", omp_get_wtime() - t0);
    FILE *sel = fopen(selpath, "w");
    for (int R = RMIN; R <= RMAX; R++) {
        U64 tot = 0, tot8 = 0; int np = 0, npw[9] = {0}, nrate_in = 0, nri = 0, nro = 0; U64 rimp_tot = 0, robs_tot = 0;
        unsigned maxp = 0; U64 maxc = 0;
        for (int k = 0; k < ni; k++) {
            if (imp[k][R]) { np++; npw[__builtin_popcount(inputs[k])]++; }
            tot += imp[k][R]; tot8 += imp8[k][R];
            if (imp[k][R] > maxc) { maxc = imp[k][R]; maxp = inputs[k]; }
            if (inputs[k] < 256) { nrate_in++; if (rimp[k][R]) nri++; if (robs[k][R]) nro++; rimp_tot += rimp[k][R]; robs_tot += robs[k][R]; }
        }
        printf("R=%d: inputs with impossible outputs %d / %d; impossible (p, q) pairs %llu (q with <= 8 words: %llu); max %llu for p=%04x\n",
               R, np, ni, (unsigned long long)tot, (unsigned long long)tot8, (unsigned long long)maxc, maxp);
        printf("  by input weight:"); for (int w = 1; w <= 8; w++) printf(" %d:%d", w, npw[w]); printf("\n");
        printf("  rate: %d inputs inside w0..w7; with an impossible output inside w0..w7 (capacity diff 0): %d (pairs %llu); "
               "with an impossible observable rate pattern (capacity free): %d (patterns %llu)\n",
               nrate_in, nri, (unsigned long long)rimp_tot, nro, (unsigned long long)robs_tot);
        /* examples */
        int ex = 0;
        for (int k = 0; k < ni && ex < 8; k++) if (imp[k][R] && __builtin_popcount(inputs[k]) >= 3) {
            printf("  e.g. p=%04x (%d words): %llu impossible outputs\n", inputs[k], __builtin_popcount(inputs[k]), (unsigned long long)imp[k][R]); ex++; }
        /* selection for verification (PREREG C1.4): R = 6 IDs and rate-restricted R = 5 IDs */
        if (R == 5 || R == 6) {
            int cnt = 0;
            for (int k = 0; k < ni && cnt < 200; k++) {
                int want = R == 6 ? imp[k][R] != 0 : (inputs[k] < 256 && (rimp[k][R] || robs[k][R]));
                if (want) { fprintf(sel, "%d %u\n", R, inputs[k]); cnt++; }
            }
            printf("  selected for verification: %d input patterns (cap 200, ascending mask order)\n", cnt);
        }
    }
    fclose(sel);
    return 0;
}

/* ---- verify -------------------------------------------------------------------- */
static inline void rand_diff(unsigned mask, U64 stream, U64 i, W d[16]) {
    for (int w = 0; w < 16; w++) {
        d[w] = 0;
        if ((mask >> w) & 1) { W v = (W)rnd(stream ^ 0x5555ULL, 16 * i + (U64)w); d[w] = v ? v : 1; }
    }
}
static inline unsigned act(const W x[16], const W y[16]) {
    unsigned m = 0; for (int w = 0; w < 16; w++) m |= (unsigned)(x[w] != y[w]) << w; return m;
}
/* sample NVER pairs: kind 0 forward t rounds of the R-round perm (rounds R-1..R-t),
 * kind 1 backward s rounds (perm_inv rounds 0..s-1), kind 2 forward all R rounds;
 * count pairs whose mask is outside S (kind 0, 1) or inside the impossible set (kind 2:
 * S = reach_R, violation = mask not in S).  hist (optional) gets mask counts. */
static U64 sample(int kind, int R, int t, unsigned m0, const Set *S, U64 *hist) {
    U64 stream = (0x5646ULL << 48) | ((U64)kind << 44) | ((U64)R << 36) | ((U64)t << 32) | m0, viol = 0;
#pragma omp parallel for schedule(static) reduction(+ : viol)
    for (U64 i = 0; i < NVER; i++) {
        U64 q[8]; rnd_u64(stream, i, q, 8);
        W x[16], y[16], d[16]; memcpy(x, q, 64);
        rand_diff(m0, stream, i, d);
        for (int w = 0; w < 16; w++) y[w] = x[w] ^ d[w];
        if (kind == 0) { for (int r = R - 1; r >= R - t; r--) { round_fwd(x, r); round_fwd(y, r); } }
        else if (kind == 1) { for (int r = 0; r < t; r++) { round_inv(x, r); round_inv(y, r); } }
        else { perm(x, R); perm(y, R); }
        unsigned m = act(x, y);
        viol += !set_has(S, m);
        if (hist) {
#pragma omp atomic
            hist[m]++;
        }
    }
    return viol;
}
static int run_verify(const char *selpath) {
    FILE *f = fopen(selpath, "r"); if (!f) { perror(selpath); return 2; }
    int R; unsigned p; U64 nst = 0, nviol = 0, ne2e = 0, e2eviol = 0, nb = 0, bviol = 0;
    int nmut = 0, mutflag = 0;
    Set *F = malloc(sizeof(Set)), *B = malloc(sizeof(Set)), *X = malloc(sizeof(Set));
    U64 *hist = calloc(65536, sizeof(U64));
    double t0 = omp_get_wtime();
    while (fscanf(f, "%d %u", &R, &p) == 2) {
        int t = R / 2, s = R - t;
        reach(p, t, 0, F);
        memset(hist, 0, 65536 * sizeof(U64));
        U64 v = sample(0, R, t, p, F, nmut < 20 ? hist : 0);
        nst++; nviol += v;
        if (v) printf("VIOLATION F R=%d t=%d p=%04x: %llu\n", R, t, p, (unsigned long long)v);
        if (nmut < 20) {   /* mutation control: drop the most frequent observed mask */
            unsigned best = 0; for (unsigned m = 1; m < 65536; m++) if (hist[m] > hist[best]) best = m;
            memcpy(X->b, F->b, sizeof X->b); X->b[best >> 6] &= ~(1ULL << (best & 63));
            U64 mv = sample(0, R, t, p, X, 0);
            mutflag += mv > 0; nmut++;
            printf("mutation F R=%d p=%04x drop %04x (seen %llu): violations %llu\n", R, p, best,
                   (unsigned long long)hist[best], (unsigned long long)mv);
        }
        /* end to end: q not in reach_R(p) never reached */
        reach(p, R, 0, X);
        U64 ev = sample(2, R, R, p, X, 0); ne2e++; e2eviol += ev;
        if (ev) printf("VIOLATION e2e R=%d p=%04x: %llu\n", R, p, (unsigned long long)ev);
        /* backward states: up to 3 impossible outputs q per p (smallest masks), B_s(q) must be disjoint from F */
        int nq = 0;
        for (unsigned q = 1; q < 65536 && nq < 3; q++) {
            if (set_has(X, q)) continue;
            if (R == 5 && p < 256 && q >= 256) continue;   /* rate-restricted R = 5: q inside w0..w7 */
            reach(q, s, 1, B);
            if (!set_disjoint(F, B)) { printf("MODEL INCONSISTENT R=%d p=%04x q=%04x\n", R, p, q); nviol++; }
            U64 bv = sample(1, R, s, q, B, 0); nb++; bviol += bv; nq++;
            if (bv) printf("VIOLATION B R=%d s=%d q=%04x: %llu\n", R, s, q, (unsigned long long)bv);
        }
    }
    fclose(f);
    printf("# verify: forward states %llu violations %llu; backward states %llu violations %llu; "
           "end-to-end %llu violations %llu; mutation control %d / %d flagged (%.1f s)\n",
           (unsigned long long)nst, (unsigned long long)nviol, (unsigned long long)nb, (unsigned long long)bviol,
           (unsigned long long)ne2e, (unsigned long long)e2eviol, mutflag, nmut, omp_get_wtime() - t0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc < 3 || load_table(argv[2])) { fprintf(stderr, "usage: %s rowcheck|search|verify TABLE [...] | --dump\n", argv[0]); return 2; }
    if (!strcmp(argv[1], "rowcheck")) return run_rowcheck(argc > 3 ? atoi(argv[3]) : 24);
    if (!strcmp(argv[1], "search") && argc > 3) return run_search(argv[3]);
    if (!strcmp(argv[1], "verify") && argc > 3) return run_verify(argv[3]);
    return 2;
}
