/* PLAQUE-256 v0.4.0 deep 4-part battery (cryptanalysis/V04_DEEP_AUDIT.md):
 * shared V04_Y2 row, permutation and its inverse, the full AEAD packet,
 * counter-based RNG, bit-sliced counters and the Bonferroni thresholds.
 * SPDX-License-Identifier: MIT
 *
 * V04_Y2 row (ref/plaque256_ref.py), rc = 65 + 4r + j, k = T[r & 7] + PHI*rc,
 * i(x) = ((x ^ rc) * PHI) >> 27:
 *   a' = a + ror32(k + d + c, ((d + c + rc) * PHI) >> 27)
 *   b' = b + ror32(k + a' + d, i(a'))
 *   c' = c + rev32(b') + a'
 *   d' = d ^ ror32(k + c' + a', i(c'))
 * Round: rows j = 0..3, then new[i] = old[ORDER[i]]; R rounds run
 * r = R-1 .. 0, so perm(s, R) == ref.permute(block, R).
 *
 * seal_b() is ref._packet(..., decrypt=False) byte for byte, with R rounds per
 * step and an 8-byte magic: (8, "PLQ4-n08") is the profile "normal",
 * (12, "PLQ4-x12") the profile "extra_safe".  Little-endian host only.
 *
 * Every random word comes from mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN):
 * counter based, independent of the thread count.
 */
#ifndef V04D_COMMON_H
#define V04D_COMMON_H
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <omp.h>

#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "little-endian host required"
#endif

typedef uint32_t W;
typedef uint64_t U64;
typedef uint8_t U8;

#define PHI 0x9E3779B9u
#define GOLDEN 0x9E3779B97F4A7C15ULL
#define AUDIT_SEED 0x20261224ULL
#define ALPHA 0.01

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};
static const int ORDER[16] = {7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9};

static inline W ror32(W v, unsigned i) { i &= 31u; return (v >> i) | (v << ((0u - i) & 31u)); }
static inline W rev32(W v) {
    return (v >> 24) | ((v >> 8) & 0xff00u) | ((v << 8) & 0xff0000u) | (v << 24);
}
static inline W rc_of(int r, int j) { return (W)(65 + 4 * r + j); }
static inline W k_of(int r, int j) { return T_TAB[r & 7] + PHI * rc_of(r, j); }

static inline void row_y2(W p[4], W rc, W k) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    a += ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
    b += ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
    c += rev32(b) + a;
    d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
    p[0] = a; p[1] = b; p[2] = c; p[3] = d;
}
static inline void row_y2_inv(W p[4], W rc, W k) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
    c -= rev32(b) + a;
    b -= ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
    a -= ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
    p[0] = a; p[1] = b; p[2] = c; p[3] = d;
}
static inline void perm(W s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        W t[16];
        for (int j = 0; j < 4; j++) row_y2(s + 4 * j, rc_of(r, j), k_of(r, j));
        for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
        memcpy(s, t, sizeof t);
    }
}
static inline void perm_inv(W s[16], int rounds) {
    for (int r = 0; r < rounds; r++) {
        W t[16];
        for (int i = 0; i < 16; i++) t[ORDER[i]] = s[i];
        for (int j = 0; j < 4; j++) row_y2_inv(t + 4 * j, rc_of(r, j), k_of(r, j));
        memcpy(s, t, sizeof t);
    }
}

/* ---- RNG ----------------------------------------------------------------- */
static inline U64 mix64(U64 z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static inline U64 rnd(U64 stream, U64 i) { return mix64(mix64(AUDIT_SEED ^ stream) + (i + 1) * GOLDEN); }
/* nw 64-bit words of sample n of a stream */
static inline void rnd_u64(U64 stream, U64 n, U64 *out, int nw) {
    for (int t = 0; t < nw; t++) out[t] = rnd(stream, (U64)nw * n + (U64)t);
}

/* ---- AEAD packet (ref._packet, encrypt direction) ------------------------- */
typedef union { U8 b[64]; W w[16]; U64 q[8]; } State;
static const char MAGIC_N08[8] = {'P', 'L', 'Q', '4', '-', 'n', '0', '8'};
static const char MAGIC_X12[8] = {'P', 'L', 'Q', '4', '-', 'x', '1', '2'};

static inline void step_s(State *s, U8 mark, int R) { s->b[60] ^= mark; perm(s->w, R); }
static void seal_b(const U8 key[32], const U8 nonce[12], const U8 *ad, size_t adl,
                   const U8 *pt, size_t ptl, int R, const char magic[8], U8 *ct, U8 tag[32]) {
    State s;
    memcpy(s.b, magic, 8); memset(s.b + 8, 0, 8);
    memcpy(s.b + 16, nonce, 12); memset(s.b + 28, 0, 4);
    memcpy(s.b + 32, key, 32);
    for (int k = 0; k < 8; k++) s.w[k] += ror32(s.w[k + 8], 13);
    step_s(&s, 0x71, R);
    for (int i = 0; i < 32; i++) s.b[32 + i] ^= key[i];
    for (size_t j = 0; j < adl; j++) {
        s.b[j % 32] ^= ad[j];
        if (j % 32 == 31) step_s(&s, 0x73, R);
    }
    s.b[adl % 32] ^= 1;
    step_s(&s, 0x74, R);
    for (size_t j = 0; j < ptl; j++) {
        U8 c = pt[j] ^ s.b[j % 32];
        ct[j] = c; s.b[j % 32] = c;
        if (j % 32 == 31) step_s(&s, 0x75, R);
    }
    s.b[ptl % 32] ^= 1;
    for (int i = 0; i < 32; i++) s.b[32 + i] ^= key[i];
    U64 lens[2] = {(U64)adl, (U64)ptl};
    U8 lb[16]; memcpy(lb, lens, 16);
    for (int i = 0; i < 16; i++) s.b[32 + i] ^= lb[i];
    step_s(&s, 0x76, R);
    for (int i = 0; i < 32; i++) tag[i] = s.b[32 + i] ^ key[i];
}

/* ---- bit-sliced counters: nw 64-bit lanes, 6 levels, flush every 63 adds -- */
typedef struct { int nw, n; U64 *lv; U64 *cnt; } BS;
__attribute__((unused)) static void bs_init(BS *b, int nw) {
    b->nw = nw; b->n = 0;
    b->lv = calloc((size_t)nw * 6, sizeof(U64));
    b->cnt = calloc((size_t)nw * 64, sizeof(U64));
}
static void bs_flush(BS *b) {
    for (int w = 0; w < b->nw; w++)
        for (int k = 0; k < 6; k++) {
            U64 v = b->lv[6 * w + k];
            while (v) { b->cnt[64 * w + __builtin_ctzll(v)] += 1ULL << k; v &= v - 1; }
            b->lv[6 * w + k] = 0;
        }
    b->n = 0;
}
static inline void bs_add(BS *b, const U64 *x) {
    for (int w = 0; w < b->nw; w++) {
        U64 carry = x[w], *l = b->lv + 6 * w;
        for (int k = 0; k < 6 && carry; k++) { U64 t = l[k] & carry; l[k] ^= carry; carry = t; }
    }
    if (++b->n == 63) bs_flush(b);
}
__attribute__((unused)) static void bs_merge(BS *b, U64 *global) {    /* call inside omp critical */
    bs_flush(b);
    for (int i = 0; i < 64 * b->nw; i++) global[i] += b->cnt[i];
    free(b->lv); free(b->cnt);
}
/* z of a bit that is 1 in c of n samples, null p = 1/2 */
static inline double zbit(U64 c, U64 n) { return (2.0 * (double)c - (double)n) / sqrt((double)n); }

/* ---- Bonferroni thresholds (alpha = 0.01 per family) ----------------------- */
/* two-sided z with m * erfc(z / sqrt 2) = alpha */
__attribute__((unused)) static double bonf_z(double m) {
    double lo = 0, hi = 40;
    for (int i = 0; i < 200; i++) { double z = 0.5 * (lo + hi); if (m * erfc(z / sqrt(2.0)) > ALPHA) lo = z; else hi = z; }
    return hi;
}
/* log P(Bin(n, p) = k) */
static double lbinpmf(double n, double k, double p) {
    return lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1) + k * log(p) + (n - k) * log1p(-p);
}
/* smallest k with m * P(Bin(n, p) >= k) <= alpha_tail */
__attribute__((unused)) static int binom_upper_k(double m, int n, double p, double alpha_tail) {
    double tail = 0;
    for (int k = n; k >= 0; k--) {
        double t = tail + exp(lbinpmf(n, k, p));
        if (m * t > alpha_tail) return k + 1;
        tail = t;
    }
    return 0;
}
/* largest h with m * P(Bin(n, p) <= h) <= alpha_tail (-1 if none) */
__attribute__((unused)) static int binom_lower_h(double m, int n, double p, double alpha_tail) {
    double tail = 0;
    for (int h = 0; h <= n; h++) {
        tail += exp(lbinpmf(n, h, p));
        if (m * tail > alpha_tail) return h - 1;
    }
    return n;
}
/* smallest k with m * P(Poisson(lam) >= k) <= alpha */
__attribute__((unused)) static int poisson_k(double m, double lam) {
    double cdf = 0, pk = exp(-lam);
    for (int k = 0; k < 1000; k++) {
        if (m * (1.0 - cdf) <= ALPHA && k > 0) return k;
        cdf += pk; pk *= lam / (k + 1);
        if (1.0 - cdf < 1e-300) return k + 1;
    }
    return 1000;
}

/* ---- --dump: vectors for cryptanalysis/v04_deep/check_ref.py --------------- */
__attribute__((unused)) static void dump_vectors(void) {
    int inv_bad = 0;
    for (int R = 1; R <= 8; R++)
        for (int n = 0; n < 4; n++) {
            U64 q[8]; rnd_u64(0xD0D0D0D0ULL, (U64)(R * 4 + n), q, 8);
            W s[16]; memcpy(s, q, 64);
            W s0[16]; memcpy(s0, s, 64);
            printf("perm %d", R);
            for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
            perm(s, R);
            for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
            printf("\n");
            perm_inv(s, R);
            inv_bad += memcmp(s, s0, 64) != 0;
        }
    for (int R = 1; R <= 12; R++)
        for (int n = 0; n < 256; n++) {
            U64 q[8]; rnd_u64(0xD3D3D3D3ULL, (U64)(R * 256 + n), q, 8);
            W s[16], s0[16]; memcpy(s, q, 64); memcpy(s0, s, 64);
            perm(s, R); perm_inv(s, R);
            inv_bad += memcmp(s, s0, 64) != 0;
        }
    printf("inverse %d\n", inv_bad);
    static const int LENS[10][2] = {{0, 0}, {1, 0}, {0, 1}, {31, 33}, {32, 32}, {64, 96},
                                    {128, 128}, {100, 200}, {127, 129}, {255, 1}};
    static const int RS[6] = {3, 4, 5, 8, 8, 12};
    for (int ri = 0; ri < 6; ri++)
        for (int li = 0; li < 10; li++) {
            const char *mg = (ri == 4 || ri == 5) ? MAGIC_X12 : MAGIC_N08;
            int adl = LENS[li][0], ptl = LENS[li][1];
            U64 kq[4], nq[2], aq[32], pq[32];
            U64 id = (U64)(ri * 16 + li);
            rnd_u64(0xD1D1D1D1ULL, id, kq, 4); rnd_u64(0xD2D2D2D2ULL, id, nq, 2);
            rnd_u64(0xD4D4D4D4ULL, id, aq, 32); rnd_u64(0xD5D5D5D5ULL, id, pq, 32);
            U8 *key = (U8 *)kq, *nonce = (U8 *)nq, *ad = (U8 *)aq, *pt = (U8 *)pq;
            U8 ct[256], tag[32];
            seal_b(key, nonce, ad, (size_t)adl, pt, (size_t)ptl, RS[ri], mg, ct, tag);
            printf("seal %d %.8s ", RS[ri], mg);
            for (int i = 0; i < 32; i++) printf("%02x", key[i]);
            printf(" ");
            for (int i = 0; i < 12; i++) printf("%02x", nonce[i]);
            printf(" %d x", adl);
            for (int i = 0; i < adl; i++) printf("%02x", ad[i]);
            printf(" %d x", ptl);
            for (int i = 0; i < ptl; i++) printf("%02x", pt[i]);
            printf(" x");
            for (int i = 0; i < ptl; i++) printf("%02x", ct[i]);
            printf(" ");
            for (int i = 0; i < 32; i++) printf("%02x", tag[i]);
            printf("\n");
        }
}
#endif
