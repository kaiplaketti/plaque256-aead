/* PLAQUE-256 v0.4.0 round 5-6 part 2 (cryptanalysis/v04_round56_part2/PREREG.md):
 * shared V04_Y2 row, permutation and its inverse, counter-based RNG,
 * bit-sliced counters and the Bonferroni thresholds (copied from
 * cryptanalysis/v04_round56/common.h; seed 0x20261225; round-indexed
 * round_fwd / round_inv added).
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
 * Little-endian host only.
 *
 * Every random word comes from mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN):
 * counter based, independent of the thread count.
 */
#ifndef V0456B_COMMON_H
#define V0456B_COMMON_H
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
#define AUDIT_SEED 0x20261225ULL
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

/* one round r forward (rows with rc(r, j), then routing) and its inverse */
static inline void round_fwd(W s[16], int r) {
    W t[16];
    for (int j = 0; j < 4; j++) row_y2(s + 4 * j, rc_of(r, j), k_of(r, j));
    for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
    memcpy(s, t, sizeof t);
}
static inline void round_inv(W s[16], int r) {
    W t[16];
    for (int i = 0; i < 16; i++) t[ORDER[i]] = s[i];
    for (int j = 0; j < 4; j++) row_y2_inv(t + 4 * j, rc_of(r, j), k_of(r, j));
    memcpy(s, t, sizeof t);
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

/* ---- --dump: vectors for cryptanalysis/v04_round56_part2/check_ref.py ----------- */
/* perm x -> y for R = 1..12 (4 blocks each), inv y -> x' = perm_inv(y) for the
 * same y, and the count of round trips perm_inv(perm(x)) ^ x != 0 over
 * 12 x 256 more blocks. */
__attribute__((unused)) static void dump_vectors(void) {
    int bad = 0;
    for (int R = 1; R <= 12; R++)
        for (int n = 0; n < 4; n++) {
            U64 q[8]; rnd_u64(0xD0D0D0D0ULL, (U64)(R * 4 + n), q, 8);
            W s[16]; memcpy(s, q, 64);
            printf("perm %d", R);
            for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
            perm(s, R);
            for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
            printf("\n");
            U64 q2[8]; rnd_u64(0xD6D6D6D6ULL, (U64)(R * 4 + n), q2, 8);
            W y[16]; memcpy(y, q2, 64);
            printf("inv %d", R);
            for (int i = 0; i < 16; i++) printf(" %08x", y[i]);
            perm_inv(y, R);
            for (int i = 0; i < 16; i++) printf(" %08x", y[i]);
            printf("\n");
        }
    for (int R = 1; R <= 12; R++)
        for (int n = 0; n < 256; n++) {
            U64 q[8]; rnd_u64(0xD3D3D3D3ULL, (U64)(R * 256 + n), q, 8);
            W s[16], s0[16]; memcpy(s, q, 64); memcpy(s0, s, 64);
            perm(s, R); perm_inv(s, R);
            W x = 0; for (int i = 0; i < 16; i++) x |= s[i] ^ s0[i];
            bad += x != 0;
        }
    printf("roundtrip %d\n", bad);
}
#endif
