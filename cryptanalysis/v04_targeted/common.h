/* PLAQUE-256 v0.4.0 targeted 1 h battery: shared V04_Y2 row, permutation,
 * packet and RNG code. SPDX-License-Identifier: MIT
 *
 * V04_Y2 row (SPEC.md section 2, ref/plaque256_ref.py), rc = 65 + 4r + j,
 * k = T[r & 7] + PHI * rc, i(x) = ((x ^ rc) * PHI) >> 27:
 *   a' = a + ror32(k + d + c, ((d + c + rc) * PHI) >> 27)
 *   b' = b + ror32(k + a' + d, i(a'))
 *   c' = c + rev32(b') + a'
 *   d' = d ^ ror32(k + c' + a', i(c'))
 * Round: rows j = 0..3, then new[i] = old[ORDER[i]]; R rounds run
 * r = R-1 .. 0, so perm(s, R) == ref.permute(block, R).
 *
 * Packets use a rounds per step (a = 8 is the profile "normal"); the magic
 * stays "PLQ4-n08" for every a, so a reduced packet equals ref._packet with
 * PROFILES["normal"] = (a, b"PLQ4-n08").
 *
 * Every random word comes from mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN):
 * counter based, independent of the thread count.
 */
#ifndef V04T_COMMON_H
#define V04T_COMMON_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t W;
typedef uint64_t U64;

#define PHI 0x9E3779B9u
#define GOLDEN 0x9E3779B97F4A7C15ULL
#define AUDIT_SEED 0x20261224ULL

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};
static const int ORDER[16] = {7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9};

static inline W ror32(W v, unsigned i) { i &= 31u; return (v >> i) | (v << ((0u - i) & 31u)); }
static inline W rev32(W v) {
    return (v >> 24) | ((v >> 8) & 0xff00u) | ((v << 8) & 0xff0000u) | (v << 24);
}

/* one V04_Y2 row with round constant rc and key word k */
static inline void row_y2(W p[4], W rc, W k) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    a += ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
    b += ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
    c += rev32(b) + a;
    d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
    p[0] = a; p[1] = b; p[2] = c; p[3] = d;
}
static inline W rc_of(int r, int j) { return (W)(65 + 4 * r + j); }
static inline W k_of(int r, int j) { return T_TAB[r & 7] + PHI * rc_of(r, j); }

static inline void perm(W s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        W t[16];
        for (int j = 0; j < 4; j++) row_y2(s + 4 * j, rc_of(r, j), k_of(r, j));
        for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
        memcpy(s, t, sizeof t);
    }
}

static inline U64 mix64(U64 z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static U64 g_seed = AUDIT_SEED;
static inline U64 rnd(U64 stream, U64 i) { return mix64(mix64(g_seed ^ stream) + (i + 1) * GOLDEN); }
static inline void rnd_words(U64 stream, U64 n, W *s, int nw) {   /* nw even */
    for (int t = 0; t < nw / 2; t++) {
        U64 x = rnd(stream, (U64)(nw / 2) * n + t);
        s[2 * t] = (W)x; s[2 * t + 1] = (W)(x >> 32);
    }
}

/* ---- packet with a rounds per step ------------------------------------- */
/* key: 8 words (key bytes little endian), nonce: 3 words */
static inline void step_w(W s[16], W mark, int a) { s[15] ^= mark; perm(s, a); }
static inline void init_s1(const W key[8], const W nonce[3], int a, W s[16]) {
    static const W magic0 = 0x34514C50u, magic1 = 0x38306E2Du;   /* "PLQ4" "-n08" */
    s[0] = magic0; s[1] = magic1; s[2] = 0; s[3] = 0;
    s[4] = nonce[0]; s[5] = nonce[1]; s[6] = nonce[2]; s[7] = 0;
    for (int i = 0; i < 8; i++) s[8 + i] = key[i];
    for (int i = 0; i < 8; i++) s[i] += ror32(s[i + 8], 13);       /* premix */
    step_w(s, 0x71, a);
}
/* tag words (8) of seal(key, nonce, "", "") given S1 */
static inline void tag_empty(const W key[8], const W s1[16], int a, W tag[8]) {
    W s[16]; memcpy(s, s1, sizeof s);
    for (int i = 0; i < 8; i++) s[8 + i] ^= key[i];
    s[0] ^= 1;
    step_w(s, 0x74, a);
    s[0] ^= 1;
    for (int i = 0; i < 8; i++) s[8 + i] ^= key[i];
    step_w(s, 0x76, a);
    for (int i = 0; i < 8; i++) tag[i] = s[8 + i] ^ key[i];
}

/* --dump: vectors for cryptanalysis/v04_targeted/check_ref.py */
static void dump_vectors(void) {
    for (int R = 1; R <= 8; R++)
        for (int n = 0; n < 4; n++) {
            W s[16]; rnd_words(0xD0D0D0D0ULL, (U64)(R * 4 + n), s, 16);
            printf("perm %d", R);
            for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
            perm(s, R);
            for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
            printf("\n");
        }
    const int as[5] = {2, 3, 4, 5, 8};
    for (int ai = 0; ai < 5; ai++)
        for (int n = 0; n < 4; n++) {
            W key[8], nonce[4], s1[16], tag[8];
            rnd_words(0xD1D1D1D1ULL, (U64)(ai * 8 + n), key, 8);
            rnd_words(0xD2D2D2D2ULL, (U64)(ai * 8 + n), nonce, 4);
            init_s1(key, nonce, as[ai], s1);
            tag_empty(key, s1, as[ai], tag);
            printf("packet %d", as[ai]);
            for (int i = 0; i < 8; i++) printf(" %08x", key[i]);
            for (int i = 0; i < 3; i++) printf(" %08x", nonce[i]);
            for (int i = 0; i < 16; i++) printf(" %08x", s1[i]);
            for (int i = 0; i < 8; i++) printf(" %08x", tag[i]);
            printf("\n");
        }
}
#endif
