/* PLAQUE-256 v0.4.0 extra audit: shared permutation, packet and RNG code.
 * SPDX-License-Identifier: MIT
 *
 * V04_Y2 is the locked v0.4.0 row (SPEC.md section 2, ref/plaque256_ref.py):
 *   a' = a + ror32(k + d + c, ((d + c + rc) * PHI) >> 27)
 *   b' = b + ror32(k + a' + d, ((a' ^ rc) * PHI) >> 27)
 *   c' = c + rev32(b') + a'
 *   d' = d ^ ror32(k + c' + a', ((c' ^ rc) * PHI) >> 27)
 * V03 is the v0.3.0 row (branch v0.3-dev, ref/plaque256_ref.py), used only
 * as a comparison:
 *   a' = a ^ d ^ rc, b' as above, c' = c ^ b', d' as above.
 * Both use rc = 65 + 4r + j, k = T[r & 7] + PHI * rc, routing
 * new[i] = old[ORDER[i]], and the countdown r = R-1 .. 0, so a reduced
 * R-round permutation is ref.permute(block, R).
 *
 * Every random input is mix64(mix64(SEED ^ stream) + (i + 1) * GOLDEN):
 * counter based, so results do not depend on the thread count.
 */
#ifndef V04X_COMMON_H
#define V04X_COMMON_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t W;
typedef uint64_t U64;

#define PHI 0x9E3779B9u
#define GOLDEN 0x9E3779B97F4A7C15ULL
#define AUDIT_SEED 0x20261224ULL   /* locked seed of the extra audit */

enum { VAR_Y2 = 0, VAR_V03 = 1 };

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};
static const int ORDER[16] = {7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9};

static inline W ror32(W v, unsigned i) { i &= 31u; return (v >> i) | (v << ((0u - i) & 31u)); }
static inline W rev32(W v) {
    return (v >> 24) | ((v >> 8) & 0xff00u) | ((v << 8) & 0xff0000u) | (v << 24);
}

static inline void perm(int var, W s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        W t[16];
        for (int j = 0; j < 4; j++) {
            W rc = (W)(65 + 4 * r + j);
            W k = T_TAB[r & 7] + PHI * rc;
            W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
            if (var == VAR_Y2) a += ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
            else               a ^= d ^ rc;
            b += ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
            if (var == VAR_Y2) c += rev32(b) + a;
            else               c ^= b;
            d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
            s[4 * j] = a; s[4 * j + 1] = b; s[4 * j + 2] = c; s[4 * j + 3] = d;
        }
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
/* 512-bit random state number n of a stream */
static inline void rnd_state(U64 stream, U64 n, W s[16]) {
    for (int t = 0; t < 8; t++) {
        U64 x = rnd(stream, 8 * n + t);
        s[2 * t] = (W)x; s[2 * t + 1] = (W)(x >> 32);
    }
}

/* ---- packet (profile normal, 8 rounds, magic PLQ4-n08) ---------------- */
static inline void premix(W w[16]) { for (int k = 0; k < 8; k++) w[k] += ror32(w[k + 8], 13); }
static inline W ld32(const uint8_t *p) { return p[0] | (W)p[1] << 8 | (W)p[2] << 16 | (W)p[3] << 24; }
static inline void st32(uint8_t *p, W v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static inline void step_w(W s[16], uint8_t mark, int rounds) { s[15] ^= mark; perm(VAR_Y2, s, rounds); }
/* state after premix + step(0x71) */
static inline void init_s1(const uint8_t key[32], const uint8_t nonce[12], int rounds, W s[16]) {
    uint8_t raw[64] = {'P', 'L', 'Q', '4', '-', 'n', '0', '8'};
    memcpy(raw + 16, nonce, 12);
    memcpy(raw + 32, key, 32);
    for (int i = 0; i < 16; i++) s[i] = ld32(raw + 4 * i);
    premix(s);
    step_w(s, 0x71, rounds);
}
/* tag of seal(key, nonce, ad = "", plaintext = "") given the state after step(0x71) */
static inline void tag_empty(const uint8_t key[32], const W s1[16], int rounds, uint8_t tag[32]) {
    W s[16]; memcpy(s, s1, sizeof s);
    for (int i = 0; i < 8; i++) s[8 + i] ^= ld32(key + 4 * i);   /* inject(key) */
    s[0] ^= 1;                                                   /* s[0] ^= 1 (len(ad) = 0) */
    step_w(s, 0x74, rounds);
    s[0] ^= 1;                                                   /* s[0] ^= 1 (len(data) = 0) */
    for (int i = 0; i < 8; i++) s[8 + i] ^= ld32(key + 4 * i);   /* inject(key) */
    /* inject(pack("<QQ", 0, 0)) changes nothing */
    step_w(s, 0x76, rounds);
    for (int i = 0; i < 8; i++) st32(tag + 4 * i, s[8 + i] ^ ld32(key + 4 * i));
}

/* --dump: permutation vectors for cryptanalysis/v04_extra/check_ref.py */
static void dump_vectors(void) {
    for (int var = 0; var < 2; var++)
        for (int R = 1; R <= 8; R++)
            for (int n = 0; n < 4; n++) {
                W s[16]; rnd_state(0xD0D0D0D0ULL, (U64)(var * 64 + R * 4 + n), s);
                printf("perm %s %d", var == VAR_Y2 ? "Y2" : "V03", R);
                for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
                perm(var, s, R);
                for (int i = 0; i < 16; i++) printf(" %08x", s[i]);
                printf("\n");
            }
    for (int n = 0; n < 4; n++) {
        uint8_t key[32], nonce[12], tag[32]; W s1[16];
        for (int i = 0; i < 32; i++) key[i] = (uint8_t)rnd(0xD1D1D1D1ULL, (U64)(n * 64 + i));
        for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)rnd(0xD2D2D2D2ULL, (U64)(n * 64 + i));
        init_s1(key, nonce, 8, s1);
        tag_empty(key, s1, 8, tag);
        printf("packet ");
        for (int i = 0; i < 32; i++) printf("%02x", key[i]);
        printf(" ");
        for (int i = 0; i < 12; i++) printf("%02x", nonce[i]);
        printf(" ");
        for (int i = 0; i < 16; i++) printf("%08x", s1[i]);
        printf(" ");
        for (int i = 0; i < 32; i++) printf("%02x", tag[i]);
        printf("\n");
    }
}
#endif
