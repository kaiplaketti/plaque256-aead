/* cryptanalysis/v04_night/common.h
 * V04_Y2 permutation, its inverse, SplitMix64 and reference vectors.
 * Lines copied verbatim from cryptanalysis/v040_overnight.c (commit 08c5d29),
 * which is checked against ref/plaque256_ref.py at R = 4, 5, 8. */
#ifndef V04_NIGHT_COMMON_H
#define V04_NIGHT_COMMON_H
#include <stdint.h>
#include <string.h>

typedef uint32_t W;
typedef uint64_t U64;

#define PHI 0x9E3779B9u
static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};

static const int ORDER[16] = {7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9};
static int INV_ORDER[16];

static inline W ror32(W v, unsigned i) {
    i &= 31u;
    return (v >> i) | (v << ((0u - i) & 31u));
}

static inline W rev32(W v) {
    return (v >> 24) | ((v >> 8) & 0xff00u) | ((v << 8) & 0xff0000u) | (v << 24);
}

static void perm_fwd(W s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        for (int j = 0; j < 4; j++) {
            W rc = (W)(65 + 4 * r + j);
            W k = T_TAB[r & 7] + PHI * rc;
            W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
            a += ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
            b += ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
            c += rev32(b) + a;
            d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
            s[4 * j] = a; s[4 * j + 1] = b; s[4 * j + 2] = c; s[4 * j + 3] = d;
        }
        W t[16];
        for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
        memcpy(s, t, sizeof t);
    }
}

static void perm_inv(W s[16], int rounds) {
    for (int r = 0; r < rounds; r++) {
        W t[16];
        for (int i = 0; i < 16; i++) t[i] = s[INV_ORDER[i]];
        memcpy(s, t, sizeof t);
        for (int j = 0; j < 4; j++) {
            W rc = (W)(65 + 4 * r + j);
            W k = T_TAB[r & 7] + PHI * rc;
            W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
            d ^= ror32(k + c + a, ((c ^ rc) * PHI) >> 27);
            c -= rev32(b) + a;
            b -= ror32(k + a + d, ((a ^ rc) * PHI) >> 27);
            a -= ror32(k + d + c, ((d + c + rc) * PHI) >> 27);
            s[4 * j] = a; s[4 * j + 1] = b; s[4 * j + 2] = c; s[4 * j + 3] = d;
        }
    }
}


/* SplitMix64: output n of the generator seeded with x is mix64(x + n*G). */
#define GOLDEN 0x9E3779B97F4A7C15ULL
static inline U64 mix64(U64 z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}


static const W REF4[16] = {
    0x8450388bu, 0x067f1978u, 0x6eaeaf80u, 0xc8881414u, 0x1f3229f4u, 0xc99d6a21u,
    0xff713b14u, 0x62f87197u, 0x72a0eb8du, 0x4b4e6cf0u, 0x00d7b35eu, 0xa31d2a54u,
    0xd3d97018u, 0x98db0196u, 0x73f76efcu, 0x179c68d6u};
static const W REF5[16] = {
    0xeeae10c3u, 0x3cf3856eu, 0x0531a09eu, 0xd13fd789u, 0x1de2fb27u, 0xf6f60494u,
    0x31a40651u, 0x9b09b3beu, 0x31835214u, 0xf9e36369u, 0xce4858d5u, 0xeddbdd03u,
    0xd4de999du, 0xcb8cbc8au, 0xc2a0bf3bu, 0x0d67bc53u};
static const W REF8[16] = {
    0xca6c8a62u, 0xe38e4855u, 0x3e497767u, 0xb4494290u, 0x33c6d3bau, 0x0859d968u,
    0x8507bddfu, 0xb087481du, 0x4dd43379u, 0x749d5811u, 0x72eff924u, 0x50ac3287u,
    0xdca55a01u, 0x0713e11eu, 0x07ea703au, 0xb95b07a5u};

static void init_order(void) { for (int i = 0; i < 16; i++) INV_ORDER[ORDER[i]] = i; }

/* Returns 1 if perm_fwd matches the three reference vectors. */
static int ref_check(void) {
    const W *ref[3] = {REF4, REF5, REF8};
    const int rr[3] = {4, 5, 8};
    int ok = 1;
    for (int t = 0; t < 3; t++) {
        W s[16];
        for (int i = 0; i < 16; i++)
            s[i] = (W)(4 * i) | (W)(4 * i + 1) << 8 | (W)(4 * i + 2) << 16 | (W)(4 * i + 3) << 24;
        perm_fwd(s, rr[t]);
        ok &= memcmp(s, ref[t], sizeof s) == 0;
    }
    return ok;
}
#endif
