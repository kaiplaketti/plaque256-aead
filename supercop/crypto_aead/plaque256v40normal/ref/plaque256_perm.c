/* PLAQUE-256 / PLAKETTI-256 v0.4. Portable C99 V2 countdown permutation, v0.4 row:
 *   a' = a + ror32(k + d + c, ((d + c + rc) * PHI) >> 27)
 *   b' = b + ror32(k + a' + d, ((a' ^ rc) * PHI) >> 27)
 *   c' = c + rev32(b') + a'
 *   d' = d ^ ror32(k + c' + a', ((c' ^ rc) * PHI) >> 27)
 * Round index runs r = rounds-1 .. 0. Routing is new[i] = old[ORDER[i]] with
 * ORDER = (7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9). */
#include <stdint.h>
typedef uint32_t W;

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};
static inline W ror32(W v, unsigned i) {
    return (v >> i) | (v << ((0u - i) & 31u));
}
static inline W rev32(W x) {
    return x << 24 | (x & 0xff00u) << 8 | (x >> 8 & 0xff00u) | x >> 24;
}

void map119(W s[16], unsigned rounds) {
    for (int r = (int)rounds - 1; r >= 0; r--) {
        for (int j = 0; j < 4; j++) {
            W *p = s + 4 * j;
            W rc = (W)(65 + 4 * r + j);
            W k = T_TAB[r & 7] + 0x9E3779B9u * rc;
            W u = p[3] + p[2];
            p[0] += ror32(k + u, ((u + rc) * 0x9E3779B9u) >> 27);
            p[1] += ror32(k + p[0] + p[3], ((p[0] ^ rc) * 0x9E3779B9u) >> 27);
            p[2] += rev32(p[1]) + p[0];
            p[3] ^= ror32(k + p[2] + p[0], ((p[2] ^ rc) * 0x9E3779B9u) >> 27);
        }
        /* Two 8-cycles of new[i] = old[ORDER[i]]. */
        W t = s[0];
        s[0] = s[7];
        s[7] = s[1];
        s[1] = s[2];
        s[2] = s[8];
        s[8] = s[15];
        s[15] = s[9];
        s[9] = s[10];
        s[10] = t;
        t = s[3];
        s[3] = s[13];
        s[13] = s[6];
        s[6] = s[4];
        s[4] = s[11];
        s[11] = s[5];
        s[5] = s[14];
        s[14] = s[12];
        s[12] = t;
    }
}
