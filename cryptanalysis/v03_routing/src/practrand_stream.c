/* PLAQUE-256 v0.3 routing study: counter-mode permutation stream for PractRand.
 * Round function bit-exact with src/plaque256_perm.c / src/ref.py (countdown
 * r = R-1..0, rc = 65+4r+j, k = T_TAB[r&7] + PHI*rc), routing new[i] = old[pi[i]].
 * Initial states follow cryptanalysis/koe164_keystream.c "perm*" modes:
 *   perm       : st[i] = 0x9e3779b9*(i+1)+0x1234567, st[0..1] = LE64 counter, 64 B out
 *   perm32     : as perm, first 32 B out
 *   permw8     : as perm, st[0] = 0x01234567, st[8] = (u32)counter
 *   permzero   : all zero, st[0] = (u32)counter
 *   permspread : splitmix64 chain from counter
 * Usage: practrand_stream MODE PI ROUNDS TOTAL_BYTES | RNG_test stdin64 ...
 * Build: gcc -O3 -o practrand_stream cryptanalysis/v03_routing/src/practrand_stream.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t W;
static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};
static inline W ror32(W v, unsigned i) { i &= 31u; return (v >> i) | (v << ((0u - i) & 31u)); }

static void perm(W s[16], int rounds, const int pi[16]) {
    for (int r = rounds - 1; r >= 0; r--) {
        for (int j = 0; j < 4; j++) {
            W *p = s + 4 * j;
            W rc = (W)(65 + 4 * r + j);
            W k = T_TAB[r & 7] + 0x9E3779B9u * rc;
            p[0] ^= p[3] ^ rc;
            p[1] += ror32(k + p[0] + p[3], ((p[0] ^ rc) * 0x9E3779B9u) >> 27);
            p[2] ^= p[1];
            p[3] ^= ror32(k + p[2] + p[0], ((p[2] ^ rc) * 0x9E3779B9u) >> 27);
        }
        W t[16];
        for (int i = 0; i < 16; i++) t[i] = s[pi[i]];
        memcpy(s, t, sizeof t);
    }
}

static int parse_pi(const char *str, int pi[16]) {
    int n = 0, seen[16] = {0};
    const char *p = str;
    while (*p && n < 16) {
        while (*p == ',' || *p == ' ' || *p == '[' || *p == ']') p++;
        if (!*p) break;
        char *e; long v = strtol(p, &e, 10);
        if (e == p || v < 0 || v > 15 || seen[v]) return 0;
        seen[v] = 1; pi[n++] = (int)v; p = e;
    }
    return n == 16;
}

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: %s MODE PI ROUNDS TOTAL_BYTES\n", argv[0]); return 2; }
    const char *mode = argv[1];
    int pi[16];
    if (!parse_pi(argv[2], pi)) { fprintf(stderr, "bad pi\n"); return 2; }
    int rounds = atoi(argv[3]);
    uint64_t total = strtoull(argv[4], 0, 10), done = 0, counter = 0;
    if (rounds < 1 || rounds > 12) { fprintf(stderr, "bad rounds\n"); return 2; }
    if (strcmp(mode, "perm") && strcmp(mode, "perm32") && strcmp(mode, "permw8") &&
        strcmp(mode, "permzero") && strcmp(mode, "permspread")) { fprintf(stderr, "bad mode\n"); return 2; }
    setvbuf(stdout, 0, _IOFBF, 1 << 20);
    while (done < total) {
        W st[16];
        for (int i = 0; i < 16; i++) st[i] = 0x9e3779b9u * (i + 1) + 0x1234567u;
        st[0] = (W)counter; st[1] = (W)(counter >> 32);
        if (!strcmp(mode, "permw8")) { st[0] = 0x01234567u; st[8] = (W)counter; }
        if (!strcmp(mode, "permzero")) { for (int i = 0; i < 16; i++) st[i] = 0; st[0] = (W)counter; }
        if (!strcmp(mode, "permspread")) {
            uint64_t z = counter + 0x9e3779b97f4a7c15ULL;
            for (int i = 0; i < 16; i++) {
                z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
                z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
                st[i] = (W)(z ^ (z >> 31));
            }
        }
        perm(st, rounds, pi);
        unsigned outn = !strcmp(mode, "perm32") ? 32 : 64;
        unsigned chunk = total - done < outn ? (unsigned)(total - done) : outn;
        if (fwrite(st, 1, chunk, stdout) != chunk) return 0;   /* reader closed */
        done += chunk;
        counter++;
    }
    fflush(stdout);
    return 0;
}
