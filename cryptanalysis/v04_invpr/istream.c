/* cryptanalysis/v04_invpr/istream.c - input-layout variants of the v04_night
 * `inv` stream, for PractRand (PREREG.md).
 *
 *   istream BASE P R BYTES [WORD]
 *     BASE  orig: w[k] = 0x9e3779b9*(k+1) + 0x1234567 (v04_night/stream.c);
 *           s1, s2: w[k] = low 32 bits of mix64(SEEDx + (k+1)*GOLDEN)
 *     P     counter word 0..15: w[P] = i (32-bit block counter). For BASE orig
 *           and P = 0 also w[1] = i >> 32 = 0, i.e. exactly v04_night state_i.
 *     R     rounds of perm_inv
 *     WORD  -1 (default): all 16 output words (64 bytes / block, LE);
 *           0..15: only output word WORD (4 bytes / block, LE)
 *   istream selftest
 * Build: gcc -O3 -march=native -Wall -Wextra istream.c -o istream
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../v04_night/common.h"

#define SEED1 0x7630346900000001ULL   /* "v04i" || 1, fixed in PREREG.md */
#define SEED2 0x7630346900000002ULL

static W base[16];
static int P;

static int set_base(const char *b) {
    U64 seed;
    if (!strcmp(b, "orig")) { for (int k = 0; k < 16; k++) base[k] = 0x9e3779b9u * (W)(k + 1) + 0x1234567u; return 1; }
    if (!strcmp(b, "s1")) seed = SEED1; else if (!strcmp(b, "s2")) seed = SEED2; else return 0;
    for (int k = 0; k < 16; k++) base[k] = (W)mix64(seed + (U64)(k + 1) * GOLDEN);
    return 1;
}

static int orig_p0;
static void state_i(W st[16], U64 i) {
    memcpy(st, base, sizeof base);
    st[P] = (W)i;
    if (orig_p0) st[1] = (W)(i >> 32);
}

static void le(uint8_t *o, const W st[16]) {
    for (int k = 0; k < 16; k++) { o[4*k] = (uint8_t)st[k]; o[4*k+1] = (uint8_t)(st[k] >> 8);
                                   o[4*k+2] = (uint8_t)(st[k] >> 16); o[4*k+3] = (uint8_t)(st[k] >> 24); }
}

static int run(int R, U64 total, int word) {
    U64 done = 0, i = 0;
    uint8_t out[64];
    while (done < total) {
        W st[16]; state_i(st, i++);
        perm_inv(st, R);
        le(out, st);
        const uint8_t *b = word < 0 ? out : out + 4 * word;
        U64 n = word < 0 ? 64 : 4;
        if (total - done < n) n = total - done;
        if (fwrite(b, 1, (size_t)n, stdout) != n) return 0;
        done += n;
    }
    return 0;
}

static int selftest(void) {
    int ok = ref_check();
    printf("perm_fwd vs ref/plaque256_ref.py (R = 4, 5, 8): %s\n", ok ? "PASS" : "FAIL");
    /* orig, P = 0 must be v04_night state_i: w0 = i, w1 = 0 for i < 2^32 */
    set_base("orig"); P = 0; orig_p0 = 1;
    W st[16]; state_i(st, 5);
    int s_ok = st[0] == 5 && st[1] == 0 && st[2] == 0x9e3779b9u * 3u + 0x1234567u;
    printf("orig P=0 state = v04_night state_i: %s\n", s_ok ? "PASS" : "FAIL");
    for (int b = 0; b < 2; b++) {
        set_base(b ? "s2" : "s1");
        printf("%s base:", b ? "s2" : "s1");
        for (int k = 0; k < 16; k++) printf(" %08x", base[k]);
        printf("\n");
    }
    return ok && s_ok ? 0 : 1;
}

int main(int argc, char **argv) {
    init_order();
    if (argc >= 2 && !strcmp(argv[1], "selftest")) return selftest();
    if (argc < 5) { fprintf(stderr, "usage: %s orig|s1|s2 P R BYTES [WORD] | selftest\n", argv[0]); return 2; }
    if (!ref_check()) { fprintf(stderr, "reference check failed\n"); return 1; }
    if (!set_base(argv[1])) return 2;
    P = atoi(argv[2]); int R = atoi(argv[3]);
    U64 total = strtoull(argv[4], 0, 10);
    int word = argc > 5 ? atoi(argv[5]) : -1;
    if (P < 0 || P > 15 || word < -1 || word > 15) return 2;
    orig_p0 = !strcmp(argv[1], "orig") && P == 0;
    setvbuf(stdout, 0, _IOFBF, 1 << 20);
    return run(R, total, word);
}
