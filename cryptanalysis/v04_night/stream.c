/* cryptanalysis/v04_night/stream.c - byte streams for PractRand (v04_night).
 *
 *   stream fwd  R BYTES   perm_fwd(state_i, R), state as in CRYPTANALYSIS.md 9.3
 *   stream inv  R BYTES   perm_inv(state_i, R), same input states
 *   stream aead R BYTES   PLAQUE-256 seal, R rounds, 1024 zero bytes, empty AD,
 *                         nonce = 96-bit little-endian message counter, key =
 *                         32 bytes from SplitMix64(seed); output ct || tag
 *   stream selftest       reference vectors, inverse check, stream prefixes
 *
 * state_i: w[k] = 0x9e3779b9*(k+1) + 0x1234567, w0 || w1 = 64-bit counter i
 * (identical to run_stream in cryptanalysis/v04_redteam.c).
 * Build: gcc -O3 -march=native -I../../include stream.c ../../src/plaque256.c \
 *        ../../src/plaque256_perm.c -o stream
 */
#include <stdio.h>
#include <stdlib.h>
#include "common.h"
#include "plaque256.h"

#define SEED 0x7630346e00000001ULL   /* "v04n" || 1, fixed in PREREG.md */

static void state_i(W st[16], U64 i) {
    for (int k = 0; k < 16; k++) st[k] = 0x9e3779b9u * (W)(k + 1) + 0x1234567u;
    st[0] = (W)i; st[1] = (W)(i >> 32);
}

static void le(uint8_t *o, const W st[16]) {
    for (int k = 0; k < 16; k++) { o[4*k] = (uint8_t)st[k]; o[4*k+1] = (uint8_t)(st[k] >> 8);
                                   o[4*k+2] = (uint8_t)(st[k] >> 16); o[4*k+3] = (uint8_t)(st[k] >> 24); }
}

static int emit(const uint8_t *b, U64 n, U64 *done, U64 total) {
    if (total - *done < n) n = total - *done;
    if (fwrite(b, 1, (size_t)n, stdout) != n) return 0;
    *done += n; return 1;
}

static int run_perm(int inv, int R, U64 total) {
    U64 done = 0, i = 0;
    uint8_t out[64];
    while (done < total) {
        W st[16]; state_i(st, i++);
        if (inv) perm_inv(st, R); else perm_fwd(st, R);
        le(out, st);
        if (!emit(out, 64, &done, total)) return 0;
    }
    return 0;
}

static int run_aead(int R, U64 total) {
    uint8_t key[32], nonce[12] = {0}, ct[1024 + 32];
    static const uint8_t zero[1024];
    for (int k = 0; k < 4; k++) { U64 v = mix64(SEED + (U64)(k + 1) * GOLDEN); memcpy(key + 8*k, &v, 8); }
    plaque256_ctx ctx;
    if (plaque256_init_ex(&ctx, key, 0, (unsigned)R)) { fprintf(stderr, "init failed\n"); return 1; }
    U64 done = 0, i = 0;
    while (done < total) {
        for (int k = 0; k < 8; k++) nonce[k] = (uint8_t)(i >> (8 * k));
        if (plaque256_seal(&ctx, nonce, 0, 0, zero, 1024, ct, ct + 1024)) { fprintf(stderr, "seal failed at %llu\n", (unsigned long long)i); return 1; }
        i++;
        if (!emit(ct, sizeof ct, &done, total)) return 0;
    }
    return 0;
}

static int selftest(void) {
    int ok = ref_check();
    printf("perm_fwd vs ref/plaque256_ref.py (R = 4, 5, 8): %s\n", ok ? "PASS" : "FAIL");
    U64 bad = 0;
    for (int R = 1; R <= 12; R++)
        for (U64 i = 0; i < 10000; i++) {
            W s[16], x[16];
            for (int k = 0; k < 8; k++) { U64 v = mix64(SEED ^ ((U64)R << 40) ^ (i * 8 + k + 1) * GOLDEN); s[2*k] = (W)v; s[2*k+1] = (W)(v >> 32); }
            memcpy(x, s, sizeof s); perm_fwd(x, R); perm_inv(x, R);
            bad += memcmp(x, s, sizeof s) != 0;
        }
    printf("perm_inv(perm_fwd(s, R), R) == s, R = 1..12, 120000 states: %s (%llu)\n", bad ? "FAIL" : "PASS", (unsigned long long)bad);
    for (int inv = 0; inv < 2; inv++) {
        W st[16]; uint8_t o[64]; state_i(st, 0);
        if (inv) perm_inv(st, 4); else perm_fwd(st, 4);
        le(o, st);
        printf("%s R=4 block 0 prefix: ", inv ? "inv" : "fwd");
        for (int k = 0; k < 16; k++) printf("%02x", o[k]);
        printf("\n");
    }
    /* full 8 rounds through the library: the stream perm must equal src/ */
    return ok && !bad ? 0 : 1;
}

int main(int argc, char **argv) {
    init_order();
    if (argc >= 2 && !strcmp(argv[1], "selftest")) return selftest();
    if (argc < 4) { fprintf(stderr, "usage: %s fwd|inv|aead R BYTES | selftest\n", argv[0]); return 2; }
    if (!ref_check()) { fprintf(stderr, "reference check failed\n"); return 1; }
    setvbuf(stdout, 0, _IOFBF, 1 << 20);
    int R = atoi(argv[2]); U64 total = strtoull(argv[3], 0, 10);
    if (!strcmp(argv[1], "fwd")) return run_perm(0, R, total);
    if (!strcmp(argv[1], "inv")) return run_perm(1, R, total);
    if (!strcmp(argv[1], "aead")) return run_aead(R, total);
    return 2;
}
