/* SPDX-License-Identifier: MIT */
/* Validate a SUPERCOP/eBAEAD wrapper (crypto_aead_encrypt/decrypt from the
 * linked supercop/crypto_aead/<algorithm>/ref directory) against an official
 * LWC-format KAT file: CT||tag equality, round trip and tamper rejection.
 * Usage: test_supercop <KAT file> <vector count> */
#include "api.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen,
                        const unsigned char *m, unsigned long long mlen,
                        const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *nsec, const unsigned char *npub,
                        const unsigned char *k);
int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen,
                        unsigned char *nsec, const unsigned char *c,
                        unsigned long long clen, const unsigned char *ad,
                        unsigned long long adlen, const unsigned char *npub,
                        const unsigned char *k);

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "%s, case %u, line %d: %s\n", argv[1], count, __LINE__, #x);           \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
enum { MAX_PT = 1024, MAX_AD = 257 };
static int nibble(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int field(FILE *fp, const char *prefix, uint8_t *out, size_t limit) {
    char line[2 * (MAX_PT + 32) + 32];
    size_t off = strlen(prefix);
    if (!fgets(line, sizeof line, fp) || strncmp(line, prefix, off))
        return -1;
    size_t len = strcspn(line + off, "\r\n");
    if (len % 2 || len / 2 > limit)
        return -1;
    for (size_t j = 0; j < len; j += 2) {
        int a = nibble(line[off + j]), b = nibble(line[off + j + 1]);
        if (a < 0 || b < 0)
            return -1;
        out[j / 2] = (uint8_t)(16 * a + b);
    }
    return (int)(len / 2);
}

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    unsigned count = 0;
    CHECK(CRYPTO_KEYBYTES == 32 && CRYPTO_NPUBBYTES == 12 && CRYPTO_ABYTES == 32);
    FILE *fp = fopen(argv[1], "r");
    CHECK(fp != NULL);
    char line[64];
    while (fgets(line, sizeof line, fp)) {
        if (*line == '\n' || *line == '\r')
            continue;
        unsigned index;
        ++count;
        CHECK(sscanf(line, "Count = %u", &index) == 1 && index == count);
        uint8_t key[CRYPTO_KEYBYTES], nonce[CRYPTO_NPUBBYTES];
        uint8_t pt[MAX_PT], ad[MAX_AD], combined[MAX_PT + 32];
        uint8_t out[MAX_PT + 32], back[MAX_PT];
        CHECK(field(fp, "Key = ", key, CRYPTO_KEYBYTES) == CRYPTO_KEYBYTES &&
              field(fp, "Nonce = ", nonce, CRYPTO_NPUBBYTES) == CRYPTO_NPUBBYTES);
        int n = field(fp, "PT = ", pt, MAX_PT), an = field(fp, "AD = ", ad, MAX_AD);
        CHECK(n >= 0 && an >= 0 &&
              field(fp, "CT = ", combined, sizeof combined) == n + CRYPTO_ABYTES);
        unsigned long long clen = 0, mlen = 0;
        CHECK(crypto_aead_encrypt(out, &clen, pt, (unsigned long long)n, ad,
                                  (unsigned long long)an, 0, nonce, key) == 0);
        CHECK(clen == (unsigned long long)n + CRYPTO_ABYTES &&
              !memcmp(out, combined, (size_t)n + CRYPTO_ABYTES));
        CHECK(crypto_aead_decrypt(back, &mlen, 0, combined,
                                  (unsigned long long)n + CRYPTO_ABYTES, ad,
                                  (unsigned long long)an, nonce, key) == 0);
        CHECK(mlen == (unsigned long long)n && !memcmp(back, pt, (size_t)n));
        /* A flipped tag bit and a flipped ciphertext bit must both fail. */
        out[0] ^= 1;
        CHECK(crypto_aead_decrypt(back, &mlen, 0, out,
                                  (unsigned long long)n + CRYPTO_ABYTES, ad,
                                  (unsigned long long)an, nonce, key) == -1);
        combined[0] ^= 1;
        CHECK(crypto_aead_decrypt(back, &mlen, 0, combined,
                                  (unsigned long long)n + CRYPTO_ABYTES, ad,
                                  (unsigned long long)an, nonce, key) == -1);
        /* clen below the tag size must fail without touching the context. */
        CHECK(crypto_aead_decrypt(back, &mlen, 0, combined, CRYPTO_ABYTES - 1, ad,
                                  (unsigned long long)an, nonce, key) == -1);
    }
    CHECK(!ferror(fp) && count == strtoul(argv[2], NULL, 10) && count > 0);
    fclose(fp);
    printf("SUPERCOP %s: %u encrypt/decrypt/tamper-rejection PASS\n", argv[1], count);
    return 0;
}
