/* SPDX-License-Identifier: MIT */
#include "plaque256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "%s, case %u, line %d: %s\n", argv[1], count, __LINE__, #x);           \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
enum { MAX_PT = 1024, MAX_AD = 257, TAG = PLAQUE256_TAG_BYTES };
static int nibble(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int field(FILE *fp, const char *prefix, uint8_t *out, size_t limit) {
    char line[2 * (MAX_PT + TAG) + 32];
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
    if (argc != 3 && argc != 4)
        return 2;
    unsigned rounds = argc == 4 ? (unsigned)strtoul(argv[3], NULL, 10) : PLAQUE256_DEFAULT_ROUNDS;
    unsigned count = 0, rejected = 0;
    FILE *fp = fopen(argv[1], "r");
    CHECK(fp != NULL);
    CHECK(rounds == 8u || rounds == 12u);
    char line[64];
    while (fgets(line, sizeof line, fp)) {
        if (*line == '\n' || *line == '\r')
            continue;
        unsigned index;
        ++count;
        CHECK(sscanf(line, "Count = %u", &index) == 1 && index == count);
        uint8_t key[32], nonce[12], pt[MAX_PT], ad[MAX_AD], combined[MAX_PT + TAG];
        uint8_t ct[MAX_PT], tag[TAG], out[MAX_PT], work[MAX_PT], zero[MAX_PT] = {0};
        CHECK(field(fp, "Key = ", key, 32) == 32 && field(fp, "Nonce = ", nonce, 12) == 12);
        int n = field(fp, "PT = ", pt, MAX_PT), an = field(fp, "AD = ", ad, MAX_AD);
        CHECK(n >= 0 && an >= 0 && field(fp, "CT = ", combined, sizeof combined) == n + TAG);
        plaque256_ctx enc, dec;
        CHECK(plaque256_init_ex(&enc, key, 0, rounds) == 0 &&
              plaque256_init_ex(&dec, key, 0, rounds) == 0);
        CHECK(plaque256_seal(&enc, nonce, ad, an, pt, n, ct, tag) == 0);
        CHECK(!memcmp(ct, combined, n) && !memcmp(tag, combined + n, TAG));
        CHECK(plaque256_open(&dec, nonce, ad, an, combined, n, out, tag) == 0 &&
              !memcmp(pt, out, n));
        memset(out, 0xa5, n);
        CHECK(plaque256_open_private(&dec, nonce, ad, an, combined, n, out, tag) == 0 &&
              !memcmp(pt, out, n));
        memset(out, 0xa5, n);
        CHECK(plaque256_open_work(&dec, nonce, ad, an, combined, n, out, tag, work, n) == 0);
        CHECK(!memcmp(pt, out, n) && !memcmp(work, zero, n));
        CHECK(plaque256_open_take(&dec, nonce, ad, an, combined, n, work, tag, n) == work &&
              !memcmp(pt, work, n));
        /* Forgery rejection: every tag byte, ciphertext, AD and the other profile. */
        for (unsigned b = 0; b < TAG; ++b) {
            tag[b] ^= (uint8_t)(1u << (b % 8));
            memset(out, 0xa5, n);
            CHECK(plaque256_open(&dec, nonce, ad, an, combined, n, out, tag) == -1 &&
                  !memcmp(out, zero, n));
            memset(out, 0xa5, n);
            CHECK(plaque256_open_private(&dec, nonce, ad, an, combined, n, out, tag) == -1 &&
                  !memcmp(out, zero, n));
            tag[b] ^= (uint8_t)(1u << (b % 8));
            rejected += 2;
        }
        if (n) {
            combined[n - 1] ^= 0x80;
            CHECK(plaque256_open(&dec, nonce, ad, an, combined, n, out, tag) == -1);
            combined[n - 1] ^= 0x80;
            ++rejected;
        }
        if (an) {
            ad[0] ^= 1;
            CHECK(plaque256_open(&dec, nonce, ad, an, combined, n, out, tag) == -1);
            ad[0] ^= 1;
            ++rejected;
        }
        plaque256_ctx other;
        CHECK(plaque256_init_ex(&other, key, 0, rounds == 8u ? 12u : 8u) == 0);
        CHECK(plaque256_open(&other, nonce, ad, an, combined, n, out, tag) == -1);
        ++rejected;
        plaque256_forget(&other);
        CHECK(plaque256_open(&dec, nonce, ad, an, combined, n, out, tag) == 0 && !memcmp(pt, out, n));
        plaque256_forget(&enc);
        plaque256_forget(&dec);
    }
    CHECK(!ferror(fp) && count == strtoul(argv[2], NULL, 10) && count > 0);
    fclose(fp);
    printf("C %s: %u seal/open/private/work/take PASS, %u forgeries rejected\n", argv[1], count,
           rejected);
    return 0;
}
