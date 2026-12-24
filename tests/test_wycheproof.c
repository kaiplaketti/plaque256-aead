/* SPDX-License-Identifier: MIT
 * Wycheproof-style AEAD vectors (vectors/wycheproof_plaque256_v040.json).
 * Minimal line parser for the canonical layout written by vectors/check.py. */
#include "plaque256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "%s, tcId %d, line %d: %s\n", argv[1], tc, __LINE__, #x);              \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
enum { MAX = 256, TAG = PLAQUE256_TAG_BYTES };

static int hexval(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Returns the decoded length of "name": "hex" on this line, or -1. */
static int hexfield(const char *line, const char *name, uint8_t *out, size_t limit) {
    char key[32];
    snprintf(key, sizeof key, "\"%s\": \"", name);
    const char *p = strstr(line, key);
    if (!p)
        return -1;
    p += strlen(key);
    size_t len = strcspn(p, "\"");
    if (len % 2 || len / 2 > limit)
        return -2;
    for (size_t j = 0; j < len; j += 2) {
        int a = hexval(p[j]), b = hexval(p[j + 1]);
        if (a < 0 || b < 0)
            return -2;
        out[j / 2] = (uint8_t)(16 * a + b);
    }
    return (int)(len / 2);
}

int main(int argc, char **argv) {
    int tc = 0;
    if (argc != 3)
        return 2;
    FILE *fp = fopen(argv[1], "r");
    CHECK(fp != NULL);
    char line[2 * MAX + 64];
    unsigned rounds = 0, total = 0, valid = 0, invalid = 0;
    uint8_t key[32], iv[12], aad[MAX], msg[MAX], ct[MAX], tag[TAG], out[MAX], got[TAG];
    int kn = -1, ivn = -1, an = -1, mn = -1, cn = -1, tn = -1;
    while (fgets(line, sizeof line, fp)) {
        int v;
        if (strstr(line, "\"profile\": \"normal\""))
            rounds = 8;
        else if (strstr(line, "\"profile\": \"extra_safe\""))
            rounds = 12;
        else if (sscanf(line, " \"tcId\": %d", &v) == 1) {
            tc = v;
            kn = ivn = an = mn = cn = tn = -1;
        } else if ((v = hexfield(line, "key", key, 32)) != -1)
            kn = v;
        else if ((v = hexfield(line, "iv", iv, 12)) != -1)
            ivn = v;
        else if ((v = hexfield(line, "aad", aad, MAX)) != -1)
            an = v;
        else if ((v = hexfield(line, "msg", msg, MAX)) != -1)
            mn = v;
        else if ((v = hexfield(line, "ct", ct, MAX)) != -1)
            cn = v;
        else if ((v = hexfield(line, "tag", tag, TAG)) != -1)
            tn = v;
        else if (strstr(line, "\"result\": ")) {
            int is_valid = strstr(line, "\"valid\"") != NULL;
            CHECK(is_valid || strstr(line, "\"invalid\"") != NULL);
            CHECK(rounds == 8 || rounds == 12);
            CHECK(kn == 32 && ivn == 12 && an >= 0 && mn >= 0 && cn == mn && tn == TAG);
            plaque256_ctx c;
            CHECK(plaque256_init_ex(&c, key, 0, rounds) == 0);
            memset(out, 0xa5, sizeof out);
            int rc = plaque256_open(&c, iv, aad, (uint32_t)an, ct, (uint32_t)cn, out, tag);
            if (is_valid) {
                CHECK(rc == 0 && !memcmp(out, msg, (size_t)mn));
                CHECK(plaque256_seal(&c, iv, aad, (uint32_t)an, msg, (uint32_t)mn, out, got) == 0);
                CHECK(!memcmp(out, ct, (size_t)cn) && !memcmp(got, tag, TAG));
                ++valid;
            } else {
                CHECK(rc == -1);
                for (int i = 0; i < cn; ++i)
                    CHECK(out[i] == 0);
                ++invalid;
            }
            plaque256_forget(&c);
            ++total;
        }
    }
    CHECK(!ferror(fp) && total == strtoul(argv[2], NULL, 10) && total > 0);
    fclose(fp);
    printf("C %s: %u cases (%u valid, %u invalid) PASS\n", argv[1], total, valid, invalid);
    return 0;
}
