/* SPDX-License-Identifier: MIT */
#include "j7.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                                \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)
typedef uint8_t byte;
static int filled(const void *p, size_t n, byte b) {
    const byte *s = p;
    for (size_t i = 0; i < n; ++i)
        if (s[i] != b)
            return 0;
    return 1;
}

static void exercise(unsigned n, unsigned an, unsigned offset) {
    byte keys[36], ivs[16], ads[72], pts[1030], cts[1030], dst[1030], scratch[1030], tags[36];
    byte *k = keys + offset, *iv = ivs + offset, *ad = ads + offset, *pt = pts + offset;
    byte *ct = cts + offset, *d = dst + offset, *w = scratch + offset, *t = tags + offset;
    for (unsigned i = 0; i < 32; ++i)
        k[i] = (byte)(i + 42);
    for (unsigned i = 0; i < 12; ++i)
        iv[i] = (byte)(7 * i);
    iv[0] = (byte)n;
    iv[1] = (byte)(n >> 8);
    iv[2] = (byte)an;
    iv[3] = (byte)offset;
    for (unsigned i = 0; i < an; ++i)
        ad[i] = (byte)(17 * i + 2);
    for (unsigned i = 0; i < n; ++i)
        pt[i] = (byte)(3 * i + 11);
    j7_ctx enc, dec;
    CHECK(j7_init(&enc, k, 0) == 0 && j7_init(&dec, k, 0) == 0);
    memset(cts, 0x55, sizeof cts);
    memset(dst, 0x55, sizeof dst);
    memset(scratch, 0x55, sizeof scratch);
    CHECK(j7_seal(&enc, iv, ad, an, pt, n, ct, t) == 0);
    CHECK(enc.used == an + n && ct[n] == 0x55);
    CHECK(j7_open(&dec, iv, ad, an, ct, n, d, t) == 0 && !memcmp(pt, d, n));
    CHECK(dec.used == an + n);
    memset(d, 0xaa, n);
    CHECK(j7_open_private(&dec, iv, ad, an, ct, n, d, t) == 0 && !memcmp(pt, d, n));
    memset(d, 0xaa, n);
    CHECK(j7_open_work(&dec, iv, ad, an, ct, n, d, t, w, n) == 0 && !memcmp(pt, d, n));
    CHECK(filled(w, n, 0) && w[n] == 0x55);
    CHECK(j7_open_take(&dec, iv, ad, an, ct, n, w, t, n) == w && !memcmp(w, pt, n));
    CHECK(j7_open_work(&dec, iv, ad, an, ct, n, d, t, NULL, 0) == 0 && !memcmp(d, pt, n));
    CHECK(d[n] == 0x55 && w[n] == 0x55 && filled(dst, offset, 0x55) &&
          filled(scratch, offset, 0x55));

    /* Exact in-place operation. */
    memcpy(d, pt, n);
    byte tag2[32];
    CHECK(j7_seal(&enc, iv, ad, an, d, n, d, tag2) == 0 && !memcmp(d, ct, n) &&
          !memcmp(t, tag2, 32));
    CHECK(j7_open_private(&dec, iv, ad, an, d, n, d, t) == 0 && !memcmp(d, pt, n));
    memcpy(d, ct, n);
    CHECK(j7_open_work(&dec, iv, ad, an, d, n, d, t, w, n) == 0 && !memcmp(d, pt, n));
    CHECK(filled(w, n, 0));

    uint64_t before = dec.used;
    if (n) {
        CHECK(j7_open_work(&dec, iv, ad, an, ct, n, d, t, w, n - 1) == -2);
        CHECK(j7_open_work(&dec, iv, ad, an, ct, n, d, t, d, n) == -2);
        CHECK(j7_open_work(&dec, iv, ad, an, ct, n, d, t, ct, n) == -2);
        CHECK(j7_open_take(&dec, iv, ad, an, ct, n, w, t, n - 1) == NULL);
        CHECK(j7_open_take(&dec, iv, ad, an, ct, n, ct, t, n) == NULL);
        if (n > 1)
            CHECK(j7_open_private(&dec, iv, ad, an, ct, n, ct + 1, t) == -2);
        ct[n - 1] ^= 1;
        CHECK(j7_open(&dec, iv, ad, an, ct, n, d, t) == -1 && filled(d, n, 0));
        ct[n - 1] ^= 1;
    }
    if (an) {
        ad[an - 1] ^= 1;
        CHECK(j7_open(&dec, iv, ad, an, ct, n, d, t) == -1 && filled(d, n, 0));
        ad[an - 1] ^= 1;
    }
    iv[7] ^= 1;
    CHECK(j7_open(&dec, iv, ad, an, ct, n, d, t) == -1);
    iv[7] ^= 1;
    t[31 - offset * 5] ^= 0x80;
    CHECK(j7_open(&dec, iv, ad, an, ct, n, d, t) == -1);
    t[31 - offset * 5] ^= 0x80;
    t[offset * 5] ^= 1;
    memset(d, 0x55, n);
    memset(w, 0x55, n);
    CHECK(j7_open_work(&dec, iv, ad, an, ct, n, d, t, w, n) == -1);
    CHECK(filled(w, n, 0) && filled(d, n, 0));
    memset(d, 0x55, n);
    CHECK(j7_open_private(&dec, iv, ad, an, ct, n, d, t) == -1 && filled(d, n, 0));
    memset(w, 0x55, n);
    CHECK(j7_open_take(&dec, iv, ad, an, ct, n, w, t, n) == NULL && filled(w, n, 0));
    memcpy(d, ct, n);
    CHECK(j7_open(&dec, iv, ad, an, d, n, d, t) == -1 && filled(d, n, 0));
    CHECK(dec.used == before && w[n] == 0x55 && d[n] == 0x55);
    j7_forget(&enc);
    j7_forget(&dec);
    CHECK(filled(&enc, sizeof enc, 0) && filled(&dec, sizeof dec, 0));
}

static void test_overlap(void) {
    static const int shifts[] = {1, 8, -8};
    enum { N = 32 };
    byte key[32] = {0}, iv[12] = {0}, ad[16] = {0}, tag[32], work[N];
    byte buf[N + 16], before[sizeof buf], original_tag[32];
    byte *src = buf + 8;
    plaque256_ctx ctx;
    CHECK(plaque256_init(&ctx, key, 0) == 0);
    memset(buf, 0x5a, sizeof buf);
    memset(work, 0xa5, sizeof work);
    CHECK(plaque256_seal(&ctx, iv, ad, sizeof ad, src, N, src, tag) == 0);
    memcpy(before, buf, sizeof buf);
    memcpy(original_tag, tag, sizeof tag);
    uint64_t used = ctx.used;

    for (size_t i = 0; i < sizeof shifts / sizeof shifts[0]; ++i) {
        byte *dst = src + shifts[i];
        CHECK(plaque256_seal(&ctx, iv, ad, sizeof ad, src, N, dst, tag) == -2);
        CHECK(plaque256_open(&ctx, iv, ad, sizeof ad, src, N, dst, tag) == -2);
        CHECK(plaque256_open_private(&ctx, iv, ad, sizeof ad, src, N, dst, tag) == -2);
        CHECK(plaque256_open_work(&ctx, iv, ad, sizeof ad, src, N, dst, tag, work, N) == -2);
        CHECK(plaque256_open_take(&ctx, iv, ad, sizeof ad, src, N, dst, tag, N) == NULL);
        CHECK(!memcmp(buf, before, sizeof buf) && !memcmp(tag, original_tag, sizeof tag));
        CHECK(ctx.used == used && filled(work, sizeof work, 0xa5));
    }

    /* Even the in-place fallback must protect metadata from writes. */
    byte *reserved[] = {iv, ad, tag, (byte *)&ctx};
    for (size_t i = 0; i < sizeof reserved / sizeof reserved[0]; ++i) {
        byte *dst = reserved[i];
        CHECK(plaque256_open_private(&ctx, iv, ad, sizeof ad, src, 8, dst, tag) == -2);
        CHECK(plaque256_open_private(&ctx, iv, ad, sizeof ad, dst, 8, dst, tag) == -2);
    }
    CHECK(ctx.used == used && !memcmp(tag, original_tag, sizeof tag));
    CHECK(plaque256_open(&ctx, iv, ad, sizeof ad, src, N, src, tag) == 0);
    CHECK(filled(src, N, 0x5a));
    /* Touching endpoints are disjoint. */
    iv[0] = 1;
    CHECK(plaque256_seal(&ctx, iv, ad, sizeof ad, src, 16, src + 16, tag) == 0);
    CHECK(plaque256_open(&ctx, iv, ad, sizeof ad, src + 16, 16, src, tag) == 0);
    plaque256_forget(&ctx);
}

int main(void) {
    test_overlap();
    static const unsigned lens[] = {0,  1,  7,  8,   15,  16,  31,  32,  33,
                                    63, 64, 65, 127, 128, 255, 256, 257, 1024};
    static const unsigned ads[] = {0, 1, 31, 32, 33, 64, 65};
    unsigned tests = 0;
    for (size_t i = 0; i < sizeof lens / sizeof *lens; ++i)
        for (size_t j = 0; j < sizeof ads / sizeof *ads; ++j)
            for (unsigned offset = 0; offset < 4; ++offset) {
                exercise(lens[i], ads[j], offset);
                ++tests;
            }
    plaque256_ctx ctx;
    byte k[32] = {0}, iv[12] = {0}, t[32], d[4] = {0};
    CHECK(plaque256_init(NULL, k, 0) == -2 && plaque256_init(&ctx, NULL, 0) == -2);
    CHECK(plaque256_init(&ctx, k, PLAQUE256_MAX_USED + 1) == -2);
    CHECK(plaque256_init(&ctx, k, PLAQUE256_MAX_USED - 2) == 0);
    CHECK(plaque256_seal(&ctx, iv, NULL, 0, NULL, 0, NULL, t) == 0);
    CHECK(plaque256_open(&ctx, iv, NULL, 0, NULL, 0, NULL, t) == 0);
    CHECK(plaque256_open_work(&ctx, iv, NULL, 0, NULL, 0, NULL, t, NULL, 1) == -2);
    CHECK(plaque256_open_take(&ctx, iv, NULL, 0, NULL, 0, NULL, t, 0) == NULL);
    CHECK(plaque256_open(&ctx, NULL, NULL, 0, NULL, 0, NULL, t) == -2);
    CHECK(plaque256_open(&ctx, iv, NULL, 1, NULL, 0, NULL, t) == -2);
    CHECK(plaque256_open(&ctx, iv, NULL, 0, NULL, 1, d, t) == -2);
    CHECK(plaque256_open(&ctx, iv, NULL, 0, NULL, 0, NULL, NULL) == -2);
    CHECK(plaque256_seal(&ctx, iv, NULL, 0, d, 1, NULL, t) == -2);
    CHECK(plaque256_seal(&ctx, iv, NULL, 0, d, 2, d, t) == 0 && ctx.used == PLAQUE256_MAX_USED);
    CHECK(plaque256_open(&ctx, iv, NULL, 0, d, 2, d, t) == -2);
    CHECK(plaque256_seal(&ctx, iv, NULL, 0, d, 1, d, t) == -2);
    plaque256_forget(&ctx);
    plaque256_forget(NULL);
    printf("C AEAD: %u length/alignment combinations + API checks PASS\n", tests);
    return 0;
}
