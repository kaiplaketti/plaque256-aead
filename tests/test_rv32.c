/* SPDX-License-Identifier: MIT
 * Freestanding QEMU test. See test_rv32.py for the record format. */
#include "plaque256.h"
extern const uint8_t vectors[];

int run(void) {
    const uint8_t *p = vectors;
    for (unsigned i = 0; i < 2178; ++i) {
        unsigned r = p[0], n = p[1], an = p[2];
        const uint8_t *key = p + 3, *iv = key + 32, *pt = iv + 12;
        const uint8_t *ad = pt + n, *ct = ad + an, *tag = ct + n;
        uint8_t buf[32], out[32], t[16];
        plaque256_ctx ctx;
        if (n > 32 || an > 32 || plaque256_init_ex(&ctx, key, 0, r))
            return 1;
        if (plaque256_seal(&ctx, iv, ad, an, pt, n, buf, t))
            return 2;
        for (unsigned j = 0; j < n; ++j)
            if (buf[j] != ct[j]) return 3;
        for (unsigned j = 0; j < 16; ++j)
            if (t[j] != tag[j]) return 4;
        if (plaque256_open(&ctx, iv, ad, an, buf, n, out, t))
            return 5;
        for (unsigned j = 0; j < n; ++j)
            if (out[j] != pt[j]) return 6;
        t[0] ^= 1;
        if (plaque256_open(&ctx, iv, ad, an, buf, n, out, t) != -1)
            return 7;
        p = tag + 16;
    }
    return 0;
}
