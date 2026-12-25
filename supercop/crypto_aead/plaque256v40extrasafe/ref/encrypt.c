/* SUPERCOP / eBAEAD wrapper for PLAQUE-256 v0.4.0, extra_safe profile
 * (12-round countdown map119, g2_best routing, v0.4 row, domain PLQ4-x12, 32-byte tag).
 * Self-contained: compile every .c file in this directory, e.g.
 * gcc -O3 -march=native *.c with the SUPERCOP driver. */
#include "crypto_aead.h"
#include "api.h"
#include "plaque256.h"

int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen,
                        const unsigned char *m, unsigned long long mlen,
                        const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *nsec, const unsigned char *npub,
                        const unsigned char *k) {
    plaque256_ctx ctx;
    (void)nsec;
    if (mlen > 0xFFFFFFFFu || adlen > 0xFFFFFFFFu)
        return -1;
    if (plaque256_init_extra_safe(&ctx, k, 0))
        return -1;
    /* Detached tag goes right after the ciphertext, as SUPERCOP expects. */
    int rc = plaque256_seal(&ctx, npub, ad, (uint32_t)adlen, m, (uint32_t)mlen, c,
                            c + mlen);
    plaque256_forget(&ctx);
    if (rc)
        return -1;
    *clen = mlen + CRYPTO_ABYTES;
    return 0;
}

int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen,
                        unsigned char *nsec, const unsigned char *c,
                        unsigned long long clen, const unsigned char *ad,
                        unsigned long long adlen, const unsigned char *npub,
                        const unsigned char *k) {
    plaque256_ctx ctx;
    unsigned long long plen;
    (void)nsec;
    if (clen < CRYPTO_ABYTES)
        return -1;
    plen = clen - CRYPTO_ABYTES;
    if (plen > 0xFFFFFFFFu || adlen > 0xFFFFFFFFu)
        return -1;
    if (plaque256_init_extra_safe(&ctx, k, 0))
        return -1;
    int rc = plaque256_open(&ctx, npub, ad, (uint32_t)adlen, c, (uint32_t)plen, m,
                            c + plen);
    plaque256_forget(&ctx);
    if (rc)
        return -1;
    *mlen = plen;
    return 0;
}
