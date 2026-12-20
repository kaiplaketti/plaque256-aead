/* SPDX-License-Identifier: MIT
 * PLAQUE-256 / PLAKETTI-256. Experimental, for public test data.
 * All sizes are in bytes. See SPEC.md for the packet and ownership rules.
 */
#ifndef PLAQUE256_H
#define PLAQUE256_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLAQUE256_KEY_BYTES 32u
#define PLAQUE256_NONCE_BYTES 12u
#define PLAQUE256_TAG_BYTES 16u
#define PLAQUE256_MAX_USED ((UINT64_C(1) << 50) - 1)

enum { PLAQUE256_OK = 0, PLAQUE256_AUTH_FAILED = -1, PLAQUE256_INVALID = -2 };

typedef struct {
    uint32_t key[8];
    uint64_t used;
} plaque256_ctx;

/* Use separate contexts for sending and receiving. The caller manages nonce
 * uniqueness, persists the byte counter and never shares an active context. */
int plaque256_init(plaque256_ctx *ctx, const uint8_t key[32], uint64_t already_used);
void plaque256_forget(plaque256_ctx *ctx);

/* Inputs must remain stable until return. src and dst may be identical or
 * disjoint. All other regions must be disjoint. A NULL data pointer is valid
 * only when its byte count is zero. Use a fresh nonce per seal under a key.
 * Return 0 on success, -1 on failed authentication (dst wiped), or -2 on
 * invalid parameters or exhausted quota (discard output). */
int plaque256_seal(plaque256_ctx *ctx, const uint8_t nonce[12],
                   const uint8_t *ad, uint32_t an, const uint8_t *src, uint32_t n,
                   uint8_t *dst, uint8_t tag[16]);

/* Default two-pass opening authenticates before writing plaintext. */
int plaque256_open(plaque256_ctx *ctx, const uint8_t nonce[12],
                   const uint8_t *ad, uint32_t an, const uint8_t *src, uint32_t n,
                   uint8_t *dst, const uint8_t tag[16]);

/* One pass. Tentative plaintext is written before the tag check. Keep dst
 * exclusively private, including from DMA, interrupts and other cores. Read
 * only after success. In-place opening uses the default two-pass path. */
int plaque256_open_private(plaque256_ctx *ctx, const uint8_t nonce[12],
                           const uint8_t *ad, uint32_t an, const uint8_t *src,
                           uint32_t n, uint8_t *dst, const uint8_t tag[16]);

/* Private work[0..n) holds tentative plaintext. Copy to dst only on success.
 * Wipe used work on success and authentication failure. NULL,0 selects open. */
int plaque256_open_work(plaque256_ctx *ctx, const uint8_t nonce[12],
                        const uint8_t *ad, uint32_t an, const uint8_t *src,
                        uint32_t n, uint8_t *dst, const uint8_t tag[16],
                        uint8_t *work, uint32_t capacity);

/* Supply a non-NULL exclusive work buffer, even for n=0. Returns that buffer
 * on success, NULL otherwise. Clear the accepted bytes when finished. */
uint8_t *plaque256_open_take(plaque256_ctx *ctx, const uint8_t nonce[12],
                             const uint8_t *ad, uint32_t an, const uint8_t *src,
                             uint32_t n, uint8_t *work, const uint8_t tag[16],
                             uint32_t capacity);

#ifdef __cplusplus
}
#endif

/* Source compatibility only. No implicit switch to private output. */
#ifndef PLAQUE256_NO_J7
#define j7_ctx          plaque256_ctx
#define j7_init         plaque256_init
#define j7_forget       plaque256_forget
#define j7_seal         plaque256_seal
#define j7_open         plaque256_open
#define j7_open_private plaque256_open_private
#define j7_open_work    plaque256_open_work
#define j7_open_take    plaque256_open_take
#endif
#endif
