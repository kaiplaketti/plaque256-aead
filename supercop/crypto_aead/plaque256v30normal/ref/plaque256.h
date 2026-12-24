/* SPDX-License-Identifier: MIT
 * PLAQUE-256 / PLAKETTI-256. Experimental, for public test data.
 * All sizes are in bytes. See SPEC.md for the packet and ownership rules.
 */
#ifndef PLAQUE256_H
#define PLAQUE256_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLAQUE256_KEY_BYTES 32u
#define PLAQUE256_NONCE_BYTES 12u
#define PLAQUE256_TAG_BYTES 32u
#define PLAQUE256_MAX_USED ((UINT64_C(1) << 50) - 1)
#define PLAQUE256_VERSION_MAJOR 0
#define PLAQUE256_VERSION_MINOR 3
#define PLAQUE256_VERSION_PATCH 0
#define PLAQUE256_VERSION_STRING "0.3.0"

#define PLAQUE256_ROUNDS_NORMAL 8u
#define PLAQUE256_ROUNDS_EXTRA_SAFE 12u

#if defined(PLAQUE256_ONLY_NORMAL) && defined(PLAQUE256_ONLY_EXTRA_SAFE)
#error "PLAQUE256_ONLY_NORMAL and PLAQUE256_ONLY_EXTRA_SAFE are mutually exclusive"
#endif
#if defined(PLAQUE256_ONLY_EXTRA_SAFE)
#undef PLAQUE256_DEFAULT_ROUNDS
#define PLAQUE256_DEFAULT_ROUNDS 12
#elif !defined(PLAQUE256_DEFAULT_ROUNDS)
#define PLAQUE256_DEFAULT_ROUNDS 8
#endif
#if PLAQUE256_DEFAULT_ROUNDS != 8 && PLAQUE256_DEFAULT_ROUNDS != 12
#error "PLAQUE256_DEFAULT_ROUNDS must be 8 or 12"
#endif

enum { PLAQUE256_OK = 0, PLAQUE256_AUTH_FAILED = -1, PLAQUE256_INVALID = -2 };

typedef struct {
    uint32_t key[8];
    uint64_t used;
    uint32_t rounds;
} plaque256_ctx;

/* Negative array bounds give C99 and older C++ a compile-time ABI check. */
typedef char plaque256_key_offset_check[(offsetof(plaque256_ctx, key) % 4 == 0) ? 1 : -1];
typedef char plaque256_ctx_size_check[(sizeof(plaque256_ctx) == 48) ? 1 : -1];

/* An aligned member offset alone cannot rule out a packed context.
 * The word-copy fast path requires a suitably aligned base address too. */
#if defined(__cplusplus) && __cplusplus >= 201103L
#define PLAQUE256_CTX_ALIGN alignof(plaque256_ctx)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define PLAQUE256_CTX_ALIGN _Alignof(plaque256_ctx)
#elif defined(__GNUC__) || defined(__clang__)
#define PLAQUE256_CTX_ALIGN __alignof__(plaque256_ctx)
#elif defined(_MSC_VER)
#define PLAQUE256_CTX_ALIGN __alignof(plaque256_ctx)
#endif
#ifdef PLAQUE256_CTX_ALIGN
typedef char plaque256_ctx_alignment_check[(PLAQUE256_CTX_ALIGN % 4 == 0) ? 1 : -1];
#undef PLAQUE256_CTX_ALIGN
#endif

/* Use separate contexts for sending and receiving. The caller manages nonce
 * uniqueness, persists the byte counter and never shares an active context.
 * plaque256_init selects the compile-time default profile (8 rounds unless
 * PLAQUE256_DEFAULT_ROUNDS or PLAQUE256_ONLY_EXTRA_SAFE says otherwise). */
int plaque256_init(plaque256_ctx *ctx, const uint8_t key[32], uint64_t already_used);
int plaque256_init_extra_safe(plaque256_ctx *ctx, const uint8_t key[32], uint64_t already_used);
int plaque256_init_ex(plaque256_ctx *ctx, const uint8_t key[32], uint64_t already_used,
                      unsigned rounds);
void plaque256_forget(plaque256_ctx *ctx);

/* Inputs must remain stable until return. src and dst may be identical or
 * disjoint. All other regions must be disjoint. A NULL data pointer is valid
 * only when its byte count is zero. Use a fresh nonce per seal under a key.
 * Return 0 on success, -1 on failed authentication (dst wiped), or -2 on
 * invalid parameters or exhausted quota (discard output). */
int plaque256_seal(plaque256_ctx *ctx, const uint8_t nonce[12],
                   const uint8_t *ad, uint32_t an, const uint8_t *src, uint32_t n,
                   uint8_t *dst, uint8_t tag[32]);

/* Default two-pass opening authenticates before writing plaintext. */
int plaque256_open(plaque256_ctx *ctx, const uint8_t nonce[12],
                   const uint8_t *ad, uint32_t an, const uint8_t *src, uint32_t n,
                   uint8_t *dst, const uint8_t tag[32]);

/* One pass. Tentative plaintext is written before the tag check. Keep dst
 * exclusively private, including from DMA, interrupts and other cores. Read
 * only after success. In-place opening uses the default two-pass path. */
int plaque256_open_private(plaque256_ctx *ctx, const uint8_t nonce[12],
                           const uint8_t *ad, uint32_t an, const uint8_t *src,
                           uint32_t n, uint8_t *dst, const uint8_t tag[32]);

/* Private work[0..n) holds tentative plaintext. Copy to dst only on success.
 * Wipe used work on success and authentication failure. NULL,0 selects open. */
int plaque256_open_work(plaque256_ctx *ctx, const uint8_t nonce[12],
                        const uint8_t *ad, uint32_t an, const uint8_t *src,
                        uint32_t n, uint8_t *dst, const uint8_t tag[32],
                        uint8_t *work, uint32_t capacity);

/* Supply a non-NULL exclusive work buffer, even for n=0. Returns that buffer
 * on success, NULL otherwise. Clear the accepted bytes when finished. */
uint8_t *plaque256_open_take(plaque256_ctx *ctx, const uint8_t nonce[12],
                             const uint8_t *ad, uint32_t an, const uint8_t *src,
                             uint32_t n, uint8_t *work, const uint8_t tag[32],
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
