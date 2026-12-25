/* SPDX-License-Identifier: MIT
 * PLAQUE-256 v0.4. V2 countdown profiles, single init and final calls, 32-byte tag.
 */
#include "plaque256.h"
#ifdef SUPERCOP
#include "crypto_declassify.h"
/* Authentication result is public output: tell TIMECOP so branching on it is fine. */
#define PLAQUE256_DECLASSIFY(p) crypto_declassify((p), sizeof *(p))
#else
#define PLAQUE256_DECLASSIFY(p) ((void)0)
#endif
#include <stddef.h>

#if defined(__GNUC__) || defined(__clang__)
#define INLINE inline __attribute__((always_inline))
#define NOINLINE __attribute__((noinline))
#else
#define INLINE inline
#define NOINLINE
#endif

#if defined(PLAQUE256_PORTABLE) || !defined(__BYTE_ORDER__) ||                                     \
    !defined(__ORDER_LITTLE_ENDIAN__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__ ||              \
    !(defined(__GNUC__) || defined(__clang__))
#define PORTABLE_WORDS
#endif

typedef uint8_t B;
typedef uint32_t W;
extern void map119(W state[16], unsigned rounds);
#if defined(PLAQUE256_M0_FAST) && !defined(PORTABLE_WORDS)
#define M0_PACKET_OPS
extern void plaque_wipe64(B *);
extern void plaque_wipe_buffer(void *, W);
extern void plaque_inject(B *, const B *);
extern void plaque_seed(B *, const B *, const B *, unsigned);
extern void plaque_block(B *, const B *, B *, int);
extern void plaque256_copyout(B *, const B *, W);
#define wipe plaque_wipe_buffer
#define inject plaque_inject
#else
static void wipe(void *ptr, W n) {
    volatile B *b = (volatile B *)ptr;
#if defined(__GNUC__) || defined(__clang__)
    typedef W alias_word __attribute__((may_alias));
    if (!((uintptr_t)b & 3u)) {
        while (n >= 4) {
            *(volatile alias_word *)b = 0;
            b += 4;
            n -= 4;
        }
    }
#endif
    while (n) {
        *b++ = 0;
        n--;
    }
}
#endif
static void copy(B *dst, const B *src, W n) {
    while (n) {
        *dst++ = *src++;
        n--;
    }
}
void plaque256_forget(plaque256_ctx *c) {
    if (c)
        wipe(c, sizeof(*c));
}

/* s always points at the aligned W[16] state owned by generic(). */
#ifdef M0_PACKET_OPS
/* Fast map119 uses 32 bytes. Keep its caller in the existing packet frame. */
#define TRANSFORM_ATTR INLINE
#else
#define TRANSFORM_ATTR NOINLINE
#endif
static TRANSFORM_ATTR void transform(B *s, B mark, unsigned rounds) {
    s[60] ^= mark;
#ifdef PORTABLE_WORDS
    /* Map the wire bytes to little-endian numeric words on any host. */
    W state[16];
    for (unsigned j = 0; j < 16; ++j) {
        const B *q = s + 4 * j;
        state[j] = (W)q[0] | (W)q[1] << 8 | (W)q[2] << 16 | (W)q[3] << 24;
    }
    map119(state, rounds);
    for (unsigned j = 0; j < 64; ++j)
        s[j] = (B)(state[j / 4] >> (8 * (j % 4)));
    wipe(state, sizeof(state));
#else
    map119((W *)s, rounds);
#endif
}
#ifndef PORTABLE_WORDS
/* Aligned 4-byte copies on the ARM build, without aliasing byte buffers as W*. */
static INLINE W get4(const B *p) {
    W x;
    __builtin_memcpy(&x, __builtin_assume_aligned(p, 4), 4);
    return x;
}
static INLINE void put4(B *p, W x) {
    __builtin_memcpy(__builtin_assume_aligned(p, 4), &x, 4);
}
#endif
int plaque256_init_ex(plaque256_ctx *c, const B key[32], uint64_t used, unsigned rounds) {
    if (!c || !key || used > PLAQUE256_MAX_USED)
        return -2;
    if (rounds != PLAQUE256_ROUNDS_NORMAL && rounds != PLAQUE256_ROUNDS_EXTRA_SAFE)
        return -2;
#ifdef PLAQUE256_ONLY_NORMAL
    if (rounds != PLAQUE256_ROUNDS_NORMAL)
        return -2;
#endif
#ifdef PLAQUE256_ONLY_EXTRA_SAFE
    if (rounds != PLAQUE256_ROUNDS_EXTRA_SAFE)
        return -2;
#endif
    B *p = (B *)c->key;
#ifndef PORTABLE_WORDS
    if (!((uintptr_t)key & 3u)) {
#ifdef __clang__
#pragma clang loop unroll(full)
#endif
        for (W i = 0; i < 32; i += 4)
            put4(p + i, get4(key + i));
    } else
#endif
        copy(p, key, 32);
    c->used = used;
    c->rounds = rounds;
    return 0;
}
int plaque256_init(plaque256_ctx *c, const B key[32], uint64_t used) {
    return plaque256_init_ex(c, key, used, PLAQUE256_DEFAULT_ROUNDS);
}
int plaque256_init_extra_safe(plaque256_ctx *c, const B key[32], uint64_t used) {
    return plaque256_init_ex(c, key, used, PLAQUE256_ROUNDS_EXTRA_SAFE);
}
#ifndef M0_PACKET_OPS
static void inject(B *s, const B *k) {
#ifdef PORTABLE_WORDS
    for (W i = 0; i < 32; ++i)
        s[i + 32] ^= k[i];
#else
    for (W i = 0; i < 32; i += 16) {
        put4(s + 32 + i, get4(s + 32 + i) ^ get4(k + i));
        put4(s + 36 + i, get4(s + 36 + i) ^ get4(k + i + 4));
        put4(s + 40 + i, get4(s + 40 + i) ^ get4(k + i + 8));
        put4(s + 44 + i, get4(s + 44 + i) ^ get4(k + i + 12));
    }
#endif
}
#endif
static void count_le(B *s, W value) {
#ifdef PORTABLE_WORDS
    for (W i = 0; i < 4; ++i) {
        s[i] ^= (B)value;
        value >>= 8;
    }
#else
    put4(s, get4(s) ^ value);
#endif
    /* The high 32 bits of the 64-bit length are zero on this one-shot API. */
}
#ifndef M0_PACKET_OPS
static NOINLINE void seed(B *s, const B *k, const B *iv, unsigned rounds) {
#ifdef PORTABLE_WORDS
    static const B magic_n[8] = {0x50, 0x4c, 0x51, 0x34, 0x2d, 0x6e, 0x30, 0x38}; /* PLQ4-n08 */
    static const B magic_x[8] = {0x50, 0x4c, 0x51, 0x34, 0x2d, 0x78, 0x31, 0x32}; /* PLQ4-x12 */
    copy(s, rounds == PLAQUE256_ROUNDS_EXTRA_SAFE ? magic_x : magic_n, 8);
    for (W i = 8; i < 32; ++i)
        s[i] = 0;
    copy(s + 16, iv, 12);
    copy(s + 32, k, 32);
#else
    put4(s, 0x34514c50u); /* "PLQ4" */
    put4(s + 4, rounds == PLAQUE256_ROUNDS_EXTRA_SAFE ? 0x3231782du : 0x38306e2du); /* "-x12" / "-n08" */
    put4(s + 8, 0);
    put4(s + 12, 0);
    put4(s + 28, 0);
    if ((uintptr_t)iv & 3u)
        copy(s + 16, iv, 12);
    else
        for (W i = 0; i < 12; i += 4)
            put4(s + 16 + i, get4(iv + i));
    put4(s + 32, get4(k + 0));
    put4(s + 36, get4(k + 4));
    put4(s + 40, get4(k + 8));
    put4(s + 44, get4(k + 12));
    put4(s + 48, get4(k + 16));
    put4(s + 52, get4(k + 20));
    put4(s + 56, get4(k + 24));
    put4(s + 60, get4(k + 28));
#endif
}
static void premix(B *s) {
#ifdef PORTABLE_WORDS
    for (W k = 0; k < 8; ++k) {
        W lo = (W)s[4 * k] | (W)s[4 * k + 1] << 8 | (W)s[4 * k + 2] << 16 | (W)s[4 * k + 3] << 24;
        W hi = (W)s[4 * (k + 8)] | (W)s[4 * (k + 8) + 1] << 8 | (W)s[4 * (k + 8) + 2] << 16 |
               (W)s[4 * (k + 8) + 3] << 24;
        lo += (hi >> 13) | (hi << 19);
        s[4 * k] = (B)lo;
        s[4 * k + 1] = (B)(lo >> 8);
        s[4 * k + 2] = (B)(lo >> 16);
        s[4 * k + 3] = (B)(lo >> 24);
    }
#else
    W *w = (W *)s;
    for (W k = 0; k < 8; ++k)
        w[k] += (w[k + 8] >> 13) | (w[k + 8] << 19);
#endif
}
#endif
static INLINE void setup(B *s, const B *k, const B *iv, unsigned rounds) {
#ifdef M0_PACKET_OPS
    plaque_seed(s, k, iv, rounds);
#else
    seed(s, k, iv, rounds);
    premix(s);
#endif
    transform(s, 0x71, rounds);
    inject(s, k);
}
/* Share the aligned and byte AAD paths. Keep map119 outside this frame. */
static NOINLINE void absorb(B *s, const B *ad, W an) {
#ifndef PORTABLE_WORDS
    if (!((uintptr_t)ad & 3u)) {
#ifdef M0_PACKET_OPS
        if (an == 16) {
            for (W i = 0; i < 16; i += 4)
                put4(s + i, get4(s + i) ^ get4(ad + i));
            return;
        }
#endif
        while (an >= 4) {
            put4(s, get4(s) ^ get4(ad));
            s += 4;
            ad += 4;
            an -= 4;
        }
    }
#endif
    while (an) {
        *s++ ^= *ad++;
        an--;
    }
}
static INLINE void associated(B *s, const B *ad, W an, unsigned rounds) {
    for (;;) {
        absorb(s, ad, an < 32 ? an : 32);
        if (an < 32)
            break;
        transform(s, 0x73, rounds);
        ad += 32;
        an -= 32;
    }
    s[an] ^= 1;
}
#ifndef PORTABLE_WORDS
#ifdef M0_PACKET_OPS
#define full_words plaque_block
#else
static INLINE void message_word(B *s, const B *src, B *dst, W i, int dec) {
    W in = get4(src + i), out = get4(s + i) ^ in;
    put4(s + i, dec ? in : out);
    put4(dst + i, out);
}
static NOINLINE void full_words(B *s, const B *src, B *dst, int dec) {
    if (dec) {
        message_word(s, src, dst, 0, 1);
        message_word(s, src, dst, 4, 1);
        message_word(s, src, dst, 8, 1);
        message_word(s, src, dst, 12, 1);
        message_word(s, src, dst, 16, 1);
        message_word(s, src, dst, 20, 1);
        message_word(s, src, dst, 24, 1);
        message_word(s, src, dst, 28, 1);
    } else {
        message_word(s, src, dst, 0, 0);
        message_word(s, src, dst, 4, 0);
        message_word(s, src, dst, 8, 0);
        message_word(s, src, dst, 12, 0);
        message_word(s, src, dst, 16, 0);
        message_word(s, src, dst, 20, 0);
        message_word(s, src, dst, 24, 0);
        message_word(s, src, dst, 28, 0);
    }
}
#endif
#endif
static INLINE W body(B *s, const B *src, W len, B *dst, int dec, int verify, unsigned rounds) {
    W pos = 0;
#ifdef PORTABLE_WORDS
    (void)verify;
#else
    /* During verification the next rate bytes are ciphertext (dec=1). */
    if (dec && !dst && verify) {
        while (len >= 32) {
            if (!((uintptr_t)src & 3u)) {
                for (W i = 0; i < 32; i += 4)
                    put4(s + i, get4(src + i));
            } else
                copy(s, src, 32);
            transform(s, 0x75, rounds);
            len -= 32;
            src += 32;
        }
        if (len)
            copy(s, src, len);
        return len;
    }
    if (!(((uintptr_t)src | (uintptr_t)dst) & 3u)) {
        while (len >= 32) {
            full_words(s, src, dst, dec);
            transform(s, 0x75, rounds);
            len -= 32;
            src += 32;
            dst += 32;
        }
#ifdef M0_PACKET_OPS
        while (len >= 4) {
            W in = get4(src), out = get4(s + pos) ^ in;
            put4(s + pos, dec ? in : out);
            put4(dst, out);
            src += 4;
            dst += 4;
            pos += 4;
            len -= 4;
        }
#endif
    }
#endif
    while (len--) {
        B in = *src++, out = s[pos] ^ in;
        s[pos++] = dec ? in : out;
        if (dst)
            *dst++ = out;
        if (pos == 32) {
            transform(s, 0x75, rounds);
            pos = 0;
        }
    }
    return pos;
}
/* Empty byte ranges never overlap, even at identical addresses. Open
 * callers skip these checks for n == 0. open_take still needs a non-null
 * work pointer so that its success result is distinguishable from failure. */
static NOINLINE int overlaps(const void *w, W n, const void *p, W size) {
    uintptr_t x = (uintptr_t)w, y = (uintptr_t)p;
    return n && size && (x < y ? y - x < n : x - y < size);
}
static INLINE int conflict(const plaque256_ctx *c, const B *iv, const B *a, W an, const B *t,
                           const B *dst, W n) {
    return overlaps(dst, n, c, sizeof(*c)) || overlaps(dst, n, iv, 12) ||
           overlaps(dst, n, a, an) || overlaps(dst, n, t, PLAQUE256_TAG_BYTES);
}
static int work_conflict(const plaque256_ctx *c, const B *iv, const B *a, W an, const B *s, W n,
                         const B *t, const B *work, W capacity) {
    return capacity < n || overlaps(work, n, s, n) || conflict(c, iv, a, an, t, work, n);
}

/* Compare all 32 tag bytes, S[32:64] XOR K[0:32], even after a mismatch. */
static int plaque256_finish(const B *s, const B *k, B *tag, const B *expected) {
    if (expected) {
        W diff = 0;
#ifndef PORTABLE_WORDS
        if (!((uintptr_t)expected & 3u)) {
            typedef W tag_word __attribute__((may_alias));
            const volatile tag_word *tw = (const volatile tag_word *)expected;
            for (W i = 0; i < PLAQUE256_TAG_BYTES; i += 4)
                diff |= get4(s + 32 + i) ^ get4(k + i) ^ tw[i / 4];
        } else
#endif
            for (W i = 0; i < PLAQUE256_TAG_BYTES; ++i)
                diff |= (W)(s[i + 32] ^ k[i] ^ ((const volatile B *)expected)[i]);

        return diff ? -1 : 0;
    }
#ifndef PORTABLE_WORDS
    if (!((uintptr_t)tag & 3u)) {
        for (W i = 0; i < PLAQUE256_TAG_BYTES; i += 4)
            put4(tag + i, get4(s + 32 + i) ^ get4(k + i));
    } else
#endif
        for (W i = 0; i < PLAQUE256_TAG_BYTES; ++i)
            tag[i] = s[i + 32] ^ k[i];

    return 0;
}
#ifndef M0_PACKET_OPS
static NOINLINE void plaque256_copyout(B *dst, const B *scratch, W n) {
#ifndef PORTABLE_WORDS
    if (!(((uintptr_t)dst | (uintptr_t)scratch) & 3u)) {
        W full = n & ~3u;
        for (W i = 0; i < full; i += 4)
            put4(dst + i, get4(scratch + i));
        if (n != full)
            copy(dst + full, scratch + full, n - full);
        return;
    }
#endif
    copy(dst, scratch, n);
}
#endif
static INLINE int generic(plaque256_ctx *ctx, const B *iv, const B *ad, W an, const B *src, W n, B *dst,
                          B *tag, const B *expected, B *scratch, int verify_first) {
    const W *key = ctx->key;
    unsigned rounds = ctx->rounds;
    W buf[16];
    B *s = (B *)buf;
    const B *k = (const B *)key;
#ifdef SAVE_STATE
    W saved[16];
    setup(s, k, iv, rounds);
    associated(s, ad, an, rounds);
    transform(s, 0x74, rounds);
    if (verify_first) {
        for (W i = 0; i < 16; ++i)
            saved[i] = buf[i];
    }
    W pos = body(s, src, n, expected ? scratch : dst, expected != NULL, verify_first, rounds);
    s[pos] ^= 1;
    inject(s, k);
    count_le(s + 32, an);
    count_le(s + 40, n);
    transform(s, 0x76, rounds);
    int rc = plaque256_finish(s, k, tag, expected);
    PLAQUE256_DECLASSIFY(&rc);
    if (verify_first) {
        B *rate = (B *)saved;
        if (!rc && n) {
#ifdef SHORT_REPLAY
            W prefix = (n - 1u) & ~31u;
            if (prefix)
                body(rate, src, prefix, dst, 1, 0, rounds);
            src += prefix;
            dst += prefix;
            n -= prefix;
            W i = 0;
#ifdef WORD_TAIL
#ifndef PORTABLE_WORDS
            if (!(((uintptr_t)src | (uintptr_t)dst) & 3u))
                for (; i + 3 < n; i += 4)
                    put4(dst + i, get4(src + i) ^ get4(rate + i));
#endif
#endif
            for (; i != n; ++i)
                dst[i] = src[i] ^ rate[i];
#else
            body(rate, src, n, dst, 1, 0, rounds);
#endif
        }
        wipe(rate, 64);
    }
#else
    /* Only ordinary open needs a second pass. For n == 0 a null work
       pointer is valid on every path. No message bytes are read or written. */
    int replay = 0, rc = 0;
    for (;;) {
        setup(s, k, iv, rounds);
        associated(s, ad, an, rounds);
        transform(s, 0x74, rounds);
        W pos = body(s, src, n, (replay || !expected) ? dst : scratch, expected != NULL, verify_first,
                     rounds);
        if (replay)
            break;
        s[pos] ^= 1;
        inject(s, k);
        count_le(s + 32, an);
        count_le(s + 40, n);
        transform(s, 0x76, rounds);
        rc = plaque256_finish(s, k, tag, expected);
        PLAQUE256_DECLASSIFY(&rc);
        if (!verify_first || rc || !n)
            break;
        replay = 1;
    }
#endif
    if (expected && !rc && scratch && scratch != dst)
        plaque256_copyout(dst, scratch, n);
    if (scratch && scratch != dst)
        wipe(scratch, n);
#ifdef M0_PACKET_OPS
    plaque_wipe64(s);
#else
    wipe(s, 64);
#endif
    return rc;
}
static NOINLINE int budget_ok(const plaque256_ctx *ctx, W an, W n) {
    /* CAP is larger than two UINT32_MAX values. The difference cannot wrap. */
    return ctx->used <= PLAQUE256_MAX_USED - an - n;
}
static INLINE int process(plaque256_ctx *ctx, const B *iv, const B *ad, W an, const B *src, W n,
                          B *dst, B *tag, const B *expected, B *scratch, int verify_first) {
    if (!ctx || !iv || (!ad && an) || (!tag && !expected) || (n && (!src || !dst)))
        return -2;
    if (n && src != dst && overlaps(dst, n, src, n))
        return -2;
    if (!budget_ok(ctx, an, n))
        return -2;
    if (ctx->rounds != PLAQUE256_ROUNDS_NORMAL && ctx->rounds != PLAQUE256_ROUNDS_EXTRA_SAFE)
        return -2;
    int rc = generic(ctx, iv, ad, an, src, n, dst, tag, expected, scratch, verify_first);
    if (!rc)
        ctx->used += (uint64_t)an + n;
    else
        wipe(dst, n);
    return rc;
}
int plaque256_seal(plaque256_ctx *c, const B iv[12], const B *a, W an, const B *s, W n, B *d,
                   B t[32]) {
    return process(c, iv, a, an, s, n, d, t, NULL, NULL, 0);
}
int plaque256_open_work(plaque256_ctx *c, const B iv[12], const B *a, W an, const B *s, W n, B *d,
                        const B t[32], B *work, W capacity) {
    /* Keep fallback verification in this frame, including in-place calls. */
    if (!work && capacity)
        return -2;
    if (work && n && (overlaps(work, n, d, n) || work_conflict(c, iv, a, an, s, n, t, work, capacity)))
        return -2;
    return process(c, iv, a, an, s, n, d, NULL, t, work, !work);
}
#ifndef PLAQUE256_THUMB_TAKE
B *plaque256_open_take(plaque256_ctx *c, const B iv[12], const B *a, W an, const B *s, W n, B *work,
                       const B t[32], W capacity) {
    /* Take must reject exact aliasing too. Private checks partial overlap
       and all metadata before writing tentative bytes to work. */
    if (!work || capacity < n || (n && work == s))
        return NULL;
    return plaque256_open_private(c, iv, a, an, s, n, work, t) == 0 ? work : NULL;
}
#endif
int plaque256_open(plaque256_ctx *c, const B iv[12], const B *a, W an, const B *s, W n, B *d,
                   const B t[32]) {
    return process(c, iv, a, an, s, n, d, NULL, t, NULL, 1);
}

int plaque256_open_private(plaque256_ctx *c, const B iv[12], const B *a, W an, const B *s, W n,
                           B *d, const B t[32]) {
    if (n && d && conflict(c, iv, a, an, t, d, n))
        return -2;
    /* Exact aliases require verification first, without a nested open frame. */
    return process(c, iv, a, an, s, n, d, NULL, t, s == d ? NULL : d, s == d);
}
