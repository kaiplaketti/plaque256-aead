/* PLAQUE-256 v0.4: compiler cost of one row update per candidate (Cortex-M0+).
 * SPDX-License-Identifier: MIT
 * Each function updates one row p[0..3] with precomputed q, k and PHI, as the
 * assembly back ends do. Build and count straight-line Thumb instructions:
 *   arm-none-eabi-gcc -O2 -mcpu=cortex-m0plus -mthumb -c cryptanalysis/v04_rowcost.c -o build/v04_rowcost.o
 *   arm-none-eabi-objdump -d build/v04_rowcost.o
 * Compiler output, not hand-scheduled assembly; the count includes the
 * function's own prologue, loads, stores and return.
 */
#include <stdint.h>
typedef uint32_t W;
/* PHI is a parameter so that GCC emits MULS (single-cycle on RP2040) instead of
 * expanding the constant multiply; the assembly keeps PHI in a register. */
#define PHI phi
static inline W ror32(W v, unsigned i) { i &= 31u; return (v >> i) | (v << ((0u - i) & 31u)); }
static inline W rev32(W x) { return __builtin_bswap32(x); }
static inline W rev16(W x) { return ((x & 0x00FF00FFu) << 8) | ((x >> 8) & 0x00FF00FFu); }
#define idx(x, q) ((((x) ^ (q)) * phi) >> 27)
#define TAIL_V03(a, b, c, d)                                  \
    b = b + ror32(k + a + d, idx(a, q));
#define TAIL_D(a, c, d) d = d ^ ror32(k + c + a, idx(c, q));
#define STORE p[0] = a; p[1] = b; p[2] = c; p[3] = d;

void row_v03(W *p, W q, W k, W phi) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    a = a ^ d ^ q; TAIL_V03(a, b, c, d) c = c ^ b; TAIL_D(a, c, d) STORE
}
void row_v04a(W *p, W q, W k, W phi) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    a = rev16(a + rev32(d)) ^ q; TAIL_V03(a, b, c, d) c = c + rev32(b); TAIL_D(a, c, d) STORE
}
void row_y1(W *p, W q, W k, W phi) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    W u = rev32(d) + c + q;
    a = a + rev32(u * PHI); TAIL_V03(a, b, c, d) c = c + rev32(b) + a; TAIL_D(a, c, d) STORE
}
void row_y2(W *p, W q, W k, W phi) {
    W a = p[0], b = p[1], c = p[2], d = p[3];
    W u = d + c + q;
    a = a + ror32(k + d + c, (u * PHI) >> 27); TAIL_V03(a, b, c, d) c = c + rev32(b) + a; TAIL_D(a, c, d) STORE
}
