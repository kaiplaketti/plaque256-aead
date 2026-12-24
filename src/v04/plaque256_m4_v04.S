/* SPDX-License-Identifier: MIT
 * RESEARCH ONLY: Cortex-M4 map119 for the v0.4 candidates V04_Y1
 * (-DPLAQUE256_V04=1) and V04_Y2 (-DPLAQUE256_V04=2), derived from
 * src/plaque256_m4.S. Not PLAQUE-256 v0.3. Only the row (update) and the
 * register clearing differ: r1..r3, ip and lr are zero on return.
 * ARMv7E-M, integer registers only. Physical words 0,4,8,12 stay
 * in r4-r7. Each routed row has exactly one such word. The other
 * three are read/written in the caller's state, never on the stack.
 */
.syntax unified
.cpu cortex-m4
.thumb
#if PLAQUE256_V04 != 1 && PLAQUE256_V04 != 2
#error "PLAQUE256_V04 must be 1 (V04_Y1) or 2 (V04_Y2)"
#endif
#include "../plaque256_rounds.inc"
.section .text.map119,"ax",%progbits
.altmacro
/* Fully unrolled: rc = 65 + 4r + j is an immediate and k = T[r & 7] + rc*PHI
 * a literal for row 0 of each round (rows 1..3 add PHI). P^4 is the half
 * swap i <-> i^8, so the four rounds after a group index slots with the
 * other flip and no words move between groups. R = 12 runs its first four
 * rounds from a half swapped state (flip 8), which ends at the identity
 * layout and joins the eight-round code. Branches depend only on the
 * public round count. */
.set rnd,0
.set jrow,0
.set flip,0
.macro start_round
    .set rnd,rnd-1
    .set jrow,0
.endm
.macro round_key
    .if jrow
        add r2,r2,r3
    .else
        .if (rnd - (rnd / 8) * 8) == 0
            ldr r2,=(0x077cb531 + (65+4*rnd)*PHI - (((0x077cb531 + (65+4*rnd)*PHI) >> 32) << 32))
        .elseif (rnd - (rnd / 8) * 8) == 1
            ldr r2,=(0xfb98b520 + (65+4*rnd)*PHI - (((0xfb98b520 + (65+4*rnd)*PHI) >> 32) << 32))
        .elseif (rnd - (rnd / 8) * 8) == 2
            ldr r2,=(0xa360ae4f + (65+4*rnd)*PHI - (((0xa360ae4f + (65+4*rnd)*PHI) >> 32) << 32))
        .elseif (rnd - (rnd / 8) * 8) == 3
            ldr r2,=(0x65a9f710 + (65+4*rnd)*PHI - (((0x65a9f710 + (65+4*rnd)*PHI) >> 32) << 32))
        .elseif (rnd - (rnd / 8) * 8) == 4
            ldr r2,=(0x98f95da0 + (65+4*rnd)*PHI - (((0x98f95da0 + (65+4*rnd)*PHI) >> 32) << 32))
        .elseif (rnd - (rnd / 8) * 8) == 5
            ldr r2,=(0x72df5310 + (65+4*rnd)*PHI - (((0x72df5310 + (65+4*rnd)*PHI) >> 32) << 32))
        .elseif (rnd - (rnd / 8) * 8) == 6
            ldr r2,=(0xef89aca0 + (65+4*rnd)*PHI - (((0xef89aca0 + (65+4*rnd)*PHI) >> 32) << 32))
        .else
            ldr r2,=(0x05193adf + (65+4*rnd)*PHI - (((0x05193adf + (65+4*rnd)*PHI) >> 32) << 32))
        .endif
    .endif
.endm
.macro update a,b,c,d
    round_key
#if PLAQUE256_V04 == 1
    rev r12,r\d
    add r12,r12,r\c
    add r12,r12,#(65+4*rnd+jrow)
    mul r12,r12,r3
    rev r12,r12             /* F = rev32((rev32(d) + c + q) * PHI) */
    add r\a,r\a,r12
#else
    add r1,r\d,r\c          /* r1 (round count) is free after the dispatch */
    add r12,r1,#(65+4*rnd+jrow)
    mul r12,r12,r3
    add r1,r1,r2
    lsr r12,r12,#27
    ror r1,r1,r12           /* F = ROR(k + d + c, (d + c + q) * PHI >> 27) */
    add r\a,r\a,r1
#endif
    eor r12,r\a,#(65+4*rnd+jrow)
    mul r12,r12,r3
    add lr,r2,r\a
    lsr r12,r12,#27
    add r8,lr,r\d
    ror r8,r8,r12
    add r\b,r\b,r8
    rev r8,r\b
    add r\c,r\c,r8
    add r\c,r\c,r\a          /* c' = c + rev32(b') + a' */
    eor r12,r\c,#(65+4*rnd+jrow)
    mul r12,r12,r3
    add r8,lr,r\c
    lsr r12,r12,#27
    ror r8,r8,r12
    eor r\d,r\d,r8
    .set jrow,jrow+1
.endm
/* Physical slot = four_rounds index XOR flip; slots 0,4,8,12 live in r4-r7. */
.macro row a0,b0,c0,d0
    row_ %(\a0^flip),%(\b0^flip),%(\c0^flip),%(\d0^flip)
.endm
.macro row_ a,b,c,d
    .if (\a - (\a / 4) * 4) == 0
        ldr r9,[r0,#4*\b]
        ldr r10,[r0,#4*\c]
        ldr r11,[r0,#4*\d]
        update %(4+\a/4),9,10,11
        str r9,[r0,#4*\b]
        str r10,[r0,#4*\c]
        str r11,[r0,#4*\d]
    .elseif (\b - (\b / 4) * 4) == 0
        ldr r9,[r0,#4*\a]
        ldr r10,[r0,#4*\c]
        ldr r11,[r0,#4*\d]
        update 9,%(4+\b/4),10,11
        str r9,[r0,#4*\a]
        str r10,[r0,#4*\c]
        str r11,[r0,#4*\d]
    .elseif (\c - (\c / 4) * 4) == 0
        ldr r9,[r0,#4*\a]
        ldr r10,[r0,#4*\b]
        ldr r11,[r0,#4*\d]
        update 9,10,%(4+\c/4),11
        str r9,[r0,#4*\a]
        str r10,[r0,#4*\b]
        str r11,[r0,#4*\d]
    .else
        ldr r9,[r0,#4*\a]
        ldr r10,[r0,#4*\b]
        ldr r11,[r0,#4*\c]
        update 9,10,11,%(4+\d/4)
        str r9,[r0,#4*\a]
        str r10,[r0,#4*\b]
        str r11,[r0,#4*\c]
    .endif
.endm
/* Four rounds from round first down to first-3 with slot flip f. */
.macro quartet first,f
    .set rnd,\first+1
    .set flip,\f
    four_rounds
.endm
.global map119
.type map119,%function
.thumb_func
map119:
    cmp r1,#0
    beq.w .Lreturn
    push {r4-r11,lr}
    ldr r3,=PHI
    cmp r1,#12
    bne.w .Lidentity
    /* R = 12: half swap the memory words, load r4-r7 swapped (flip 8). */
    .irp off,4,8,12,20,24,28
        ldr r8,[r0,#\off]
        ldr r9,[r0,#(32+\off)]
        str r9,[r0,#\off]
        str r8,[r0,#(32+\off)]
    .endr
    .irp n,4,5,6,7
        ldr r\n,[r0,#(16*((\n-4)^2))]
    .endr
    quartet 11,8
    b.w .Ljoin
.ltorg
.Lidentity:
    .irp n,4,5,6,7
        ldr r\n,[r0,#(16*(\n-4))]
    .endr
.Ljoin:
    quartet 7,0
    quartet 3,8
    .irp n,4,5,6,7
        str r\n,[r0,#(16*(\n-4))]
    .endr
    movs r1,#0
    movs r2,#0
    movs r3,#0
    mov ip,r1
    mov lr,r1
    pop {r4-r11,pc}
.Lreturn:
    bx lr
.size map119,.-map119
.ltorg
.section .note.GNU-stack,"",%progbits
