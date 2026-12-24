/* SPDX-License-Identifier: MIT
 * RESEARCH ONLY: Fast Cortex-M0 map119 for the v0.4 candidates V04_Y1
 * (PLAQUE256_V04 == 1) and V04_Y2 (PLAQUE256_V04 == 2). Not PLAQUE-256 v0.3.
 *
 * Same routing and register plan as src/arch/cortex_m0/plaque256_fast.inc:
 * r0 state, r1 rc, r2 k, r3 PHI, r4..r7 work. Inside a quartet the four C
 * words cross rounds in r11, r10, r8 and ip, D1 in lr, and B3 in r6.
 * Differences from the v0.3 Fast core:
 *   - Two quartet bodies instead of three: A (flip 0) runs rounds 11..8
 *     (R = 12 only, followed by the half swap) and 7..4; B (flip 8) runs
 *     3..0. Each quartet starts and ends in memory. rc steps by -7 between
 *     rounds and k[r,0] comes from a 12-entry key table (one PC-relative
 *     copy ahead of every two rounds).
 *     The branches depend only on the public round count.
 *   - Y row: rows 0 and 1 keep c + a' in lr (free there). Rows 2 and 3
 *     reload c and form c' = c + rev32(b') + (k + a') - k. Row 3 of an
 *     out round keeps b' in r6 and parks rev32(b') + a' in its c' register.
 *   - V04_Y2_XOR (PLAQUE256_V04 == 3), c' = (c + rev32(b')) ^ a': rows 0
 *     and 1 keep c in lr; every row forms a' = (k + a') - k for the XOR,
 *     row 3 of an out round in r2 (k is reloaded by the next round_key).
 *   - r1..r3, ip and lr are zero on return.
 */
#if PLAQUE256_V04 != 1 && PLAQUE256_V04 != 2 && PLAQUE256_V04 != 3
#error "PLAQUE256_V04 must be 1 (V04_Y1), 2 (V04_Y2) or 3 (V04_Y2_XOR)"
#endif
.syntax unified
.cpu cortex-m0
.thumb
#include "../plaque256_rounds.inc"
.section .text.map119,"ax",%progbits
.balign 4
.global map119
.type map119,%function
.thumb_func
map119:
    push {r4-r7,lr}
    mov r4,r8
    mov r5,r10
    mov r6,r11
    push {r4-r6}
    ldr r3,=PHI
    cmp r1,#12
    beq .Ltwelve
    movs r1,#(65+4*8+3)
    b .LA
.Ltwelve:
    movs r1,#(65+4*12+3)
    b .LA
.ltorg

.macro getw reg,src,slot
    .ifc \src,m
        ldr \reg,[r0,#(4*(\slot))]
    .else
        mov \reg,\src
    .endif
.endm
.macro putw reg,dst,slot
    .ifc \dst,m
        str \reg,[r0,#(4*(\slot))]
    .else
        .ifnc \dst,n
            mov \dst,\reg
        .endif
    .endif
.endm
.macro vrow j,a,b,c,d,sa,sb,sc,sd,oa,ob,oc,od,rd=r5,rb=r6
    .ifnc \sc,m
        .error "c is always read from memory"
    .endif
    .if \j
        adds r1,#1
        adds r2,r2,r3
    .endif
    .ifnc \sd,k
        getw \rd,\sd,\d
    .endif
    ldr \rb,[r0,#(4*(\c))]
#if PLAQUE256_V04 == 1
    rev r7,\rd
    adds r7,r7,\rb
    adds r7,r7,r1           /* u = rev32(d) + c + q */
    muls r7,r3
    rev r7,r7               /* F = rev32(u * PHI) */
#else
    adds r7,\rd,\rb         /* s = d + c */
    adds r4,r7,r1
    muls r4,r3
    lsrs r4,r4,#27          /* (s + q) * PHI >> 27 */
    adds r7,r7,r2
    rors r7,r4              /* F = ROR(k + d + c, ...) */
#endif
    getw r4,\sa,\a
    adds r4,r4,r7           /* a' = a + F */
    putw r4,\oa,\a
    .if \j < 2
#if PLAQUE256_V04 != 3
        adds \rb,\rb,r4
#endif
        mov lr,\rb          /* c + a' (Y2_XOR: c) */
    .endif
    movs r7,r4
    eors r7,r1
    muls r7,r3
    lsrs r7,r7,#27
    adds r4,r4,r2           /* common k + a' */
    adds \rb,r4,\rd
    rors \rb,r7
    .ifc \sb,m
        ldr r7,[r0,#(4*(\b))]
        adds \rb,\rb,r7
    .else
        add \rb,\sb
    .endif
    putw \rb,\ob,\b
    rev r7,\rb
#if PLAQUE256_V04 == 3
    .if \j < 2
        add r7,lr           /* c + rev32(b') */
        subs \rb,r4,r2      /* a' */
        eors r7,\rb
    .else
        .ifc \ob,n
            mov \oc,r7
            ldr r7,[r0,#(4*(\c))]
            add r7,\oc
            subs r2,r4,r2   /* a' (k is dead until round_key) */
            eors r7,r2
        .else
            ldr \rb,[r0,#(4*(\c))]
            adds r7,r7,\rb
            subs \rb,r4,r2
            eors r7,\rb
        .endif
    .endif
#else
    .if \j < 2
        add r7,lr
    .else
        .ifc \ob,n
            adds r7,r7,r4
            subs r7,r7,r2
            mov \oc,r7
            ldr r7,[r0,#(4*(\c))]
            add r7,\oc
        .else
            ldr \rb,[r0,#(4*(\c))]
            adds r7,r7,\rb
            adds r7,r7,r4
            subs r7,r7,r2
        .endif
    .endif
#endif
    putw r7,\oc,\c          /* c' = c + rev32(b') + a' */
    adds r4,r4,r7
    eors r7,r1
    muls r7,r3
    lsrs r7,r7,#27
    rors r4,r7
    eors \rd,r4
    putw \rd,\od,\d
.endm

/* Before the step, r1 = 65 + 4(r+1) + 3 = 72 + 4r, so k[r,0] is at byte
 * 4r of a key table T: base T - 72 is word aligned. adr is PC-relative and
 * forward only, so every quartet half has its own table copy ahead of it
 * (no absolute relocation in the image). */
.macro round_key tbl
    adr r4,(\tbl-72)
    ldr r2,[r4,r1]
    subs r1,#7
.endm
.macro vrows in,out,f,r1c,r3c,a0,b0,c0,d0,a1,b1,c1,d1,a2,b2,c2,d2,a3,b3,c3,d3
    .if \in
        .if \out
            vrow 0,(\a0^\f),(\b0^\f),(\c0^\f),(\d0^\f),lr,r11,m,k,m,m,r11,m,r6,r5
            vrow 1,(\a1^\f),(\b1^\f),(\c1^\f),(\d1^\f),m,\r1c,m,m,m,m,\r1c,lr
            vrow 2,(\a2^\f),(\b2^\f),(\c2^\f),(\d2^\f),m,r10,m,m,m,m,r10,m
            vrow 3,(\a3^\f),(\b3^\f),(\c3^\f),(\d3^\f),m,\r3c,m,m,m,n,\r3c,m
        .else
            vrow 0,(\a0^\f),(\b0^\f),(\c0^\f),(\d0^\f),lr,r11,m,k,m,m,m,m,r6,r5
            vrow 1,(\a1^\f),(\b1^\f),(\c1^\f),(\d1^\f),m,\r1c,m,m,m,m,m,m
            vrow 2,(\a2^\f),(\b2^\f),(\c2^\f),(\d2^\f),m,r10,m,m,m,m,m,m
            vrow 3,(\a3^\f),(\b3^\f),(\c3^\f),(\d3^\f),m,\r3c,m,m,m,m,m,m
        .endif
    .else
        vrow 0,(\a0^\f),(\b0^\f),(\c0^\f),(\d0^\f),m,m,m,m,m,m,r11,m
        vrow 1,(\a1^\f),(\b1^\f),(\c1^\f),(\d1^\f),m,m,m,m,m,m,\r1c,lr
        vrow 2,(\a2^\f),(\b2^\f),(\c2^\f),(\d2^\f),m,m,m,m,m,m,r10,m
        vrow 3,(\a3^\f),(\b3^\f),(\c3^\f),(\d3^\f),m,m,m,m,m,n,\r3c,m
    .endif
.endm
.macro vround in,out,p,f,rows:vararg
    .if \p
        vrows \in,\out,\f,ip,r8,\rows
    .else
        vrows \in,\out,\f,r8,ip,\rows
    .endif
.endm
/* Four rounds from memory to memory with slot flip f. t1 and t2 name the
 * key table copies after the second and the fourth round. */
.macro quartet flip,t1,t2
    round_key \t1
    vround 0,1,0,\flip, 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    round_key \t1
    vround 1,1,1,\flip, 7,2,8,13, 11,14,4,1, 15,10,0,5, 3,6,12,9
    b 1f
.balign 4
\t1: first_keys
1:
    round_key \t2
    vround 1,1,0,\flip, 1,8,15,6, 5,12,11,2, 9,0,7,14, 13,4,3,10
    round_key \t2
    vround 1,0,1,\flip, 2,15,9,4, 14,3,5,8, 10,7,1,12, 6,11,13,0
.endm

.LA:
    quartet 0,.Lka1,.Lka2
    cmp r1,#(65+4*4+3)
    beq .LB
    /* R = 12 after rounds 11..8: half swap, then rounds 7..4 in A. */
    .irp off,0,4,8,12,16,20,24,28
        ldr r4,[r0,#\off]
        ldr r5,[r0,#(32+\off)]
        str r5,[r0,#\off]
        str r4,[r0,#(32+\off)]
    .endr
    b .LA
.balign 4
.Lka2: first_keys
.LB:
    quartet 8,.Lkb1,.Lkb2
    pop {r4-r6}
    mov r8,r4
    mov r10,r5
    mov r11,r6
    movs r1,#0
    movs r2,#0
    movs r3,#0
    mov ip,r1
    mov lr,r1
    pop {r4-r7,pc}
.balign 4
.Lkb2: first_keys
.size map119,.-map119
.section .note.GNU-stack,"",%progbits
