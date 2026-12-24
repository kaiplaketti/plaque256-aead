/* SPDX-License-Identifier: MIT
 * r0 state, r1 rc, r2 k, r3 phi, ip public round count.
 * Only the public round number selects a key table address. */
#ifdef PLAQUE256_M0_FAST
#include "arch/cortex_m0/plaque256_fast.inc"
#else
.syntax unified
.cpu cortex-m0
.thumb
#include "plaque256_rounds.inc"
.section .text.map119,"ax",%progbits
.balign 4
    nop                     /* keeps map119 word aligned */
.Lexit:
    pop {r4-r7,pc}
.global map119
.type map119,%function
.thumb_func
map119:
    push {r4-r7,lr}
    lsls r1,r1,#2
    adds r1,#69             /* r1 = 69 + 4R; the loop ends at r1 = 69 */
    ldr r3,.Lphi
.Lblock:
    cmp r1,#69
    beq .Lexit

/* Each row stores its outputs straight into their routed slots
 * new[i] = old[ORDER[i]], so no separate routing pass is needed. A slot
 * that is overwritten before its old word is read is saved first, into ip
 * or lr, or into a slot whose word is already consumed. All addresses and
 * the branch pattern depend only on the public round count. */
.macro getw reg,src
    .ifc \src,ip
        mov \reg,ip
    .else
        .ifc \src,lr
            mov \reg,lr
        .else
            ldr \reg,[r0,#(4*(\src))]
        .endif
    .endif
.endm
.macro save tmp,from,to
    .ifnc \from,-
        ldr \tmp,[r0,#(4*(\from))]
        .ifc \to,ip
            mov ip,\tmp
        .else
            .ifc \to,lr
                mov lr,\tmp
            .else
                str \tmp,[r0,#(4*(\to))]
            .endif
        .endif
    .endif
.endm
/* Sources a..d (slot, ip or lr), target slots oa..od, and for each target
 * an optional save of its old word (from slot, to ip, lr or slot). */
.macro row j,a,b,c,d,oa,ob,oc,od,fa,ta,fb,tb,fc,tc,fd,td
    getw r4,\a
    getw r5,\d
    eors r4,r5
    movs r6,r4              /* a' XOR rc */
    eors r4,r1
    save r7,\fa,\ta
    str r4,[r0,#(4*(\oa))]
    adds r4,r4,r2           /* common k + a' */
    muls r6,r3
    lsrs r6,r6,#27
    adds r7,r4,r5
    rors r7,r6
    getw r6,\b
    adds r7,r7,r6
    save r6,\fb,\tb
    str r7,[r0,#(4*(\ob))]
    getw r6,\c
    eors r6,r7
    save r7,\fc,\tc
    str r6,[r0,#(4*(\oc))]
    adds r4,r4,r6
    eors r6,r1
    muls r6,r3
    lsrs r6,r6,#27
    rors r4,r6
    eors r5,r4
    save r7,\fd,\td
    str r5,[r0,#(4*(\od))]
    adds r1,#1
    .if \j < 3
        adds r2,r2,r3
    .endif
.endm
    subs r1,#8              /* rc = 65 + 4r for row 0 */
    adr r5,.Lsmallkeys
    subs r5,#65
    ldr r2,[r5,r1]          /* T[r] + rc*PHI, indexed by 4r */
    /* v0.3 routing ORDER = (7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9). */
    row 0, 0,1,2,3,   10,7,1,12,  10,3, 7,ip, -,-, 12,lr
    row 1, 4,5,0,ip,  6,11,13,0,  6,0, 11,ip, 13,5, -,-
    row 2, 8,9,3,ip,  2,15,9,4,   -,-, 15,ip, -,-, -,-
    row 3, lr,5,ip,ip, 14,3,5,8,  14,ip, -,-, -,-, -,-
    b .Lblock               /* r1 = 69 + 4r after the round */
.size map119,.-map119
.balign 4
.Lphi: .long PHI
.Lsmallkeys: first_keys
.section .note.GNU-stack,"",%progbits
#endif
