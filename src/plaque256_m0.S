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
.global map119
.type map119,%function
.thumb_func
map119:
    push {r4-r7}
    cmp r1,#0
    beq .Lempty
    mov ip,r1
    lsls r1,r1,#2
    adds r1,#69
    ldr r3,.Lphi
    b .Lblock
.Lempty:
    pop {r4-r7}
    bx lr
.balign 4
.Lphi: .long PHI

.macro start_round
    subs r1,#8
    movs r4,r1
    subs r4,#65
    adr r5,.Lsmallkeys
    .set j,0
    ldr r2,[r5,r4]
.endm
.macro row a,b,c,d
    ldr r4,[r0,#(4*(\a))]
    ldr r5,[r0,#(4*(\d))]
    eors r4,r5
    movs r6,r4              /* a' XOR rc */
    eors r4,r1
    str r4,[r0,#(4*(\a))]
    adds r4,r4,r2           /* common k + a' */
    muls r6,r3
    lsrs r6,r6,#27
    adds r7,r4,r5
    rors r7,r6
    ldr r6,[r0,#(4*(\b))]
    adds r7,r7,r6
    str r7,[r0,#(4*(\b))]
    ldr r6,[r0,#(4*(\c))]
    eors r6,r7
    str r6,[r0,#(4*(\c))]
    adds r4,r4,r6
    eors r6,r1
    muls r6,r3
    lsrs r6,r6,#27
    rors r4,r6
    eors r5,r4
    str r5,[r0,#(4*(\d))]
    adds r1,#1
    .set j,j+1
    .if j < 4
        adds r2,r2,r3
    .endif
.endm
.macro cycle a,b,c,d,e,f,g,h
    ldr r4,[r0,#(4*(\a))]
    .set slot,\a
    .irp next,\b,\c,\d,\e,\f,\g,\h
        ldr r5,[r0,#(4*\next)]
        str r5,[r0,#(4*slot)]
        .set slot,\next
    .endr
    str r4,[r0,#(4*\h)]
.endm
.Lblock:
    start_round
    row 0,1,2,3
    row 4,5,6,7
    row 8,9,10,11
    row 12,13,14,15
    cycle 0,1,6,15,8,9,14,7
    cycle 2,11,4,5,10,3,12,13
    mov r4,ip
    subs r4,#1
    mov ip,r4
    bne .Lagain
    pop {r4-r7}
    bx lr
.Lagain:
    b .Lblock
.size map119,.-map119
.balign 4
.Lsmallkeys: first_keys
.section .note.GNU-stack,"",%progbits
#endif
