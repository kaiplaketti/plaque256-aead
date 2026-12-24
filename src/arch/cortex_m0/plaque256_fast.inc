/* SPDX-License-Identifier: MIT
 * V2 Fast, v0.3 routing ORDER = (7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9).
 * Every round processes rows 0..3 in ascending order. With this routing the
 * next round's row j reads b = C[-j mod 4], so all four C words cross each
 * round boundary in high registers and every b input is a single ADD:
 *   r11 = C0 (row 0), r10 = C2 (row 2), and r8/ip alternate between C1 and
 *   C3 with the round parity (C1 feeds row 3, C3 feeds row 1).
 * Row 0 also takes a = D1 from lr and d = B3 in place in r6, left there by
 * row 3. Every other word stays in its physical state slot. r9 is untouched.
 */
.syntax unified
.cpu cortex-m0
.thumb
#include "../../plaque256_rounds.inc"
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
    beq .Lprefix
    b .Leight

/* Slot numbers are ORDER^i offsets. Source/target m = state slot,
 * n = keep in the working register, k = input already in rd, otherwise
 * the named register. rd holds d and d', rb holds b'. */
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
    .if \j
        adds r1,#1
        adds r2,r2,r3
    .endif
    getw r4,\sa,\a
    .ifnc \sd,k
        getw \rd,\sd,\d
    .endif
    eors r4,\rd
    movs r7,r4              /* a XOR d = a' XOR rc */
    eors r4,r1
    putw r4,\oa,\a
    adds r4,r4,r2           /* common k + a' */
    muls r7,r3
    lsrs r7,r7,#27
    adds \rb,r4,\rd
    rors \rb,r7
    .ifc \sb,m
        ldr r7,[r0,#(4*(\b))]
        adds \rb,\rb,r7
    .else
        add \rb,\sb
    .endif
    putw \rb,\ob,\b
    getw r7,\sc,\c
    eors r7,\rb
    putw r7,\oc,\c
    adds r4,r4,r7
    eors r7,r1
    muls r7,r3
    lsrs r7,r7,#27
    rors r4,r7
    eors \rd,r4
    putw \rd,\od,\d
.endm

.macro round_key r,j,t
    .set rc,65+4*\r+\j
    movs r1,#rc
    ldr r2,=((\t + rc*PHI) & 0xffffffff)
.endm
/* One round. in = 1 takes the carried words, out = 1 leaves them.
 * Parity p: C1 goes to r8 when p = 0 and to ip when p = 1, C3 to the other.
 * Row 1 reads the previous C3 and row 3 the previous C1, each from the
 * register that the same row then overwrites with its own c'. */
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
/* Even rounds write C1 to r8 and C3 to ip; odd rounds the reverse. Row 1 of
 * an even round reads C3 of the odd round before it from r8, row 3 reads C1
 * from ip, so r1c/r3c name both the source and the target register. */
.macro vround in,out,p,f,rows:vararg
    .if \p
        vrows \in,\out,\f,ip,r8,\rows
    .else
        vrows \in,\out,\f,r8,ip,\rows
    .endif
.endm
/* Four rounds r = first .. first-3 with the four_rounds slot lists. */
.macro quartet first,flip,firstblock,lastblock,t0,t1,t2,t3
    round_key \first,0,\t0
    vround (1-\firstblock),1,0,\flip, 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    round_key (\first-1),0,\t1
    vround 1,1,1,\flip, 7,2,8,13, 11,14,4,1, 15,10,0,5, 3,6,12,9
    round_key (\first-2),0,\t2
    vround 1,1,0,\flip, 1,8,15,6, 5,12,11,2, 9,0,7,14, 13,4,3,10
    round_key (\first-3),0,\t3
    vround 1,(1-\lastblock),1,\flip, 2,15,9,4, 14,3,5,8, 10,7,1,12, 6,11,13,0
.endm
.Lprefix:
    quartet 11,0,1,1,0x65a9f710,0xa360ae4f,0xfb98b520,0x077cb531
    .irp off,0,4,8,12,16,20,24,28
        ldr r4,[r0,#\off]
        ldr r5,[r0,#(32+\off)]
        str r5,[r0,#\off]
        str r4,[r0,#(32+\off)]
    .endr
    b .Leight
.ltorg
.Leight:
    quartet 7,0,1,0,0x05193adf,0xef89aca0,0x72df5310,0x98f95da0
    b .Llast
.ltorg
.Llast:
    quartet 3,8,0,1,0x65a9f710,0xa360ae4f,0xfb98b520,0x077cb531
    pop {r4-r6}
    mov r8,r4
    mov r10,r5
    mov r11,r6
    pop {r4-r7,pc}
.size map119,.-map119
.ltorg
.section .note.GNU-stack,"",%progbits
