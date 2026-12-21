/* SPDX-License-Identifier: MIT
 * V2 Fast. Carry six words over a round boundary. Number rows 0..3.
 * After ascending rows: r8=A2, r10=B2, r11=C0, ip=C3, lr=D1, r6=B3.
 * After descending rows: r8=A3, r10=B1, r11=C1, ip=C2, lr=D2, r6=B0.
 * For next row j the inputs are B[j], C[j+1], D[j+2], A[j+3] mod 4.
 * Every unlisted word remains in its physical state slot. r9 is untouched.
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

/* Slot numbers are P^i offsets. */
.macro vrow j,a,b,c,d,dir
    .if \dir == 1
        .set order,\j
    .else
        .set order,3-\j
    .endif
    .if order
        .if \dir == 1
            adds r1,#1
            adds r2,r2,r3
        .else
            subs r1,#1
            subs r2,r2,r3
        .endif
    .endif

    .if incoming && order == 0
        mov r5,r8
        eors r6,r5
        movs r4,r6
        muls r6,r3
        lsrs r6,r6,#27
    .else
        .if incoming && order == 1
            mov r4,r10
        .else
            ldr r4,[r0,#(4*(\a))]
        .endif
        ldr r5,[r0,#(4*(\d))]
        eors r4,r5
        movs r7,r4
    .endif
    eors r4,r1
    .if outgoing && ((\dir == 1 && order == 2) || (\dir == -1 && order == 0))
        mov r8,r4
    .else
        str r4,[r0,#(4*(\a))]
    .endif
    adds r4,r4,r2
    .if incoming && order == 0
        adds r7,r4,r5
        rors r7,r6
        add r7,r11
        str r7,[r0,#(4*(\b))]
        mov r6,lr
        eors r7,r6
    .else
        muls r7,r3
        lsrs r7,r7,#27
        adds r6,r4,r5
        rors r6,r7
        .if incoming && order == 1
            add r6,ip
        .else
            ldr r7,[r0,#(4*(\b))]
            adds r6,r6,r7
        .endif
    .endif
    .if !incoming || order != 0
        .if outgoing && order == 2
            mov r10,r6
        .elseif !outgoing || order != 3
            str r6,[r0,#(4*(\b))]
        .endif
        ldr r7,[r0,#(4*(\c))]
        eors r7,r6
    .endif
    .if outgoing && ((\dir == 1 && order == 0) || (\dir == -1 && order == 2))
        mov r11,r7
    .elseif outgoing && ((\dir == 1 && order == 3) || (\dir == -1 && order == 1))
        mov ip,r7
    .else
        str r7,[r0,#(4*(\c))]
    .endif
    adds r4,r4,r7
    eors r7,r1
    muls r7,r3
    lsrs r7,r7,#27
    rors r4,r7
    eors r5,r4
    .if outgoing && order == 1
        mov lr,r5
    .else
        str r5,[r0,#(4*(\d))]
    .endif
.endm

.macro round_key r,j,t
    .set rc,65+4*\r+\j
    movs r1,#rc
    ldr r2,=((\t + rc*PHI) & 0xffffffff)
.endm
.macro quartet first,flip,firstblock,lastblock,t0,t1,t2,t3
    .set incoming,1-\firstblock
    .set outgoing,1
    round_key \first,0,\t0
    vrow 0,0^\flip,1^\flip,2^\flip,3^\flip,1
    vrow 1,4^\flip,5^\flip,6^\flip,7^\flip,1
    vrow 2,8^\flip,9^\flip,10^\flip,11^\flip,1
    vrow 3,12^\flip,13^\flip,14^\flip,15^\flip,1
    .set incoming,1
    round_key (\first-1),3,\t1
    vrow 3,13^\flip,2^\flip,7^\flip,8^\flip,-1
    vrow 2,9^\flip,14^\flip,3^\flip,4^\flip,-1
    vrow 1,5^\flip,10^\flip,15^\flip,0^\flip,-1
    vrow 0,1^\flip,6^\flip,11^\flip,12^\flip,-1
    round_key (\first-2),0,\t2
    vrow 0,6^\flip,15^\flip,4^\flip,13^\flip,1
    vrow 1,10^\flip,3^\flip,8^\flip,1^\flip,1
    vrow 2,14^\flip,7^\flip,12^\flip,5^\flip,1
    vrow 3,2^\flip,11^\flip,0^\flip,9^\flip,1
    .set outgoing,1-\lastblock
    round_key (\first-3),3,\t3
    vrow 3,11^\flip,4^\flip,1^\flip,14^\flip,-1
    vrow 2,7^\flip,0^\flip,13^\flip,10^\flip,-1
    vrow 1,3^\flip,12^\flip,9^\flip,6^\flip,-1
    vrow 0,15^\flip,8^\flip,5^\flip,2^\flip,-1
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
