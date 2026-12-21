/* SPDX-License-Identifier: MIT
 * ARMv7E-M, integer registers only. Physical words 0,4,8,12 stay
 * in r4-r7. Each routed row has exactly one such word. The other
 * three are read/written in the caller's state, never on the stack.
 */
.syntax unified
.cpu cortex-m4
.thumb
#include "plaque256_rounds.inc"
.section .text.map119,"ax",%progbits
.altmacro
.macro start_round
    subs r1,#8
    sub r12,r1,#65
    adr lr,.Lkeys
    ldr r2,[lr,r12]
.endm
.macro update a,b,c,d
    eor r12,r\a,r\d
    eor r\a,r12,r1
    mul r12,r12,r3
    add lr,r2,r\a
    lsr r12,r12,#27
    add r8,lr,r\d
    ror r8,r8,r12
    add r\b,r\b,r8
    eor r\c,r\c,r\b
    eor r12,r\c,r1
    mul r12,r12,r3
    add r8,lr,r\c
    lsr r12,r12,#27
    ror r8,r8,r12
    eor r\d,r\d,r8
    adds r1,#1
    add r2,r2,r3
.endm
.macro row a,b,c,d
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
.balign 4
.Lkeys: first_keys
.global map119
.type map119,%function
.thumb_func
map119:
    cmp r1,#0
    beq.w .Lreturn
    push {r4-r11,lr}
    ldr r3,=PHI
    lsls r1,#2
    adds r1,#69
    .irp n,4,5,6,7
        ldr r\n,[r0,#(16*(\n-4))]
    .endr
.Lblock:
    four_rounds
    mov r8,r4
    mov r4,r6
    mov r6,r8
    mov r8,r5
    mov r5,r7
    mov r7,r8
    .irp off,4,8,12,20,24,28
        ldr r8,[r0,#\off]
        ldr r9,[r0,#(32+\off)]
        str r9,[r0,#\off]
        str r8,[r0,#(32+\off)]
    .endr
    cmp r1,#69
    bne.w .Lblock
    .irp n,4,5,6,7
        str r\n,[r0,#(16*(\n-4))]
    .endr
    pop {r4-r11,pc}
.Lreturn:
    bx lr
.size map119,.-map119
.ltorg
.section .note.GNU-stack,"",%progbits
