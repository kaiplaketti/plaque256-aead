@ SPDX-License-Identifier: MIT
@ AAPCS32 open_take(ctx, iv, ad, an, src, n, work, tag, capacity).
@ Forward to open_private with 8 bytes of stack. After validation, retain
@ work in r4 and move the two saved registers into the unused incoming
@ argument slots above the four words passed to open_private.
.syntax unified
.cpu cortex-m0
.thumb
.section .text.plaque256_open_take,"ax",%progbits
.balign 2
.global plaque256_open_take
.type plaque256_open_take, %function
.thumb_func
plaque256_open_take:
    push {r4,lr}
    mov ip,r3
    ldr r4,[sp,#16]          @ work
    cmp r4,#0
    beq .Lfail
    ldr r3,[sp,#12]          @ n
    cmp r3,#0
    beq .Lcall
    ldr r4,[sp,#24]          @ capacity
    cmp r3,r4
    bhi .Lfail
    ldr r4,[sp,#16]
    ldr r3,[sp,#8]
    cmp r3,r4
    beq .Lfail
.Lcall:
    ldr r3,[sp]
    str r3,[sp,#24]          @ saved r4
    ldr r3,[sp,#4]
    str r3,[sp,#16]          @ saved lr
    ldr r3,[sp,#8]
    str r3,[sp]              @ src
    ldr r3,[sp,#12]
    str r3,[sp,#4]           @ n
    str r4,[sp,#8]           @ work
    ldr r3,[sp,#20]
    str r3,[sp,#12]          @ tag
    mov r3,ip
    bl plaque256_open_private
    cmp r0,#0
    beq .Lok
    movs r4,#0
.Lok:
    mov r0,r4
    ldr r4,[sp,#24]
    ldr r3,[sp,#16]
    mov lr,r3                @ return address: lr cannot be cleared here
    add sp,#8
    movs r1,#0
    movs r2,#0
    movs r3,#0
    mov ip,r1
    bx lr
.Lfail:
    movs r0,#0
    movs r1,#0
    movs r2,#0
    movs r3,#0
    mov ip,r1
    mov lr,r1
    pop {r4,pc}
.size plaque256_open_take, .-plaque256_open_take
.section .note.GNU-stack,"",%progbits
