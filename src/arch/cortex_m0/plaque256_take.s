@ SPDX-License-Identifier: MIT
@ AAPCS32 plaque256_open_take(ctx, iv, ad, an, src, n, work, tag, capacity).
@ Forward to open_private using 16 bytes below SP. After validating the
@ stacked arguments, exchange the four incoming argument slots with our
@ saved registers. AAPCS32 permits a callee to modify stacked arguments.
.syntax unified
.cpu cortex-m0
.thumb
.section .text.plaque256_open_take,"ax",%progbits
.balign 2
.global plaque256_open_take
.type plaque256_open_take, %function
.thumb_func
plaque256_open_take:
    push {r4-r6, lr}
    ldr r6, [sp, #24]       @ work must be non-null even for empty packets
    cmp r6, #0
    beq .Lfail
    ldr r4, [sp, #20]       @ n
    ldr r5, [sp, #32]       @ capacity
    cmp r4, r5
    bhi .Lfail
    cmp r4, #0
    beq .Lcall
    ldr r5, [sp, #16]       @ reject exact alias for nonempty take
    cmp r5, r6
    beq .Lfail
.Lcall:
    @ r0-r3 pass through. r6 retains work across the call.
    .irp slot, 0, 4, 8, 12
        ldr r4, [sp, #\slot]
        ldr r5, [sp, #(16+\slot)]
        str r5, [sp, #\slot]
        str r4, [sp, #(16+\slot)]
    .endr
    bl plaque256_open_private
    cmp r0, #0
    beq .Lok
    movs r6, #0
.Lok:
    mov r0, r6
    ldr r4, [sp, #16]
    ldr r5, [sp, #20]
    ldr r6, [sp, #24]
    ldr r3, [sp, #28]
    add sp, #16
    bx r3
.Lfail:
    movs r0, #0
    pop {r4-r6, pc}
.size plaque256_open_take, .-plaque256_open_take
.section .note.GNU-stack,"",%progbits
