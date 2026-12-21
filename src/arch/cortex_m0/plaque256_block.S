#include "plaque256_perm.s"
#ifdef BLOCK_ASM
@ Aligned state, source and destination. Exact in-place operation supported.
.section .text.map119,"ax",%progbits
.global plaque_block
.type plaque_block,%function
.thumb_func
plaque_block:
#ifdef BLOCK_JOIN
    push {r4-r7,lr}
    mov r4,r8
    mov r5,r10
    mov r6,r11
    push {r4-r6}
    ldr r4,[r0,#60]
    movs r5,#0x75
    eors r4,r5
    str r4,[r0,#60]
#else
    push {r4-r7}
#endif
#ifdef BLOCK_QUAD
    @ r8,r10,r11 hold base pointers until the first half has been read.
    mov r8,r0
    mov r10,r1
    mov r11,r2
    adds r0,#16
    adds r1,#16
    .macro quad dec,offset
    ldmia r1,{r1-r4}
    ldmia r0,{r0,r5-r7}
    .if \dec
        eors r0,r1
        eors r5,r2
        eors r6,r3
        eors r7,r4
        mov r12,r1
        mov r1,r11
        .if \offset
            adds r1,#16
        .endif
        stmia r1!,{r0,r5-r7}
        mov r1,r12
    .else
        eors r1,r0
        eors r2,r5
        eors r3,r6
        eors r4,r7
        mov r5,r11
        .if \offset
            adds r5,#16
        .endif
        stmia r5!,{r1-r4}
    .endif
    mov r0,r8
    .if \offset
        adds r0,#16
        stmia r0!,{r1-r4}
        mov r0,r8
        mov r1,r10
    .else
#ifndef BLOCK_KEEP
        stmia r0!,{r1-r4}
        subs r0,#16
#else
        @ map119 consumes r1-r4 directly. Each word at offset 0,4,8,12
        @ is overwritten before its next load in the 155C schedule.
#endif
    .endif
    .endm
    cmp r3,#0
    beq .Lenc
    quad 1,16
    quad 1,0
    b .Lend_block
.Lenc:
    quad 0,16
    quad 0,0
#else
    cmp r3,#0
    bne .Ldecrypt
    .macro group dec
    ldmia r0!,{r3-r6}
    subs r0,#16
    .set ix,0
    .irp w,r3,r4,r5,r6
        ldr r7,[r1,#ix]
        eors \w,r7
        .if \dec
            str r7,[r0,#ix]
        .endif
        .set ix,ix+4
    .endr
    .if \dec
        adds r0,#16
    .else
        stmia r0!,{r3-r6}
    .endif
    stmia r2!,{r3-r6}
    .endm
    .macro pair dec
#ifdef BLOCK_JOIN
    @ Second half first. Retain the first four state words for map119.
    adds r0,#16
    adds r1,#16
    adds r2,#16
    group \dec
    subs r0,#32
    subs r1,#16
    subs r2,#32
    mov r5,r1
    mov r6,r2
    ldmia r0!,{r1-r4}
    subs r0,#16
    .set ix,0
    .irp w,r1,r2,r3,r4
        ldr r7,[r5,#ix]
        eors \w,r7
        .set ix,ix+4
    .endr
    .if \dec
        @ Read ciphertext before overwriting an in-place input.
        mov r8,r6
        mov r12,r0
        ldmia r5,{r0,r5,r6,r7}
        mov r10,r0
        mov r0,r8
        stmia r0!,{r1-r4}
        mov r0,r12
        mov r1,r10
        mov r2,r5
        mov r3,r6
        mov r4,r7
    .else
        stmia r6!,{r1-r4}
    .endif
    stmia r0!,{r1-r4}
    subs r0,#16
#else
    group \dec
    adds r1,#16
    group \dec
#endif
    .endm
    pair 0
    b .Lend_block
.Ldecrypt:
    pair 1
#endif
.Lend_block:
#ifdef BLOCK_JOIN
    ldr r7,=0x9e3779b9
    movs r6,#72
    b .Lfirst_loaded
#else
    pop {r4-r7}
    bx lr
#endif
.size plaque_block,.-plaque_block
.ltorg
#endif
