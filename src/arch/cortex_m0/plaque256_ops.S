@ SPDX-License-Identifier: MIT
@ ARMv6-M, little endian. Only the internal state and context key are
@ guaranteed word aligned. A caller-supplied nonce can have any alignment.
.syntax unified
.cpu cortex-m0
.thumb

#ifdef FAST_WIPE
.section .text.plaque_wipe64,"ax",%progbits
.global plaque_wipe64
.type plaque_wipe64,%function
.thumb_func
plaque_wipe64:
    movs r1,#0
    movs r2,#0
    movs r3,#0
    .rept 5
    stmia r0!,{r1-r3}
    .endr
    str r1,[r0]
    bx lr
.size plaque_wipe64,.-plaque_wipe64
#endif

#ifdef FAST_INJECT
.section .text.plaque_inject,"ax",%progbits
.global plaque_inject
.type plaque_inject,%function
.thumb_func
plaque_inject:
#ifdef INJECT3
    push {r4-r7}
    adds r0,#32
    .rept 2
    ldmia r0!,{r2-r4}
    ldmia r1!,{r5-r7}
    eors r2,r5
    eors r3,r6
    eors r4,r7
    subs r0,#12
    stmia r0!,{r2-r4}
    .endr
    ldmia r0!,{r2,r3}
    ldmia r1!,{r4,r5}
    eors r2,r4
    eors r3,r5
    subs r0,#8
    stmia r0!,{r2,r3}
    pop {r4-r7}
#elif defined(INJECT_LOOP)
    push {r4-r6}
    adds r0,#32
    movs r6,#4
.Lxor:
    ldmia r0!,{r2,r3}
    ldmia r1!,{r4,r5}
    eors r2,r4
    eors r3,r5
    subs r0,#8
    stmia r0!,{r2,r3}
    subs r6,#1
    bne .Lxor
    pop {r4-r6}
#else
    push {r4,r5}
    adds r0,#32
    .rept 4
    ldmia r0!,{r2,r3}
    ldmia r1!,{r4,r5}
    eors r2,r4
    eors r3,r5
    subs r0,#8
    stmia r0!,{r2,r3}
    .endr
    pop {r4,r5}
#endif
    bx lr
.size plaque_inject,.-plaque_inject
#endif

#ifdef FAST_SEED
.section .text.plaque_seed,"ax",%progbits
.global plaque_seed
.type plaque_seed,%function
.thumb_func
plaque_seed:
    push {r4,r5}
    ldr r3,=0x3730374a
    ldr r4,=0x32762d37
    movs r5,#0
    stmia r0!,{r3-r5}
    str r5,[r0]
    str r5,[r0,#16]
    adds r0,#4
    lsls r3,r2,#30
    bne .Lbytes
    ldmia r2!,{r3-r5}
    stmia r0!,{r3-r5}
.Lkey:
    adds r0,#4
    .rept 2
    ldmia r1!,{r2-r5}
    stmia r0!,{r2-r5}
    .endr
    movs r2,#0
    movs r3,#0
    pop {r4,r5}
    bx lr
.Lbytes:
    movs r3,#12
.Lcopy:
    subs r3,#1
    ldrb r4,[r2,r3]
    strb r4,[r0,r3]
    bne .Lcopy
    adds r0,#12
    b .Lkey
.ltorg
.size plaque_seed,.-plaque_seed
#endif
#ifdef FAST_BUFFER_WIPE
@ Variable length work, failed output and key context. Never round up.
.section .text.plaque_wipe_buffer,"ax",%progbits
.global plaque_wipe_buffer
.type plaque_wipe_buffer,%function
.thumb_func
plaque_wipe_buffer:
    movs r2,#0
    lsls r3,r0,#30
    bne .Ltail
    movs r3,#0
    cmp r1,#16
    blo .Lrest
.Lchunk:
    stmia r0!,{r2,r3}
    stmia r0!,{r2,r3}
    subs r1,#16
    cmp r1,#16
    bhs .Lchunk
.Lrest:
    cmp r1,#8
    blo .Ltail
    stmia r0!,{r2,r3}
    subs r1,#8
.Ltail:
    cmp r1,#0
    beq .Ldone
.Lbyte:
    subs r1,#1
    strb r2,[r0,r1]
    bne .Lbyte
.Ldone:
    bx lr
.size plaque_wipe_buffer,.-plaque_wipe_buffer
#endif
.section .note.GNU-stack,"",%progbits
