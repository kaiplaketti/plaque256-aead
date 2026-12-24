@ SPDX-License-Identifier: MIT
@ ARMv6-M, little endian. Only the internal state and context key are
@ guaranteed word aligned. A caller-supplied nonce can have any alignment.
@ Adapted from main for the V2 profiles. v0.4 domain literals PLQ4-n08 / PLQ4-x12.
@ Every return clears r1..r3 and ip. lr is the return address of these
@ leaf functions, so it cannot be cleared here.
.syntax unified
.cpu cortex-m0
.thumb
.macro clear_ret
    movs r1,#0
    movs r2,#0
    movs r3,#0
    mov ip,r1
    bx lr
.endm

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
    mov ip,r1
    bx lr
.size plaque_wipe64,.-plaque_wipe64
.section .text.plaque_inject,"ax",%progbits
.global plaque_inject
.type plaque_inject,%function
.thumb_func
plaque_inject:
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
    clear_ret
.size plaque_inject,.-plaque_inject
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
    clear_ret
.size plaque_wipe_buffer,.-plaque_wipe_buffer
.section .text.plaque256_copyout,"ax",%progbits
.global plaque256_copyout
.type plaque256_copyout,%function
.thumb_func
plaque256_copyout:
    mov r3,r0
    orrs r3,r1
    lsls r3,#30
    bne .Lbytes_out
    cmp r2,#16
    blo .Lwords_out
.Lbulk:
    push {r4-r6}
.Lnext16:
    ldmia r1!,{r3-r6}
    stmia r0!,{r3-r6}
    subs r2,#16
    cmp r2,#16
    bhs .Lnext16
    pop {r4-r6}
.Lwords_out:
    cmp r2,#4
    blo .Lbytes_out
    ldmia r1!,{r3}
    stmia r0!,{r3}
    subs r2,#4
    b .Lwords_out
.Lbytes_out:
    cmp r2,#0
    beq .Lcopy_done
.Lcopy_byte:
    subs r2,#1
    ldrb r3,[r1,r2]
    strb r3,[r0,r2]
    bne .Lcopy_byte
.Lcopy_done:
    clear_ret
.size plaque256_copyout,.-plaque256_copyout
.section .text.plaque_block,"ax",%progbits
.global plaque_block
.type plaque_block,%function
.thumb_func
plaque_block:
    push {r4-r7}
    cmp r3,#0
    bne .Ldecrypt
    @ Encrypt: ct = pt XOR S, written to the state and the output.
    .rept 2
        ldmia r1!,{r3-r6}
        .set ix,0
        .irp w,r3,r4,r5,r6
            ldr r7,[r0,#ix]
            eors \w,r7
            .set ix,ix+4
        .endr
        stmia r0!,{r3-r6}
        stmia r2!,{r3-r6}
    .endr
    b .Lend_block
.Ldecrypt:
    @ Decrypt: pt = ct XOR S to the output, ct into the state.
    .irp off,0,16
        ldmia r0!,{r3-r6}
        subs r0,#16
        .set ix,0
        .irp w,r3,r4,r5,r6
            ldr r7,[r1,#(\off+ix)]
            eors \w,r7
            str r7,[r0,#ix]
            .set ix,ix+4
        .endr
        .if \off == 0
            adds r0,#16
        .endif
        stmia r2!,{r3-r6}
    .endr
.Lend_block:
    pop {r4-r7}
    clear_ret
.size plaque_block,.-plaque_block

@ V2 seed + one pre-mix. r0 state, r1 key, r2 nonce, r3 public rounds.
@ Store each key word unchanged in the upper half before rotating it.
.section .text.plaque_seed,"ax",%progbits
.global plaque_seed
.type plaque_seed,%function
.thumb_func
plaque_seed:
    push {r4-r7}
    movs r7,#13
    cmp r3,#12
    beq .Lextra
    ldr r3,=0x38306e2d          @ "-n08"
    b .Lfirst
.Lextra:
    ldr r3,=0x3231782d          @ "-x12"
.Lfirst:
    mov ip,r3
    ldmia r1!,{r3-r6}
    adds r0,#32
    stmia r0!,{r3-r6}
    .irp w,r3,r4,r5,r6
        rors \w,r7
    .endr
    add r4,ip
    mov ip,r1
    ldr r1,=0x34514c50          @ "PLQ4"
    adds r3,r3,r1
    subs r0,#48
    stmia r0!,{r3-r6}
    lsls r3,r2,#30
    beq .Lnonce
    @ Stage unaligned nonce bytes in the as-yet unused rate words.
    movs r3,#12
.Lbytes:
    subs r3,#1
    ldrb r4,[r2,r3]
    strb r4,[r0,r3]
    bne .Lbytes
    mov r2,r0
.Lnonce:
    mov r1,ip
    ldmia r1!,{r3-r6}
    adds r0,#32
    stmia r0!,{r3-r6}
    subs r0,#48
    .irp w,r3,r4,r5
        ldmia r2!,{r1}
        rors \w,r7
        adds \w,\w,r1
    .endr
    rors r6,r7
    stmia r0!,{r3-r6}
    pop {r4-r7}
    clear_ret
.ltorg
.size plaque_seed,.-plaque_seed
.section .note.GNU-stack,"",%progbits
