@ SPDX-License-Identifier: MIT
@ ARMv6-M, little endian. Only the internal state and context key are
@ guaranteed word aligned. A caller-supplied nonce can have any alignment.
#include "replay_names.h"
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
#if defined(SAVE_STATE) && defined(FAST_WIPE) && !defined(PLAQUE256_PORTABLE)
@ Both targets have the same AAPCS signature. For an empty packet the
@ private path produces no bytes and needs no replay state. Tail dispatch
@ before the prologue avoids reserving both stack frames at once.
.section .text.plaque256_open,"ax",%progbits
@ NULL work and zero capacity select ordinary open before any C frame.
@ The first eight AAPCS arguments are identical for both entry points.
.global plaque256_open_work
.type plaque256_open_work,%function
.thumb_func
plaque256_open_work:
    push {r3}
    ldr r3,[sp,#20]
    cmp r3,#0
    beq .Lnullwork
    ldr r3,.Lwork_rel
    b .Ldispatch
.Lnullwork:
    ldr r3,[sp,#24]
    cmp r3,#0
    pop {r3}
    beq .Lnormal
    movs r0,#1
    mvns r0,r0
    bx lr
.size plaque256_open_work,.-plaque256_open_work
.global plaque256_open_private
.type plaque256_open_private,%function
.thumb_func
plaque256_open_private:
    push {r2,r3}
    ldr r2,[sp,#8]
    ldr r3,[sp,#16]
    cmp r2,r3
    pop {r2,r3}
    bne .Lprivate
.size plaque256_open_private,.-plaque256_open_private
.global plaque256_open
.type plaque256_open,%function
.thumb_func
plaque256_open:
.Lnormal:
    push {r3}
    ldr r3,[sp,#8]
    cmp r3,#0
    beq .Lempty
    ldr r3,.Lsaved_rel
    b .Ldispatch
.Lprivate:
    push {r3}
.Lempty:
    ldr r3,.Lempty_rel
.Ldispatch:
    add r3,pc
    mov ip,r3
    pop {r3}
    bx ip
.size plaque256_open,.-plaque256_open
.balign 4
.Lwork_rel: .word plaque_open_buffer - (.Ldispatch+4)
.Lsaved_rel: .word plaque_open_saved - (.Ldispatch+4)
.Lempty_rel: .word plaque_open_single - (.Ldispatch+4)
#endif
#ifdef FAST_WIPE
@ Only disjoint ranges. Both internal snapshot pointers are word-aligned.
.section .text.plaque256_copyout,"ax",%progbits
.global plaque_snapshot
.type plaque_snapshot,%function
.thumb_func
plaque_snapshot:
    push {r4-r6,lr}
    movs r6,#4
.Lsnapshot:
    ldmia r1!,{r2-r5}
    stmia r0!,{r2-r5}
    subs r6,#1
    bne .Lsnapshot
    pop {r4-r6,pc}
.size plaque_snapshot,.-plaque_snapshot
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
    bx lr
.size plaque256_copyout,.-plaque256_copyout
#endif
