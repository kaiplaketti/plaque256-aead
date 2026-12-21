@ PLAQUE-256 / PLAKETTI-256, experiment 155C, ARMv6-M.
@ void map119(uint32_t state[16]); In place, aligned on a word boundary.
@ Eight rounds. Save LR before reusing it for intermediate words.
@ R9 remains untouched. Restore saved LR directly into PC on return.
@ The last write of each live word goes to the opposite half of state.
@ This cancels the 2-row shift of four rounds without a separate permutation.
@ r6 supplies public row constants. Actual values in pass two are +16.
@ r7 holds 0x9e3779b9 throughout. r8, r10-r12 and LR cache T words and intermediates.
.syntax unified
.cpu cortex-m0
.thumb
.section .text.map119,"ax",%progbits
.balign 4
.global map119
.type map119, %function
.thumb_func
map119:
    push {r4-r7, lr}
    mov  r1, r8
    mov  r2, r10
    mov  r3, r11
    push {r1-r3}
    ldr  r7, .Lphi
    @ The first three ADR offsets assume r6=72. The fourth assumes 80.
    @ On pass two r6 is 16 higher, selecting the second bank of T words.
    movs r6, #72
.Lfour:
    ldmia r0!, {r1-r4}
    subs r0, #16
.Lfirst_loaded:
    @ row 65, A
    eors r1, r4
    subs r5, r6, #7
    eors r1, r5
    @ row 65, B
    str  r1, [r0, #0]
    muls r1, r7
    lsrs r1, r1, #27
    adr  r5, .Lfirst - 72
    ldr  r5, [r5, r6]   @ T[0] or T[4]
    mov  lr, r5
    rors r5, r1
    adds r2, r2, r5
    @ row 65, C
    eors r3, r2
    @ row 65, D
    mov  r10, r3
    muls r3, r7
    lsrs r3, r3, #27
    mov  r1, lr
    rors r1, r3
    eors r4, r1
    @ row 68, A
    ldr  r1, [r0, #60]
    ldr  r3, [r0, #48]
    eors r3, r1
    subs r5, r6, #4
    eors r3, r5
    @ row 69, A
    eors r2, r3
    subs r5, r6, #3
    eors r2, r5
    @ row 68, B
    str  r3, [r0, #48]
    muls r3, r7
    lsrs r3, r3, #27
    mov  r5, lr
    rors r5, r3
    ldr  r3, [r0, #52]
    adds r3, r3, r5
    @ row 68, C
    ldr  r5, [r0, #56]
    eors r5, r3
    @ row 68, D
    mov  r11, r5
    muls r5, r7
    lsrs r5, r5, #27
    str  r2, [r0, #4]
    mov  r2, lr
    rors r2, r5
    eors r1, r2
    @ row 67, A
    ldr  r2, [r0, #44]
    ldr  r5, [r0, #32]
    eors r5, r2
    str  r1, [r0, #60]
    subs r1, r6, #5
    eors r5, r1
    @ row 72, A
    eors r3, r5
    eors r3, r6
    @ row 67, B
    str  r5, [r0, #32]
    muls r5, r7
    lsrs r5, r5, #27
    mov  r1, lr
    rors r1, r5
    ldr  r5, [r0, #36]
    adds r5, r5, r1
    @ row 67, C
    ldr  r1, [r0, #40]
    eors r1, r5
    @ row 67, D
    mov  r12, r1
    muls r1, r7
    lsrs r1, r1, #27
    str  r3, [r0, #52]
    mov  r3, lr
    rors r3, r1
    eors r2, r3
    @ row 66, A
    ldr  r1, [r0, #28]
    ldr  r3, [r0, #16]
    eors r3, r1
    subs r1, r6, #6
    eors r3, r1
    @ row 71, A
    eors r5, r3
    subs r1, r6, #1
    eors r5, r1
    @ row 71, B
    str  r5, [r0, #36]
    muls r5, r7
    lsrs r5, r5, #27
    adr  r1, .Lfirst - 68
    ldr  r1, [r1, r6]   @ T[1] or T[5]
    mov  r8, r1
    rors r1, r5
    add  r1, r11
    @ row 71, C
    eors r4, r1
    @ row 66, B
    mov  r5, r3
    muls r5, r7
    lsrs r5, r5, #27
    str  r2, [r0, #44]
    mov  r2, lr
    rors r2, r5
    ldr  r5, [r0, #20]
    adds r5, r5, r2
    @ row 71, D
    mov  r11, r4
    muls r4, r7
    lsrs r4, r4, #27
    mov  r2, r8
    rors r2, r4
    eors r3, r2
    @ row 66, C
    ldr  r2, [r0, #24]
    eors r2, r5
    @ row 70, A
    ldr  r4, [r0, #0]
    eors r5, r4
    str  r3, [r0, #16]
    subs r3, r6, #2
    eors r5, r3
    @ row 75, A
    eors r1, r5
    adds r3, r6, #3
    eors r1, r3
    @ row 70, B
    str  r5, [r0, #20]
    muls r5, r7
    lsrs r5, r5, #27
    mov  r3, r8
    rors r3, r5
    add  r3, r12
    @ row 66, D
    mov  r12, r2
    muls r2, r7
    lsrs r2, r2, #27
    mov  r5, lr
    rors r5, r2
    ldr  r2, [r0, #28]
    eors r2, r5
    @ row 70, C
    ldr  r5, [r0, #60]
    eors r5, r3
    @ row 70, D
    mov  lr, r5
    muls r5, r7
    lsrs r5, r5, #27
    str  r1, [r0, #56]
    mov  r1, r8
    rors r1, r5
    eors r4, r1
    @ row 74, A
    ldr  r5, [r0, #4]
    eors r3, r5
    adds r1, r6, #2
    eors r3, r1
    @ row 69, B
    muls r5, r7
    lsrs r5, r5, #27
    mov  r1, r8
    rors r1, r5
    add  r1, r12
    @ row 69, C
    ldr  r5, [r0, #44]
    eors r5, r1
    @ row 73, A
    str  r3, [r0, #40]
    ldr  r3, [r0, #52]
    eors r1, r3
    str  r4, [r0, #0]
    adds r4, r6, #1
    eors r1, r4
    @ row 72, B
    muls r3, r7
    lsrs r3, r3, #27
    mov  r4, r8
    rors r4, r3
    add  r4, r10
    @ row 72, C
    eors r2, r4
    @ row 72, D
    mov  r10, r2
    muls r2, r7
    lsrs r2, r2, #27
    mov  r3, r8
    rors r3, r2
    ldr  r2, [r0, #32]
    eors r2, r3
    @ row 76, A
    ldr  r3, [r0, #36]
    eors r4, r3
    adds r3, r6, #4
    eors r4, r3
    @ row 69, D
    mov  r12, r5
    muls r5, r7
    lsrs r5, r5, #27
    mov  r3, r8
    rors r3, r5
    ldr  r5, [r0, #48]
    eors r5, r3
    @ row 76, B
    str  r4, [r0, #8]
    muls r4, r7
    lsrs r4, r4, #27
    adr  r3, .Lfirst - 64
    ldr  r3, [r3, r6]   @ T[2] or T[6]
    mov  r8, r3
    rors r3, r4
    add  r3, r12
    @ row 76, C
    ldr  r4, [r0, #0]
    eors r4, r3
    @ row 80, A
    mov  r12, r4
    ldr  r4, [r0, #56]
    eors r3, r4
    adds r6, r6, #8
    eors r3, r6
    @ row 75, B
    muls r4, r7
    lsrs r4, r4, #27
    str  r3, [r0, #12]
    mov  r3, r8
    rors r3, r4
    add  r3, r10
    @ row 75, C
    eors r5, r3
    @ row 75, D
    mov  r10, r5
    muls r5, r7
    lsrs r5, r5, #27
    mov  r4, r8
    rors r4, r5
    ldr  r5, [r0, #20]
    eors r5, r4
    @ row 79, A
    ldr  r4, [r0, #40]
    eors r3, r4
    str  r5, [r0, #24]  @ D75 lives here until C77
    subs r5, r6, #1
    eors r3, r5
    @ row 74, B
    muls r4, r7
    lsrs r4, r4, #27
    mov  r5, r8
    rors r5, r4
    add  r5, r11
    @ row 74, C
    eors r2, r5
    @ row 78, A
    eors r5, r1
    subs r4, r6, #2
    eors r5, r4
    @ row 78, B
    str  r5, [r0, #44]
    muls r5, r7
    lsrs r5, r5, #27
    adr  r4, .Lfirst - 68
    ldr  r4, [r4, r6]   @ T[3] or T[7]
    mov  r11, r4
    rors r4, r5
    add  r4, r10
    @ row 76, D
    mov  r5, r12
    muls r5, r7
    lsrs r5, r5, #27
    mov  r10, r2
    mov  r2, r8
    rors r2, r5
    ldr  r5, [r0, #36]
    eors r5, r2
    @ row 79, B
    str  r3, [r0, #60]
    muls r3, r7
    lsrs r3, r3, #27
    mov  r2, r11
    rors r2, r3
    add  r2, r12
    @ row 73, B
    mov  r12, r1
    muls r1, r7
    lsrs r1, r1, #27
    mov  r3, r8
    rors r3, r1
    add  r3, lr
    @ row 73, C
    ldr  r1, [r0, #16]
    eors r1, r3
    @ row 78, C
    eors r5, r4
    str  r4, [r0, #16]
    @ row 73, D
    mov  lr, r1
    muls r1, r7
    lsrs r1, r1, #27
    mov  r4, r8
    rors r4, r1
    ldr  r1, [r0, #52]
    eors r1, r4
    @ row 79, C
    eors r1, r2
    str  r2, [r0, #32]
    @ row 77, A
    ldr  r4, [r0, #8]
    eors r3, r4
    subs r2, r6, #3
    eors r3, r2
    @ D79 first. r6 is now free for the third output word.
    str  r1, [r0, #20]
    muls r1, r7
    lsrs r1, r1, #27
    mov  r2, r11
    rors r2, r1
    ldr  r6, [r0, #40]
    eors r6, r2
    @ D74 consumes the old word at offset 4 before the grouped store.
    mov  r2, r10
    muls r2, r7
    lsrs r2, r2, #27
    mov  r1, r8
    rors r1, r2
    ldr  r2, [r0, #4]
    eors r2, r1
    @ B77, C78 and D79 form output words 0, 1 and 2.
    str  r3, [r0, #28]
    muls r3, r7
    lsrs r3, r3, #27
    mov  r1, r11
    rors r1, r3
    add  r1, r10
    stmia r0!, {r1, r5, r6}
    subs r0, #12
    @ C77 reads D75 from its temporary slot before D80 writes it.
    ldr  r3, [r0, #24]
    eors r3, r1
    @ row 80, B
    ldr  r1, [r0, #12]
    muls r1, r7
    lsrs r1, r1, #27
    mov  r6, r11
    rors r6, r1
    add  r6, lr
    @ row 80, C
    eors r2, r6
    str  r6, [r0, #48]
    @ row 80, D
    str  r2, [r0, #36]
    muls r2, r7
    lsrs r2, r2, #27
    mov  r6, r11
    rors r6, r2
    ldr  r1, [r0, #56]
    eors r1, r6
    str  r1, [r0, #24]
    @ row 78, D
    muls r5, r7
    lsrs r5, r5, #27
    mov  r6, r11
    rors r6, r5
    mov  r1, r12
    eors r1, r6
    str  r1, [r0, #56]
    @ row 77, D
    str  r3, [r0, #52]
    muls r3, r7
    lsrs r3, r3, #27
    mov  r6, r11
    rors r6, r3
    eors r4, r6
    str  r4, [r0, #40]
    @ T2-T3 has bit 31 clear for the first pass, set for the second.
    cmp  r8, r11
    bmi  .Ldone
    movs r6, #88
    b    .Lfour
.Ldone:
    pop  {r1-r3}
    mov  r8, r1
    mov  r10, r2
    mov  r11, r3
    pop  {r4-r7, pc}
.size map119, .-map119

.balign 4
.Lphi:
    .word 0x9e3779b9
.Lfirst:
    .equ .Lp0a, 0xa360ae4f
    .equ .Lp0b, 0x65a9f710
    .if (((.Lp0a - .Lp0b) >> 31) & 1) != 0
        .error "Unexpected pass termination bit"
    .endif
    .word 0x077cb531, 0xfb98b520, .Lp0a, .Lp0b
.Lsecond:
    .equ .Lp1a, 0xef89aca0
    .equ .Lp1b, 0x05193adf
    .if (((.Lp1a - .Lp1b) >> 31) & 1) != 1
        .error "Unexpected pass termination bit"
    .endif
    .word 0x98f95da0, 0x72df5310, .Lp1a, .Lp1b
.section .note.GNU-stack,"",%progbits
