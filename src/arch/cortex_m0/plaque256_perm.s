@ PLAQUE-256 / PLAKETTI-256 v0.2.0, ARMv6-M.
@ void map119(uint32_t state[16], unsigned rounds);
@ V2 countdown permutation. Round index runs r = rounds-1 .. 0.
@ Routing is the order-8 map P(j,h) = (j+h, h+1) mod 4, applied as two 8-cycles.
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
    cmp r1, #0
    beq .Ldone
    subs r1, #1
.Lround:
    movs r2, #0
.Lrow:
    @ rc = 65 + 4*r + j
    lsls r3, r1, #2
    adds r3, #65
    adds r3, r2
    @ k = T[r & 7] + phi * rc
    movs r4, #7
    ands r4, r1
    lsls r4, r4, #2
    adr r5, .Lt
    ldr r4, [r5, r4]
    ldr r5, .Lphi
    movs r6, r3
    muls r6, r5, r6
    adds r4, r4, r6
    @ p = state + 16*j
    lsls r6, r2, #4
    adds r6, r0, r6
    ldr r7, [r6, #0]
    ldr r5, [r6, #12]
    @ a = a XOR d XOR rc
    eors r7, r5
    eors r7, r3
    str r7, [r6, #0]
    @ i(a) = ((phi * (a XOR rc)) >> 27)
    movs r5, r7
    eors r5, r3
    ldr r3, .Lphi
    muls r5, r3, r5
    lsrs r5, r5, #27
    @ b += ROR32(k + a + d, i)
    ldr r3, [r6, #12]
    adds r3, r3, r7
    adds r3, r3, r4
    rors r3, r5
    ldr r5, [r6, #4]
    adds r5, r5, r3
    str r5, [r6, #4]
    @ c = c XOR b
    ldr r3, [r6, #8]
    eors r3, r5
    str r3, [r6, #8]
    @ i(c) = ((phi * (c XOR rc)) >> 27)
    @ rc was overwritten; rebuild from r and j
    lsls r5, r1, #2
    adds r5, #65
    adds r5, r2
    movs r7, r3
    eors r7, r5
    ldr r5, .Lphi
    muls r7, r5, r7
    lsrs r7, r7, #27
    @ d ^= ROR32(k + c + a, i)
    ldr r5, [r6, #0]
    adds r5, r5, r3
    adds r5, r5, r4
    rors r5, r7
    ldr r3, [r6, #12]
    eors r3, r5
    str r3, [r6, #12]
    adds r2, #1
    cmp r2, #4
    bne .Lrow
    @ Cycle 0,1,6,15,8,9,14,7
    ldr r3, [r0, #0]
    ldr r4, [r0, #4]
    str r4, [r0, #0]
    ldr r4, [r0, #24]
    str r4, [r0, #4]
    ldr r4, [r0, #60]
    str r4, [r0, #24]
    ldr r4, [r0, #32]
    str r4, [r0, #60]
    ldr r4, [r0, #36]
    str r4, [r0, #32]
    ldr r4, [r0, #56]
    str r4, [r0, #36]
    ldr r4, [r0, #28]
    str r4, [r0, #56]
    str r3, [r0, #28]
    @ Cycle 2,11,4,5,10,3,12,13
    ldr r3, [r0, #8]
    ldr r4, [r0, #44]
    str r4, [r0, #8]
    ldr r4, [r0, #16]
    str r4, [r0, #44]
    ldr r4, [r0, #20]
    str r4, [r0, #16]
    ldr r4, [r0, #40]
    str r4, [r0, #20]
    ldr r4, [r0, #12]
    str r4, [r0, #40]
    ldr r4, [r0, #48]
    str r4, [r0, #12]
    ldr r4, [r0, #52]
    str r4, [r0, #48]
    str r3, [r0, #52]
    cmp r1, #0
    beq .Ldone
    subs r1, #1
    b .Lround
.Ldone:
    pop {r4-r7, pc}
    .balign 4
.Lphi:
    .word 0x9e3779b9
    .balign 4
.Lt:
    .word 0x077cb531, 0xfb98b520, 0xa360ae4f, 0x65a9f710
    .word 0x98f95da0, 0x72df5310, 0xef89aca0, 0x05193adf
.size map119, .-map119
.section .note.GNU-stack,"",%progbits
