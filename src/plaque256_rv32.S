/* SPDX-License-Identifier: MIT
 * ILP32 leaf. x10..x25 hold the entire state. x5 is the buffer, x6 rc,
 * x7 phi, x28 k. Preserve the eight callee-saved registers x18..x25
 * and the return address. No gp/tp use or secret addressing.
 */
#include "plaque256_rounds.inc"
.section .text.map119,"ax",@progbits
.option push
.option norelax
.altmacro
.macro product out,src
#ifdef __riscv_mul
    mul \out,\src,x7
#else
    /* Fixed shift/add expansion for bare RV32I, modulo 2^32. */
    mv \out,\src
    .set bit,1
    .rept 31
        .if (PHI >> bit) & 1
            slli x1,\src,bit
            add \out,\out,x1
        .endif
        .set bit,bit+1
    .endr
#endif
.endm
.macro rotate
#ifdef __riscv_zbb
    ror x29,x29,x30
#else
    neg x31,x30
    sll x31,x29,x31
    srl x29,x29,x30
    or x29,x29,x31
#endif
.endm
/* v0.4 row (SPEC.md section 2): x\a..x\d = a, b, c, d; x6 rc, x28 k, x7 PHI. */
.macro rev32 out,src
#ifdef __riscv_zbb
    rev8 \out,\src
#else
    srli \out,\src,24
    slli x30,\src,24
    or \out,\out,x30
    srli x30,\src,16
    andi x30,x30,255
    slli x30,x30,8
    or \out,\out,x30
    srli x30,\src,8
    andi x30,x30,255
    slli x30,x30,16
    or \out,\out,x30
#endif
.endm
.macro update a,b,c,d
    add x31,x\d,x\c          /* s = d + c */
    add x29,x31,x6
    product x30,x29
    srli x30,x30,27         /* ((s + rc) * PHI) >> 27 */
    add x29,x28,x31
    rotate                  /* ror32(k + s, ...) */
    add x\a,x\a,x29          /* a' */
    xor x31,x\a,x6
    product x30,x31
    srli x30,x30,27
    add x1,x28,x\a           /* k + a' */
    add x29,x1,x\d
    rotate
    add x\b,x\b,x29          /* b' */
    rev32 x29,x\b
    add x\c,x\c,x29
    add x\c,x\c,x\a          /* c' = c + rev32(b') + a' */
    add x29,x1,x\c
    xor x31,x\c,x6
    product x30,x31
    srli x30,x30,27
    rotate
    xor x\d,x\d,x29          /* d' */
    addi x6,x6,1
    add x28,x28,x7
.endm
.macro row a,b,c,d
    update %(10+\a),%(10+\b),%(10+\c),%(10+\d)
.endm
.macro start_round
    addi x6,x6,-8
    lla x29,.Lkeys
    add x29,x29,x6
    lw x28,-65(x29)
.endm
.macro exchange lo,hi
    mv x29,x\lo
    mv x\lo,x\hi
    mv x\hi,x29
.endm
.balign 4
.globl map119
.type map119,@function
map119:
    beqz a1,.Lreturn
    addi sp,sp,-48
    sw ra,32(sp)
    .irp n,18,19,20,21,22,23,24,25
        sw x\n,((\n-18)*4)(sp)
    .endr
    mv x5,a0
    slli x6,a1,2
    addi x6,x6,69
    li x7,PHI
    .irp n,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25
        lw x\n,((\n-10)*4)(x5)
    .endr
.Lblock:
    four_rounds
    .irp n,10,11,12,13,14,15,16,17
        exchange \n,%(\n+8)
    .endr
    li x29,69
    beq x6,x29,.Lstore
    j .Lblock
.Lstore:
    .irp n,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25
        sw x\n,((\n-10)*4)(x5)
    .endr
    .irp n,18,19,20,21,22,23,24,25
        lw x\n,((\n-18)*4)(sp)
    .endr
    lw ra,32(sp)
    addi sp,sp,48
.Lreturn:
    ret
.size map119,.-map119
.balign 4
.Lkeys: first_keys
.option pop
.section .note.GNU-stack,"",@progbits
