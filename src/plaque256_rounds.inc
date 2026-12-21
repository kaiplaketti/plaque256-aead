/* SPDX-License-Identifier: MIT
 * Public first-row K[r,0], evaluated by the assembler modulo 2^32.
 * rc is 65+4*r, so rc-65 is also the byte offset in this table. */
#define PHI 0x9e3779b9
.macro first_keys
    .set idx, 65
    .irp t, 0x077cb531,0xfb98b520,0xa360ae4f,0x65a9f710,0x98f95da0,0x72df5310,0xef89aca0,0x05193adf,0x077cb531,0xfb98b520,0xa360ae4f,0x65a9f710
        .long ((\t + idx * PHI) & 0xffffffff)
        .set idx, idx+4
    .endr
.endm

/* Arguments are physical word indices. P^4 exchanges the two halves.
 * The caller supplies start_round and row macros. */
.macro four_rounds
    start_round
    row 0,1,2,3
    row 4,5,6,7
    row 8,9,10,11
    row 12,13,14,15
    start_round
    row 1,6,11,12
    row 5,10,15,0
    row 9,14,3,4
    row 13,2,7,8
    start_round
    row 6,15,4,13
    row 10,3,8,1
    row 14,7,12,5
    row 2,11,0,9
    start_round
    row 15,8,5,2
    row 3,12,9,6
    row 7,0,13,10
    row 11,4,1,14
.endm
