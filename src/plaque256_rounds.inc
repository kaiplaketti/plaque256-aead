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

/* Arguments are physical word indices for the v0.3 routing
 * ORDER = (7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9): round t of a group reads
 * logical word i at ORDER^t[i]. P^4 exchanges the two halves.
 * The caller supplies start_round and row macros. */
.macro four_rounds
    start_round
    row 0,1,2,3
    row 4,5,6,7
    row 8,9,10,11
    row 12,13,14,15
    start_round
    row 7,2,8,13
    row 11,14,4,1
    row 15,10,0,5
    row 3,6,12,9
    start_round
    row 1,8,15,6
    row 5,12,11,2
    row 9,0,7,14
    row 13,4,3,10
    start_round
    row 2,15,9,4
    row 14,3,5,8
    row 10,7,1,12
    row 6,11,13,0
.endm
