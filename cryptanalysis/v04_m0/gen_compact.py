"""Generate a Compact Cortex-M0 map119 for V03, V04_Y1, V04_Y2 or V04_Y2_XOR (research only).
SPDX-License-Identifier: MIT

Same frame as src/plaque256_m0.S: one round per loop iteration, r0 state,
r1 = rc (q), r2 = k, r3 = PHI, r4..r7 work registers, ip and lr hold saved
words. Each row stores its outputs straight into the routed slots
new[i] = old[ORDER[i]]. Before a store overwrites an old word that is still
needed, the word is saved into ip, lr or a slot whose old word is already
consumed (latest-written first). Y rows also use r8 (saved and restored).
All addresses and branches depend only on the round count.

  python3 cryptanalysis/v04_m0/gen_compact.py VARIANT [clear] > out.S
  (clear: zero r1..r3, ip and lr before the return; r4..r8 are restored by pop)
"""
import sys

ORDER = (7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9)
INV = [0] * 16
for i, p in enumerate(ORDER):
    INV[p] = i            # row output at old position p goes to slot INV[p]

# Row templates. ('ld', reg, role) | ('st', role, reg, tmp) | ('i', text) | ('k',) = k advance
TAIL_Y = [
    ('i', 'adds r7,r7,r4'),          # c + a'
    ('i', 'mov r8,r7'),
    ('i', 'movs r6,r4'),
    ('i', 'eors r6,r1'),
    ('i', 'muls r6,r3'),
    ('i', 'lsrs r6,r6,#27'),         # i(a')
    ('i', 'adds r4,r4,r2'),          # S = k + a'
    ('i', 'adds r7,r4,r5'),          # S + d
    ('i', 'rors r7,r6'),
    ('ld', 'r6', 'b'),
    ('i', 'adds r7,r7,r6'),          # b'
    ('st', 'b', 'r7', 'r6'),
    ('i', 'rev r6,r7'),
    ('i', 'add r6,r8'),              # c' = c + a' + rev32(b')
    ('st', 'c', 'r6', 'r7'),
    ('i', 'adds r4,r4,r6'),          # k + a' + c'
    ('i', 'eors r6,r1'),
    ('i', 'muls r6,r3'),
    ('i', 'lsrs r6,r6,#27'),         # i(c')
    ('i', 'rors r4,r6'),
    ('i', 'eors r5,r4'),             # d'
    ('st', 'd', 'r5', 'r7'),
]
# V04_Y2_XOR: c' = (c + rev32(b')) ^ a'. c waits in r8; a' = (k + a') - k.
TAIL_YX = [
    ('i', 'mov r8,r7'),              # c
    ('i', 'movs r6,r4'),
    ('i', 'eors r6,r1'),
    ('i', 'muls r6,r3'),
    ('i', 'lsrs r6,r6,#27'),         # i(a')
    ('i', 'adds r4,r4,r2'),          # S = k + a'
    ('i', 'adds r7,r4,r5'),          # S + d
    ('i', 'rors r7,r6'),
    ('ld', 'r6', 'b'),
    ('i', 'adds r7,r7,r6'),          # b'
    ('st', 'b', 'r7', 'r6'),
    ('i', 'rev r6,r7'),
    ('i', 'add r6,r8'),              # c + rev32(b')
    ('i', 'subs r7,r4,r2'),          # a'
    ('i', 'eors r6,r7'),             # c'
    ('st', 'c', 'r6', 'r7'),
    ('i', 'adds r4,r4,r6'),          # k + a' + c'
    ('i', 'eors r6,r1'),
    ('i', 'muls r6,r3'),
    ('i', 'lsrs r6,r6,#27'),         # i(c')
    ('i', 'rors r4,r6'),
    ('i', 'eors r5,r4'),             # d'
    ('st', 'd', 'r5', 'r7'),
]
Y2_HEAD = [
    ('ld', 'r5', 'd'), ('ld', 'r7', 'c'),
    ('i', 'adds r6,r5,r7'),                           # s = d + c
    ('i', 'adds r4,r6,r1'), ('i', 'muls r4,r3'), ('i', 'lsrs r4,r4,#27'),
    ('i', 'adds r6,r6,r2'), ('i', 'rors r6,r4'),      # ROR(k + d + c, ...)
    ('ld', 'r4', 'a'), ('i', 'adds r4,r4,r6'),        # a'
    ('st', 'a', 'r4', 'r6'),
]
ROWS = {
    'V03': [
        ('ld', 'r4', 'a'), ('ld', 'r5', 'd'),
        ('i', 'eors r4,r5'), ('i', 'movs r6,r4'), ('i', 'eors r4,r1'),
        ('st', 'a', 'r4', 'r7'),
        ('i', 'adds r4,r4,r2'), ('i', 'muls r6,r3'), ('i', 'lsrs r6,r6,#27'),
        ('i', 'adds r7,r4,r5'), ('i', 'rors r7,r6'),
        ('ld', 'r6', 'b'), ('i', 'adds r7,r7,r6'), ('st', 'b', 'r7', 'r6'),
        ('ld', 'r6', 'c'), ('i', 'eors r6,r7'), ('st', 'c', 'r6', 'r7'),
        ('i', 'adds r4,r4,r6'), ('i', 'eors r6,r1'), ('i', 'muls r6,r3'),
        ('i', 'lsrs r6,r6,#27'), ('i', 'rors r4,r6'), ('i', 'eors r5,r4'),
        ('st', 'd', 'r5', 'r7'),
    ],
    'V04_Y1': [
        ('ld', 'r5', 'd'), ('i', 'rev r6,r5'), ('ld', 'r7', 'c'),
        ('i', 'adds r6,r6,r7'), ('i', 'adds r6,r6,r1'),   # u = rev32(d) + c + q
        ('i', 'muls r6,r3'), ('i', 'rev r6,r6'),          # F = rev32(u * PHI)
        ('ld', 'r4', 'a'), ('i', 'adds r4,r4,r6'),        # a'
        ('st', 'a', 'r4', 'r6'),
    ] + TAIL_Y,
    'V04_Y2': Y2_HEAD + TAIL_Y,
    'V04_Y2_XOR': Y2_HEAD + TAIL_YX,
}
ROLE = {'a': 0, 'b': 1, 'c': 2, 'd': 3}


def gen_round(variant):
    out, loc = [], list(range(16))         # loc[w] = slot index, 'ip' or 'lr'
    slot = list(range(16))                 # slot[x] = old word there, or None (new value)
    needed = [True] * 16
    holders = {'ip': None, 'lr': None}
    # time at which each slot receives its new value (row-major, role order of stores)
    order_of_store = {}
    t = 0
    for j in range(4):
        for item in ROWS[variant]:
            if item[0] == 'st':
                order_of_store[INV[4 * j + ROLE[item[1]]]] = t
                t += 1
    saves = 0
    for j in range(4):
        out.append(f'    /* row {j} */')
        for item in ROWS[variant]:
            if item[0] == 'i':
                out.append('    ' + item[1])
            elif item[0] == 'ld':
                w = 4 * j + ROLE[item[2]]
                where = loc[w]
                if where in ('ip', 'lr'):
                    out.append(f'    mov {item[1]},{where}')
                    holders[where] = None
                else:
                    out.append(f'    ldr {item[1]},[r0,#{4 * where}]')
                    slot[where] = ('dead', w)
                needed[w] = False
            else:
                _, role, reg, tmp = item
                x = INV[4 * j + ROLE[role]]
                c = slot[x]
                if isinstance(c, int) and needed[c]:
                    saves += 1
                    out.append(f'    ldr {tmp},[r0,#{4 * x}]')
                    free = [h for h in ('ip', 'lr') if holders[h] is None]
                    if free:
                        h = free[0]
                        out.append(f'    mov {h},{tmp}')
                        holders[h] = c
                        loc[c] = h
                    else:
                        cands = [y for y in range(16) if isinstance(slot[y], tuple) and y != x]
                        y = max(cands, key=lambda s: order_of_store[s])
                        out.append(f'    str {tmp},[r0,#{4 * y}]')
                        slot[y] = c
                        loc[c] = y
                out.append(f'    str {reg},[r0,#{4 * x}]')
                slot[x] = None
        out.append('    adds r1,#1')
        if j < 3:
            out.append('    adds r2,r2,r3')
    assert not any(needed) and all(v is None for v in holders.values())
    return out, saves


def main():
    v = sys.argv[1]
    clear = 'clear' in sys.argv[2:]
    body, saves = gen_round(v)
    y = v != 'V03'
    pro = ['    push {r4-r7,lr}'] + (['    mov r4,r8', '    push {r4}'] if y else [])
    # optional: clear r1..r3, ip and lr (a save slot) before returning (r0 is the state pointer)
    clr = ['    movs r1,#0', '    movs r2,#0', '    movs r3,#0', '    mov ip,r1', '    mov lr,r1'] if clear else []
    epi = clr + (['    pop {r4}', '    mov r8,r4'] if y else []) + ['    pop {r4-r7,pc}']
    print(f'''/* Generated by cryptanalysis/v04_m0/gen_compact.py {v}{' clear' if clear else ''}; {saves} saves per round. */
.syntax unified
.cpu cortex-m0
.thumb
#define PHI 0x9e3779b9
.macro first_keys
    .set idx, 65
    .irp t, 0x077cb531,0xfb98b520,0xa360ae4f,0x65a9f710,0x98f95da0,0x72df5310,0xef89aca0,0x05193adf,0x077cb531,0xfb98b520,0xa360ae4f,0x65a9f710
        .long ((\\t + idx * PHI) & 0xffffffff)
        .set idx, idx+4
    .endr
.endm
.section .text.map119,"ax",%progbits
.balign 4
.Lexit:
{chr(10).join(epi)}
.global map119
.type map119,%function
.thumb_func
map119:
{chr(10).join(pro)}
    lsls r1,r1,#2
    adds r1,#69
    ldr r3,.Lphi
.Lblock:
    cmp r1,#69
    beq .Lexit
    subs r1,#8
    adr r5,.Lsmallkeys
    subs r5,#65
    ldr r2,[r5,r1]
{chr(10).join(body)}
    b .Lblock
.size map119,.-map119
.balign 4
.Lphi: .long PHI
.Lsmallkeys: first_keys
.section .note.GNU-stack,"",%progbits''')


if __name__ == '__main__':
    main()
