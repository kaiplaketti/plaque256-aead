"""CPU reference for the PLAQUE-256 map119 permutation (V2_C row update).

Bit-exact port of src/plaque256_perm.c, vectorised over states with numpy.
Round index runs r = rounds-1 .. 0 (countdown), rc = 65 + 4*r + j.
Routing: new[i] = old[pi[i]] where i = 4*j + h.

pi_tab conventions used throughout this study:
  current : pi_tab[i] = 4*((j+h)%4) + ((h+1)%4),  i = 4*j+h
  cand1   : [3,10,5,15,1,4,8,14,11,2,13,7,9,12,0,6]

Round function (row j, round r), p = s[4j:4j+4], k = T[r&7] + PHI*rc:
  p0 ^= p3 ^ rc
  p1 += ror32(k + p0 + p3, ((p0 ^ rc) * PHI) >> 27)
  p2 ^= p1
  p3 ^= ror32(k + p2 + p0, ((p2 ^ rc) * PHI) >> 27)
"""

import numpy as np

PHI = np.uint32(0x9E3779B9)
T_TAB = np.array([0x077CB531, 0xFB98B520, 0xA360AE4F, 0x65A9F710,
                  0x98F95DA0, 0x72DF5310, 0xEF89ACA0, 0x05193ADF], dtype=np.uint32)

# The routing actually used by src/plaque256_perm.c (two 8-cycles), and the
# pi_tab form of the SPEC formula X_next[4j+h] = Y[4*((j+h)%4) + (h+1)%4].
def pi_tab_current():
    return [4 * ((j + h) % 4) + ((h + 1) % 4) for j in range(4) for h in range(4)]

PI_CAND1 = [3, 10, 5, 15, 1, 4, 8, 14, 11, 2, 13, 7, 9, 12, 0, 6]

# s = (0,2,1,3), pi = (3,2,0,1) comparison routing from the task: build the
# pi_tab for X_next[4j+h] = Y[4*s[j] + pi[h]].
def pi_tab_sp(s, p):
    return [4 * s[j] + p[h] for j in range(4) for h in range(4)]


def ror32(v, i):
    i = np.uint32(i) & np.uint32(31)
    return (v >> i) | (v << (np.uint32(0) - i & np.uint32(31)))


def row_forward(p0, p1, p2, p3, rc, tval):
    k = tval + PHI * np.uint32(rc)
    p0 = p0 ^ p3 ^ np.uint32(rc)
    idx1 = ((p0 ^ np.uint32(rc)) * PHI) >> np.uint32(27)
    p1 = p1 + ror32(k + p0 + p3, idx1)
    p2 = p2 ^ p1
    idx2 = ((p2 ^ np.uint32(rc)) * PHI) >> np.uint32(27)
    p3 = p3 ^ ror32(k + p2 + p0, idx2)
    return p0, p1, p2, p3


def row_inverse(a, b, c, d, rc, tval):
    """Invert one row given the round OUTPUT words (a,b,c,d)."""
    k = tval + PHI * np.uint32(rc)
    p2 = c ^ b
    # d = p3 ^ ror32(k + c + a, i2), i2 depends only on output c
    idx2 = ((c ^ np.uint32(rc)) * PHI) >> np.uint32(27)
    p3 = d ^ ror32(k + c + a, idx2)
    # b = p1 + ror32(k + a + p3, i1): the addend uses the ORIGINAL p3 (recovered above)
    idx1 = ((a ^ np.uint32(rc)) * PHI) >> np.uint32(27)
    p1 = b - ror32(k + a + p3, idx1)
    p0 = a ^ p3 ^ np.uint32(rc)
    return p0, p1, p2, p3


def map119_forward(x, rounds, pi_tab=None):
    """x: (..., 16) uint32 states -> permuted states. rounds: int 1..12."""
    if pi_tab is None:
        pi_tab = pi_tab_current()
    pi = np.array(pi_tab, dtype=np.int64)
    s = [np.uint32(x[..., i]) for i in range(16)]
    for r in range(rounds - 1, -1, -1):
        tval = T_TAB[r & 7]
        for j in range(4):
            s[4 * j:4 * j + 4] = row_forward(*s[4 * j:4 * j + 4],
                                             65 + 4 * r + j, tval)
        s = [s[int(pi[i])] for i in range(16)]
    return np.stack(s, axis=-1)


def map119_inverse(y, rounds, pi_tab=None):
    if pi_tab is None:
        pi_tab = pi_tab_current()
    pi = np.array(pi_tab, dtype=np.int64)
    inv = np.empty(16, dtype=np.int64)
    inv[pi] = np.arange(16)
    s = [np.uint32(y[..., i]) for i in range(16)]
    for r in range(0, rounds):
        s = [s[int(inv[i])] for i in range(16)]
        tval = T_TAB[r & 7]
        for j in range(4):
            s[4 * j:4 * j + 4] = row_inverse(*s[4 * j:4 * j + 4],
                                             65 + 4 * r + j, tval)
    return np.stack(s, axis=-1)
