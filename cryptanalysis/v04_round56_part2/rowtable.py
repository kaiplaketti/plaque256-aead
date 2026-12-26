"""PLAQUE-256 v0.4.0 round 5-6 part 2, test C1: deterministic row-level activity
table of the V04_Y2 row (PREREG.md C1.2).  SPDX-License-Identifier: MIT

Activity of a word difference: 0 (zero) or 1 (nonzero).  Every intermediate
value of the row is enumerated with these sound rules (k, rc constants):
  x + y, x - y, x ^ y:  0,0 -> 0;  exactly one active -> 1 (bijection in that
                        operand);  both active -> 0 or 1.
  ror32(x, idx):        idx source inactive -> activity of x (bijection);
                        idx source active -> 0 or 1.
  rev32(x):             activity of x.
Forward row:  s = d + c;  a' = a + ror(k + s, i1(s));  t = a' + d;
              b' = b + ror(k + t, i(a'));  u = c + rev32(b');  c' = u + a';
              v = c' + a';  d' = d ^ ror(k + v, i(c')).
Inverse row:  v = c' + a';  d = d' ^ ror(k + v, i(c'));  u = c' - rev32(b');
              c = u - a';  t = a' + d;  b = b' - ror(k + t, i(a'));
              s = d + c;  a = a' - ror(k + s, i1(s)).
Tf[in] = outputs of some forward branch, Tb[out] = inputs of some inverse
branch, T[in] = {out in Tf[in] : in in Tb[out]}, and out = 0 iff in = 0
(the row is a bijection).  Each rule over-approximates the possible
activities, so (in, out) not in T is impossible.  Bit h of a 4-bit pattern is
word h of the row (a = bit 0, b = 1, c = 2, d = 3).

Usage: python3 rowtable.py > logs/C1_rowtable.txt   (lines "T in out_bitmask16")
"""


def add2(x, y):
    return [0] if x == 0 and y == 0 else [1] if x + y == 1 else [0, 1]


def rot(arg, idx_active):
    return [0, 1] if idx_active else [arg]


def fwd(a, b, c, d):
    out = set()
    for s in add2(d, c):
        for r1 in rot(s, s):
            for a2 in add2(a, r1):
                for t in add2(a2, d):
                    for r2 in rot(t, a2):
                        for b2 in add2(b, r2):
                            for u in add2(c, b2):
                                for c2 in add2(u, a2):
                                    for v in add2(c2, a2):
                                        for r3 in rot(v, c2):
                                            for d2 in add2(d, r3):
                                                out.add((a2, b2, c2, d2))
    return out


def inv(a2, b2, c2, d2):
    out = set()
    for v in add2(c2, a2):
        for r3 in rot(v, c2):
            for d in add2(d2, r3):
                for u in add2(c2, b2):
                    for c in add2(u, a2):
                        for t in add2(a2, d):
                            for r2 in rot(t, a2):
                                for b in add2(b2, r2):
                                    for s in add2(d, c):
                                        for r1 in rot(s, s):
                                            for a in add2(a2, r1):
                                                out.add((a, b, c, d))
    return out


def pat(t):
    return t[0] | t[1] << 1 | t[2] << 2 | t[3] << 3


def bits(p):
    return tuple((p >> h) & 1 for h in range(4))


def table():
    Tf = {i: {pat(o) for o in fwd(*bits(i))} for i in range(16)}
    Tb = {o: {pat(i) for i in inv(*bits(o))} for o in range(16)}
    T = {}
    for i in range(16):
        T[i] = {o for o in Tf[i] if i in Tb[o] and (o == 0) == (i == 0)}
    return Tf, Tb, T


if __name__ == "__main__":
    Tf, Tb, T = table()
    for i in range(16):
        m = sum(1 << o for o in T[i])
        nf = len(Tf[i]); nb = sum(1 for o in range(16) if i in Tb[o])
        print(f"T {i} {m:04x}  # |T|={len(T[i])} |Tf|={nf} |Tb^T|={nb} impossible={sorted(set(range(16)) - T[i])}")
