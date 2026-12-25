"""PLAQUE-256 v0.4.0 round 5-6 part 2, test C1 engine 1: the word-class +
bit-0 model of cryptanalysis/v04_round56/model.py (rules unchanged, imported)
with wider patterns and rate-observable output patterns.  PREREG.md C1.1.
SPDX-License-Identifier: MIT

Patterns are 16-character strings, one class per word w0..w15:
  Z zero, N nonzero (bit 0 unknown), M exact 0x80000000, L exact 0x00000001,
  A any (bit 0 unknown; used only for the capacity words of observable outputs).
Inputs (forward): the 408 patterns of part 1 (1-2 words, N/M/L) and every
  N pattern with 3..8 active words (39 067; includes the 4 whole rows).
Outputs (backward): the same 39 475 patterns, plus 256 observable rate
  patterns: words w0..w7 Z or N (any subset, including none) and w8..w15 A.
(p, q) is impossible for R rounds if some split t = 1..R-1 gives a class or
bit-0 parity contradiction between fwd^t(p) and bwd^(R-t)(q) (part 1 rules).

Usage: python3 model_ext.py OUTSPEC 5 6 7 > logs/C1_engine1.txt
"""
import os
import sys
from itertools import combinations

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "v04_round56"))
import model as m1  # noqa: E402

M = 0x80000000


def pat_str(typ, ws):
    s = ["Z"] * 16
    for w in ws:
        s[w] = typ
    return "".join(s)


def patterns():
    fw = []
    for typ, ws in m1.patterns():
        fw.append(pat_str(typ, ws))
    for k in range(3, 9):
        for ws in combinations(range(16), k):
            fw.append(pat_str("N", ws))
    bw = list(fw)
    for sub in range(256):
        bw.append("".join("N" if (sub >> w) & 1 else "Z" for w in range(8)) + "A" * 8)
    return fw, bw


def start(p, ctx):
    s = []
    for ch in p:
        if ch == "Z":
            s.append(m1.Zs)
        elif ch == "M":
            s.append(m1.E(M))
        elif ch == "L":
            s.append(m1.E(1))
        elif ch == "N":
            s.append((2, 0, ctx.fresh()))
        else:
            s.append((3, 0, ctx.fresh()))
    return s


def sigs(pats, depth, direction):
    out = [[None] * len(pats) for _ in range(depth + 1)]
    for i, p in enumerate(pats):
        c = m1.Ctx(); s = start(p, c)
        for t in range(1, depth + 1):
            s = m1.round_fwd(s, c) if direction == "F" else m1.round_bwd(s, c)
            out[t][i] = m1.sig(s)
    return out


def conflicts(fsig, bsigs_index):
    """bitset (int) of backward signature indices that contradict fsig"""
    Bz, Bne, Bev, Brel, bl = bsigs_index
    cls, rel = fsig
    conf = 0
    for w, (c, v) in enumerate(cls):
        if c == 0:
            conf |= Bne[w]
        elif c in (1, 2):
            conf |= Bz[w]
        if c == 1:
            for v2, bits in Bev[w].items():
                if v2 != v:
                    conf |= bits
    if rel:
        cand = Brel & ~conf
        while cand:
            low = cand & -cand
            j = low.bit_length() - 1
            cand ^= low
            if m1.parity_conflict(list(rel), list(bl[j][1])):
                conf |= low
    return conf


def index_bwd(bl):
    Bz = [0] * 16; Bne = [0] * 16; Bev = [dict() for _ in range(16)]; Brel = 0
    for j, (cls, rel) in enumerate(bl):
        bit = 1 << j
        for w, (c, v) in enumerate(cls):
            if c == 0:
                Bz[w] |= bit
            elif c in (1, 2):
                Bne[w] |= bit
            if c == 1:
                Bev[w][v] = Bev[w].get(v, 0) | bit
        if rel:
            Brel |= bit
    return Bz, Bne, Bev, Brel, bl


def main(outspec, Rs):
    fw, bw = patterns()
    if os.environ.get("SMOKE"):          # regression smoke test only: part-1 patterns
        fw = fw[:408]; bw = bw[:408]
    D = max(Rs) - 1
    print(f"# engine 1: {len(fw)} forward patterns, {len(bw)} backward patterns, depth 1..{D}")
    FS = sigs(fw, D, "F"); BS = sigs(bw, D, "B")
    for t in range(1, D + 1):
        print(f"# depth {t}: unique forward {len(set(FS[t]))}, unique backward {len(set(BS[t]))}")
    found = {}
    for R in Rs:
        for t in range(1, R):
            s = R - t
            fu = {}
            for i, sg in enumerate(FS[t]):
                fu.setdefault(sg, []).append(i)
            bu = {}
            for j, sg in enumerate(BS[s]):
                bu.setdefault(sg, []).append(j)
            bl = list(bu.keys())
            idx = index_bwd(bl)
            for fsg, plist in fu.items():
                conf = conflicts(fsg, idx)
                while conf:
                    low = conf & -conf
                    j = low.bit_length() - 1
                    conf ^= low
                    for p in plist:
                        for q in bu[bl[j]]:
                            found.setdefault((R, p, q), t)
    rate_in = lambda p: all(ch == "Z" for ch in fw[p][8:])
    rate_out = lambda q: all(ch == "Z" for ch in bw[q][8:])
    obs_out = lambda q: bw[q][8:] == "A" * 8
    with open(outspec, "w") as f:
        for i, p in enumerate(fw):
            f.write(f"PF {i} {p}\n")
        for j, q in enumerate(bw):
            f.write(f"PB {j} {q}\n")
        used = set()
        for (R, p, q), t in sorted(found.items()):
            f.write(f"ID {R} {t} {p} {q}\n")
            used.add(("F", p, t, R)); used.add(("B", q, R - t, 0))
        for d, i, t, R in sorted(used):
            sg = FS[t][i] if d == "F" else BS[t][i]
            f.write(f"S {d} {i} {t} {R} {m1.fmt_state(sg)}\n")
    for R in Rs:
        sel = [(p, q, t) for (R2, p, q), t in found.items() if R2 == R]
        multi = [x for x in sel if sum(ch != "Z" for ch in fw[x[0]]) >= 3 or
                 (not obs_out(x[1]) and sum(ch != "Z" for ch in bw[x[1]]) >= 3)]
        rr = [x for x in sel if rate_in(x[0]) and rate_out(x[1])]
        ro = [x for x in sel if rate_in(x[0]) and obs_out(x[1])]
        print(f"R={R}: impossible pairs {len(sel)}; with a 3..8-word side {len(multi)}; "
              f"input in rate and output in rate (capacity diff 0 both sides) {len(rr)}; "
              f"input in rate and observable rate output (capacity free) {len(ro)}")
        for p, q, t in (rr + ro + multi)[:12]:
            print(f"  e.g. {fw[p]} -> {bw[q]} t={t}")
    print(f"# IDs total {len(found)}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__); sys.exit(2)
    main(sys.argv[1], [int(x) for x in sys.argv[2:]])
