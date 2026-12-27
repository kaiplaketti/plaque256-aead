"""cryptanalysis/v04_lin_decomp/hull.py - enumerate, within the 9.11 linear-trail
model (../v04_lintrail/lintrail.py, unchanged), all trails with the given input
and output masks and model weight <= WMAX (PREREG.md part 1).

A trail = one assignment of all mask words of the model (state masks and the
internal row masks). Selectors of inactive rotations (mask 0) are free in the
model and are not part of a trail; the amount of an active rotation is fixed by
its masks. Each found trail is blocked by a clause over all mask-word variables.

  python hull.py R WMAX LIMIT SECONDS
Output: one line per trail (weight, additions, active rotations as
(step, row, n1|n2|n3, amount); step s = round index R-1-s), then a summary.
"""
import os, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'v04_lintrail'))
import lintrail as LT  # noqa: E402
from pysat.card import ITotalizer  # noqa: E402
from pysat.solvers import Solver  # noqa: E402

# 9.11 trails (cryptanalysis/v04_lintrail/logs/search_R{2,3,4}.txt, lines TRAIL)
TRAILS = {
    2: ("00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 "
        "00000001 00000000 00000001 00000001 00000000 00000000 00000000 00000000",
        "00000000 00000001 00000000 00000000 00000000 00000000 00000000 01000000 "
        "00000000 00000000 00000001 00000000 00000000 00000000 00000000 00000000", 5),
    3: ("00000000 00000000 00000000 00000000 00000001 00000000 00000001 00000001 "
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000",
        "00000000 00000000 00000001 00000001 01000000 00000001 00000001 00000000 "
        "00000001 00000001 00000000 01000000 00000000 00000001 00000000 00000000", 20),
    4: ("00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 "
        "00000001 00000000 00000001 00000001 00000001 00000000 00000001 00000001",
        "00000000 00000000 01800001 01000000 00000000 00000000 01800001 01000000 "
        "01000000 01000000 00000000 00000000 01000000 01000000 00000000 00000000", 46),
}

def masks(s): return {i: int(v, 16) for i, v in enumerate(s.split()) if int(v, 16)}

def main():
    R, WMAX, LIMIT, SECS = (int(a) for a in sys.argv[1:5])
    ins, outs, W0 = TRAILS[R]; im, om = masks(ins), masks(outs)
    cnf = LT.LinCNF(); words = []
    base_word = cnf.word
    def rec():
        w = base_word(); words.append(w); return w
    cnf.word = rec
    st = cnf.perm(R)
    units = []
    for i in range(16):
        for b in range(LT.NB):
            units.append(st[0][i][b] if (im.get(i, 0) >> b) & 1 else -st[0][i][b])
            units.append(st[R][i][b] if (om.get(i, 0) >> b) & 1 else -st[R][i][b])
    tot = ITotalizer(lits=cnf.wlits, ubound=WMAX + 1, top_id=cnf.nv)
    mvars = sorted(set(abs(l) for w in words for l in w))
    print(f"# hull R={R}: 9.11 trail weight {W0}, enumerate weight <= {WMAX}, limit {LIMIT} trails, {SECS} s; "
          f"{len(mvars)} mask variables, {len(cnf.rots)} rotations", flush=True)
    t0 = time.time(); n = 0; byw = {}; status = "COMPLETE"
    with Solver(name='cadical195', bootstrap_with=cnf.cl + tot.cnf.clauses) as s:
        while True:
            if n >= LIMIT: status = "LIMIT"; break
            left = SECS - (time.time() - t0)
            if left <= 0: status = "TIMEOUT"; break
            tm = threading.Timer(left, s.interrupt); tm.start()
            r = s.solve_limited(assumptions=units + [-tot.rhs[WMAX]], expect_interrupt=True)
            tm.cancel()
            if r is None: status = "TIMEOUT"; break
            if r is False: break
            m = set(l for l in s.get_model() if l > 0)
            wt = sum(1 for l in cnf.wlits if l in m)
            adds = sum(1 for z in cnf.adds for l in z[:LT.NB - 1] if l in m)
            act = [(k // 12, (k % 12) // 3, ('n1', 'n2', 'n3')[k % 3], [i for i, x in enumerate(sel) if x in m][0])
                   for k, (a, sel) in enumerate(cnf.rots) if a in m]
            print(f"TRAIL {n} weight {wt} = additions {adds} + {LT.ROTCOST} x {len(act)}; active {act}", flush=True)
            byw[wt] = byw.get(wt, 0) + 1; n += 1
            s.add_clause([-v if v in m else v for v in mvars])
    print(f"HULL R={R} weight<={WMAX}: {status}, {n} trails, by weight {dict(sorted(byw.items()))}, "
          f"unsigned model sum of 2^-w {sum(c * 2.0 ** -w for w, c in byw.items()):.6e}, {time.time() - t0:.1f} s", flush=True)

if __name__ == '__main__':
    main()
