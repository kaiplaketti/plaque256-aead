"""PLAQUE-256 v0.4.0 SAT/SMT battery, test D2a: bit-level ARX differential
trail weight bounds, Lipmaa-Moriai xdp+ (PREREG.md D2a).  SPDX-License-Identifier: MIT

Model: v04bit.DiffCNF over all 512 bits, R steps (step s = round r = R-1-s),
`g2_best` routing, 10 modular additions per row (7 of two variables, 3 of
the round constant k treated as a random word), exact rev32 and XOR.
Rotation indices are not modelled as data dependent:
  fixed  the amounts are the indices of one reference state (stream
         0x4432 << 48) along P_5, steps 0..R-1 (so the R-round model is a
         prefix of the (R+1)-round one);
  free   the solver picks every amount (one-hot, cost 0).
Index equality between the two members costs 0 in both (optimistic).
Objective: total LM weight w = sum over additions of HW(not eq) on bits 0..30,
input difference != 0.  Search: ascending w = 0, 1, ... (per query limit Q s)
until SAT (exact w_min) or the first TIMEOUT; then one query w <= WMAX for an
upper bound and a bisection as in d1_row.py.  Solver CaDiCaL 1.9.5 (PySAT),
each query in a killed-at-limit child; an exact w_min is re-proved at
w_min - 1 with Kissat 4.0.4 (limit 2Q).
Writes logs/D2_trail_R{R}_{mode}.txt: query log, RESULT line and the best
trail (TRAIL line read by d2b_measure.c).
Usage: python d2_trail.py R mode
"""
import sys, time
from pysat.card import ITotalizer
import runner
import v04bit as vb

WMAX = 160
QT = {1: 120, 2: 120, 3: 120, 4: 120, 5: 300}
JOB_S = 1800


def ref_rots():
    x = vb.rnd_words(0x4432 << 48, 0)
    _, st = vb.perm_trace(x, 5)
    return [[st[s][j]["idx"] for j in range(4)] for s in range(5)]


def main():
    R, mode = int(sys.argv[1]), sys.argv[2]
    t0 = time.time()
    rots = ref_rots()[:R] if mode == "fixed" else None
    cnf = vb.DiffCNF()
    states = cnf.perm(R, mode, rots)
    cnf.cl.append(sum(states[0], []))
    tot = ITotalizer(lits=cnf.wlits, ubound=WMAX + 1, top_id=cnf.nv)
    cl = cnf.cl + tot.cnf.clauses
    want = set(abs(l) for st in states for w in st for l in w)
    want |= set(abs(l) for l in cnf.wlits)
    for (_, md, sel, _) in cnf.rots:
        if md != "fixed":
            want |= set(sel)
    want = sorted(want)
    Q = QT[R]
    print(f"# D2a R={R} mode={mode}: {len(cnf.cl)} model clauses + {len(tot.cnf.clauses)} totalizer, "
          f"{len(cnf.wlits)} weight bits, per-query limit {Q} s, job limit {JOB_S} s", flush=True)
    if rots:
        print("# fixed rotation amounts (step, row): " +
              " ".join(f"{s}.{j}:{a},{b},{c}" for s in range(R) for j, (a, b, c) in enumerate(rots[s])), flush=True)

    def q(w, solver="cadical195", tl=Q):
        st, ms, dt = runner.solve(cl, [-tot.rhs[w]], tl, solver, want)
        print(f"w<={w} [{solver}]: {st} ({dt:.1f} s)", flush=True)
        return st, ms

    def weight(ms):
        return sum(1 for l in cnf.wlits if l in ms)

    lower, best, wmin = 0, None, None
    for w in range(0, WMAX + 1):
        if time.time() - t0 > JOB_S:
            break
        st, ms = q(w)
        if st == "UNSAT":
            lower = w + 1
            continue
        if st == "SAT":
            best, wmin = ms, w
        break
    if wmin is None and time.time() - t0 < JOB_S:
        st, ms = q(WMAX)
        if st == "SAT":
            best = ms
            h = weight(ms)
            lo, hi = lower, h - 1
            while lo <= hi and time.time() - t0 < JOB_S:
                mid = (lo + hi) // 2
                st, ms = q(mid)
                if st == "SAT":
                    best, h = ms, weight(ms)
                    hi = h - 1
                elif st == "UNSAT":
                    lower = max(lower, mid + 1)
                    lo = mid + 1
                else:
                    lo = mid + 1
            if lower == h:
                wmin = h
    if best is None:
        print(f"RESULT R={R} mode={mode} proven_lower={lower} no trail found (<= {WMAX})")
        print(f"# {time.time() - t0:.1f} s")
        return
    h = weight(best)
    if wmin is not None and wmin > 0:
        st, _ = q(wmin - 1, "kissat404", 2 * Q)
    tag = f"w_min={h} (exact)" if wmin is not None else f"proven_lower={lower} best_found={h}"
    # per-step weights and trail
    nadd = 40
    per = [sum(1 for (_, _, _, _, wb) in cnf.adds[s * nadd:(s + 1) * nadd] for l in wb if l in best) for s in range(R)]
    din = [vb.word_val(best, w) for w in states[0]]
    dout = [vb.word_val(best, w) for w in states[-1]]
    amts = []
    k = 0
    for s in range(R):
        for j in range(4):
            for qq in range(3):
                name, md, sel, _ = cnf.rots[k]
                k += 1
                amts.append(sel if md == "fixed" else next(r for r in range(32) if sel[r] in best))
    print(f"RESULT R={R} mode={mode} {tag} per_step={per}", flush=True)
    for s, st in enumerate(states):
        print(f"STATE {s} " + " ".join(f"{vb.word_val(best, w):08x}" for w in st))
    print(f"TRAIL D2_R{R}_{mode} {R} {h} " + " ".join(f"{v:08x}" for v in din) + " " +
          " ".join(f"{v:08x}" for v in dout) + " " + " ".join(str(a) for a in amts), flush=True)
    print(f"# {time.time() - t0:.1f} s")


if __name__ == "__main__":
    main()
