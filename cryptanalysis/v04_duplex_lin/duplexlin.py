"""PLAQUE-256 v0.4.0 (V04_Y2): duplex linear-trail model for a nonce-misuse sealing
attacker (PREREG.md).  SPDX-License-Identifier: MIT

Setting (PREREG.md 1): R-round permutation inside the duplex; the attacker repeats
nonce, AAD and earlier blocks, so the capacity w8..w15 of the permutation input is
a fixed unknown constant and the rate w0..w7 is chosen. Y = row outputs of round 1
(step 0) before routing; the input of step 1 is t[i] = Y[ORDER[i]].

  * Round 1 (step 0) is free: rows 0-1 are bijections of the chosen rate, so
    Y0..Y7 are chosen values; Y8..Y15 are functions of the capacity only, so
    they are constants. The model trail covers steps 1 .. R-1 (R-1 rounds),
    with any input mask: masks on chosen words are computed, masks on constant
    words give a constant sign.
  * Step 1, all rows: in a += ROR(k + d + c, n1) the summand L = ROR(...) is a
    constant (rows 0, 3: c, d in {Y8, Y13, Y12, Y9}) or a chosen value (rows 1,
    2: c, d in {Y4, Y1, Y0, Y5}), while a is chosen (rows 0, 3) or constant
    (rows 1, 2). Under A2 (constant addition as XOR) a' = a + L costs 0, mask
    of a' goes to a, no mask on L, no rotation cost, no addition d + c.
  * Regime 1 (D1): Y0..Y7 all free (2^256 inputs).
  * Regime 2 (D2): Y0, Y1, Y4, Y5 fixed, Y2, Y3, Y6, Y7 free (2^128 inputs).
    Step-1 rows 1 = (Y11, Y14, Y4, Y1) and 2 = (Y15, Y10, Y0, Y5) are then
    constant: no constraint, cost 0, their 8 outputs are constants (any mask).
  * Steps 2 .. R-1 and the remaining operations of step 1: as in 9.11
    (../v04_lintrail/lintrail.py, unchanged: Wallen additions, A1 rotations
    cost 5, A2).
  * Output mask: OUT = 'all' (any of the 16 words, conservative), 'rate'
    (w0..w7 only, seen through the next block) or 'cap' (w8..w15 only, seen
    through the tag); at least one output bit is masked.

Usage: python duplexlin.py selftest | search REGIME R OUT [JOB_S]
"""
import os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "v04_lintrail"))
import lintrail as LT  # noqa: E402  (also puts ../v04_smt_bit on sys.path)
import runner  # noqa: E402
from pysat.card import ITotalizer  # noqa: E402
from pysat.solvers import Solver  # noqa: E402

NB, ORDER = LT.NB, LT.ORDER
WMAX = 200
Q = 300          # per-query limit, s (as 9.11)
JOB_S = 7200     # per-job limit, s (as 9.11)
FIXED_Y = {1: set(range(8, 16)), 2: {0, 1, 4, 5} | set(range(8, 16))}


class DuplexCNF(LT.LinCNF):
    knownL = None

    def row_n1free(self, A, B, C, D, A2, B2, C2, D2, known=None):
        """lintrail.row with the n1 line a' = a + L free (step 1, PREREG.md 1).
        A2: a' = a XOR L XOR const, so the mask of a' goes to a and to L; for
        rows 0, 3 L is a constant (sign); for rows 1, 2 of regime 1 L is a chosen
        value, its mask is recorded in knownL (the attacker computes w.L)."""
        W = self.word
        c_t3, d_x2 = W(), W()
        a_x2, a_c6, a_x4 = W(), W(), W()
        x2, y2, r, t3, c_x4, x4 = W(), W(), W(), W(), W(), W()
        self.fork(C, [c_t3])
        self.fork(D, [d_x2, D2])
        ap = W()
        self.fork(ap, [A2, a_x2, a_c6, a_x4])
        for i in range(NB):
            self.eq(A[i], ap[i])                    # a' = a + L, L constant or chosen: mask of a' on a
        if known is not None:
            self.knownL.append((known, ap))         # same mask on the chosen value L
        self.add(a_x2, d_x2, x2)
        self.ror(x2, y2)
        bp = W()
        self.fork(bp, [B2, self._rev(r)])
        self.add(B, y2, bp)
        self.add(c_t3, r, t3)
        cp = W()
        self.fork(cp, [C2, c_x4])
        self.add(t3, a_c6, cp)
        self.add(c_x4, a_x4, x4)
        self.ror(x4, D2)

    def perm_duplex(self, R, regime):
        """states[s] = masks before model step s (= permutation step s + 1), s = 0 .. R-1."""
        Rm = R - 1
        self.knownL = []
        states = [[self.word() for _ in range(16)] for _ in range(Rm + 1)]
        for s in range(Rm):
            pre = [self.word() for _ in range(16)]
            for i in range(16):
                for b in range(NB):
                    self.eq(states[s + 1][i][b], pre[ORDER[i]][b])
            x, y = states[s], pre
            for j in range(4):
                args = (x[4*j], x[4*j+1], x[4*j+2], x[4*j+3], y[4*j], y[4*j+1], y[4*j+2], y[4*j+3])
                if s > 0:
                    self.row(*args)
                elif regime == 2 and j in (1, 2):
                    pass                            # constant row: no constraint, cost 0
                elif regime == 1 and j in (1, 2):
                    self.row_n1free(*args, known=j)
                else:
                    self.row_n1free(*args)
        return states


def build(R, regime, out):
    cnf = DuplexCNF()
    states = cnf.perm_duplex(R, regime)
    last = states[R - 1]
    words = {"all": range(16), "rate": range(8), "cap": range(8, 16)}[out]
    cnf.cl.append([l for i in words for l in last[i]])           # some output bit masked
    for i in set(range(16)) - set(words):
        cnf.cl += [[-l] for l in last[i]]
    return cnf, states


def check_trail(R, regime, inm, outm):
    """Python recomputation of the free/constant bookkeeping of a found trail:
    returns the set of input words (t coordinates) with nonzero mask by class."""
    fixed_t = {i for i in range(16) if ORDER[i] in FIXED_Y[regime]}
    return ({i for i in range(16) if inm[i] and i not in fixed_t},
            {i for i in range(16) if inm[i] and i in fixed_t})


def search(regime, R, out, job_s=JOB_S):
    t0 = time.time()
    cnf, states = build(R, regime, out)
    tot = ITotalizer(lits=cnf.wlits, ubound=WMAX + 1, top_id=cnf.nv)
    cl = cnf.cl + tot.cnf.clauses
    want = sorted(set(abs(l) for st in states for wd in st for l in wd) |
                  set(abs(l) for l in cnf.wlits) | set(a for a, _ in cnf.rots) |
                  set(x for _, sel in cnf.rots for x in sel) |
                  set(abs(l) for _, wd in cnf.knownL for l in wd))   # post-run fix 2026-12-27: KNOWN_L words
    tag = f"D{regime} R={R} OUT={out}"
    print(f"# duplexlin {tag}: {R - 1} model steps, {cnf.nv} vars, {len(cnf.cl)} model clauses + "
          f"{len(tot.cnf.clauses)} totalizer, {len(cnf.wlits)} weight literals, {len(cnf.rots)} rotations, "
          f"per-query {Q} s, job {job_s} s", flush=True)

    def q(W, solver="cadical195", tl=Q):
        st, m, dt = runner.solve(cl, [-tot.rhs[W]], tl, solver, want)
        print(f"Q {tag} W<={W} {solver}: {st} {dt:.1f} s", flush=True)
        return st, m

    best, wmin, lb, W = None, None, -1, 0
    while W <= WMAX and time.time() - t0 < job_s:
        st, m = q(W, tl=min(Q, max(1, job_s - (time.time() - t0))))
        if st == "SAT":
            best, wmin = m, W
            break
        if st != "UNSAT":
            break
        lb, W = W, W + 1
    proof = None
    if wmin is not None and wmin > 0:
        proof, _ = q(wmin - 1, "kissat404", 2 * Q)
    if best is None and time.time() - t0 < job_s:
        st, m = q(WMAX, tl=Q)
        if st == "SAT":
            best = m
    if wmin is not None:
        res = (f"exact min weight {wmin} (UNSAT at W<={wmin - 1}: cadical195 UNSAT, kissat404 {proof})"
               if wmin > 0 else "exact min weight 0")
    else:
        res = f"lower bound: weight >= {lb + 1} (UNSAT at W<={lb})"
    print(f"RESULT {tag}: {res}", flush=True)
    if best is not None:
        wt = sum(1 for l in cnf.wlits if l in best)
        acts = sum(1 for a, _ in cnf.rots if a in best)
        adds = sum(1 for z in cnf.adds for l in z[:NB - 1] if l in best)
        inm = [LT.wordval(best, wd) for wd in states[0]]
        outm = [LT.wordval(best, wd) for wd in states[R - 1]]
        fr, cs = check_trail(R, regime, inm, outm)
        side = ("rate" if any(outm[:8]) else "") + ("+" if any(outm[:8]) and any(outm[8:]) else "") + \
               ("cap" if any(outm[8:]) else "")
        print(f"TRAIL_WEIGHT {tag}: {wt} = additions {adds} + {LT.ROTCOST} x {acts} active rotations", flush=True)
        print(f"TRAIL_SIDES {tag}: input mask on chosen words t{sorted(fr)}, on constant words t{sorted(cs)}; "
              f"output mask on {side}", flush=True)
        for s in range(R):
            print(f"STATE {s} " + " ".join(f"{wordval:08x}" for wordval in (LT.wordval(best, wd) for wd in states[s])),
                  flush=True)
        kl = [(j, LT.wordval(best, wd)) for j, wd in cnf.knownL]
        print(f"KNOWN_L {tag}: " + " ".join(f"row{j} {v:08x}" for j, v in kl), flush=True)
        print(f"TRAIL {tag} IN " + " ".join(f"{v:08x}" for v in inm) + " OUT " + " ".join(f"{v:08x}" for v in outm),
              flush=True)
    print(f"# done {time.time() - t0:.0f} s", flush=True)


def min_weight(cnf_states, ub=40, fix=None):
    """Exact minimum (plain incremental loop, no time limit) for the self-tests;
    fix = {state index: {word: mask}} fixes whole states (missing words = 0)."""
    cnf, states = cnf_states
    units = []
    for s, m in (fix or {}).items():
        for i in range(16):
            units += [(l if (m.get(i, 0) >> b) & 1 else -l) for b, l in enumerate(states[s][i])]
    tot = ITotalizer(lits=cnf.wlits, ubound=ub, top_id=cnf.nv)
    with Solver(name="cadical195", bootstrap_with=cnf.cl + tot.cnf.clauses) as s:
        for W in range(ub):
            if s.solve(assumptions=units + [-tot.rhs[W]]):
                return W
    return None


class _Full(DuplexCNF):
    """Step-1 rows as full 9.11 rows (D1 only)."""
    def row_n1free(self, *a, known=None):
        self.row(*a)


def selftest():
    ok = LT.selftest()                                           # T1-T4 of 9.11, unchanged
    for j in range(4):
        inm, outm = {4 * j: 1, 4 * j + 1: 1, 4 * j + 2: 1}, {ORDER.index(4 * j + 1): 1}
        # D1: with full rows at step 1 the duplex model of R = 2 is the 9.11 model of R = 1
        c = _Full(); st = c.perm_duplex(2, 1)
        w1 = min_weight((c, st), fix={0: inm, 1: outm})
        # D2: the same output mask in the duplex model (n1 line free, any input mask): must be <= D1
        c = DuplexCNF(); st = c.perm_duplex(2, 1)
        w2 = min_weight((c, st), fix={1: outm})
        good = w1 == 10 and w2 is not None and w2 <= w1
        print(f"D1/D2 row {j}: 9.9 row-parity masks, R=2 duplex: full rows {w1} (expected 10 = 9.11 T4), "
              f"n1 line free, input free {w2} (<= full): {'PASS' if good else 'FAIL'}")
        ok &= good
    # D3: regime 2, R = 2: an output bit of constant row 1 (a', bit 0) alone costs 0.
    c = DuplexCNF(); st = c.perm_duplex(2, 2)
    w3 = min_weight((c, st), fix={1: {ORDER.index(4): 1}})
    # D4: same output mask in regime 1 (row 1 not constant): recorded, must be >= D3
    c = DuplexCNF(); st = c.perm_duplex(2, 1)
    w4 = min_weight((c, st), fix={1: {ORDER.index(4): 1}})
    good = w3 == 0 and w4 is not None and w4 >= w3
    print(f"D3/D4 R=2, output mask = bit 0 of row-1 a' only: regime 2 {w3} (expected 0), regime 1 {w4} "
          f"(recorded, >= regime 2): {'PASS' if good else 'FAIL'}")
    ok &= good
    # D5: unconstrained output, R = 2, both regimes: minimum 0 (a' LSB of a step-1 row, A2).
    for rg in (1, 2):
        w5 = min_weight(build(2, rg, "all"))
        print(f"D5 regime {rg}, R=2, OUT=all: min weight {w5} (expected 0): {'PASS' if w5 == 0 else 'FAIL'}")
        ok &= w5 == 0
    print("SELFTEST", "PASS" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["selftest"]:
        sys.exit(0 if selftest() else 1)
    elif len(a) in (4, 5) and a[0] == "search":
        search(int(a[1]), int(a[2]), a[3], int(a[4]) if len(a) == 5 else JOB_S)
    else:
        print(__doc__); sys.exit(2)
