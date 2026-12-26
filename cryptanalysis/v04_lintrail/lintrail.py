"""PLAQUE-256 v0.4.0 (V04_Y2): bit-level linear-trail weight search under an
independence assumption (PREREG.md).  SPDX-License-Identifier: MIT

Model (masks, 512 bits, R rounds, routing ORDER as in common.h):
  modular addition x + y of two variables: exact Wallen condition and weight
      z_31 = 0, z_i = z_{i+1} ^ u_{i+1} ^ v_{i+1} ^ w_{i+1},
      (u_i ^ w_i) -> z_i, (v_i ^ w_i) -> z_i, |corr| = 2^-HW(z);
  A1  data-dependent rotation ror(x, n): n is assumed uniform and independent
      of all other values; the trail picks one amount n, input mask
      rol(w, n), cost 5 if the output mask w != 0, else 0; the rotation-amount
      sources (d+c+rc, a'^rc, c'^rc) carry no mask;
  A2  addition of a round constant (+ k): treated as XOR with a constant
      (mask unchanged, cost 0);
  rev32: exact bit permutation; XOR: exact; forks: mask = XOR of the use masks.
Trail weight = sum of addition weights + 5 per active rotation; trail
correlation is estimated as 2^-weight (independent rounds, no hull).
This is an estimate under A1, A2, not a proven bound.

Search per R (killed-at-limit child, ../v04_smt_bit/runner.py): weight <= W
for W = 0, 1, ... until SAT (exact minimum within the model) or the first
TIMEOUT; an exact minimum is re-proved at W_min - 1 with Kissat 4.0.4
(limit 2Q); then one query W <= WMAX for an upper bound if no trail was found.
Usage: python lintrail.py selftest | search R
"""
import os, random, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "v04_smt_bit"))
from pysat.card import ITotalizer
from pysat.solvers import Solver
import runner

ORDER = [7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9]
NB = 32
ROTCOST = 5
WMAX = 200
Q = 300          # per-query limit, s
JOB_S = 7200     # per-R limit, s
SEED = 0x7630347400000001


class LinCNF:
    def __init__(self):
        self.nv = 0
        self.cl = []
        self.wlits = []       # weight literals (each counts 1)
        self.rots = []        # (active, selectors)
        self.adds = []        # z words

    def var(self):
        self.nv += 1
        return self.nv

    def word(self):
        return [self.var() for _ in range(NB)]

    def xor2(self, a, b):
        c = self.var()
        self.cl += [[-a, -b, -c], [a, b, -c], [a, -b, c], [-a, b, c]]
        return c

    def xorn(self, lits):
        if not lits:
            f = self.var(); self.cl.append([-f]); return f
        acc = lits[0]
        for l in lits[1:]:
            acc = self.xor2(acc, l)
        return acc

    def eq(self, a, b):
        self.cl += [[-a, b], [a, -b]]

    def fork(self, total, uses):
        """total mask = XOR of the use masks (bitwise)."""
        for i in range(NB):
            self.eq(total[i], self.xorn([u[i] for u in uses]))

    def add(self, u, v, w):
        """z = x + y with masks u (x), v (y), w (z)."""
        z = [None] * NB
        z[NB - 1] = self.var(); self.cl.append([-z[NB - 1]])
        for i in range(NB - 2, -1, -1):
            z[i] = self.xorn([z[i + 1], u[i + 1], v[i + 1], w[i + 1]])
        for i in range(NB):
            for p in (u, v):
                self.cl += [[z[i], -p[i], w[i]], [z[i], p[i], -w[i]]]
        self.wlits += z[:NB - 1]
        self.adds.append(z)

    def ror(self, u, w):
        """y = ror(x, n), n chosen by the trail: u = rol(w, n); cost 5 if w != 0."""
        sel = [self.var() for _ in range(NB)]
        self.cl.append(sel[:])
        for i in range(NB):
            for j in range(i + 1, NB):
                self.cl.append([-sel[i], -sel[j]])
        for n in range(NB):
            for j in range(NB):
                a, b = u[j], w[(j - n) % NB]
                self.cl += [[-sel[n], -a, b], [-sel[n], a, -b]]
        act = self.var()
        self.cl.append([-act] + w[:])
        for x in w:
            self.cl.append([-x, act])
        for _ in range(ROTCOST):
            c = self.var(); self.eq(c, act); self.wlits.append(c)
        self.rots.append((act, sel))

    def row(self, A, B, C, D, A2, B2, C2, D2):
        """Masks on row inputs a, b, c, d and outputs a', b', c', d'."""
        W = self.word
        c_s, c_t3 = W(), W()
        d_s, d_x2 = W(), W()
        s, y1 = W(), W()
        a_x2, a_c6, a_x4 = W(), W(), W()
        x2, y2, r, t3, c_x4, x4 = W(), W(), W(), W(), W(), W()
        self.fork(C, [c_s, c_t3])
        self.fork(D, [d_s, d_x2, D2])               # d ^= y3 uses d with mask D2
        self.add(d_s, c_s, s)                       # s = d + c
        self.ror(s, y1)                             # y1 = ror(s + k, n1)   (A2: +k)
        ap = W()
        self.fork(ap, [A2, a_x2, a_c6, a_x4])
        self.add(A, y1, ap)                         # a' = a + y1
        self.add(a_x2, d_x2, x2)                    # x2 = a' + d
        self.ror(x2, y2)                            # y2 = ror(x2 + k, n2)
        bp = W()
        self.fork(bp, [B2, self._rev(r)])           # b' used as output and in rev32(b')
        self.add(B, y2, bp)                         # b' = b + y2
        self.add(c_t3, r, t3)                       # t3 = c + rev32(b'), r = mask on rev32(b')
        cp = W()
        self.fork(cp, [C2, c_x4])
        self.add(t3, a_c6, cp)                      # c' = t3 + a'
        self.add(c_x4, a_x4, x4)                    # x4 = c' + a'
        self.ror(x4, D2)                            # y3 = ror(x4 + k, n3), d' = d ^ y3

    @staticmethod
    def _rev(m):
        """mask on b' contributed by mask m on rev32(b'): rev32 is a bit permutation,
        bit i of rev32(x) is bit p(i) of x with p(i) = 8*(3 - i//8) + i%8."""
        out = [None] * NB
        for i in range(NB):
            out[8 * (3 - i // 8) + i % 8] = m[i]
        return out

    def perm(self, R):
        """states[s] = masks before step s (step s = round index R-1-s)."""
        states = [[self.word() for _ in range(16)] for _ in range(R + 1)]
        for s in range(R):
            pre = [self.word() for _ in range(16)]   # row outputs before routing
            for i in range(16):                      # t[i] = pre[ORDER[i]]
                for b in range(NB):
                    self.eq(states[s + 1][i][b], pre[ORDER[i]][b])
            x, y = states[s], pre
            for j in range(4):
                self.row(x[4*j], x[4*j+1], x[4*j+2], x[4*j+3], y[4*j], y[4*j+1], y[4*j+2], y[4*j+3])
        return states


# ---- helpers ---------------------------------------------------------------
def wallen(u, v, w, n=NB):
    """Python form of the add() equations: (valid, weight)."""
    z = [0] * n
    for i in range(n - 2, -1, -1):
        z[i] = z[i + 1] ^ (u >> (i + 1) & 1) ^ (v >> (i + 1) & 1) ^ (w >> (i + 1) & 1)
    for i in range(n):
        if not z[i] and (((u ^ w) >> i & 1) or ((v ^ w) >> i & 1)):
            return False, None
    return True, sum(z)


def par(x):
    return bin(x).count("1") & 1


def rol(x, n):
    n %= 32
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF if n else x


def ror(x, n):
    return rol(x, 32 - n % 32)


def rev32(x):
    return int.from_bytes(x.to_bytes(4, "little"), "big")


def wordval(model, w):
    return sum(1 << i for i, l in enumerate(w) if l in model)


# ---- self-test -------------------------------------------------------------
def selftest():
    ok = True
    # T1: Wallen equations vs exact correlations of n-bit addition (Walsh transform), n = 6.
    n = 6; M = 1 << n
    bad = 0
    for w in range(M):
        f = [[1 - 2 * par(w & ((x + y) % M)) for y in range(M)] for x in range(M)]
        # 2D Walsh-Hadamard: F(u, v) = sum_x,y f(x,y) (-1)^(u.x ^ v.y)
        for u in range(M):
            row = [sum(f[x][y] * (1 - 2 * par(u & x)) for x in range(M)) for y in range(M)]
            for v in range(M):
                c = sum(row[y] * (1 - 2 * par(v & y)) for y in range(M)) / (M * M)
                valid, wt = wallen(u, v, w, n)
                if (c != 0) != valid or (valid and abs(abs(c) - 2.0 ** -wt) > 1e-12):
                    bad += 1
    print(f"T1 Wallen rule vs exact addition correlations, n=6, all 2^18 (u,v,w): mismatches {bad}")
    ok &= bad == 0
    # T2: CNF add() vs wallen() on random 32-bit triples (half valid by construction).
    rng = random.Random(SEED)
    cnf = LinCNF(); u, v, w = cnf.word(), cnf.word(), cnf.word(); cnf.add(u, v, w)
    z = cnf.adds[0]
    bad = 0
    with Solver(name="cadical195", bootstrap_with=cnf.cl) as s:
        for t in range(2000):
            wv = rng.getrandbits(32)
            if t % 2:
                uv, vv = wv, wv
                for _ in range(rng.randrange(4)):
                    b = rng.randrange(32); uv ^= 1 << b
                    vv ^= 1 << rng.randrange(32)
            else:
                uv, vv = rng.getrandbits(32), rng.getrandbits(32)
            assum = [(l if (val >> i) & 1 else -l) for word, val in ((u, uv), (v, vv), (w, wv)) for i, l in enumerate(word)]
            sat = s.solve(assumptions=assum)
            valid, wt = wallen(uv, vv, wv)
            if sat != valid:
                bad += 1
            elif sat:
                m = set(l for l in s.get_model() if l > 0)
                bad += sum(1 for l in z if l in m) != wt
    print(f"T2 CNF add() vs wallen(), 2000 random 32-bit triples: mismatches {bad}")
    ok &= bad == 0
    # T3: mask maps of ror and rev32 (parity identities) on random values.
    bad = 0
    for _ in range(20000):
        x, m, k = rng.getrandbits(32), rng.getrandbits(32), rng.randrange(32)
        bad += par(m & ror(x, k)) != par(rol(m, k) & x)
        rm = sum(((m >> i) & 1) << (8 * (3 - i // 8) + i % 8) for i in range(32))
        bad += par(m & rev32(x)) != par(rm & x)
    print(f"T3 ror / rev32 mask maps, 20000 random cases: mismatches {bad}")
    ok &= bad == 0
    # T4: known R = 1 row-parity trail of CRYPTANALYSIS.md 9.9 has model weight exactly 10.
    for j in range(4):
        st, wgt = fixed_trail_weight(1, {4 * j: 1, 4 * j + 1: 1, 4 * j + 2: 1}, {ORDER.index(4 * j + 1): 1})
        print(f"T4 row {j}: a0^b0^c0 -> w{ORDER.index(4*j+1)}.b0, R=1: min model weight {wgt} ({st})")
        ok &= wgt == 10
    print("SELFTEST", "PASS" if ok else "FAIL")
    return ok


def fixed_trail_weight(R, inmask, outmask):
    """Minimum model weight with the given input / output masks (dict word -> mask)."""
    cnf = LinCNF(); states = cnf.perm(R)
    units = []
    for i in range(16):
        for b in range(NB):
            units.append(states[0][i][b] if (inmask.get(i, 0) >> b) & 1 else -states[0][i][b])
            units.append(states[R][i][b] if (outmask.get(i, 0) >> b) & 1 else -states[R][i][b])
    tot = ITotalizer(lits=cnf.wlits, ubound=40, top_id=cnf.nv)
    for W in range(0, 40):
        with Solver(name="cadical195", bootstrap_with=cnf.cl + tot.cnf.clauses) as s:
            if s.solve(assumptions=units + [-tot.rhs[W]]):
                return "SAT", W
    return "none<=39", None


# ---- search ----------------------------------------------------------------
def search(R):
    t0 = time.time()
    cnf = LinCNF()
    states = cnf.perm(R)
    cnf.cl.append([l for wd in states[0] for l in wd])          # input mask != 0
    tot = ITotalizer(lits=cnf.wlits, ubound=WMAX + 1, top_id=cnf.nv)
    cl = cnf.cl + tot.cnf.clauses
    want = sorted(set(abs(l) for st in states for wd in st for l in wd) |
                  set(abs(l) for l in cnf.wlits) | set(a for a, _ in cnf.rots) |
                  set(x for _, sel in cnf.rots for x in sel))
    print(f"# lintrail R={R}: {cnf.nv} vars, {len(cnf.cl)} model clauses + {len(tot.cnf.clauses)} totalizer, "
          f"{len(cnf.wlits)} weight literals, {len(cnf.rots)} rotations, per-query {Q} s, job {JOB_S} s", flush=True)

    def q(W, solver="cadical195", tl=Q):
        st, m, dt = runner.solve(cl, [-tot.rhs[W]], tl, solver, want)
        print(f"Q R={R} W<={W} {solver}: {st} {dt:.1f} s", flush=True)
        return st, m

    best, wmin, lb = None, None, -1
    W = 0
    while W <= WMAX and time.time() - t0 < JOB_S:
        st, m = q(W, tl=min(Q, max(1, JOB_S - (time.time() - t0))))
        if st == "SAT":
            best, wmin = m, W
            break
        if st != "UNSAT":
            break
        lb = W
        W += 1
    proof = None
    if wmin is not None and wmin > 0:
        proof, _ = q(wmin - 1, "kissat404", 2 * Q)
    if best is None and time.time() - t0 < JOB_S:
        st, m = q(WMAX, tl=Q)
        if st == "SAT":
            best = m
    if wmin is not None:
        res = f"exact min weight {wmin} (UNSAT at W<={wmin - 1}: cadical195 UNSAT, kissat404 {proof})" if wmin > 0 \
              else "exact min weight 0"
    else:
        res = f"lower bound: weight >= {lb + 1} (UNSAT at W<={lb})"
    print(f"RESULT R={R}: {res}", flush=True)
    if best is not None:
        wt = sum(1 for l in cnf.wlits if l in best)
        acts = sum(1 for a, _ in cnf.rots if a in best)
        adds = sum(1 for z in cnf.adds for l in z[:NB - 1] if l in best)
        print(f"TRAIL_WEIGHT R={R}: {wt} = additions {adds} + {ROTCOST} x {acts} active rotations", flush=True)
        for s in range(R + 1):
            print(f"STATE {s} " + " ".join(f"{wordval(best, wd):08x}" for wd in states[s]), flush=True)
        print(f"TRAIL R={R} IN " + " ".join(f"{wordval(best, wd):08x}" for wd in states[0]) +
              " OUT " + " ".join(f"{wordval(best, wd):08x}" for wd in states[R]), flush=True)
    print(f"# done {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["selftest"]:
        sys.exit(0 if selftest() else 1)
    elif len(sys.argv) == 3 and sys.argv[1] == "search":
        search(int(sys.argv[2]))
    else:
        print(__doc__); sys.exit(2)
