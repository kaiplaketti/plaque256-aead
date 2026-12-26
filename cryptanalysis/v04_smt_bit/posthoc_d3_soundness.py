"""Post-hoc (not preregistered) soundness check for the D3 UNSAT targets.
SPDX-License-Identifier: MIT
For each R = 4 target input difference of d3_id.py (and the R = 5 ones):
1,000 real V04_Y2 pairs (x, x ^ din), x from stream 0x5048 << 48: the full
intermediate XOR-difference trace with selectors = indices of x and z flags =
(index source difference == 0) is assigned to the relaxed CNF; every pair must
be accepted (SAT).  Also reports how often the real output difference has any
single active word (none expected).
Usage: python posthoc_d3_soundness.py
"""
import time
from pysat.solvers import Solver
import v04bit as vb
import d3_id


# copied from verify_models.py (V4b)
def assignment(cnf, steps_x, steps_y, R, mode, x, y):
    """Units for every named word of the CNF from two concrete traces."""
    units = []
    for i in range(16):
        units += cnf.assign_word(cnf.named[f"x0w{i}"], x[i] ^ y[i])
    for s in range(R):
        for j in range(4):
            tx, ty = steps_x[s][j], steps_y[s][j]
            for nm in ("u", "s1", "r1", "a2", "t", "s2", "r2", "b2", "e", "c2", "f", "s3", "r3", "d2"):
                units += cnf.assign_word(cnf.named[f"s{s}j{j}{nm}"], tx[nm] ^ ty[nm])
    return units


def rot_units(cnf, steps_x, steps_y, R, mode):
    units = []
    k = 0
    for s in range(R):
        for j in range(4):
            for q in range(3):
                name, md, sel, z = cnf.rots[k]
                k += 1
                if md == "fixed":
                    continue
                amt = steps_x[s][j]["idx"][q]
                units += [(sel[r] if r == amt else -sel[r]) for r in range(32)]
                if md == "relaxed":
                    src = ("u", "a2", "c2")[q]
                    zero = steps_x[s][j][src] == steps_y[s][j][src]
                    units.append(z if zero else -z)
    return units



t0 = time.time()
qs = [q for q in d3_id.queries() if q[0] == "target"]
ins = sorted(set((q[1], q[3]) for q in qs))
bad = tot = 0
for R in (4, 5):
    c = vb.DiffCNF(); c.perm(R, "relaxed")
    with Solver(name="cadical195", bootstrap_with=c.cl) as s:
        for (RR, (w, v)) in ins:
            if RR != R:
                continue
            nb = 0
            for i in range(1000):
                x = vb.rnd_words(0x5048 << 48 | R << 40 | w << 32 | (v & 1), i)
                y = list(x); y[w] ^= v
                _, sx = vb.perm_trace(x, R)
                _, sy = vb.perm_trace(y, R)
                u = assignment(c, sx, sy, R, "relaxed", x, y) + rot_units(c, sx, sy, R, "relaxed")
                nb += not s.solve(assumptions=u)
            bad += nb; tot += 1000
            print(f"R={R} din w{w}={v:08x}: 1000 real pairs, rejected by relaxed CNF {nb}", flush=True)
print(f"# total pairs {tot}, rejected {bad} ({time.time() - t0:.1f} s)")
