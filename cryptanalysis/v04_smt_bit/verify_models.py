"""PLAQUE-256 v0.4.0 SAT/SMT battery: model verification against ref (PREREG.md V1-V5).
SPDX-License-Identifier: MIT

V1  concrete trace == ref.permute, 100 random states for each R = 1..4
    (q1 ^ q2 == 0 for all 16 words); the fixed-rotation variant with the
    rotations of the trace itself gives the same output.
V2  exact Bitwuzla model: 100 random states for each R = 1..4, inputs fixed,
    outputs read from the model == ref.permute (q1 ^ q2 == 0); single row
    (r = 0, j = 0..3) 100 states each.
V2b exact bit-blasted CNF (`BB`): the same checks (permutation R = 1..4 and
    row incl. the three indices), CaDiCaL with inputs as assumptions.
V3  Lipmaa-Moriai CNF of one addition at n = 32 against the reference
    formula on 10^5 random (alpha, beta, gamma) and, at word size 5,
    exhaustively against brute-force xdp+ (the CNF generator is generic in
    the bit count only through `lm_possible_weight`, so V3b checks the
    formula and V3a the CNF).
V4  difference CNF on concrete pairs: for each R = 1..4, 100 pairs (x, x ^ D),
    D random with 1..4 set bits:
      (a) mode fixed, rotations = indices of x, cipher = fixed-rotation
          variant: every intermediate XOR difference assigned -> CNF
          satisfied (unit propagation + solve), weight literals consistent;
      (b) mode relaxed, real V04_Y2 pair (indices may differ): the assignment
          with selectors = indices of x and z flags = (source difference 0)
          satisfies the CNF.  Output difference == ref q1 ^ q2.
V5  free mode contains fixed mode: the V4a assignments plus selector = amount
    satisfy the free CNF.
Seed 0x20261226, stream tags 0x5631.. (V1), 0x5632.. (V2), 0x5633.. (V3), 0x5634.. (V4).
Usage: python cryptanalysis/v04_smt_bit/verify_models.py
"""
import random, sys, time
from pysat.solvers import Solver
import v04bit as vb

bad = 0


def report(name, nbad, n):
    global bad
    bad += nbad
    print(f"{name}: {n} checks, mismatches {nbad}: {'OK' if nbad == 0 else 'FAIL'}", flush=True)


t0 = time.time()
# V1
nb = n = 0
for R in range(1, 5):
    for i in range(100):
        x = vb.rnd_words(0x5631 << 48 | R << 32, i)
        y, steps = vb.perm_trace(x, R)
        q = vb.ref_perm(x, R)
        nb += any(a ^ b for a, b in zip(y, q))
        rots = [[st[j]["idx"] for j in range(4)] for st in steps]
        y2, _ = vb.perm_trace(x, R, rots)
        nb += y2 != y
        n += 1
report("V1 concrete trace vs ref.permute (R=1..4 x 100)", nb, n)

# V2
nb = n = 0
for R in range(1, 5):
    m = vb.BV()
    xs = [m.var(f"x{i}") for i in range(16)]
    ys, _ = m.perm(xs, R)
    for i in range(100):
        x = vb.rnd_words(0x5632 << 48 | R << 32, i)
        m.s.push(1)
        for v, c in zip(xs, x):
            m.s.assert_formula(m.eq(v, m.val(c)))
        assert str(m.s.check_sat()) == "sat"
        y = [m.value(t) for t in ys]
        m.s.pop(1)
        q = vb.ref_perm(x, R)
        nb += any(a ^ b for a, b in zip(y, q))
        n += 1
report("V2 exact Bitwuzla permutation vs ref.permute (R=1..4 x 100)", nb, n)
nb = n = 0
for j in range(4):
    m = vb.BV()
    xs = [m.var() for _ in range(4)]
    (o, _) = m.row(*xs, 0, j)
    for i in range(100):
        x = vb.rnd_words(0x5632 << 48 | 9 << 40 | j << 32, i, 4)
        m.s.push(1)
        for v, c in zip(xs, x):
            m.s.assert_formula(m.eq(v, m.val(c)))
        m.s.check_sat()
        y = [m.value(t) for t in o]
        m.s.pop(1)
        tr = vb.row_trace(*x, 0, j)
        nb += y != [tr["a2"], tr["b2"], tr["c2"], tr["d2"]]
        n += 1
report("V2 exact Bitwuzla row (r=0, j=0..3 x 100) vs trace", nb, n)

# V2b exact bit-blasted CNF (row and permutation) vs trace / ref
nb = n = 0
for R in range(1, 5):
    bb = vb.BB()
    xs = [bb.new() for _ in range(16)]
    ys, _ = bb.perm(xs, R)
    with Solver(name="cadical195", bootstrap_with=bb.cl) as s:
        for i in range(100):
            x = vb.rnd_words(0x5632 << 48 | 7 << 40 | R << 32, i)
            assert s.solve(assumptions=sum((bb.units(w, v) for w, v in zip(xs, x)), []))
            mset = set(l for l in s.get_model() if l > 0)
            y = [vb.word_val(mset, w) for w in ys]
            nb += any(a ^ b for a, b in zip(y, vb.ref_perm(x, R)))
            n += 1
report("V2b exact bit-blasted CNF permutation vs ref.permute (R=1..4 x 100)", nb, n)
nb = n = 0
for j in range(4):
    bb = vb.BB()
    xs = [bb.new() for _ in range(4)]
    o, ii = bb.row(*xs, 0, j)
    with Solver(name="cadical195", bootstrap_with=bb.cl) as s:
        for i in range(100):
            x = vb.rnd_words(0x5632 << 48 | 8 << 40 | j << 32, i, 4)
            assert s.solve(assumptions=sum((bb.units(w, v) for w, v in zip(xs, x)), []))
            mset = set(l for l in s.get_model() if l > 0)
            tr = vb.row_trace(*x, 0, j)
            nb += [vb.word_val(mset, w) for w in o] != [tr["a2"], tr["b2"], tr["c2"], tr["d2"]]
            nb += tuple(vb.word_val(mset, w) for w in ii) != tr["idx"]
            n += 1
report("V2b exact bit-blasted CNF row incl. indices (r=0, j=0..3 x 100) vs trace", nb, n)

# V3a: CNF of one addition vs formula, n = 32
cnf = vb.DiffCNF()
al, be = cnf.word(), cnf.word()
ga = cnf.lm_add(al, be)
w = cnf.adds[-1][4]
rng = random.Random(0x5633)
nb = n = 0
with Solver(name="cadical195", bootstrap_with=cnf.cl) as s:
    for i in range(3000):
        kind = i % 3
        A, B = rng.getrandbits(32), rng.getrandbits(32)
        if kind == 1:
            A &= rng.getrandbits(32) & rng.getrandbits(32); B &= rng.getrandbits(32) & rng.getrandbits(32)
        if kind == 2:
            B = 0
        # gamma: a true sample (possible) half of the time, random otherwise
        if i % 2:
            xx = rng.getrandbits(32); yy = rng.getrandbits(32)
            G = (((xx ^ A) + (yy ^ B)) ^ (xx + yy)) & vb.MASK
        else:
            G = rng.getrandbits(32) & (A | B | rng.getrandbits(32))
        ref_w = vb.lm_possible_weight(A, B, G)
        ok = s.solve(assumptions=cnf.assign_word(al, A) + cnf.assign_word(be, B) + cnf.assign_word(ga, G))
        if ok:
            mset = set(l for l in s.get_model() if l > 0)
            cw = sum(1 for l in w if l in mset)
        nb += (ref_w is None) != (not ok) or (ok and cw != ref_w)
        n += 1
report("V3a LM CNF (n=32) vs Lipmaa-Moriai formula, 3000 triples", nb, n)

# V3b: formula vs brute force, word size 5, exhaustive
nb = n = 0
N = 5
m = (1 << N) - 1
for A in range(32):
    for B in range(32):
        cnt = [0] * 32
        for xx in range(32):
            for yy in range(32):
                cnt[(((xx ^ A) + (yy ^ B)) ^ (xx + yy)) & m] += 1
        for G in range(32):
            wref = vb.lm_possible_weight(A, B, G, N)
            p = cnt[G] / 1024
            nb += (p == 0) != (wref is None) or (p > 0 and abs(p - 2.0 ** -wref) > 1e-12)
            n += 1
report("V3b LM formula vs brute-force xdp+, word size 5, exhaustive", nb, n)


# V4 / V5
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


for R in range(1, 5):
    nbA = nbB = nbC = nbO = n = 0
    cfree = vb.DiffCNF(); cfree.perm(R, "free")
    crel = vb.DiffCNF(); srel = crel.perm(R, "relaxed")
    sf = Solver(name="cadical195", bootstrap_with=cfree.cl)
    sr = Solver(name="cadical195", bootstrap_with=crel.cl)
    for i in range(100):
        x = vb.rnd_words(0x5634 << 48 | R << 32, 2 * i)
        r2 = vb.rnd_words(0x5634 << 48 | R << 32, 2 * i + 1)
        nbits = 1 + i % 4
        D = [0] * 16
        for b in range(nbits):
            pos = r2[b] % 512
            D[pos // 32] ^= 1 << (pos % 32)
        if not any(D):
            D[0] = 1
        y = [a ^ b for a, b in zip(x, D)]
        # (a) fixed rotations of x, fixed-rotation cipher
        _, stx = vb.perm_trace(x, R)
        rots = [[stx[s][j]["idx"] for j in range(4)] for s in range(R)]
        ox, stx = vb.perm_trace(x, R, rots)
        oy, sty = vb.perm_trace(y, R, rots)
        cf = vb.DiffCNF(); stf = cf.perm(R, "fixed", rots)
        units = assignment(cf, stx, sty, R, "fixed", x, y)
        with Solver(name="cadical195", bootstrap_with=cf.cl) as s:
            ok = s.solve(assumptions=units)
            if ok:
                mset = set(l for l in s.get_model() if l > 0)
                out = [vb.word_val(mset, w) for w in stf[-1]]
                nbO += out != [a ^ b for a, b in zip(ox, oy)]
        nbA += not ok
        # V5: same assignment in the free model
        units5 = assignment(cfree, stx, sty, R, "free", x, y) + rot_units(cfree, stx, sty, R, "free")
        nbC += not sf.solve(assumptions=units5)
        # (b) relaxed model, real cipher pair
        qx, rx = vb.perm_trace(x, R)
        qy, ry = vb.perm_trace(y, R)
        unitsb = assignment(crel, rx, ry, R, "relaxed", x, y) + rot_units(crel, rx, ry, R, "relaxed")
        okb = sr.solve(assumptions=unitsb)
        refd = [a ^ b for a, b in zip(vb.ref_perm(x, R), vb.ref_perm(y, R))]
        if okb:
            mset = set(l for l in sr.get_model() if l > 0)
            nbO += [vb.word_val(mset, w) for w in srel[-1]] != refd
        nbB += not okb
        n += 1
    sf.delete(); sr.delete()
    report(f"V4a fixed-rotation CNF accepts true fixed-rotation pairs, R={R}", nbA, n)
    report(f"V4b relaxed CNF accepts true V04_Y2 pairs (output == ref q1^q2), R={R}", nbB, n)
    report(f"V5  free CNF accepts the same pairs, R={R}", nbC, n)
    report(f"V4  output difference of the model == trace / ref, R={R}", nbO, 2 * n)

print(f"# total mismatches {bad} ({time.time() - t0:.1f} s)")
sys.exit(1 if bad else 0)
