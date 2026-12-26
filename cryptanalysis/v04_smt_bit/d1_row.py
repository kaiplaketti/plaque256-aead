"""PLAQUE-256 v0.4.0 SAT/SMT battery, test D1: exact single-row BV-SMT
(PREREG.md D1).  SPDX-License-Identifier: MIT

For the row (r = 0, j) and a pair (x, x ^ D), D != 0 (128 bits), find the
minimum of HW(D) + HW(row(x) ^ row(x ^ D)) under
  mode fixed: all three data-dependent rotation indices equal for x and x ^ D
              (i1 = ((d + c + rc) PHI) >> 27, i2 = ((a' ^ rc) PHI) >> 27,
              i3 = ((c' ^ rc) PHI) >> 27);
  mode any:   no index condition (positive control: min_any <= min_fixed).
Solver: exact bit-blasted CNF (v04bit.BB, verified V2b) + totalizer on the
256 difference bits, CaDiCaL 1.9.5 via PySAT in a killed-at-limit child.
(Bitwuzla needed > 120 s already for w <= 40 in the development run, so it
is used only for cross-checks.)  Per query 120 s, job limit 1500 s:
  1. ascending w = 1, 2, ...: each UNSAT raises the proven lower bound; stop
     at the first SAT (exact minimum) or the first TIMEOUT;
  2. after a TIMEOUT: one query w <= 40 for an upper bound h, then a
     bisection on [lower, h - 1]: SAT lowers h, UNSAT raises the proven lower
     bound, TIMEOUT moves the search up without a proof.  Exact iff the
     proven lower bound reaches h.
Every witness is verified with ref.permute (R = 1, row j of a random state,
other rows equal) and with recomputed indices.  An exact minimum is
re-proved at w_min - 1 with Z3 (300 s); then up to 7 more distinct D at the
minimum are listed (each verified).  An exact minimum's UNSAT at w_min - 1
is re-proved with Kissat 4.0.4 on the same CNF and, independently of the
CNF encoding, with Bitwuzla (300 s) and Z3 (300 s).
Usage: python d1_row.py j mode
"""
import sys, time
import v04bit as vb

QT_S = 120
WMAX = 40
JOB_S = 1500


def hwof(x, D, j):
    t1, t2 = vb.row_trace(*x, 0, j), vb.row_trace(*[a ^ b for a, b in zip(x, D)], 0, j)
    return sum(bin(v).count("1") for v in D) + sum(bin(t1[n] ^ t2[n]).count("1") for n in ("a2", "b2", "c2", "d2"))


def hw_sum(m, bits_terms):
    """Sum of 1-bit terms as a 10-bit vector."""
    tm, K = m.tm, m.bw.Kind
    s10 = tm.mk_bv_sort(10)
    acc = tm.mk_bv_value(s10, 0)
    for t in bits_terms:
        acc = tm.mk_term(K.BV_ADD, [acc, tm.mk_term(K.BV_ZERO_EXTEND, [t], [9])])
    return acc


def bits(m, x):
    return [m.tm.mk_term(m.bw.Kind.BV_EXTRACT, [x], [i, i]) for i in range(32)]


def vb_opt(name):
    import bitwuzla
    return getattr(bitwuzla.Option, name)


def res_str(r):
    return str(r).split(".")[-1].lower()


def build(j, mode, tl_ms):
    m = vb.BV({vb_opt("TIME_LIMIT_PER"): tl_ms})
    xs = [m.var(f"x{i}") for i in range(4)]
    ds = [m.var(f"d{i}") for i in range(4)]
    ys = [m.xor(a, b) for a, b in zip(xs, ds)]
    ox, ix = m.row(*xs, 0, j)
    oy, iy = m.row(*ys, 0, j)
    dout = [m.xor(a, b) for a, b in zip(ox, oy)]
    zero = m.val(0)
    m.s.assert_formula(m.op("OR", *[m.op("DISTINCT", d, zero) for d in ds]))
    if mode == "fixed":
        for a, b in zip(ix, iy):
            m.s.assert_formula(m.eq(a, b))
    hw = hw_sum(m, sum((bits(m, d) for d in ds + dout), []))
    return m, xs, ds, dout, hw


def z3_check(j, mode, w):
    import z3
    X = [z3.BitVec(f"x{i}", 32) for i in range(4)]
    Dd = [z3.BitVec(f"d{i}", 32) for i in range(4)]
    rc, k = vb.rc_of(0, j), vb.k_of(0, j)

    def idx(v):
        return z3.LShR(v * vb.PHI, 27)

    def rev(v):
        return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(4)])

    def row(a, b, c, d):
        u = d + c
        i1 = idx(u + rc)
        a2 = a + z3.RotateRight(u + k, i1)
        i2 = idx(a2 ^ rc)
        b2 = b + z3.RotateRight(a2 + d + k, i2)
        c2 = c + rev(b2) + a2
        i3 = idx(c2 ^ rc)
        d2 = d ^ z3.RotateRight(c2 + a2 + k, i3)
        return [a2, b2, c2, d2], [i1, i2, i3]
    Y = [a ^ b for a, b in zip(X, Dd)]
    ox, ix = row(*X)
    oy, iy = row(*Y)
    s = z3.Solver()
    s.set("timeout", 300000)
    s.add(z3.Or([d != 0 for d in Dd]))
    if mode == "fixed":
        s.add([a == b for a, b in zip(ix, iy)])
    terms = [z3.ZeroExt(9, z3.Extract(i, i, v)) for v in Dd + [a ^ b for a, b in zip(ox, oy)] for i in range(32)]
    s.add(z3.ULE(z3.Sum(terms), w))
    return str(s.check())


def verify(j, x, D):
    """ref.permute(R = 1) with row j = x (other rows random, equal in both)."""
    base = vb.rnd_words(0xD1 << 48 | j << 32, 0)
    s1, s2 = list(base), list(base)
    for i in range(4):
        s1[4 * j + i] = x[i]
        s2[4 * j + i] = x[i] ^ D[i]
    q = [a ^ b for a, b in zip(vb.ref_perm(s1, 1), vb.ref_perm(s2, 1))]
    t1, t2 = vb.row_trace(*x, 0, j), vb.row_trace(*[a ^ b for a, b in zip(x, D)], 0, j)
    dout = [t1[n] ^ t2[n] for n in ("a2", "b2", "c2", "d2")]
    # routing: new[i] = old[ORDER[i]]
    exp = [0] * 16
    for i in range(16):
        o = vb.ORDER[i]
        if o // 4 == j:
            exp[i] = dout[o % 4]
    return q == exp, t1["idx"] == t2["idx"], dout


def build_cnf(j, mode):
    from pysat.card import ITotalizer
    bb = vb.BB()
    xs = [bb.new() for _ in range(4)]
    ds = [bb.new() for _ in range(4)]
    ys = [bb.xorw(a, b) for a, b in zip(xs, ds)]
    ox, ix = bb.row(*xs, 0, j)
    oy, iy = bb.row(*ys, 0, j)
    dout = [bb.xorw(a, b) for a, b in zip(ox, oy)]
    bb.cl.append(sum(ds, []))
    if mode == "fixed":
        for a, b in zip(ix, iy):
            bb.eqw(a, b)
    lits = sum(ds, []) + sum(dout, [])
    tot = ITotalizer(lits=lits, ubound=WMAX + 1, top_id=bb.nv)
    cl = bb.cl + tot.cnf.clauses
    return cl, tot, xs, ds


def main():
    import runner
    j, mode = int(sys.argv[1]), sys.argv[2]
    t0 = time.time()
    cl, tot, xs, ds = build_cnf(j, mode)
    want = [abs(l) for w in xs + ds for l in w]
    print(f"# D1 row r=0 j={j} mode={mode}: exact CNF {len(cl)} clauses, CaDiCaL 1.9.5, per-query limit {QT_S} s", flush=True)

    def q(w, solver="cadical195", tl=QT_S):
        st, ms, dt = runner.solve(cl, [-tot.rhs[w]], tl, solver, want)
        out = None
        if st == "SAT":
            out = ([vb.word_val(ms, x) for x in xs], [vb.word_val(ms, d) for d in ds])
        print(f"w<={w} [{solver}]: {st} ({dt:.1f} s)", flush=True)
        return st, out

    lower, best, wmin = 1, None, None
    for w in range(1, WMAX + 1):
        if time.time() - t0 > JOB_S:
            break
        st, out = q(w)
        if st == "UNSAT":
            lower = w + 1
            continue
        if st == "SAT":
            best, wmin = out, w
        break
    if wmin is None and time.time() - t0 < JOB_S:
        st, out = q(WMAX)
        if st == "SAT":
            best = out
            h = hwof(*out, j)
            lo, hi = lower, h - 1          # smallest SAT bound in [lo, hi]?
            while lo <= hi and time.time() - t0 < JOB_S:
                mid = (lo + hi) // 2
                st, out = q(mid)
                if st == "SAT":
                    best = out
                    h = hwof(*out, j)
                    hi = h - 1
                elif st == "UNSAT":
                    lower = max(lower, mid + 1)
                    lo = mid + 1
                else:
                    lo = mid + 1           # unknown below mid + 1; not a proof
            if lower == h:
                wmin = h
    if best is None:
        print(f"RESULT j={j} mode={mode} proven_lower={lower} no pair found (<= {WMAX})")
        return
    x, D = best
    ok, ideq, do = verify(j, x, D)
    hwin = sum(bin(v).count("1") for v in D)
    hwout = sum(bin(v).count("1") for v in do)
    h = hwin + hwout
    tag = f"w_min={h} (exact)" if wmin is not None else f"proven_lower={lower} best_found={h}"
    print(f"RESULT j={j} mode={mode} {tag} (in {hwin}, out {hwout}) D={' '.join(f'{v:08x}' for v in D)} "
          f"Dout={' '.join(f'{v:08x}' for v in do)} x={' '.join(f'{v:08x}' for v in x)} "
          f"ref_verified={ok} indices_equal={ideq}", flush=True)
    if wmin is not None and wmin > 1:
        q(wmin - 1, "kissat404", 300)
        print(f"Z3 cross-check w<={wmin - 1}: {z3_check(j, mode, wmin - 1)}", flush=True)
        m, bxs, bds, bdout, hw = build(j, mode, 300000)
        s10 = m.tm.mk_bv_sort(10)
        print(f"Bitwuzla cross-check w<={wmin - 1}: "
              f"{res_str(m.s.check_sat(m.op('BV_ULE', hw, m.tm.mk_bv_value(s10, wmin - 1))))}", flush=True)
    # distinct D at the best weight
    blocks = []
    for n in range(7):
        blocks.append([-l if (v >> i) & 1 else l for d, v in zip(ds, D) for i, l in enumerate(d)])
        st, ms, dt = runner.solve(cl + blocks, [-tot.rhs[h]], QT_S, "cadical195", want)
        if st != "SAT":
            print(f"more D at weight {h}: {st}")
            break
        x = [vb.word_val(ms, w) for w in xs]
        D = [vb.word_val(ms, w) for w in ds]
        ok, ideq, do = verify(j, x, D)
        print(f"ALT D={' '.join(f'{v:08x}' for v in D)} Dout={' '.join(f'{v:08x}' for v in do)} "
              f"weight={hwof(x, D, j)} ref_verified={ok} indices_equal={ideq}", flush=True)
    print(f"# {time.time() - t0:.1f} s")


if __name__ == "__main__":
    main()
