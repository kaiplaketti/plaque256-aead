"""PLAQUE-256 v0.4.0 SAT/SMT battery, test D3: targeted bit-level impossible
differentials, R = 3 and 4, 1 bit -> 1 bit (PREREG.md D3).
SPDX-License-Identifier: MIT

Selection (deterministic, from cryptanalysis/v04_round56/logs/model_spec.txt.xz):
  pool_R = (input, output) with one active word on each side, difference
  E(0x80000000) ("M") or E(0x00000001) ("L"), that are NOT word-level
  impossible at R in the part-1 model.  pool_3 is empty (all 1,024 pairs, and
  all M/L -> N single-word pairs, are word-level IDs at R = 3; checked before
  the preregistration), so R = 3 has no targets.  For each of the 8 groups
  (input row j = 0..3, input type M / L), with random.Random(0x20261226) on
  the group sorted by (input word, output word, output type):
    R = 4: two pairs  -> 16 targets;
    R = 5: one pair   ->  8 targets (extension).
Controls:
  positive  word-level impossible pairs of the same form (first in pattern
            order) at R = 3, 4, 5, 5 -> expected UNSAT in the relaxed model;
  negative  2 true V04_Y2 pairs at R = 3 (din = M in w0 / L in w5, x from
            stream 0x4433 << 48, dout = the observed difference) -> must be SAT.
Queries (each 60 s, hard limit; 8 in parallel):
  relaxed  v04bit.DiffCNF mode relaxed (sound: UNSAT => impossible for every
           constant and every rotation; V4b), CaDiCaL 1.9.5; every UNSAT of a
           target is re-proved with Kissat 4.0.4 (120 s);
  exact    Bitwuzla 0.11.1 on the exact V04_Y2 (two copies, exists x with
           P_R(x) ^ P_R(x ^ din) == dout); a SAT witness is checked with ref.
Usage: python d3_id.py relaxed|exact
"""
import lzma, os, random, sys, time
from multiprocessing import get_context
import runner
import v04bit as vb

SPEC = os.path.join(vb.HERE, "..", "v04_round56", "logs", "model_spec.txt.xz")
QT = 60
VAL = {"M": 0x80000000, "L": 0x00000001}


def load():
    P, ids = {}, set()
    with lzma.open(SPEC, "rt") as f:
        for l in f:
            t = l.split()
            if t[0] == "P":
                P[int(t[1])] = (t[2], tuple(map(int, t[4:])))
            elif t[0] == "ID":
                ids.add((int(t[1]), int(t[3]), int(t[4])))
    return P, ids


def queries():
    P, ids = load()
    single = {i: (ty, ws[0]) for i, (ty, ws) in P.items() if len(ws) == 1 and ty in "ML"}
    rng = random.Random(vb.SEED)
    out = []
    for R, k in ((3, 0), (4, 2), (5, 1)):
        groups = {}
        for p, (tp, wp) in single.items():
            for q, (tq, wq) in single.items():
                if (R, p, q) not in ids:
                    groups.setdefault((wp // 4, tp), []).append((wp, wq, tq, p, q))
        print(f"# pool R={R}: {sum(len(g) for g in groups.values())} non-word-level-ID pairs", flush=True)
        if not k:
            continue
        for key in sorted(groups):
            tp = key[1]
            for wp, wq, tq, p, q in rng.sample(sorted(groups[key]), k):
                out.append(("target", R, f"{tp}[w{wp}] -> {tq}[w{wq}]", (wp, VAL[tp]), [(wq, VAL[tq])]))
    pos = []
    for R in (3, 4, 5):
        c = sorted((p, q) for (r, p, q) in ids if r == R and p in single and q in single)
        for p, q in c[:(2 if R == 5 else 1)]:
            (tp, wp), (tq, wq) = single[p], single[q]
            pos.append(("control+", R, f"{tp}[w{wp}] -> {tq}[w{wq}] (word-level ID)", (wp, VAL[tp]), [(wq, VAL[tq])]))
    neg = []
    for n, (w, v) in enumerate(((0, VAL["M"]), (5, VAL["L"]))):
        x = vb.rnd_words(0x4433 << 48, n)
        y = list(x)
        y[w] ^= v
        d = [a ^ b for a, b in zip(vb.ref_perm(x, 3), vb.ref_perm(y, 3))]
        neg.append(("control-", 3, f"din w{w}={v:08x} -> observed difference", (w, v), list(enumerate(d))))
    return out + pos + neg


_CNF = {}


def relaxed_cnf(R):
    if R not in _CNF:
        c = vb.DiffCNF()
        st = c.perm(R, "relaxed")
        _CNF[R] = (c, st)
    return _CNF[R]


def full(words):
    d = [0] * 16
    for w, v in words:
        d[w] = v
    return d


def relaxed_one(args):
    kind, R, desc, (wi, vi), outs = args
    c, st = relaxed_cnf(R)
    if True:
        units = sum((c.assign_word(w, v) for w, v in zip(st[0], full([(wi, vi)]))), [])
        units += sum((c.assign_word(w, v) for w, v in zip(st[-1], full(outs))), [])
        s, _, dt = runner.solve(c.cl, units, QT, "cadical195")
        extra = ""
        if s == "UNSAT" and kind == "target":
            s2, _, dt2 = runner.solve(c.cl, units, 2 * QT, "kissat404")
            extra = f"; Kissat re-check {s2} ({dt2:.1f} s)"
        return f"{kind:8s} R={R} {desc}: relaxed {s} ({dt:.1f} s){extra}"


def run_relaxed(qs):
    from concurrent.futures import ThreadPoolExecutor
    for R in (3, 4, 5):
        relaxed_cnf(R)                 # build before the threads start
    with ThreadPoolExecutor(8) as ex:
        for line in ex.map(relaxed_one, qs):
            print(line, flush=True)


def exact_one(args):
    kind, R, desc, (wi, vi), outs = args
    import bitwuzla as bw
    m = vb.BV({bw.Option.TIME_LIMIT_PER: QT * 1000})
    xs = [m.var(f"x{i}") for i in range(16)]
    din = full([(wi, vi)])
    ys = [m.xor(x, m.val(d)) if d else x for x, d in zip(xs, din)]
    ox, _ = m.perm(xs, R)
    oy, _ = m.perm(ys, R)
    for a, b, d in zip(ox, oy, full(outs)):
        m.s.assert_formula(m.eq(m.xor(a, b), m.val(d)))
    t0 = time.time()
    r = str(m.s.check_sat()).split(".")[-1].upper()
    dt = time.time() - t0
    extra = ""
    if r == "SAT":
        x = [m.value(t) for t in xs]
        y = [a ^ b for a, b in zip(x, din)]
        ok = [a ^ b for a, b in zip(vb.ref_perm(x, R), vb.ref_perm(y, R))] == full(outs)
        extra = f"; witness verified with ref: {ok}"
    return f"{kind:8s} R={R} {desc}: exact {r if r != 'UNKNOWN' else 'TIMEOUT'} ({dt:.1f} s){extra}"


def main():
    mode = sys.argv[1]
    qs = queries()
    t0 = time.time()
    print(f"# D3 {mode}: {len(qs)} queries, limit {QT} s each", flush=True)
    if mode == "relaxed":
        run_relaxed(qs)
    else:
        with get_context("fork").Pool(8) as pool:
            for line in pool.imap(exact_one, qs):
                print(line, flush=True)
    print(f"# {time.time() - t0:.1f} s")


if __name__ == "__main__":
    main()
