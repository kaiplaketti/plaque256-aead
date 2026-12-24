"""Test 4: word-level {0, M, G} MILP for the V04_Y2 row, R = 1..6.

Classes of a 32-bit XOR difference: 0 (none), M (exactly 0x80000000), G (any
other nonzero difference). The row transition table is derived from the
V04_Y2 row (SPEC.md section 2), operation by operation, with these sound
(over-approximating) class rules; "c" marks a word cancellation, an
operation whose output difference is 0 while an input difference is not:

  x + y, x ^ y : 0.y -> y; x.0 -> x; M.M -> 0 (Pr = 1, free); M.G -> G;
                 G.G -> {0 (c), M, G}.  (+ k, + rc and ^ rc keep the class.)
  amount(x) = ((x ^ rc) * PHI) >> 27 or ((x + rc) * PHI) >> 27:
                 0 -> same; M -> different (the MSB difference passes the
                 odd multiplication); G -> same or different.
  ror(v, amount): same amount: 0 -> 0, M -> {M, G}, G -> {M, G};
                 different amount: v -> {0 (c), M, G} for any v.
  rev32(x)     : 0 -> 0, M -> G, G -> {M, G}.

  a' = a + ror(k + d + c, amount(d + c))
  b' = b + ror(k + a' + d, amount(a'))
  c' = c + rev32(b') + a'
  d' = d ^ ror(k + c' + a', amount(c'))

Every choice is enumerated, and each (input, output) class pair keeps its
minimum number of cancellations. The two uses of d + c in a' are treated as
independent (sound). `--selftest` checks the numpy row against
ref/plaque256_ref.py and that every class transition seen in sampled pairs
of the real row is in the table (a soundness check, not a proof).

Cost per trail: "rows" = active rows (rows with a nonzero input difference),
"cancels" = word cancellations. Mode A forbids cancellations; mode B allows
them and minimizes lexicographically (cancels, rows), shown as rows+cancels'c'.
No bit-level probability is assigned. Deterministic, no seed (the self-test
sampling uses the audit seed 0x20261224).

Problems:
  gen   : any nonzero input difference, output free (R = 1..6, A and B);
  1to1  : all 256 pairs (i, o): input difference only in word i, output
          difference only in word o (R = 1..6, A and B).

Run: ~/.venvs/cuda-backends/bin/python -P cryptanalysis/v04_extra/milp_y2.py --selftest
     ~/.venvs/cuda-backends/bin/python -P cryptanalysis/v04_extra/milp_y2.py --time-limit 60 --jobs 4 \
         --log cryptanalysis/v04_extra/logs/milp.jsonl
"""
import argparse, itertools, json, os, subprocess, sys, time
from functools import lru_cache
import numpy as np

ORDER = [7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9]
CH = {0: ".", 1: "M", 2: "G"}
CANCEL_WEIGHT = 100     # rows <= 4 * 6 = 24 < 100
SEED = 0x20261224


# ---- class rules -----------------------------------------------------------
def c_add(x, y):
    if x == 0: return [(y, 0)]
    if y == 0: return [(x, 0)]
    if x == 1 and y == 1: return [(0, 0)]
    if x == 1 or y == 1: return [(2, 0)]
    return [(0, 1), (1, 0), (2, 0)]


c_xor = c_add


def c_amount(x):
    return [("same", 0)] if x == 0 else [("diff", 0)] if x == 1 else [("same", 0), ("diff", 0)]


def c_ror(v, amt):
    if amt == "same":
        return [(0, 0)] if v == 0 else [(1, 0), (2, 0)]
    return [(0, 1), (1, 0), (2, 0)]


def c_rev32(x):
    return [(0, 0)] if x == 0 else [(2, 0)] if x == 1 else [(1, 0), (2, 0)]


def bind(results, f):
    out = []
    for v, c in results:
        for v2, c2 in f(v):
            out.append((v2, c + c2))
    return out


def row_outputs(inp):
    """{output class tuple: min cancellations} for one input class tuple."""
    a, b, c, d = inp
    best = {}
    for u, cu in c_add(d, c):
        for am, cam in c_amount(u):
            for t, ct in c_ror(u, am):
                for a1, ca in c_add(a, t):
                    base_a = cu + cam + ct + ca
                    for v, cv in c_add(a1, d):
                        for amb, camb in c_amount(a1):
                            for t2, ct2 in c_ror(v, amb):
                                for b1, cb in c_add(b, t2):
                                    base_b = base_a + cv + camb + ct2 + cb
                                    for rb, crb in c_rev32(b1):
                                        for c_tmp, cc1 in c_add(c, rb):
                                            for c1, cc2 in c_add(c_tmp, a1):
                                                base_c = base_b + crb + cc1 + cc2
                                                for w, cw in c_add(c1, a1):
                                                    for amd, camd in c_amount(c1):
                                                        for t3, ct3 in c_ror(w, amd):
                                                            for d1, cd in c_xor(d, t3):
                                                                cost = base_c + cw + camd + ct3 + cd
                                                                o = (a1, b1, c1, d1)
                                                                if cost < best.get(o, 99):
                                                                    best[o] = cost
    return best


def build_table():
    tr = [((0, 0, 0, 0), (0, 0, 0, 0), 0, 0)]
    for inp in itertools.product((0, 1, 2), repeat=4):
        if inp == (0, 0, 0, 0): continue
        for o, can in sorted(row_outputs(inp).items()):
            tr.append((inp, o, 1, can))
    return tr


# ---- numpy row and self-test -------------------------------------------------
T = np.array([0x077CB531, 0xFB98B520, 0xA360AE4F, 0x65A9F710,
              0x98F95DA0, 0x72DF5310, 0xEF89ACA0, 0x05193ADF], dtype=np.uint32)
PHI = np.uint32(0x9E3779B9)


def ror(v, i):
    i = i & np.uint32(31)
    return (v >> i) | (v << ((np.uint32(32) - i) & np.uint32(31)))


def rev32(v):
    return ((v >> np.uint32(24)) | ((v >> np.uint32(8)) & np.uint32(0xFF00)) |
            ((v << np.uint32(8)) & np.uint32(0xFF0000)) | (v << np.uint32(24)))


def row_np(a, b, c, d, r, j):
    with np.errstate(over="ignore"):
        rc = (np.uint32(65) + np.uint32(4) * r + np.uint32(j)).astype(np.uint32)
        k = (T[r & 7] + PHI * rc).astype(np.uint32)
        a = a + ror(k + d + c, ((d + c + rc) * PHI) >> np.uint32(27))
        b = b + ror(k + a + d, ((a ^ rc) * PHI) >> np.uint32(27))
        c = c + rev32(b) + a
        d = d ^ ror(k + c + a, ((c ^ rc) * PHI) >> np.uint32(27))
    return a, b, c, d


def permute_np(words, rounds):
    s = [words[:, i].copy() for i in range(16)]
    for r in range(rounds - 1, -1, -1):
        rr = np.full(words.shape[0], r, dtype=np.uint32)
        out = []
        for j in range(4):
            out.extend(row_np(*s[4 * j:4 * j + 4], rr, j))
        s = [out[ORDER[i]] for i in range(16)]
    return np.stack(s, axis=1)


def cls(x):
    return np.where(x == 0, 0, np.where(x == np.uint32(0x80000000), 1, 2))


def selftest(table, n_per_pattern=200000):
    from struct import pack, unpack
    sys.path.insert(0, "ref")
    import plaque256_ref as ref
    rng = np.random.default_rng(SEED)
    blocks = rng.integers(0, 2**32, size=(64, 16), dtype=np.uint64).astype(np.uint32)
    ok_perm = True
    for R in range(1, 9):
        got = permute_np(blocks, R)
        for n in range(64):
            want = unpack("<16I", ref.permute(pack("<16I", *map(int, blocks[n])), R))
            ok_perm &= list(map(int, got[n])) == list(want)
    print(f"numpy V04_Y2 permutation vs ref.permute, R = 1..8 x 64 blocks: {'OK' if ok_perm else 'MISMATCH'}")
    allowed = {(t[0], t[1]) for t in table}
    seen, bad = set(), 0
    for inp in itertools.product((0, 1, 2), repeat=4):
        if inp == (0, 0, 0, 0): continue
        n = n_per_pattern
        x = [rng.integers(0, 2**32, size=n, dtype=np.uint64).astype(np.uint32) for _ in range(4)]
        dif = []
        for cl in inp:
            if cl == 0: dif.append(np.zeros(n, np.uint32)); continue
            if cl == 1: dif.append(np.full(n, 0x80000000, np.uint32)); continue
            kind = rng.integers(0, 4, size=n)
            rnd = rng.integers(1, 2**32, size=n, dtype=np.uint64).astype(np.uint32)
            one = (np.uint32(1) << rng.integers(0, 31, size=n).astype(np.uint32)).astype(np.uint32)
            two = one | np.uint32(0x80000000)
            low = rng.integers(1, 256, size=n).astype(np.uint32)
            g = np.where(kind == 0, rnd, np.where(kind == 1, one, np.where(kind == 2, two, low))).astype(np.uint32)
            g = np.where(g == np.uint32(0x80000000), np.uint32(1), g)
            dif.append(g)
        r = rng.integers(0, 12, size=n).astype(np.uint32)
        out = []
        for j in range(4):
            sel = slice(j * n // 4, (j + 1) * n // 4)
            y0 = row_np(*(v[sel] for v in x), r[sel], j)
            y1 = row_np(*((v ^ dd)[sel] for v, dd in zip(x, dif)), r[sel], j)
            out.append(np.stack([cls(p ^ q) for p, q in zip(y0, y1)], axis=1))
        oc = np.concatenate(out)
        for o in {tuple(map(int, row)) for row in np.unique(oc, axis=0)}:
            seen.add((inp, o))
            if (inp, o) not in allowed:
                bad += 1
                print("  NOT IN TABLE:", inp, "->", o)
    print(f"sampled class transitions: {len(seen)} distinct, {bad} outside the table "
          f"(table has {len(allowed) - 1} nonzero transitions) -> {'OK' if bad == 0 else 'UNSOUND'}")
    return ok_perm and bad == 0


# ---- MILP -------------------------------------------------------------------
STATUS = {0: "OPT", 2: "INFEAS"}


def solve(table, rnds, mode, cancels_ok, time_limit, i_in=None, o_out=None):
    from scipy.optimize import milp, LinearConstraint, Bounds
    from scipy.sparse import csc_matrix
    tr = table if cancels_ok else [t for t in table if t[3] == 0]
    nt = len(tr)
    nx = (rnds + 1) * 48
    nv = nx + rnds * 4 * nt
    c = np.zeros(nv)
    for r in range(rnds):
        for j in range(4):
            for ti, (_, _, act, can) in enumerate(tr):
                c[nx + (r * 4 + j) * nt + ti] = act + CANCEL_WEIGHT * can
    ri, ci, vi, lo, hi = [], [], [], [], []

    def add(cols, l, h):
        k = len(lo)
        for col, v in cols:
            ri.append(k); ci.append(col); vi.append(v)
        lo.append(l); hi.append(h)

    by_in = [[[ti for ti, t in enumerate(tr) if t[0][h] == st] for st in range(3)] for h in range(4)]
    by_out = [[[ti for ti, t in enumerate(tr) if t[1][h] == st] for st in range(3)] for h in range(4)]
    for r in range(rnds + 1):
        for w in range(16):
            b = (r * 16 + w) * 3
            add([(b, 1), (b + 1, 1), (b + 2, 1)], 1, 1)
    for r in range(rnds):
        for j in range(4):
            yb = nx + (r * 4 + j) * nt
            add([(yb + ti, 1) for ti in range(nt)], 1, 1)
            for h in range(4):
                wi = 4 * j + h
                wo = ORDER.index(wi)          # new[i] = old[ORDER[i]]
                for st in range(3):
                    add([((r * 16 + wi) * 3 + st, 1)] + [(yb + ti, -1) for ti in by_in[h][st]], 0, 0)
                    add([(((r + 1) * 16 + wo) * 3 + st, 1)] + [(yb + ti, -1) for ti in by_out[h][st]], 0, 0)
    if mode == "gen":
        add([(w * 3 + s, 1) for w in range(16) for s in (1, 2)], 1, 16)
    else:
        for w in range(16):
            if w == i_in: add([(w * 3, 1)], 0, 0)
            else: add([(w * 3, 1)], 1, 1)
            ow = (rnds * 16 + w) * 3
            if w == o_out: add([(ow, 1)], 0, 0)
            else: add([(ow, 1)], 1, 1)
    A = csc_matrix((vi, (ri, ci)), shape=(len(lo), nv))
    t0 = time.time()
    res = milp(c=c, integrality=np.ones(nv), bounds=Bounds(np.zeros(nv), np.ones(nv)),
               constraints=LinearConstraint(A, lo, hi), options={"time_limit": float(time_limit)})
    st = STATUS.get(int(res.status), "T/O")
    out = {"status": st, "scipy_status": int(res.status), "seconds": round(time.time() - t0, 3),
           "n_vars": nv, "n_cons": len(lo), "rows": None, "cancels": None, "trail": None,
           "dual_bound": getattr(res, "mip_dual_bound", None)}
    if st != "OPT":
        return out
    x = np.round(res.x).astype(int)
    rows = cancels = 0
    trail = []
    for r in range(rnds + 1):
        words = "".join(CH[int(np.argmax(x[(r * 16 + w) * 3:(r * 16 + w) * 3 + 3]))] for w in range(16))
        rt = []
        if r < rnds:
            for j in range(4):
                yb = nx + (r * 4 + j) * nt
                t = tr[int(np.argmax(x[yb:yb + nt]))]
                rows += t[2] if t[0] != (0, 0, 0, 0) else 0
                cancels += t[3]
                rt.append("".join(CH[v] for v in t[0]) + "->" + "".join(CH[v] for v in t[1]) + f"(c{t[3]})")
        trail.append({"words": words, "rows": rt})
    assert rows + CANCEL_WEIGHT * cancels == int(round(res.fun)), (rows, cancels, res.fun)
    out.update(rows=rows, cancels=cancels, trail=trail)
    return out


_TABLE = None


def _work(job):
    R, mode, canc, i, o, tl = job
    return job, solve(_TABLE, R, mode, canc, tl, i, o)


def _init(table):
    global _TABLE
    _TABLE = table


def fmt(o, b):
    if o["status"] != "OPT": return o["status"]
    return f"{o['rows']}+{o['cancels']}c" if b else str(o["rows"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--time-limit", type=float, default=60.0)
    ap.add_argument("--rounds", default="1,2,3,4,5,6")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--log", default=None)
    ap.add_argument("--only", default=None, help="gen or 1to1")
    a = ap.parse_args()
    table = build_table()
    nz = len(table) - 1
    print(f"V04_Y2 row table: {nz} nonzero transitions, {sum(1 for t in table if t[3] == 0) - 1} without cancellations")
    if a.selftest:
        sys.exit(0 if selftest(table) else 1)
    import scipy
    from multiprocessing import Pool
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                                capture_output=True, text=True).stdout.strip())
    rounds = [int(x) for x in a.rounds.split(",")]
    print(f"git HEAD {head} dirty={dirty} scipy {scipy.__version__} time_limit={a.time_limit}s/call jobs={a.jobs}")
    jobs = []
    if a.only in (None, "gen"):
        jobs += [(R, "gen", canc, None, None, a.time_limit) for R in rounds for canc in (False, True)]
    if a.only in (None, "1to1"):
        jobs += [(R, "1to1", canc, i, o, a.time_limit) for R in rounds for canc in (False, True)
                 for i in range(16) for o in range(16)]
    logf = open(a.log, "w") if a.log else None
    if logf:
        logf.write(json.dumps({"kind": "meta", "head": head, "dirty": dirty, "scipy": scipy.__version__,
                               "time_limit": a.time_limit, "n_transitions": nz}) + "\n")
    res = {}
    t0 = time.time()
    with Pool(a.jobs, initializer=_init, initargs=(table,)) as pool:
        for job, o in pool.imap_unordered(_work, jobs):
            res[job[:5]] = o
            if logf:
                logf.write(json.dumps({"kind": "cell", "R": job[0], "mode": job[1], "B": job[2],
                                       "i": job[3], "o": job[4], **o}) + "\n"); logf.flush()
    print(f"total solver wall time {time.time() - t0:.1f} s\n")
    if a.only in (None, "gen"):
        print("gen (any nonzero input):  R | A (rows) | B (rows+cancels)")
        for R in rounds:
            print(f"  {R} | {fmt(res[(R, 'gen', False, None, None)], False):>8} | {fmt(res[(R, 'gen', True, None, None)], True):>8}")
        for R in rounds[-1:]:
            for canc in (False, True):
                o = res[(R, "gen", canc, None, None)]
                if o["status"] == "OPT":
                    print(f"  gen R={R} {'B' if canc else 'A'} trail:")
                    for t in o["trail"]:
                        print("    " + " | ".join(t["words"][4 * j:4 * j + 4] for j in range(4)) + "   " + "  ".join(t["rows"]))
    if a.only in (None, "1to1"):
        print("\n1to1 summary over 256 (i, o) pairs:")
        for R in rounds:
            for canc in (False, True):
                cells = [res[(R, "1to1", canc, i, o, )] for i in range(16) for o in range(16)]
                st = {s: sum(c["status"] == s for c in cells) for s in ("OPT", "INFEAS", "T/O")}
                opt = [c for c in cells if c["status"] == "OPT"]
                if opt:
                    key = (lambda c: (c["cancels"], c["rows"]))
                    mn = min(opt, key=key)
                    vals = sorted({(c["cancels"], c["rows"]) for c in opt})
                    mtxt = f"min {mn['rows']}+{mn['cancels']}c" if canc else f"min rows {mn['rows']}"
                    dist = ", ".join(f"{r}+{cc}c" if canc else f"{r}" for cc, r in vals[:6])
                else:
                    mtxt, dist = "-", ""
                print(f"  R={R} {'B' if canc else 'A'}: OPT {st['OPT']} INFEAS {st['INFEAS']} T/O {st['T/O']} | {mtxt} | values {dist}")
        for R in rounds:
            for canc in (False, True):
                print(f"\n  matrix R={R} {'B' if canc else 'A'} (row = input word i, column = output word o)")
                for i in range(16):
                    print(f"   i={i:2d} " + " ".join(f"{fmt(res[(R, '1to1', canc, i, o)], canc):>6}" for o in range(16)))
    if logf: logf.close()


if __name__ == "__main__":
    main()
