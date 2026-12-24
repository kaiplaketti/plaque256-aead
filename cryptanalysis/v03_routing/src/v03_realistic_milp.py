"""Two-tier word-level {0, M, G} MILP: g2_best vs current, R = 1..8.

Based on cryptanalysis/v03_realistic_milp.py (commit b913db8), with four fixes:
  1. The hard-coded 1 -> 1 restriction (only b->b or c->c) is removed, so the
     real transition (0,0,0,M) -> (M,0,0,0) (d -> a') is included.
  2. is_zero_cost is exactly the truncated probability-1 transitions
     (0,M,0,0) -> (0,M,M,G) and (0,M,M,0) -> (0,M,0,0).
  3. The constraint matrix is a scipy.sparse.csc_matrix.
  4. Solver status is separated: 0 = OPT, 2 = INFEAS, anything else = T/O
     (or other non-optimal status); a time-out is never printed as INFEAS.

Reported quantities are exact counts in this abstraction only: active
non-MSB rows ("rows") and word cancellations ("cancels"). No per-cancellation
bit cost or probability is assigned.

Run: ~/.venvs/cuda-backends/bin/python -P src/v03_realistic_milp.py [--time-limit S] [--log PATH]
"""
import argparse, itertools, json, subprocess, time
import numpy as np
import scipy
from scipy.optimize import milp, LinearConstraint, Bounds
from scipy.sparse import csc_matrix

PI_G2 = [7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9]
PI_CUR = [1, 6, 11, 12, 5, 10, 15, 0, 9, 14, 3, 4, 13, 2, 7, 8]
ST_CHR = {0: ".", 1: "M", 2: "G"}
CANCEL_WEIGHT = 100  # lexicographic: cancels first, then rows (rows <= 4*8 = 32 < 100)


def xor_class_allowed(x, y, z):
    if x == 0 and y == 0: return z == 0
    if x == 0: return z == y
    if y == 0: return z == x
    if x == 1 and y == 1: return z == 0
    if (x == 1 and y == 2) or (x == 2 and y == 1): return z == 2
    return True


def build_transitions():
    """Two-tier (0/M/G) row transition table: (inp, outp, non_msb, cancels)."""
    tr = [((0, 0, 0, 0), (0, 0, 0, 0), 0, 0)]
    for inp in itertools.product((0, 1, 2), repeat=4):
        if inp == (0, 0, 0, 0): continue
        da, db, dc, dd = inp
        for outp in itertools.product((0, 1, 2), repeat=4):
            if outp == (0, 0, 0, 0): continue
            dap, dbp, dcp, ddp = outp

            # Filters 1-6 (unchanged from b913db8)
            if not xor_class_allowed(da, dd, dap): continue
            if not xor_class_allowed(dc, dbp, dcp): continue
            if dap == 0 and dd == 0 and dbp != db: continue
            if dap == 0 and dd != 0 and db == 0 and dbp == 0: continue
            if dcp == 0 and dap == 0 and ddp != dd: continue
            if dcp == 0 and dd == 0 and dap != 0 and ddp == 0: continue

            # Fix 1: no hard-coded 1 -> 1 restriction.

            # Word cancellations (counted, not converted to bits)
            d_cancel = 1 if (ddp == 0 and (dcp != 0 or dap != 0)) else 0
            b_cancel = 1 if (dbp == 0 and (dap != 0 or dd != 0)) else 0
            a_cancel = 1 if (dap == 0 and da == 2 and dd == 2) else 0
            c_cancel = 1 if (dcp == 0 and dc == 2 and dbp == 2) else 0
            cancels = a_cancel + b_cancel + c_cancel + d_cancel

            # Fix 2: exactly the truncated probability-1 transitions
            is_zero_cost = ((inp == (0, 1, 0, 0) and outp == (0, 1, 1, 2)) or
                            (inp == (0, 1, 1, 0) and outp == (0, 1, 0, 0)))
            non_msb = 0 if is_zero_cost else 1
            tr.append((inp, outp, non_msb, cancels))
    return sorted(set(tr))


STATUS = {0: "OPT", 2: "INFEAS"}


def solve_milp(pi, tr_all, rnds, mode, forbid_cancels, time_limit):
    tr = [t for t in tr_all if t[3] == 0] if forbid_cancels else tr_all
    nt = len(tr)
    nx = (rnds + 1) * 48
    nv = nx + rnds * 4 * nt

    c = np.zeros(nv)
    for r in range(rnds):
        for j in range(4):
            for ti, (_, _, nm, can) in enumerate(tr):
                c[nx + (r * 4 + j) * nt + ti] = float(nm + CANCEL_WEIGHT * can)

    ri_, ci_, vi_, lhs, rhs = [], [], [], [], []

    def add(cols_vals, lo, hi):
        k = len(lhs)
        for col, v in cols_vals:
            ri_.append(k); ci_.append(col); vi_.append(v)
        lhs.append(lo); rhs.append(hi)

    for r in range(rnds + 1):
        for w in range(16):
            b = (r * 16 + w) * 3
            add([(b, 1.0), (b + 1, 1.0), (b + 2, 1.0)], 1.0, 1.0)

    for r in range(rnds):
        for j in range(4):
            yb = nx + (r * 4 + j) * nt
            add([(yb + ti, 1.0) for ti in range(nt)], 1.0, 1.0)
            for h in range(4):
                wi, wo = 4 * j + h, pi.index(4 * j + h)
                for st in (0, 1, 2):
                    add([((r * 16 + wi) * 3 + st, 1.0)] +
                        [(yb + ti, -1.0) for ti, t in enumerate(tr) if t[0][h] == st], 0.0, 0.0)
                    add([(((r + 1) * 16 + wo) * 3 + st, 1.0)] +
                        [(yb + ti, -1.0) for ti, t in enumerate(tr) if t[1][h] == st], 0.0, 0.0)

    if mode == "general":
        add([(w * 3 + s, 1.0) for w in range(16) for s in (1, 2)], 1.0, 16.0)
    else:
        add([(w * 3 + s, 1.0) for w in range(8) for s in (1, 2)], 1.0, 8.0)
        for w in range(8, 16):
            add([(w * 3, 1.0)], 1.0, 1.0)
            add([((rnds * 16 + w) * 3, 1.0)], 1.0, 1.0)

    A = csc_matrix((vi_, (ri_, ci_)), shape=(len(lhs), nv))
    t0 = time.time()
    res = milp(c=c, integrality=np.ones(nv), bounds=Bounds(np.zeros(nv), np.ones(nv)),
               constraints=LinearConstraint(A, lhs, rhs),
               options={"time_limit": float(time_limit)})
    out = {"scipy_status": int(res.status), "status": STATUS.get(int(res.status), "T/O"),
           "message": str(res.message), "seconds": round(time.time() - t0, 3),
           "n_transitions": nt, "n_vars": nv, "n_cons": len(lhs),
           "fun": None if res.fun is None else float(res.fun),
           "mip_dual_bound": getattr(res, "mip_dual_bound", None),
           "mip_gap": getattr(res, "mip_gap", None),
           "rows": None, "cancels": None, "trace": None}
    if out["status"] != "OPT":
        return out
    sol = np.round(res.x).astype(int)
    trace, rows, cancels = [], 0, 0
    for r in range(rnds + 1):
        words = [ST_CHR[int(np.argmax(sol[(r * 16 + w) * 3:(r * 16 + w) * 3 + 3]))] for w in range(16)]
        rowinfo = []
        if r < rnds:
            for j in range(4):
                yb = nx + (r * 4 + j) * nt
                ti = int(np.argmax(sol[yb:yb + nt]))
                inp, outp, nm, can = tr[ti]
                rowinfo.append({"in": "".join(ST_CHR[x] for x in inp),
                                "out": "".join(ST_CHR[x] for x in outp), "rows": nm, "cancels": can})
                rows += nm; cancels += can
        trace.append({"r": r, "words": "".join(words), "row_trans": rowinfo})
    assert rows + CANCEL_WEIGHT * cancels == int(round(res.fun)), (rows, cancels, res.fun)
    out.update(rows=rows, cancels=cancels, trace=trace)
    return out


def fmt(o, with_cancels):
    if o["status"] != "OPT":
        return o["status"]
    return f"{o['rows']}+{o['cancels']}c" if with_cancels else str(o["rows"])


def print_trace(title, o):
    print(f"\n--- {title} [{o['status']}] ---")
    if o["status"] != "OPT":
        print("  (no optimal trail reported: status " + o["status"] + ")")
        return
    print(f"  rows={o['rows']} cancels={o['cancels']}")
    for t in o["trace"]:
        w = t["words"]
        s = " | ".join(w[4 * j:4 * j + 4] for j in range(4))
        if t["row_trans"]:
            rt = "  ".join(f"{x['in']}->{x['out']}(r{x['rows']},c{x['cancels']})" for x in t["row_trans"])
            print(f"  r={t['r']}: {s}   {rt}")
        else:
            print(f"  r={t['r']}: {s}   [output; w8..w15 = 0 in final mode]")


def git_state():
    try:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], text=True).strip()
        return head, bool(dirty)
    except Exception:
        return None, None


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--time-limit", type=float, default=120.0)
    ap.add_argument("--rounds", type=str, default="1,2,3,4,5,6,7,8")
    ap.add_argument("--log", type=str, default=None)
    a = ap.parse_args()
    rounds = [int(x) for x in a.rounds.split(",")]
    head, dirty = git_state()
    t0 = time.time()
    tr = build_transitions()
    n_all = len(tr) - 1
    n_nc = sum(1 for t in tr if t[3] == 0) - 1
    has_d_to_a = any(t[0] == (0, 0, 0, 1) and t[1] == (1, 0, 0, 0) for t in tr)
    zero_cost = [(t[0], t[1]) for t in tr if t[2] == 0 and t[0] != (0, 0, 0, 0)]
    print(f"git HEAD {head} dirty={dirty} scipy {scipy.__version__} time_limit={a.time_limit}s/call")
    print(f"Transitions (nonzero): {n_all} | without cancellations (A): {n_nc}")
    print(f"(0,0,0,M)->(M,0,0,0) present: {has_d_to_a} | zero-cost transitions: {zero_cost}\n")
    print("A: cancels forbidden, minimise active non-MSB rows")
    print("B: cancels allowed, lexicographic min (cancels, rows); shown as rows+cancels'c'\n")
    logf = open(a.log, "w") if a.log else None
    if logf:
        logf.write(json.dumps({"kind": "meta", "git_head": head, "dirty": dirty, "scipy": scipy.__version__,
                               "time_limit": a.time_limit, "n_transitions": n_all, "n_no_cancel": n_nc,
                               "d_to_a_present": has_d_to_a, "zero_cost": zero_cost}) + "\n")

    cols = [("g2_gen(A)", PI_G2, "general", True), ("cur_gen(A)", PI_CUR, "general", True),
            ("g2_fin(A)", PI_G2, "final", True), ("cur_fin(A)", PI_CUR, "final", True),
            ("g2_fin(B)", PI_G2, "final", False), ("cur_fin(B)", PI_CUR, "final", False)]
    header = f"{'R':>2} | " + " | ".join(f"{n:>10}" for n, *_ in cols)
    print(header); print("-" * len(header), flush=True)
    keep = {}
    for r in rounds:
        cells = []
        for name, pi, mode, forbid in cols:
            o = solve_milp(pi, tr, r, mode, forbid, a.time_limit)
            keep[(r, name)] = o
            cells.append(fmt(o, not forbid))
            if logf:
                logf.write(json.dumps({"kind": "cell", "R": r, "col": name, **o}) + "\n"); logf.flush()
        print(f"{r:>2} | " + " | ".join(f"{s:>10}" for s in cells), flush=True)

    print(f"\nTotal time: {time.time() - t0:.2f} s")
    rmax = max(rounds)
    for name in ("g2_fin(B)", "cur_fin(B)", "g2_fin(A)", "cur_fin(A)"):
        print_trace(f"R={rmax} trail {name}", keep[(rmax, name)])
    if logf:
        logf.close()
