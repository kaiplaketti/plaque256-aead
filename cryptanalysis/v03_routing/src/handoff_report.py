"""Collect handoff JSONL logs into logs/handoff/summary.json (no new runs)."""
import json
import os
import statistics
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
LOGD = os.path.join(HERE, "logs", "handoff")


def load(fn):
    p = os.path.join(LOGD, fn)
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


def med(xs):
    return statistics.median(xs) if xs else None


def coltype(pi):
    """Per output column h: source column c_h and row map sigma_h, pi[4j+h] = 4*sigma_h(j) + c_h."""
    cols = []
    for h in range(4):
        src = [pi[4 * j + h] for j in range(4)]
        cs = {s % 4 for s in src}
        if len(cs) != 1:
            cols.append({"h": h, "column_preserving": False, "src": src})
            continue
        sig = [s // 4 for s in src]
        lab = None
        for t in range(4):
            if all(sig[j] == (j + t) % 4 for j in range(4)):
                lab = f"R{t:+d}" if t != 3 else "R-1"
                if t == 0:
                    lab = "id"
        for a in range(4):
            if all(sig[j] == (a - j) % 4 for j in range(4)):
                lab = f"S{a}"   # j -> a - j
        cols.append({"h": h, "column_preserving": True, "src_col": cs.pop(), "sigma": sig, "label": lab})
    labels = [c.get("label") for c in cols]
    kind = "".join("R" if (l or "").startswith(("R", "id")) else ("S" if (l or "").startswith("S") else "?")
                   for l in labels)
    return {"cols": cols, "labels": labels, "RS": kind, "src_cols": [c.get("src_col") for c in cols]}


PREV_T5 = {  # brief section 5 T5 (MSB r4 / randbits r4 / MSB r5), medians
    "id0": (268, 160, 15), "g2_best": (474, 65, 18), "g4": (608, 28, 17),
    "cand1": (1162, 2063, 22), "current": (2504567, 7738, 17)}


def t5(rows):
    out = {}
    for r in rows:
        k = (r["name"], r["mode"], r["rounds"])
        out.setdefault(k, []).append(r)
    res = []
    for (n, mode, R), rs in sorted(out.items()):
        rs.sort(key=lambda x: x["seed"])
        aggs = [x["aggregate"] for x in rs]
        prev = None
        if n in PREV_T5:
            prev = {("msb", 4): PREV_T5[n][0], ("randbits", 4): PREV_T5[n][1], ("msb", 5): PREV_T5[n][2]}.get((mode, R))
        m = med(aggs)
        dev = None if prev is None else (m - prev) / prev
        res.append({"name": n, "mode": mode, "rounds": R, "N": rs[0]["N"],
                    "seeds": [x["seed"] for x in rs], "aggregates": aggs, "median": m,
                    "max_cells": [x["max_cell"] for x in rs], "max_cell_at": [x["max_cell_at"] for x in rs],
                    "n_significant": [x["n_significant"] for x in rs],
                    "clusters_ge8": [x["clusters_ge8"] for x in rs],
                    "mult_hist_ge2": [{m_: c for m_, c in enumerate(x["mult_hist"]) if m_ >= 2 and c} for x in rs],
                    "seconds": [x["seconds"] for x in rs],
                    "prev_median": prev, "rel_dev_vs_prev": dev,
                    "flag_gt15pct": (dev is not None and abs(dev) > 0.15)})
    return res


def t1(rows):
    res = {}
    for r in rows:
        _, n, k = r["tag"].split(":")
        res.setdefault(n, {}).setdefault(int(k), []).append(r)
    out = {}
    for n, mem in res.items():
        lst = []
        for k, rs in sorted(mem.items()):
            rs.sort(key=lambda x: x["seed"])
            ct = coltype(rs[0]["pi_tab"])
            lst.append({"k": k, "pi_tab": rs[0]["pi_tab"], "RS": ct["RS"], "labels": ct["labels"],
                        "src_cols": ct["src_cols"], "seeds": [x["seed"] for x in rs],
                        "aggregates": [x["aggregate"] for x in rs], "median": med([x["aggregate"] for x in rs]),
                        "max_cells": [x["max_cell"] for x in rs], "clusters_ge8": [x["clusters_ge8"] for x in rs]})
        meds = [x["median"] for x in lst]
        bytype = {}
        for x in lst:
            bytype.setdefault(x["RS"], []).append(x["median"])
        out[n] = {"members": lst, "max_over_min_median": (max(meds) / min(meds)) if min(meds) else None,
                  "by_RS_type": {t: {"count": len(v), "medians": sorted(v)} for t, v in sorted(bytype.items())}}
    return out


def t4(rows):
    res = {}
    for r in rows:
        side = r["tag"].split(":")[1]
        b = r["dbit"] if side == "delta" else r["nbit"]
        res.setdefault(r["name"], {"pi_tab": r["pi_tab"], "delta": {}, "nabla": {}})
        res[r["name"]][side].setdefault(b, []).append((r["seed"], r["aggregate"], r["max_cell"]))
    out = {}
    for n, d in res.items():
        e = {"pi_tab": d["pi_tab"]}
        for side in ("delta", "nabla"):
            e[side] = {b: {"seeds": [s for s, _, _ in sorted(v)], "aggregates": [a for _, a, _ in sorted(v)],
                           "median": med([a for _, a, _ in v]), "max_cells": [m for _, _, m in sorted(v)]}
                       for b, v in sorted(d[side].items())}
        # MSB x MSB (delta bit 31 with nabla 31) is stored on the delta side
        e["nabla"][31] = e["delta"].get(31)
        out[n] = e
    return out


def t2(rows):
    res = {}
    for r in rows:
        res.setdefault(r["name"], []).append(r)
    return {n: {"N": rs[0]["N"], "rounds": rs[0]["rounds"], "seeds": [x["seed"] for x in sorted(rs, key=lambda x: x["seed"])],
                "aggregates": [x["aggregate"] for x in sorted(rs, key=lambda x: x["seed"])],
                "max_cells": [x["max_cell"] for x in sorted(rs, key=lambda x: x["seed"])],
                "max_cell_at": [x["max_cell_at"] for x in sorted(rs, key=lambda x: x["seed"])],
                "clusters_ge8": [x["clusters_ge8"] for x in sorted(rs, key=lambda x: x["seed"])],
                "mult_hist_ge2": [{m: c for m, c in enumerate(x["mult_hist"]) if m >= 2 and c} for x in sorted(rs, key=lambda x: x["seed"])],
                "ideal_aggregate": 4096 * rs[0]["N"] / 2**32,
                "seconds": [x["seconds"] for x in sorted(rs, key=lambda x: x["seed"])]}
            for n, rs in res.items()}


def t2_condition(rows):
    """Owner rule 2026-12-23 (fixed before the 2e8 results were read): run N=2e9 only if
    some routing has aggregate > 2 x ideal on some seed, or a cell (wd,wn,w) with >= 3 hits
    on >= 2 seeds. Otherwise record 'r5 kohinassa N = 2e8:lla'."""
    if not rows:
        return None
    by = {}
    for r in rows:
        by.setdefault(r["name"], []).append(r)
    out = {"rule": t2_condition.__doc__.strip(), "routings": {}, "run_2e9": False}
    for n, rs in by.items():
        ideal = 4096 * rs[0]["N"] / 2**32
        over = [r["seed"] for r in rs if r["aggregate"] > 2 * ideal]
        cells = {}
        for r in rs:
            for wd, wn, w, c in r["cells_nonzero"]:
                if c >= 3:
                    cells.setdefault((wd, wn, w), []).append(r["seed"])
        rep = {str(k): v for k, v in cells.items() if len(set(v)) >= 2}
        trig = bool(over or rep)
        out["routings"][n] = {"ideal": ideal, "seeds_over_2x": over,
                              "cells_ge3_any_seed": {str(k): v for k, v in cells.items()},
                              "repeated_cells_ge3": rep, "triggers": trig}
        out["run_2e9"] |= trig
    return out


def main():
    s = {"T2_2e8_condition": t2_condition(load("t2_2e8.jsonl")),
         "P3_msbweight": load("p3_msbweight.jsonl"),"T5": t5(load("t5.jsonl")), "T1": t1(load("t1.jsonl")), "T4": t4(load("t4.jsonl")),
         "T2_2e8": t2(load("t2_2e8.jsonl")), "T2_2e9": t2(load("t2_2e9.jsonl")),
         "anchors": [{k: r[k] for k in ("name", "rounds", "N", "seed", "aggregate", "max_cell", "max_cell_at")}
                     for r in load("anchors.jsonl")]}
    json.dump(s, open(os.path.join(LOGD, "summary.json"), "w"), indent=1)
    print("wrote summary.json")


if __name__ == "__main__":
    main()
