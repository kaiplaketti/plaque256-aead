"""J3 constants robustness (2026-12-23): 8 constant cases x {g2_best, id0}, r4, MSB.

Cases are read from logs/protocol_robust_g2.jsonl (fields case, rc_base, T), i.e.
{T_orig, T0, T1, T2} x {rc_base 65, 1}; rc = rc_base + 4r + j, k = T[r&7] + PHI*rc.
Kernel: gpu/handoff_const_kernels.cu boom_ext_const.

  python handoff_j3.py verify   -> logs/handoff/j3_verify.json (exit 1 on any mismatch)
  python handoff_j3.py run      -> logs/handoff/j3_constants.jsonl (refuses unless verify passed)
  python handoff_j3.py summary  -> logs/handoff/j3_summary.json
verify: (1) original constants == handoff.run_table (boom_ext) cell by cell, N=2e5, seed 7,
        r4 and r5, both routings; (2) reproduces every logged aggregate and max cell of
        protocol_robust_g2.jsonl (g2_best) and protocol_robust_g1.jsonl (id0), N=2e6,
        seeds 104372000265315..17, all 8 cases.
"""
import hashlib
import json
import os
import statistics
import sys
import time

import cupy as cp
import numpy as np
from cupy import RawModule

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
os.chdir(ROOT)
import handoff  # noqa: E402

KFILE = os.path.join(HERE, "gpu", "handoff_const_kernels.cu")
LOGD = os.path.join(HERE, "logs", "handoff")
NAMES = ("g2_best", "id0")
PRIOR = {"g2_best": "protocol_robust_g2.jsonl", "id0": "protocol_robust_g1.jsonl"}
SEEDS = (201, 202, 203)
N = 2_000_000

_k = None
def kern():
    global _k
    if _k is None:
        _k = RawModule(code=open(KFILE).read()).get_function("boom_ext_const")
    return _k


def cases():
    out, seen = [], set()
    for line in open(os.path.join(HERE, "logs", "protocol_robust_g2.jsonl")):
        r = json.loads(line)
        if r["case"] not in seen:
            seen.add(r["case"])
            out.append({"case": r["case"], "rc_base": r["rc_base"], "T": r["T"]})
    assert len(out) == 8, out
    return out


def run_const(pi, rounds, n, seed, rc_base, T, rec_min=8, rec_cap=1 << 16):
    k = kern()
    counts = cp.zeros(4096, dtype=cp.uint64)
    mhist = cp.zeros(256 * 17, dtype=cp.uint64)
    rec_n = cp.zeros(1, dtype=cp.uint32)
    rec = cp.zeros(2 * rec_cap, dtype=cp.uint64)
    k((64, 16, 16), (256,),
      (np.int32(rc_base), cp.asarray(T, dtype=cp.uint32),
       np.int64(0), np.int64(n), np.int32(rounds), np.uint64(seed), cp.asarray(pi, dtype=cp.uint32),
       np.int32(0), np.int32(31), np.int32(31), counts, mhist,
       np.int32(rec_min), np.uint32(rec_cap), rec_n, rec))
    cp.cuda.Device().synchronize()
    c = cp.asnumpy(counts).reshape(16, 16, 16)
    h = cp.asnumpy(mhist).reshape(16, 16, 17)
    nrec = int(cp.asnumpy(rec_n)[0])
    r = cp.asnumpy(rec[: 2 * min(nrec, rec_cap)]).reshape(-1, 2)
    recs = [{"it": int(it), "wd": int(p) & 0xFF, "wn": (int(p) >> 8) & 0xFF,
             "m": (int(p) >> 16) & 0xFF, "mask": int(p) >> 32} for it, p in r]
    recs.sort(key=lambda x: (x["wd"], x["wn"], x["it"]))
    return c, h, recs, nrec


def prov():
    p = handoff.provenance()
    p["const_kernel_sha256"] = hashlib.sha256(open(KFILE, "rb").read()).hexdigest()
    p["j3_driver_sha256"] = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
    return p


def verify():
    P = handoff.named()
    orig = next(c for c in cases() if c["case"] == "T_orig_rc65")
    res = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "provenance": prov(), "eq_boom_ext": [], "prior": []}
    ok = True
    for n in NAMES:
        for R in (4, 5):
            a, _, _, _ = handoff.run_table(P[n], R, 200_000, 7, "msb")
            b, _, _, _ = run_const(P[n], R, 200_000, 7, orig["rc_base"], orig["T"])
            e = bool(np.array_equal(a, b)); ok &= e
            res["eq_boom_ext"].append({"name": n, "rounds": R, "N": 200_000, "seed": 7, "equal": e, "agg": int(a.sum())})
    for n in NAMES:
        for line in open(os.path.join(HERE, "logs", PRIOR[n])):
            r = json.loads(line)
            if r["pi_tab"] != P[n]:
                continue
            for run in r["runs"]:
                c, _, _, _ = run_const(P[n], 4, r["N"], run["seed"], r["rc_base"], r["T"])
                m = int(c.sum()) == run["aggregate"] and int(c.max()) == run["max_cell"]
                ok &= m
                res["prior"].append({"name": n, "case": r["case"], "seed": run["seed"], "N": r["N"],
                                     "logged_agg": run["aggregate"], "new_agg": int(c.sum()),
                                     "logged_max": run["max_cell"], "new_max": int(c.max()), "match": m})
    res["n_prior"] = len(res["prior"])
    res["all_ok"] = bool(ok and len(res["prior"]) == 48)
    json.dump(res, open(os.path.join(LOGD, "j3_verify.json"), "w"), indent=1)
    print("eq_boom_ext", [x["equal"] for x in res["eq_boom_ext"]])
    print("prior matches", sum(x["match"] for x in res["prior"]), "/", len(res["prior"]))
    for x in res["prior"]:
        if not x["match"]:
            print("MISMATCH", x)
    print("all_ok", res["all_ok"])
    return res["all_ok"]


def run():
    v = json.load(open(os.path.join(LOGD, "j3_verify.json")))
    pv = prov()
    if not v["all_ok"] or v["provenance"]["const_kernel_sha256"] != pv["const_kernel_sha256"] \
            or v["provenance"]["j3_driver_sha256"] != pv["j3_driver_sha256"]:
        sys.exit("verify did not pass with this kernel/driver; not running")
    P = handoff.named()
    out = os.path.join(LOGD, "j3_constants.jsonl")
    for n in NAMES:
        for cs in cases():
            for seed in SEEDS:
                t0 = time.time()
                c, h, recs, nrec = run_const(P[n], 4, N, seed, cs["rc_base"], cs["T"])
                s = handoff.summarize(c, h, recs, nrec, N, 8)
                s.pop("cells_nonzero")
                rec = {"tag": "J3", "name": n, "pi_tab": P[n], "case": cs["case"], "rc_base": cs["rc_base"],
                       "T": cs["T"], "mode": "msb", "rounds": 4, "N": N, "seed": seed,
                       "command": "python " + " ".join(sys.argv),
                       "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
                       "seconds": round(time.time() - t0, 2), **pv, **s}
                with open(out, "a") as f:
                    f.write(json.dumps(rec) + "\n")
                print(f"J3 {n} {cs['case']} seed={seed} agg={s['aggregate']} max={s['max_cell']} "
                      f"ge8={s['clusters_ge8']} t={rec['seconds']}s", flush=True)


def summary():
    rows = [json.loads(l) for l in open(os.path.join(LOGD, "j3_constants.jsonl"))]
    out = {}
    for n in NAMES:
        cs = []
        for c in cases():
            rs = sorted((r for r in rows if r["name"] == n and r["case"] == c["case"]), key=lambda r: r["seed"])
            cs.append({"case": c["case"], "seeds": [r["seed"] for r in rs], "aggregates": [r["aggregate"] for r in rs],
                       "median": statistics.median(r["aggregate"] for r in rs),
                       "max_cells": [r["max_cell"] for r in rs], "clusters_ge8": [r["clusters_ge8"] for r in rs]})
        meds = [c["median"] for c in cs]
        out[n] = {"cases": cs, "max_median": max(meds), "min_median": min(meds),
                  "max_over_min": max(meds) / min(meds) if min(meds) else None,
                  "clusters_ge8_total": sum(sum(c["clusters_ge8"]) for c in cs)}
    json.dump(out, open(os.path.join(LOGD, "j3_summary.json"), "w"), indent=1)
    for n, d in out.items():
        print(n, "max/min", d["max_over_min"], "ge8 total", d["clusters_ge8_total"])
        for c in d["cases"]:
            print("  ", c["case"], c["aggregates"], c["median"], c["max_cells"], c["clusters_ge8"])


if __name__ == "__main__":
    st = sys.argv[1]
    if st == "verify":
        sys.exit(0 if verify() else 1)
    {"run": run, "summary": summary}[st]()
