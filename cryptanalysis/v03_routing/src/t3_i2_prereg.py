"""Pre-registered T3 i2 == 0 test (written and committed 2026-12-23 BEFORE any of these runs).

Background (HANDOFF_REPORT_2026-12-23.md section 7, post-hoc observation): in all 246
recorded m>=8 quartets of g4 and cand1 (r4, MSB, N=2e7, seeds 201-203) the delta-row i2 of
x1's first forward round was 0 (background 1/32).

Class of a sample: i2 == 0 for the delta row j = wd>>2 of x1 = p1 in the first forward
round (r = 3); definition in gpu/t3_i2_kernels.cu (delta_row_i2).
"""
PREREG = {
    "date": "2026-12-23",
    "kernel": "gpu/t3_i2_kernels.cu (boom_i2); gpu/handoff_kernels.cu unchanged",
    "common": {"rounds": 4, "mode": "MSB delta and nabla", "seeds": [401, 402, 403],
               "cluster": "quartet with m >= 8 returning words (q1[w]^q2[w] == 0)"},
    "H1": {
        "statement": "Recurrence on new seeds: in g4 and cand1, unconditioned, N = 2e7 per (wd,wn), "
                     "every new m>=8 cluster has delta-row i2 == 0 (prediction ~100 %).",
        "runs": {"routings": ["g4", "cand1"], "cond": 0, "N": 20_000_000},
        "decision_rule": "Per routing: SUPPORTED if it has >= 1 cluster over the three seeds and the fraction "
                         "of clusters with i2 == 0 is >= 0.95 (GPU class bit, cross-checked on the CPU for "
                         "every recorded cluster); otherwise NOT SUPPORTED. 0 clusters -> INCONCLUSIVE.",
    },
    "H2": {
        "statement": "Conditioning: i2 == 0 raises the cluster frequency about 32x; i2 != 0 gives 0 clusters.",
        "runs": {"routings": ["g4", "cand1"], "cond1_N": 2_000_000,
                 "cond1": "rejection sampling on i2 == 0, N = 2e6 conditioned samples per (wd,wn) per seed",
                 "cond0": "the H1 runs, split by class"},
        "decision_rule": "Per routing, summed over seeds: f_cond = clusters/samples in the cond=1 runs, "
                         "f_all = clusters/samples in the cond=0 runs; ratio = f_cond/f_all. SUPPORTED if "
                         "16 <= ratio <= 64 AND the cond=0 runs have 0 clusters in class i2 != 0; otherwise "
                         "NOT SUPPORTED. Reported for information: f within class i2 == 0 of the cond=0 runs.",
    },
    "H3": {
        "statement": "g2_best safety check: 0 clusters also under i2 == 0.",
        "runs": {"routings": ["g2_best"], "cond": 1, "N": 2_000_000},
        "decision_rule": "SUPPORTED if clusters (m>=8) == 0 in each of the three seeds; otherwise NOT SUPPORTED. "
                         "Report aggregate and max cell per seed.",
    },
    "verification_before_runs": [
        "cond=0 path == handoff.run_table (boom_ext, handoff_kernels.cu) cell by cell, multiplicity histogram "
        "and record set: g4, cand1, g2_best, N=2e5, seed 201; g4 also N=2e7 seed 201 (t5.jsonl: aggregate 608, "
        "40 clusters)",
        "class bit == CPU recomputation: per-(wd,wn) class-1 sample counts for 8 pairs (N=2e5), and every "
        "recorded cluster",
        "cond=1: every sample in class 1, CPU regenerates recorded conditioned quartets (i2 == 0, same mask), "
        "mean attempts near 32",
    ],
}

import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

import cupy as cp  # noqa: E402
import numpy as np  # noqa: E402
from cupy import RawModule  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
os.chdir(ROOT)
import handoff  # noqa: E402
from handoff_t3 import quartet, idx_round_fwd  # noqa: E402

KFILE = os.path.join(HERE, "gpu", "t3_i2_kernels.cu")
LOGD = os.path.join(HERE, "logs", "handoff")
VERIFY = os.path.join(LOGD, "t3_i2_prereg_verify.json")
RUNS = os.path.join(LOGD, "t3_i2_prereg_runs.jsonl")
SUMMARY = os.path.join(LOGD, "t3_i2_prereg_summary.json")
M64 = (1 << 64) - 1
BASE_C_XOR = 0xC3A5C85C97CB3127

_k = None
def kern():
    global _k
    if _k is None:
        _k = RawModule(code=open(KFILE).read()).get_function("boom_i2")
    return _k


def run_i2(pi, N, seed, cond, rounds=4, chunk=20_000_000, rec_min=8, rec_cap=1 << 18):
    k = kern()
    pi_d = cp.asarray(pi, dtype=cp.uint32)
    counts = cp.zeros(4096, dtype=cp.uint64); mhist = cp.zeros(256 * 17, dtype=cp.uint64)
    cls = cp.zeros(256 * 6, dtype=cp.uint64); att = cp.zeros(256, dtype=cp.uint64)
    rec_n = cp.zeros(1, dtype=cp.uint32); rec = cp.zeros(2 * rec_cap, dtype=cp.uint64)
    start = 0
    while start < N:
        n = min(chunk, N - start)
        k((64, 16, 16), (256,), (np.int64(start), np.int64(n), np.int32(rounds), np.uint64(seed), pi_d,
                                 np.int32(cond), counts, mhist, cls, att, np.int32(rec_min),
                                 np.uint32(rec_cap), rec_n, rec))
        cp.cuda.Device().synchronize()
        start += n
    nrec = int(cp.asnumpy(rec_n)[0])
    r = cp.asnumpy(rec[: 2 * min(nrec, rec_cap)]).reshape(-1, 2)
    recs = [{"it": int(it), "wd": int(p) & 0xFF, "wn": (int(p) >> 8) & 0xFF, "m": (int(p) >> 16) & 0xFF,
             "cls": (int(p) >> 24) & 1, "mask": int(p) >> 32} for it, p in r]
    recs.sort(key=lambda x: (x["wd"], x["wn"], x["it"]))
    return (cp.asnumpy(counts).reshape(16, 16, 16), cp.asnumpy(mhist).reshape(16, 16, 17),
            cp.asnumpy(cls).reshape(16, 16, 2, 3), cp.asnumpy(att).reshape(16, 16), recs, nrec)


# ---------- CPU re-computation ----------
def sm64(x):
    x = (x + 0x9E3779B97F4A7C15) & M64
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & M64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & M64
    return x ^ (x >> 31)


def p1_from(base, idx):
    s = []
    for i in range(0, 16, 2):
        r0 = sm64(base ^ ((idx * 1315423911) & M64) ^ i)
        s += [r0 & 0xFFFFFFFF, r0 >> 32]
    return s


def cpu_i2(p1, wd, rounds=4):
    return idx_round_fwd(p1, rounds - 1)[2 * (wd // 4) + 1]


def np_class_count(seed, wd, wn, N, rounds=4):
    """vectorised count of class-1 samples it = 0..N-1 (cond=0 draw)."""
    base = np.uint64(seed ^ (wd << 20) ^ (wn << 8))
    it = np.arange(N, dtype=np.uint64)
    def v_sm64(x):
        x = x + np.uint64(0x9E3779B97F4A7C15)
        x = (x ^ (x >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
        x = (x ^ (x >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
        return x ^ (x >> np.uint64(31))
    j = wd // 4
    words = {}
    for i in range(0, 16, 2):
        if i // 4 != j and (i + 1) // 4 != j:
            continue
        r0 = v_sm64(base ^ (it * np.uint64(1315423911)) ^ np.uint64(i))
        words[i] = (r0 & np.uint64(0xFFFFFFFF)).astype(np.uint32)
        words[i + 1] = (r0 >> np.uint64(32)).astype(np.uint32)
    PHI = np.uint32(0x9E3779B9)
    r = rounds - 1
    rc = np.uint32(65 + 4 * r + j)
    from ref import T_TAB
    k = T_TAB[r & 7] + PHI * rc
    p0, p1, p2, p3 = (words[4 * j + h] for h in range(4))
    a = p0 ^ p3 ^ rc
    i1 = ((a ^ rc) * PHI) >> np.uint32(27)
    v = k + a + p3
    b = p1 + ((v >> i1) | (v << ((np.uint32(32) - i1) & np.uint32(31))))
    c = p2 ^ b
    return int(np.count_nonzero((((c ^ rc) * PHI) >> np.uint32(27)) == 0))


def prov():
    p = handoff.provenance()
    p["i2_kernel_sha256"] = hashlib.sha256(open(KFILE, "rb").read()).hexdigest()
    p["prereg_driver_sha256"] = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
    return p


def verify():
    P = handoff.named()
    res = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "provenance": prov(), "PREREG": PREREG, "checks": []}
    ok = True
    def add(check_name, passed, **kw):
        nonlocal ok
        ok &= bool(passed)
        res["checks"].append({"check": check_name, "pass": bool(passed), **kw}); print(check_name, passed, kw if len(str(kw)) < 300 else "", flush=True)
    for n, N in (("g4", 200_000), ("cand1", 200_000), ("g2_best", 200_000), ("g4", 20_000_000)):
        a, ha, ra, _ = handoff.run_table(P[n], 4, N, 201, "msb", rec_min=8)
        b, hb, cb, _, rb, _ = run_i2(P[n], N, 201, 0)
        same_rec = sorted((x["it"], x["wd"], x["wn"], x["m"], x["mask"]) for x in ra) == \
                   sorted((x["it"], x["wd"], x["wn"], x["m"], x["mask"]) for x in rb)
        add("cond0_eq_boom_ext", np.array_equal(a, b) and np.array_equal(ha[..., 1:], hb[..., 1:]) and same_rec,
            name=n, N=N, seed=201, aggregate=int(b.sum()), clusters=int(hb[..., 8:].sum()))
        add("class_totals_consistent", int(cb[..., 0].sum()) == 256 * N and int(cb[..., 1].sum()) == int(b.sum()),
            name=n, N=N)
        cpu_cls = [cpu_i2(p1_from(201 ^ (x["wd"] << 20) ^ (x["wn"] << 8), x["it"]), x["wd"]) == 0 for x in rb]
        add("record_class_eq_cpu", all(int(c) == x["cls"] for c, x in zip(cpu_cls, rb)), name=n, N=N, n_records=len(rb))
        if N == 20_000_000 and n == "g4":
            add("g4_2e7_s201_matches_t5", int(b.sum()) == 608 and int(hb[..., 8:].sum()) == 40,
                aggregate=int(b.sum()), clusters=int(hb[..., 8:].sum()))
    _, _, cb, _, _, _ = run_i2(P["g4"], 200_000, 201, 0)
    for wd, wn in ((0, 0), (3, 15), (5, 9), (7, 3), (10, 2), (11, 7), (14, 14), (15, 11)):
        cpu = np_class_count(201, wd, wn, 200_000)
        add("class_count_eq_cpu", cpu == int(cb[wd, wn, 1, 0]), wd=wd, wn=wn, cpu=cpu, gpu=int(cb[wd, wn, 1, 0]))
    for n in ("g4", "g2_best"):
        c, h, cl, att, recs, _ = run_i2(P[n], 200_000, 401, 1)
        add("cond1_all_class1", int(cl[:, :, 0, 0].sum()) == 0 and int(cl[:, :, 1, 0].sum()) == 256 * 200_000, name=n)
        add("cond1_mean_attempts", 28 < att.sum() / (256 * 200_000) < 36, name=n,
            mean_attempts=float(att.sum() / (256 * 200_000)))
        bad = 0
        for x in recs[:200]:
            base_c = (401 ^ (x["wd"] << 20) ^ (x["wn"] << 8)) ^ BASE_C_XOR
            for a in range(4096):
                p1 = p1_from(base_c, x["it"] * 4096 + a)
                if cpu_i2(p1, x["wd"]) == 0:
                    break
            q = quartet_from_p1(P[n], p1, x["wd"], x["wn"])
            bad += (q != x["mask"])
        add("cond1_records_cpu_regen", bad == 0, name=n, n_checked=min(len(recs), 200), mismatches=bad)
    res["all_ok"] = bool(ok)
    json.dump(res, open(VERIFY, "w"), indent=1)
    print("all_ok", ok)
    return ok


def quartet_from_p1(pi, p1, wd, wn, rounds=4):
    from handoff_t3 import fwd, inv
    p2 = list(p1); p2[wd] ^= 0x80000000
    y3 = fwd(p1, rounds, pi); y4 = fwd(p2, rounds, pi)
    y3[wn] ^= np.uint32(0x80000000); y4[wn] ^= np.uint32(0x80000000)
    q1 = inv(y3, rounds, pi); q2 = inv(y4, rounds, pi)
    return sum(1 << w for w in range(16) if int(q1[w]) == int(q2[w]))


def runs():
    v = json.load(open(VERIFY)); pv = prov()
    if not v["all_ok"] or v["provenance"]["i2_kernel_sha256"] != pv["i2_kernel_sha256"] \
            or v["provenance"]["prereg_driver_sha256"] != pv["prereg_driver_sha256"] or pv["git_dirty_files"]:
        sys.exit("verification not passed with this kernel/driver on a clean tree; not running")
    P = handoff.named()
    plan = [(n, 0, 20_000_000) for n in ("g4", "cand1")] + [(n, 1, 2_000_000) for n in ("g4", "cand1", "g2_best")]
    for n, cond, N in plan:
        for seed in PREREG["common"]["seeds"]:
            t0 = time.time()
            c, h, cl, att, recs, nrec = run_i2(P[n], N, seed, cond)
            s = handoff.summarize(c, h, [], 0, N, 8); s.pop("cells_nonzero"); s.pop("records")
            for x in recs:   # independent CPU check of the class bit of every recorded cluster
                base = seed ^ (x["wd"] << 20) ^ (x["wn"] << 8)
                if cond == 0:
                    x["cpu_i2"] = cpu_i2(p1_from(base, x["it"]), x["wd"])
            rec = {"name": n, "pi_tab": P[n], "cond": cond, "rounds": 4, "N": N, "seed": seed,
                   "command": "python " + " ".join(sys.argv), "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
                   "seconds": round(time.time() - t0, 2), **pv, **s,
                   "class_samples": [int(cl[..., k, 0].sum()) for k in (0, 1)],
                   "class_hits": [int(cl[..., k, 1].sum()) for k in (0, 1)],
                   "class_clusters_ge8": [int(cl[..., k, 2].sum()) for k in (0, 1)],
                   "attempts_total": int(att.sum()), "n_records": nrec, "records": recs}
            with open(RUNS, "a") as f:
                f.write(json.dumps(rec) + "\n")
            print(f"{n} cond={cond} N={N} seed={seed} agg={s['aggregate']} max={s['max_cell']} ge8={s['clusters_ge8']} "
                  f"cls_ge8(i2!=0,i2==0)={rec['class_clusters_ge8']} t={rec['seconds']}s", flush=True)


def summary():
    rows = [json.loads(l) for l in open(RUNS)]
    out = {"PREREG": PREREG, "H1": {}, "H2": {}, "H3": {}}
    for n in ("g4", "cand1"):
        r0 = [r for r in rows if r["name"] == n and r["cond"] == 0]
        r1 = [r for r in rows if r["name"] == n and r["cond"] == 1]
        recs = [x for r in r0 for x in r["records"]]
        ncl = sum(r["clusters_ge8"] for r in r0)
        z_gpu = sum(r["class_clusters_ge8"][1] for r in r0)
        z_cpu = sum(1 for x in recs if x["m"] >= 8 and x.get("cpu_i2") == 0)
        frac = z_gpu / ncl if ncl else None
        out["H1"][n] = {"seeds": [r["seed"] for r in r0], "clusters_per_seed": [r["clusters_ge8"] for r in r0],
                        "clusters": ncl, "clusters_i2_zero_gpu": z_gpu, "clusters_i2_zero_cpu_recheck": z_cpu,
                        "records_checked_cpu": len(recs), "fraction_i2_zero": frac,
                        "verdict": "INCONCLUSIVE" if ncl == 0 else ("SUPPORTED" if frac >= 0.95 else "NOT SUPPORTED")}
        s0 = sum(256 * r["N"] for r in r0); s1 = sum(256 * r["N"] for r in r1)
        c1 = sum(r["clusters_ge8"] for r in r1)
        f_all = ncl / s0; f_cond = c1 / s1
        cls1_s = sum(r["class_samples"][1] for r in r0); cls0_s = sum(r["class_samples"][0] for r in r0)
        nz = sum(r["class_clusters_ge8"][0] for r in r0)
        ratio = f_cond / f_all if f_all else None
        out["H2"][n] = {"cond1_seeds": [r["seed"] for r in r1], "cond1_clusters_per_seed": [r["clusters_ge8"] for r in r1],
                        "cond1_samples": s1, "f_cond": f_cond, "cond0_samples": s0, "f_all": f_all, "ratio": ratio,
                        "cond0_class_i2_nonzero": {"samples": cls0_s, "clusters": nz},
                        "cond0_class_i2_zero": {"samples": cls1_s, "clusters": z_gpu,
                                                "f": z_gpu / cls1_s if cls1_s else None},
                        "mean_attempts_cond1": sum(r["attempts_total"] for r in r1) / s1,
                        "verdict": "SUPPORTED" if (ratio is not None and 16 <= ratio <= 64 and nz == 0) else "NOT SUPPORTED"}
    g = [r for r in rows if r["name"] == "g2_best" and r["cond"] == 1]
    out["H3"]["g2_best"] = {"seeds": [r["seed"] for r in g], "aggregates": [r["aggregate"] for r in g],
                            "max_cells": [r["max_cell"] for r in g], "max_cell_at": [r["max_cell_at"] for r in g],
                            "clusters_per_seed": [r["clusters_ge8"] for r in g],
                            "mult_hist_ge2": [{m: c for m, c in enumerate(r["mult_hist"]) if m >= 2 and c} for r in g],
                            "verdict": "SUPPORTED" if g and all(r["clusters_ge8"] == 0 for r in g) else "NOT SUPPORTED"}
    json.dump(out, open(SUMMARY, "w"), indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != "PREREG"}, indent=1))


if __name__ == "__main__":
    st = sys.argv[1]
    if st == "verify":
        sys.exit(0 if verify() else 1)
    {"run": runs, "summary": summary}[st]()
