"""Phase 2 final experiments F1/F2 (memo 5.1, 17.6, 23, 28). Written and committed 2026-12-23
BEFORE any calibration or result run. Interpretations 3.1-3.5 and the round-order correction
approved by the owner on 2026-12-23.

Raw permutation, no AEAD. The tag S[32:64] XOR K[0:32] is words w8..w15 after the final
permutation; K cancels in differences, so dx[w] = y1[8+w] ^ y2[8+w] is measured.
"""
PREREG = {
    "date": "2026-12-23",
    "kernel": "gpu/final_kernels.cu (final_diff); gpu/handoff_kernels.cu unchanged",
    "routings": {"g2_best": "locked v0.3 routing (report section 15)", "current": "control (v0.2 routing)"},
    "tag_words": "w8..w15 (S[32:64]), all eight",
    "input": "random 512-bit state p1 (splitmix64 fill, base = seed ^ (d << 20)), p2 = p1 with one bit flipped in the rate half S[0:32] = w0..w7",
    "passes": {
        "A": "one map119_8 pass (r = 7..0) recording k = 1..8 after each round. k = 1..7 are PREFIXES of map119_8 "
             "(rounds r = 7..8-k), NOT map119_k. k = 8 is exactly map119_8 (structure A final).",
        "C": "exact map119_12 (r = 11..0), final state only, k = 12 (structure C final = one 12-round permutation).",
        "exact_R": "exact map119_R (r = R-1..0), final state only; run only as the confirmation below.",
        "D": "NOT RUN (owner 2026-12-23).",
    },
    "F1": {
        "differences": "16: d = 2*w -> MSB (bit 31) of rate word w, d = 2*w+1 -> LSB (bit 0), w = 0..7",
        "N": 2 ** 32, "seed": 501, "retest_seed": 502, "confirm_seed": 503,
        "statistic": "count of samples with dx[w] == 0 per (d, k, w); expectation N * 2^-32 = 1",
        "threshold": "cell out of noise iff count >= 12 (Bonferroni: one-sided 4.5 sigma p = 3.4e-6 over "
                     "16 x 8 x 12 = 1536 cells -> 2.2e-9; Poisson(1) P(X >= 12) = 8.3e-10)",
        "retest": "every pass with any cell >= 12 is re-run in full with seed 502 at the same N; the retest is "
                  "reported per cell and does NOT change the noise status (seed 501 decides)",
    },
    "F2": {
        "differences": "256: d = 32*w + b -> bit b of rate word w, w = 0..7, b = 0..31",
        "N": 100_000_000, "seed": 511, "confirm_seed": 513,
        "statistic": "z = (c - N/2) / (sqrt(N)/2), c = count of dx[w] bit b == 1, per (d, k, w, b)",
        "threshold": "bit out of noise iff |z| > 5.5 (786 432 tests over k = 1..12; family-wise expectation ~0.03)",
    },
    "noise_at_k": "all F1 cells and all F2 bits at k are in noise, for all differences and all eight tag words",
    "R_noise": {
        "sequence": "k = 1..8 (pass A) then 12 (pass C); k = 9..11 not measured",
        "monotone": "smallest k in the sequence such that noise holds at k and at every later k in the sequence",
        "nonmonotone": "smallest k in the sequence with noise at k",
        "none": "'>12' if no k qualifies",
    },
    "confirmation": "for each R in {R_noise monotone, R_noise nonmonotone} with 4 <= R <= 6: run exact map119_R "
                    "F1 (seed 503, N = 2^32) and F2 (seed 513, N = 1e8); R is CONFIRMED iff exact map119_R is in "
                    "noise, otherwise NOT CONFIRMED",
    "A_verdict (memo 4.2, refuting only)": "from the monotone R_noise: R_noise > 5 (or '>12') -> 'A REJECTED'; "
        "R_noise <= 5 and (R_noise < 4 or CONFIRMED) -> 'A NOT REFUTED (this is not evidence for A)'; "
        "R_noise in {4, 5} and NOT CONFIRMED -> 'UNRESOLVED'. R_noise = 6 not confirmed stays 'A REJECTED'. "
        "The same rule applied to the nonmonotone R_noise is reported for information only. "
        "No choice among A/C/D is made from these tests (memo 4.2: MILP decides).",
    "verification_before_runs": [
        "GPU dx dump == numpy re-implementation (ref.row_forward, routing, splitmix fill) for g2_best and current: "
        "R=8 all k, R=12 final, R=5 final; F1 diffs (2048 samples each) and F2 diffs (256 samples each)",
        "GPU counts == CPU counts at N = 2^16 for F1 and F2 (pass A and C), and chunked == unchunked",
        "current routing: GPU dx at k = R (R = 5, 8, 12) == C map119(s, R) of src/plaque256_perm.c",
        "pass A k = 8 == ref.map119_forward(., 8, pi) for g2_best",
    ],
    "calibration": "timing only, seed 9001, not a result: F1 pass A and C at N = 2^28 per difference, "
                   "F2 pass A and C at N = 2^20 per difference (2^28 samples total), g2_best",
}

import ctypes  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

import cupy as cp  # noqa: E402
import numpy as np  # noqa: E402
from cupy import RawModule  # noqa: E402

HERE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "src"))
os.chdir(ROOT)
import handoff  # noqa: E402
import ref  # noqa: E402

KFILE = os.path.join(HERE, "gpu", "final_kernels.cu")
LOGD = os.path.join(HERE, "logs", "handoff")
VERIFY = os.path.join(LOGD, "final_prereg_verify.json")
CALIB = os.path.join(LOGD, "final_prereg_calib.json")
RUNS = os.path.join(LOGD, "final_prereg_runs.jsonl")
SUMMARY = os.path.join(LOGD, "final_prereg_summary.json")
F1_D = [(w, 0x80000000 if b == 0 else 1) for w in range(8) for b in range(2)]
F2_D = [(w, 1 << b) for w in range(8) for b in range(32)]
F1_THR = 12
F2_Z = 5.5
SEQ = list(range(1, 9)) + [12]
M64 = (1 << 64) - 1

_k = None
def kern():
    global _k
    if _k is None:
        _k = RawModule(code=open(KFILE).read()).get_function("final_diff")
    return _k


def gpu_run(pi, diffs, N, seed, R, all_k, mode, chunk=1 << 28, dump_n=0, grid_x=256):
    k = kern(); nd = len(diffs)
    pi_d = cp.asarray(pi, dtype=cp.uint32)
    dw = cp.asarray([d[0] for d in diffs], dtype=cp.uint32); dv = cp.asarray([d[1] for d in diffs], dtype=cp.uint32)
    zc = cp.zeros(nd * 96, dtype=cp.uint64); bc = cp.zeros(nd * 3072 if mode == 1 else 1, dtype=cp.uint64)
    dump = cp.zeros(max(1, nd * dump_n * 96), dtype=cp.uint32)
    start = 0
    while start < N:
        n = min(chunk, N - start)
        k((grid_x, nd), (256,), (np.int64(start), np.int64(n), np.int32(R), np.int32(all_k), np.int32(mode),
                                  np.uint64(seed), pi_d, dw, dv, zc, bc, np.int64(dump_n), dump))
        cp.cuda.Device().synchronize()
        start += n
    out = {"zc": cp.asnumpy(zc).reshape(nd, 12, 8)}
    if mode == 1:
        out["bc"] = cp.asnumpy(bc).reshape(nd, 12, 8, 32)
    if dump_n:
        out["dump"] = cp.asnumpy(dump).reshape(nd, dump_n, 12, 8)
    return out


# ---------- CPU re-implementation ----------
def v_sm64(x):
    x = x + np.uint64(0x9E3779B97F4A7C15)
    x = (x ^ (x >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
    x = (x ^ (x >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
    return x ^ (x >> np.uint64(31))


def cpu_states(seed, d, n):
    base = np.uint64(seed ^ (d << 20))
    it = np.arange(n, dtype=np.uint64)
    s = np.empty((n, 16), dtype=np.uint32)
    with np.errstate(over="ignore"):
        for i in range(0, 16, 2):
            r0 = v_sm64(base ^ (it * np.uint64(1315423911)) ^ np.uint64(i))
            s[:, i] = (r0 & np.uint64(0xFFFFFFFF)).astype(np.uint32)
            s[:, i + 1] = (r0 >> np.uint64(32)).astype(np.uint32)
    return s


def cpu_rounds(x, R, pi):
    """yield (k, state) after each round of map119_R (r = R-1..0)."""
    s = [x[:, i].copy() for i in range(16)]
    with np.errstate(over="ignore"):
        for r in range(R - 1, -1, -1):
            tval = ref.T_TAB[r & 7]
            for j in range(4):
                s[4 * j:4 * j + 4] = ref.row_forward(*s[4 * j:4 * j + 4], 65 + 4 * r + j, tval)
            s = [s[int(pi[i])] for i in range(16)]
            yield R - r, np.stack(s, axis=-1)


def cpu_dx(pi, seed, d, dwv, n, R):
    p1 = cpu_states(seed, d, n); p2 = p1.copy(); p2[:, dwv[0]] ^= np.uint32(dwv[1])
    out = np.zeros((n, 12, 8), dtype=np.uint32)
    for (k, a), (_, b) in zip(cpu_rounds(p1, R, pi), cpu_rounds(p2, R, pi)):
        out[:, k - 1, :] = a[:, 8:] ^ b[:, 8:]
    return p1, p2, out


def c_lib():
    so = "/tmp/claude-1000/plaque256_perm_final.so"
    os.makedirs(os.path.dirname(so), exist_ok=True)
    subprocess.check_call(["gcc", "-O2", "-shared", "-fPIC", "-o", so, os.path.join(ROOT, "src", "plaque256_perm.c")])
    lib = ctypes.CDLL(so); lib.map119.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint]
    return lib


def c_map119(lib, x, R):
    out = np.empty_like(x)
    for i in range(x.shape[0]):
        a = (ctypes.c_uint32 * 16)(*[int(v) for v in x[i]])
        lib.map119(a, R); out[i] = list(a)
    return out


def prov():
    p = handoff.provenance()
    p.pop("kernel_sha256", None); p.pop("driver_sha256", None)
    p["final_kernel_sha256"] = hashlib.sha256(open(KFILE, "rb").read()).hexdigest()
    p["final_driver_sha256"] = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
    return p


def verify():
    P = handoff.named(); P["current"] = [int(x) for x in ref.pi_tab_current()]
    res = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "provenance": prov(), "PREREG": PREREG, "checks": []}
    ok = True
    def add(check_name, passed, **kw):
        nonlocal ok
        ok &= bool(passed)
        res["checks"].append({"check": check_name, "pass": bool(passed), **kw}); print(check_name, passed, kw, flush=True)
    lib = c_lib()
    for n in ("g2_best", "current"):
        pi = P[n]
        for diffs, dn, lab in ((F1_D, 2048, "F1"), (F2_D, 256, "F2")):
            for R, all_k in ((8, 1), (12, 0), (5, 0)):
                g = gpu_run(pi, diffs, dn, 7, R, all_k, 0, dump_n=dn)["dump"]
                ks = list(range(1, R + 1)) if all_k else [R]
                bad = 0; cbad = 0
                sel = range(len(diffs)) if lab == "F1" else range(0, 256, 17)
                for d in sel:
                    p1, p2, c = cpu_dx(pi, 7, d, diffs[d], dn, R)
                    bad += int(sum(np.count_nonzero(g[d, :, k - 1] != c[:, k - 1]) for k in ks))
                    if n == "current" and d % 4 == 0:
                        m = 64
                        cx = c_map119(lib, p1[:m], R)[:, 8:] ^ c_map119(lib, p2[:m], R)[:, 8:]
                        cbad += int(np.count_nonzero(cx != g[d, :m, R - 1]))
                add("dump_eq_numpy", bad == 0, routing=n, diffs=lab, R=R, all_k=all_k, n_per_diff=dn, mismatching_words=bad)
                if n == "current":
                    add("dump_eq_C_map119", cbad == 0, R=R, diffs=lab, mismatching_words=cbad)
        # pass A k = 8 == ref.map119_forward(8)
        p1, p2, c = cpu_dx(pi, 7, 3, F1_D[3], 512, 8)
        mf = ref.map119_forward(p1, 8, pi)[:, 8:] ^ ref.map119_forward(p2, 8, pi)[:, 8:]
        add("prefix_k8_eq_map119_forward", np.array_equal(mf, c[:, 7]), routing=n)
        # counts at N = 2^16, chunked vs unchunked
        N = 1 << 16
        for R, all_k in ((8, 1), (12, 0)):
            ks = list(range(1, R + 1)) if all_k else [R]
            g1 = gpu_run(pi, F1_D, N, 11, R, all_k, 0)
            g1c = gpu_run(pi, F1_D, N, 11, R, all_k, 0, chunk=1 << 13)
            cz = np.zeros((16, 12, 8), dtype=np.uint64)
            for d in range(16):
                _, _, c = cpu_dx(pi, 11, d, F1_D[d], N, R)
                for k in ks:
                    cz[d, k - 1] = (c[:, k - 1] == 0).sum(axis=0)
            add("F1_counts_eq_cpu", np.array_equal(g1["zc"], cz) and np.array_equal(g1["zc"], g1c["zc"]),
                routing=n, R=R, all_k=all_k, N=N, total_zero_hits=int(cz.sum()))
            g2 = gpu_run(pi, F2_D, N, 12, R, all_k, 1)
            g2c = gpu_run(pi, F2_D, N, 12, R, all_k, 1, chunk=1 << 13)
            cb = np.zeros((256, 12, 8, 32), dtype=np.uint64)
            for d in range(0, 256, 5):
                _, _, c = cpu_dx(pi, 12, d, F2_D[d], N, R)
                for k in ks:
                    cb[d, k - 1] = ((c[:, k - 1, :, None] >> np.arange(32, dtype=np.uint32)) & 1).sum(axis=0)
            sel = list(range(0, 256, 5))
            add("F2_counts_eq_cpu", np.array_equal(g2["bc"][sel], cb[sel]) and np.array_equal(g2["bc"], g2c["bc"]),
                routing=n, R=R, all_k=all_k, N=N, diffs_checked=len(sel))
    res["all_ok"] = bool(ok)
    json.dump(res, open(VERIFY, "w"), indent=1)
    print("all_ok", ok)
    return ok


def gate():
    v = json.load(open(VERIFY)); pv = prov()
    if not v["all_ok"] or v["provenance"]["final_kernel_sha256"] != pv["final_kernel_sha256"] \
            or v["provenance"]["final_driver_sha256"] != pv["final_driver_sha256"] or pv["git_dirty_files"]:
        sys.exit("verification not passed with this kernel/driver on a clean tree; not running")
    return pv


def calibrate():
    pv = gate(); pi = handoff.named()["g2_best"]
    out = {"provenance": pv, "note": "timing only, seed 9001, not a result", "runs": []}
    full = {"F1": 2 ** 32, "F2": 100_000_000}
    for lab, diffs, mode, N in (("F1", F1_D, 0, 1 << 28), ("F2", F2_D, 1, 1 << 20)):
        for R, all_k, p in ((8, 1, "A"), (12, 0, "C")):
            t0 = time.time(); gpu_run(pi, diffs, N, 9001, R, all_k, mode); dt = time.time() - t0
            est = dt * full[lab] / N
            out["runs"].append({"exp": lab, "pass": p, "N_per_diff": N, "seconds": round(dt, 2),
                                "est_seconds_full_N": round(est, 1)})
            print(lab, p, N, f"{dt:.2f}s -> full {est/60:.1f} min", flush=True)
    out["est_minutes_primary_two_routings"] = round(2 * sum(r["est_seconds_full_N"] for r in out["runs"]) / 60, 1)
    json.dump(out, open(CALIB, "w"), indent=1)
    print("estimate primary (2 routings):", out["est_minutes_primary_two_routings"], "min")


def store(rec, arrays):
    if "bc" in arrays:
        fn = f"final_prereg_f2_{rec['routing']}_{rec['pass']}_s{rec['seed']}.npz"
        np.savez_compressed(os.path.join(LOGD, fn), bc=arrays["bc"])
        rec["bc_file"] = fn; rec["bc_sha256"] = hashlib.sha256(open(os.path.join(LOGD, fn), "rb").read()).hexdigest()
    rec["zc"] = arrays["zc"].tolist() if rec["exp"] == "F1" else None
    with open(RUNS, "a") as f:
        f.write(json.dumps(rec) + "\n")


def one(pv, routing, pi, exp, pas, seed, R, all_k):
    diffs, mode, N = (F1_D, 0, PREREG["F1"]["N"]) if exp == "F1" else (F2_D, 1, PREREG["F2"]["N"])
    t0 = time.time()
    a = gpu_run(pi, diffs, N, seed, R, all_k, mode)
    rec = {"routing": routing, "pi_tab": pi, "exp": exp, "pass": pas, "R": R, "all_k": all_k, "seed": seed, "N": N,
           "command": "python " + " ".join(sys.argv), "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
           "seconds": round(time.time() - t0, 1), **pv}
    ks = list(range(1, R + 1)) if all_k else [R]
    rec["per_k"] = {}
    for k in ks:
        if exp == "F1":
            z = a["zc"][:, k - 1]
            rec["per_k"][k] = {"max_count": int(z.max()), "cells_ge_thr": int((z >= F1_THR).sum()),
                               "total_hits": int(z.sum())}
        else:
            zz = (a["bc"][:, k - 1].astype(np.float64) - N / 2) / (math.sqrt(N) / 2)
            rec["per_k"][k] = {"max_abs_z": float(np.abs(zz).max()), "bits_over": int((np.abs(zz) > F2_Z).sum())}
    store(rec, a)
    print(routing, exp, pas, f"R={R} seed={seed}", {k: v for k, v in rec["per_k"].items()}, f"{rec['seconds']}s", flush=True)
    return rec


def runs():
    pv = gate(); P = handoff.named(); P["current"] = [int(x) for x in ref.pi_tab_current()]
    for routing in ("g2_best", "current"):
        pi = P[routing]
        for exp in ("F1", "F2"):
            seed = PREREG[exp]["seed"]
            for pas, R, all_k in (("A", 8, 1), ("C", 12, 0)):
                rec = one(pv, routing, pi, exp, pas, seed, R, all_k)
                if exp == "F1" and any(v["cells_ge_thr"] for v in rec["per_k"].values()):
                    one(pv, routing, pi, exp, pas, PREREG["F1"]["retest_seed"], R, all_k)
    rn = rnoise()
    for routing in ("g2_best", "current"):
        pi = P[routing]
        for R in sorted({x for x in (rn[routing]["monotone"], rn[routing]["nonmonotone"]) if isinstance(x, int) and 4 <= x <= 6}):
            one(pv, routing, pi, "F1", f"exact{R}", PREREG["F1"]["confirm_seed"], R, 0)
            one(pv, routing, pi, "F2", f"exact{R}", PREREG["F2"]["confirm_seed"], R, 0)
    summary()


def noise_table(rows, routing, primary=True):
    seeds = {"F1": PREREG["F1"]["seed"], "F2": PREREG["F2"]["seed"]}
    t = {}
    for r in rows:
        if r["routing"] != routing or r["pass"] not in ("A", "C") or r["seed"] != seeds[r["exp"]]:
            continue
        for k, v in r["per_k"].items():
            k = int(k)
            ok = (v["cells_ge_thr"] == 0) if r["exp"] == "F1" else (v["bits_over"] == 0)
            t.setdefault(k, {})[r["exp"]] = ok
    return {k: (v.get("F1") is True and v.get("F2") is True) for k, v in t.items() if len(v) == 2}


def rnoise(rows=None):
    rows = rows if rows is not None else [json.loads(l) for l in open(RUNS)]
    out = {}
    for routing in ("g2_best", "current"):
        nt = noise_table(rows, routing)
        seq = [k for k in SEQ if k in nt]
        mono = next((k for i, k in enumerate(seq) if all(nt[x] for x in seq[i:])), ">12")
        non = next((k for k in seq if nt[k]), ">12")
        out[routing] = {"noise_at_k": nt, "monotone": mono, "nonmonotone": non}
    return out


def verdict(R, conf):
    if R == ">12" or R > 5:
        return "A REJECTED"
    if R < 4 or conf is True:
        return "A NOT REFUTED (this is not evidence for A)"
    return "UNRESOLVED"


def summary():
    rows = [json.loads(l) for l in open(RUNS)]
    rn = rnoise(rows)
    out = {"PREREG": PREREG, "routings": {}}
    for routing in ("g2_best", "current"):
        d = {"R_noise": rn[routing], "per_run": [], "confirmation": {}, "retest": []}
        for r in rows:
            if r["routing"] == routing:
                d["per_run"].append({k: r[k] for k in ("exp", "pass", "R", "seed", "N", "seconds", "per_k")})
        for R in (rn[routing]["monotone"], rn[routing]["nonmonotone"]):
            if isinstance(R, int) and 4 <= R <= 6:
                ex = [r for r in rows if r["routing"] == routing and r["pass"] == f"exact{R}"]
                if len(ex) == 2:
                    ok = all((r["per_k"][str(R)]["cells_ge_thr"] == 0) if r["exp"] == "F1"
                             else (r["per_k"][str(R)]["bits_over"] == 0) for r in ex)
                    d["confirmation"][R] = "CONFIRMED" if ok else "NOT CONFIRMED"
                else:
                    d["confirmation"][R] = "NOT RUN"
        prim = {(r["pass"]): r for r in rows if r["routing"] == routing and r["exp"] == "F1" and r["seed"] == 501}
        for r in rows:
            if r["routing"] == routing and r["exp"] == "F1" and r["seed"] == 502:
                z0 = np.array(prim[r["pass"]]["zc"]); z1 = np.array(r["zc"])
                cells = [{"d": int(a), "k": int(b) + 1, "w": int(c) + 8, "s501": int(z0[a, b, c]), "s502": int(z1[a, b, c])}
                         for a, b, c in zip(*np.nonzero(z0 >= F1_THR))]
                det = [c for c in cells if c["s501"] == 2 ** 32]
                d["retest"].append({"pass": r["pass"], "cells_ge_thr_s501": len(cells),
                                    "of_which_deterministic_N": len(det),
                                    "reproduced_ge_thr_s502": sum(c["s502"] >= F1_THR for c in cells),
                                    "non_deterministic_cells": [c for c in cells if c["s501"] != 2 ** 32]})
        conf = lambda R: (d["confirmation"].get(R) == "CONFIRMED") if isinstance(R, int) and 4 <= R <= 6 else None
        d["A_verdict_monotone"] = verdict(rn[routing]["monotone"], conf(rn[routing]["monotone"]))
        d["A_verdict_nonmonotone_info"] = verdict(rn[routing]["nonmonotone"], conf(rn[routing]["nonmonotone"]))
        out["routings"][routing] = d
    json.dump(out, open(SUMMARY, "w"), indent=1, default=str)
    print(json.dumps({k: {"R_noise": v["R_noise"], "confirmation": v["confirmation"], "A_mono": v["A_verdict_monotone"],
                          "A_nonmono": v["A_verdict_nonmonotone_info"]} for k, v in out["routings"].items()}, indent=1, default=str))


if __name__ == "__main__":
    st = sys.argv[1]
    if st == "verify":
        sys.exit(0 if verify() else 1)
    {"calibrate": calibrate, "run": runs, "summary": summary}[st]()
