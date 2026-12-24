"""Handoff runs (2026-12-23): boomerang tables via gpu/handoff_kernels.cu.

Usage (from repo root, python with cupy):
  python cryptanalysis/v03_routing/src/handoff.py table --name g4 --mode msb \
      --rounds 4 --N 20000000 --seeds 201,202,203 --out logs/handoff/x.jsonl
  --pi 1,6,...   overrides --name (label kept as given in --name)
  --chunk C      split each seed into launches of C samples (identical draws)
  --rec-min M    record quartets with multiplicity >= M (it, wd, wn, m, mask)

Hit definition (unchanged from gpu/kernels.cu working tree): q1[w]^q2[w] == 0.
Aggregate = raw sum over 4096 cells (wd, wn, w); ideal per cell N/2^32.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

import cupy as cp
import numpy as np
from cupy import RawModule

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
from screen import analyze  # noqa: E402
from ref import pi_tab_current, PI_CAND1  # noqa: E402

KFILE = os.path.join(HERE, "gpu", "handoff_kernels.cu")

# Sources (verified in phase 0, see report):
#   current : ref.pi_tab_current() == unrolled cycles in src/plaque256_perm.c
#   id0     : logs/top40_s4_canonical.json ["id0"]["pi_tab"]
#   g2_best : logs/final_n2e7.jsonl name=g2_best (member of logs/protocol_g2_orbit.json)
#   g4      : logs/final_n2e7_g4.jsonl name=g4 == logs/followup2_g4_orbit.json ["rep"]
#   cand1   : ref.PI_CAND1
def named():
    canon = json.load(open(os.path.join(HERE, "logs", "top40_s4_canonical.json")))
    g2 = g4 = None
    for line in open(os.path.join(HERE, "logs", "final_n2e7.jsonl")):
        d = json.loads(line)
        if d["name"] == "g2_best":
            g2 = d["pi_tab"]
    g4 = json.load(open(os.path.join(HERE, "logs", "followup2_g4_orbit.json")))["rep"]
    return {
        "current": pi_tab_current(),
        "id0": canon["id0"]["pi_tab"],
        "g2_best": g2,
        "g4": g4,
        "cand1": list(PI_CAND1),
    }


_mod = None
def kern():
    global _mod
    if _mod is None:
        _mod = RawModule(code=open(KFILE).read())
    return _mod.get_function("boom_ext")


MODES = {"msb": 0, "randbits": 1, "bits": 2}


def run_table(pi, rounds, N, seed, mode, dbit=31, nbit=31, chunk=None,
              rec_min=8, rec_cap=1 << 20, blocks_x=64, threads=256):
    k = kern()
    pi_d = cp.asarray(pi, dtype=cp.uint32)
    counts = cp.zeros(4096, dtype=cp.uint64)
    mhist = cp.zeros(256 * 17, dtype=cp.uint64)
    rec_n = cp.zeros(1, dtype=cp.uint32)
    rec = cp.zeros(2 * rec_cap, dtype=cp.uint64)
    chunk = chunk or N
    start = 0
    while start < N:
        n = min(chunk, N - start)
        k((blocks_x, 16, 16), (threads,),
          (np.int64(start), np.int64(n), np.int32(rounds), np.uint64(seed), pi_d,
           np.int32(MODES[mode]), np.int32(dbit), np.int32(nbit),
           counts, mhist, np.int32(rec_min), np.uint32(rec_cap), rec_n, rec))
        cp.cuda.Device().synchronize()
        start += n
    c = cp.asnumpy(counts).reshape(16, 16, 16)
    h = cp.asnumpy(mhist).reshape(16, 16, 17)
    nrec = int(cp.asnumpy(rec_n)[0])
    r = cp.asnumpy(rec[: 2 * min(nrec, rec_cap)]).reshape(-1, 2)
    recs = []
    for it, packed in r:
        packed = int(packed)
        recs.append({"it": int(it), "wd": packed & 0xFF, "wn": (packed >> 8) & 0xFF,
                     "m": (packed >> 16) & 0xFF, "mask": packed >> 32})
    recs.sort(key=lambda x: (x["wd"], x["wn"], x["it"]))
    return c, h, recs, nrec


def summarize(c, h, recs, nrec, N, rec_min):
    st = analyze(c, N)
    idx = int(np.argmax(c))
    wd, rem = divmod(idx, 256)
    wn, w = divmod(rem, 16)
    hist = h.sum(axis=(0, 1))
    hist[0] = 256 * N - int(hist[1:].sum())
    cells = [[int(a), int(b), int(x), int(c[a, b, x])] for a, b, x in zip(*np.nonzero(c))]
    # sanity: sum_m m*hist[m] == aggregate
    assert int((np.arange(17) * hist).sum()) == st["aggregate"], "multiplicity sum != aggregate"
    return {
        "aggregate": st["aggregate"], "max_cell": st["max_cell"],
        "max_cell_at": [wd, wn, w], "n_significant": st["n_significant"],
        "mult_hist": [int(x) for x in hist],
        "clusters_ge8": int(hist[8:].sum()),
        "rec_min": rec_min, "n_records": nrec, "records": recs,
        "cells_nonzero": cells,
    }


def provenance():
    def sh(cmd):
        try:
            return subprocess.check_output(cmd, cwd=ROOT, text=True).strip()
        except Exception as e:  # pragma: no cover
            return f"ERR {e}"
    return {
        "git_head": sh(["git", "rev-parse", "HEAD"]),
        "git_dirty_files": sh(["git", "status", "--porcelain", "--untracked-files=no"]).splitlines(),
        "kernel_sha256": hashlib.sha256(open(KFILE, "rb").read()).hexdigest(),
        "driver_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
        "gpu": cp.cuda.runtime.getDeviceProperties(0)["name"].decode(),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["table"])
    ap.add_argument("--name", required=True)
    ap.add_argument("--pi")
    ap.add_argument("--mode", choices=list(MODES), default="msb")
    ap.add_argument("--dbit", type=int, default=31)
    ap.add_argument("--nbit", type=int, default=31)
    ap.add_argument("--rounds", type=int, required=True)
    ap.add_argument("--N", type=float, required=True)
    ap.add_argument("--seeds", required=True)
    ap.add_argument("--chunk", type=float)
    ap.add_argument("--rec-min", type=int, default=8)
    ap.add_argument("--keep-cells", action="store_true")
    ap.add_argument("--tag", default="")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.chdir(ROOT)
    pi = [int(x) for x in a.pi.split(",")] if a.pi else named()[a.name]
    assert sorted(pi) == list(range(16)), pi
    N = int(a.N)
    chunk = int(a.chunk) if a.chunk else None
    out = a.out if os.path.isabs(a.out) else os.path.join(HERE, a.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    prov = provenance()
    for seed in [int(s) for s in a.seeds.split(",")]:
        t0 = time.time()
        c, h, recs, nrec = run_table(pi, a.rounds, N, seed, a.mode, a.dbit, a.nbit,
                                     chunk, a.rec_min)
        s = summarize(c, h, recs, nrec, N, a.rec_min)
        if not a.keep_cells:
            s.pop("cells_nonzero")
        rec = {"tag": a.tag, "name": a.name, "pi_tab": pi, "mode": a.mode,
               "dbit": a.dbit if a.mode == "bits" else None,
               "nbit": a.nbit if a.mode == "bits" else None,
               "rounds": a.rounds, "N": N, "seed": seed, "chunk": chunk,
               "command": " ".join(sys.argv), "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
               "seconds": round(time.time() - t0, 2), **prov, **s}
        with open(out, "a") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"{a.tag} {a.name} {a.mode} r{a.rounds} N={N} seed={seed} agg={s['aggregate']} "
              f"max={s['max_cell']}@{s['max_cell_at']} ge8={s['clusters_ge8']} "
              f"t={rec['seconds']}s", flush=True)


if __name__ == "__main__":
    main()
