"""Phase 0 checks for the handoff runs (2026-12-23). Writes logs/handoff/phase0.json.

1. pi_tab sources: current formula == unrolled cycles of src/plaque256_perm.c.
2. ref.py map119_forward == C map119 (src/plaque256_perm.c), 1000 random states, rounds 1..12.
3. Round trip ref.py inverse(forward(x)) == x for all five routings, rounds 4 and 5.
4. Validity (order 8, P^4 half swap, rows spread) of all five routings.
5. New kernel (handoff_kernels.cu) == old kernels cell by cell (boom.py boomerang,
   bit_kernels.cu boomerang_randbits, boomerang_bits) and chunked == unchunked.
6. GPU new kernel == CPU harness cpu_boom table (N=2e4, seeds 101-103, current, r4).
"""
import json
import os
import subprocess
import sys
import tempfile
import time

import numpy as np
import cupy as cp
from cupy import RawModule

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
os.chdir(ROOT)
from ref import map119_forward, map119_inverse, pi_tab_current  # noqa: E402
from boom import boom_counts_gpu  # noqa: E402
from regroup_s4 import is_valid  # noqa: E402
import handoff  # noqa: E402

OUT = os.path.join(HERE, "logs", "handoff", "phase0.json")
CPU_BOOM = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "cpu_boom")
res = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "cpu_boom": CPU_BOOM,
       "provenance": handoff.provenance()}
P = handoff.named()
res["pi_tabs"] = P

# 1. current from the C cycles
cyc = [(0, 1), (1, 6), (6, 15), (15, 8), (8, 9), (9, 14), (14, 7), (7, 0),
       (2, 11), (11, 4), (4, 5), (5, 10), (10, 3), (3, 12), (12, 13), (13, 2)]
# s[a] = s[b] (new[a] = old[b]); the last uses t = old first element
from_c = [None] * 16
for a, b in cyc:
    from_c[a] = b
res["current_from_C_cycles"] = from_c
res["current_formula_matches_C"] = from_c == pi_tab_current()
res["memo_current"] = [1, 6, 11, 12, 5, 10, 15, 0, 9, 14, 3, 4, 13, 2, 7, 8]
res["memo_g2_best"] = [7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9]
res["memo_g4"] = [7, 10, 12, 1, 11, 14, 0, 5, 15, 2, 4, 9, 3, 6, 8, 13]
res["match_memo"] = {"current": P["current"] == res["memo_current"],
                     "g2_best": P["g2_best"] == res["memo_g2_best"],
                     "g4": P["g4"] == res["memo_g4"]}

# 2. ref.py vs C
csrc = r'''
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
void map119(uint32_t s[16], unsigned rounds);
int main(int c, char** v){ unsigned R=atoi(v[1]); uint32_t s[16];
 while(fread(s,4,16,stdin)==16){ map119(s,R); fwrite(s,4,16,stdout);} return 0; }
'''
tmp = tempfile.mkdtemp()
open(os.path.join(tmp, "m.c"), "w").write(csrc)
exe = os.path.join(tmp, "m")
subprocess.check_call(["gcc", "-O2", "-o", exe, os.path.join(tmp, "m.c"),
                       os.path.join(ROOT, "src", "plaque256_perm.c")])
rng = np.random.default_rng(20261223)
x = rng.integers(0, 2**32, size=(1000, 16), dtype=np.uint32)
ok = {}
for R in range(1, 13):
    y = np.frombuffer(subprocess.run([exe, str(R)], input=x.tobytes(), capture_output=True,
                                     check=True).stdout, dtype=np.uint32).reshape(-1, 16)
    ok[R] = bool(np.array_equal(y, map119_forward(x, R)))
res["ref_vs_C_rounds_1_12"] = ok

# 3. round trip and 4. validity
res["roundtrip"] = {n: {R: bool(np.array_equal(map119_inverse(map119_forward(x, R, p), R, p), x))
                        for R in (4, 5)} for n, p in P.items()}
res["valid"] = {n: bool(is_valid(p)) for n, p in P.items()}

# 5. new kernel vs old kernels
bk = RawModule(code=open(os.path.join(HERE, "gpu", "bit_kernels.cu")).read())
def old_rand(pi, R, N, seed):
    k = bk.get_function("boomerang_randbits"); c = cp.zeros(4096, dtype=cp.uint64)
    k((64, 16, 16), (256,), (np.int64(N), np.int32(R), np.uint64(seed), cp.asarray(pi, dtype=cp.uint32), c))
    return cp.asnumpy(c).reshape(16, 16, 16)
def old_bits(pi, R, N, seed, d, n):
    k = bk.get_function("boomerang_bits"); c = cp.zeros(4096, dtype=cp.uint64)
    k((64, 16, 16), (256,), (np.int64(N), np.int32(R), np.uint64(seed), cp.asarray(pi, dtype=cp.uint32), c,
                             np.int32(d), np.int32(n)))
    return cp.asnumpy(c).reshape(16, 16, 16)
eq = []
for n, p in P.items():
    for R in (4, 5):
        N = 200000
        new, _, _, _ = handoff.run_table(p, R, N, 7, "msb")
        newc, _, _, _ = handoff.run_table(p, R, N, 7, "msb", chunk=30001)
        old = boom_counts_gpu(p, R, N, 7)
        nr, _, _, _ = handoff.run_table(p, R, N, 7, "randbits", chunk=77777)
        orr = old_rand(p, R, N, 7)
        nb, _, _, _ = handoff.run_table(p, R, N, 7, "bits", dbit=31, nbit=4)
        ob = old_bits(p, R, N, 7, 31, 4)
        eq.append({"name": n, "rounds": R, "N": N, "seed": 7,
                   "msb_new_eq_old": bool(np.array_equal(new, old)),
                   "msb_chunked_eq": bool(np.array_equal(new, newc)),
                   "randbits_new_eq_old": bool(np.array_equal(nr, orr)),
                   "bits31_4_new_eq_old": bool(np.array_equal(nb, ob)),
                   "agg_msb": int(new.sum()), "agg_rand": int(nr.sum()), "agg_b31_4": int(nb.sum())})
res["kernel_equivalence"] = eq

# 6. GPU vs CPU harness
cmpl = []
for seed in (101, 102, 103):
    g, _, _, _ = handoff.run_table(P["current"], 4, 20000, seed, "msb")
    out = subprocess.check_output([CPU_BOOM, "table", ",".join(map(str, P["current"])), "20000",
                                   str(seed), "4"], text=True)
    d = json.loads(out)
    cc = np.zeros((16, 16, 16), dtype=np.int64)
    for e in d["cells"]:
        cc[e["wd"], e["wn"], e["w"]] = e["hits"]
    cmpl.append({"seed": seed, "cpu_aggregate": d["aggregate"], "cpu_max_cell": d["max_cell"],
                 "gpu_aggregate": int(g.sum()), "gpu_max_cell": int(g.max()),
                 "identical_table": bool(np.array_equal(cc, g.astype(np.int64)))})
res["cpu_vs_gpu_current_N2e4"] = cmpl
res["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(res, open(OUT, "w"), indent=1)
print(json.dumps({k: v for k, v in res.items() if k not in ("provenance",)}, indent=1))
