"""T3: rotation indices of recorded high-multiplicity quartets (2026-12-23).

Reads logs/handoff/t5.jsonl (records it, wd, wn, m, mask for m >= 8), regenerates
the quartet on the CPU (same splitmix64 draw as the GPU kernel), checks that the
CPU reproduces the recorded mask, and records the rotation indices.

"First round" = first forward round applied to x1 = p1 (r = rounds-1, countdown),
8 indices: rows j=0..3, (i1, i2) with i1 = ((p0^p3)*PHI)>>27 (p0 before update),
i2 = ((p2'^rc)*PHI)>>27. Same for p2 (x2 = p1 ^ delta), and for the first round of
the return pass (inverse of round r=0 on y3 and y4).
Baseline: the same quantities for the first B non-recorded samples of the same cell.
Output: logs/handoff/t3.json
"""
import json
import os
import sys

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
from ref import T_TAB, PHI, row_forward, row_inverse  # noqa: E402

M64 = (1 << 64) - 1


def sm64(x):
    x = (x + 0x9E3779B97F4A7C15) & M64
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & M64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & M64
    return x ^ (x >> 31)


def p1_of(seed, wd, wn, it):
    base = seed ^ (wd << 20) ^ (wn << 8)
    s = []
    for i in range(0, 16, 2):
        r0 = sm64(base ^ ((it * 1315423911) & M64) ^ i)
        s += [r0 & 0xFFFFFFFF, r0 >> 32]
    return s


def idx_round_fwd(s, r):
    """indices of forward round r applied to state s (list of 16 ints)."""
    out = []
    for j in range(4):
        rc = 65 + 4 * r + j
        p0, p1, p2, p3 = (np.uint32(v) for v in s[4 * j:4 * j + 4])
        a = p0 ^ p3 ^ np.uint32(rc)
        i1 = int(((a ^ np.uint32(rc)) * PHI) >> np.uint32(27))
        _, b, c, _ = row_forward(p0, p1, p2, p3, rc, T_TAB[r & 7])
        i2 = int(((c ^ np.uint32(rc)) * PHI) >> np.uint32(27))
        out += [i1, i2]
    return out


def fwd(s, rounds, pi):
    s = [np.uint32(v) for v in s]
    for r in range(rounds - 1, -1, -1):
        for j in range(4):
            s[4 * j:4 * j + 4] = row_forward(*s[4 * j:4 * j + 4], 65 + 4 * r + j, T_TAB[r & 7])
        s = [s[pi[i]] for i in range(16)]
    return s


def inv(s, rounds, pi, first_idx=None):
    invp = [0] * 16
    for i, p in enumerate(pi):
        invp[p] = i
    s = [np.uint32(v) for v in s]
    for r in range(rounds):
        s = [s[invp[i]] for i in range(16)]
        if r == 0 and first_idx is not None:
            for j in range(4):
                rc = np.uint32(65 + 4 * r + j)
                a, c = s[4 * j], s[4 * j + 2]
                first_idx += [int(((a ^ rc) * PHI) >> np.uint32(27)), int(((c ^ rc) * PHI) >> np.uint32(27))]
        for j in range(4):
            s[4 * j:4 * j + 4] = row_inverse(*s[4 * j:4 * j + 4], 65 + 4 * r + j, T_TAB[r & 7])
    return s


def quartet(pi, rounds, seed, wd, wn, it, dmask=0x80000000, nmask=0x80000000):
    p1 = p1_of(seed, wd, wn, it)
    p2 = list(p1); p2[wd] ^= dmask
    i_x1 = idx_round_fwd(p1, rounds - 1)
    i_x2 = idx_round_fwd(p2, rounds - 1)
    y3 = fwd(p1, rounds, pi); y4 = fwd(p2, rounds, pi)
    y3[wn] ^= np.uint32(nmask); y4[wn] ^= np.uint32(nmask)
    i_y3, i_y4 = [], []
    q1 = inv(y3, rounds, pi, i_y3); q2 = inv(y4, rounds, pi, i_y4)
    mask = sum(1 << w for w in range(16) if int(q1[w]) == int(q2[w]))
    return {"it": it, "mask": mask, "m": bin(mask).count("1"), "p1": [int(v) for v in p1],
            "idx_x1_first": i_x1, "idx_x2_first": i_x2, "idx_y3_return_first": i_y3, "idx_y4_return_first": i_y4}


def zstats(rows, key):
    z = [sum(1 for v in r[key] if v == 0) for r in rows]
    all8 = sum(1 for r in rows if all(v == 0 for v in r[key]))
    per_pos = [sum(1 for r in rows if r[key][k] == 0) for k in range(8)]
    return {"n": len(rows), "mean_zeros_of_8": (sum(z) / len(z)) if z else None, "expected_mean_uniform": 0.25,
            "n_all8_zero": all8, "zeros_per_position": per_pos, "zeros_hist": [z.count(k) for k in range(9)]}


def main():
    B = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    rows = [json.loads(l) for l in open(os.path.join(HERE, "logs", "handoff", "t5.jsonl"))]
    out = {"B_baseline": B, "hypothesis": "unconditional: hits are related to zeros of rotation indices "
                                          "(memo 30.5: all 8 first-round x1 indices = 0)", "groups": []}
    for r in rows:
        if r["mode"] != "msb" or r["rounds"] != 4 or not r["records"]:
            continue
        pi = r["pi_tab"]; seed = r["seed"]
        cells = {}
        for rec in r["records"]:
            cells.setdefault((rec["wd"], rec["wn"]), []).append(rec)
        for (wd, wn), recs in sorted(cells.items()):
            q = []
            for rec in recs:
                x = quartet(pi, 4, seed, wd, wn, rec["it"])
                x["gpu_mask"] = rec["mask"]; x["cpu_eq_gpu"] = (x["mask"] == rec["mask"])
                q.append(x)
            rec_its = {rec["it"] for rec in recs}
            base = [quartet(pi, 4, seed, wd, wn, it) for it in range(B) if it not in rec_its]
            g = {"name": r["name"], "seed": seed, "wd": wd, "wn": wn, "n_records": len(recs),
                 "m_values": sorted(x["m"] for x in q), "cpu_reproduces_all": all(x["cpu_eq_gpu"] for x in q),
                 "stats": {k: zstats(q, k) for k in ("idx_x1_first", "idx_x2_first", "idx_y3_return_first", "idx_y4_return_first")},
                 "baseline": {k: zstats(base, k) for k in ("idx_x1_first", "idx_x2_first", "idx_y3_return_first", "idx_y4_return_first")},
                 "quartets": q}
            out["groups"].append(g)
            s = g["stats"]["idx_x1_first"]; b = g["baseline"]["idx_x1_first"]
            print(f"{r['name']} s{seed} ({wd},{wn}) n={len(recs)} m={g['m_values'][:6]}.. cpu_ok={g['cpu_reproduces_all']} "
                  f"x1 zeros mean={s['mean_zeros_of_8']:.2f} all8={s['n_all8_zero']} | base {b['mean_zeros_of_8']:.3f}", flush=True)
    json.dump(out, open(os.path.join(HERE, "logs", "handoff", "t3.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
