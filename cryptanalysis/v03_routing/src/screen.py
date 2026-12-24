"""r4 boomerang screen over valid routing classes.

Hit: word zero-return, q1[w] ^ q2[w] == 0, after MSB delta and nabla.
A class is valid when the representative is a permutation of order 8,
P^4 is the half swap, and each source row lands on at least two rows.
Prescreen N=1e4 drops classes with any cell equal to N. Survivors run
N=2e6 on three seeds; the reported aggregate is the median and range.
"""
import json, math, os, sys, time

sys.path.insert(0, "cryptanalysis/v03_routing/src")
import numpy as np
from boom import boom_counts_gpu
from classes import D4, conjugate, enumerate_routings, order_of, compose
from ref import pi_tab_current, PI_CAND1

HERE = "cryptanalysis/v03_routing"
LOG = f"{HERE}/logs/screen_r4_zero.jsonl"
CLASS_LOG = f"{HERE}/logs/valid_classes.json"
SEED_PRE = 0x51DE_0000_1000
SEEDS = (0x5EED_0000_1463, 0x5EED_0000_1464, 0x5EED_0000_1465)
N_PRE = 10_000
N_FULL = 2_000_000

CAND2 = [5, 8, 12, 2, 15, 6, 1, 11, 13, 0, 4, 10, 7, 14, 9, 3]
CAND3 = [3, 10, 4, 5, 15, 6, 8, 9, 11, 2, 12, 13, 7, 14, 0, 1]

DEP = ({0, 3}, {0, 1, 3}, {0, 1, 2, 3}, {0, 1, 2, 3})


def half_swap_ok(pi):
    p2 = compose(pi, pi)
    return compose(p2, p2) == [i ^ 8 for i in range(16)]


def rows_spread(pi):
    dest = [0] * 16
    for i, src in enumerate(pi):
        dest[src] = i
    for j in range(4):
        if len({dest[4 * j + h] // 4 for h in range(4)}) < 2:
            return False
    return True


def assert_routing(pi):
    pi = list(pi)
    if sorted(pi) != list(range(16)):
        raise AssertionError(f"not a permutation: {pi}")
    if order_of(pi) != 8:
        raise AssertionError(f"order != 8: {pi}")
    if not half_swap_ok(pi):
        raise AssertionError(f"P^4 is not the half swap: {pi}")
    if not rows_spread(pi):
        raise AssertionError(f"isolated row set: {pi}")
    return pi


def full_activity(pi):
    pi = list(pi)
    worst = 0
    for start in range(16):
        active = 1 << start
        reached = 99
        for r in range(1, 17):
            nxt = 0
            for j in range(4):
                ins = [(active >> (4 * j + h)) & 1 for h in range(4)]
                for h in range(4):
                    if any(ins[k] for k in DEP[h]):
                        nxt |= 1 << (4 * j + h)
            active = 0
            for i in range(16):
                if nxt >> pi[i] & 1:
                    active |= 1 << i
            if active == 0xFFFF:
                reached = r
                break
        worst = max(worst, reached)
    return worst


def valid_classes():
    kept = []
    for pi in enumerate_routings():
        try:
            assert_routing(pi)
        except AssertionError:
            continue
        kept.append(pi)
    kept_set = set(kept)
    seen = set()
    reps = []
    for pi in kept:
        if pi in seen:
            continue
        orb = set()
        stack = [pi]
        while stack:
            p = stack.pop()
            if p in orb:
                continue
            orb.add(p)
            for C in D4:
                q = tuple(conjugate(list(p), C))
                if q in kept_set and q not in orb:
                    stack.append(q)
        seen |= orb
        reps.append({"rep": list(pi), "size": len(orb), "fa": full_activity(pi)})
    reps.sort(key=lambda c: c["rep"])
    return reps


def poisson_sf(k, lam):
    if k <= 0:
        return 1.0
    if k > lam:
        term = math.exp(-lam + k * math.log(lam) - math.lgamma(k + 1))
        sf = term
        i = k
        while term > 1e-320:
            i += 1
            term *= lam / i
            sf += term
        return sf
    m = int(lam)
    logpm = -lam + m * math.log(lam) - math.lgamma(m + 1)
    cdf = 0.0
    term = math.exp(logpm)
    if m < k:
        cdf += term
    for i in range(m - 1, -1, -1):
        term *= (i + 1) / lam
        if i < k:
            cdf += term
    return max(0.0, min(1.0, 1.0 - cdf))


def analyze(counts, n):
    lam = n / 2**32
    agg = int(counts.sum())
    mx = int(counts.max())
    sig = 0
    flat = counts.reshape(-1)
    for k in flat:
        k = int(k)
        if k > 0 and 4096 * poisson_sf(k, lam) < 1e-9:
            sig += 1
    return {"aggregate": agg, "max_cell": mx, "n_significant": sig}


def load_done():
    done = set()
    if os.path.exists(LOG):
        for line in open(LOG):
            done.add(tuple(json.loads(line)["pi_tab"]))
    return done


def main():
    for pi in (pi_tab_current(), PI_CAND1, CAND2, CAND3):
        assert_routing(pi)
    if os.path.exists(CLASS_LOG):
        reps = json.load(open(CLASS_LOG))
    else:
        reps = valid_classes()
        with open(CLASS_LOG, "w") as f:
            json.dump(reps, f)
    done = load_done()
    print(f"{len(reps)} valid classes, {len(done)} already done", flush=True)
    with open(LOG, "a") as f:
        for n, cls in enumerate(reps):
            pi = assert_routing(cls["rep"])
            key = tuple(pi)
            if key in done:
                continue
            t0 = time.time()
            pre = boom_counts_gpu(pi, 4, N_PRE, seed=SEED_PRE)
            pre_r = analyze(pre, N_PRE)
            rec = {
                "pi_tab": pi,
                "fa": cls["fa"],
                "rounds": 4,
                "prescreen_N": N_PRE,
                "prescreen_seed": SEED_PRE,
                "prescreen_aggregate": pre_r["aggregate"],
                "prescreen_max_cell": pre_r["max_cell"],
            }
            if pre_r["max_cell"] >= N_PRE:
                rec["status"] = "pathological"
                rec["seconds"] = round(time.time() - t0, 2)
            else:
                runs = []
                for seed in SEEDS:
                    counts = boom_counts_gpu(pi, 4, N_FULL, seed=seed)
                    r = analyze(counts, N_FULL)
                    runs.append({"seed": seed, **r})
                aggs = sorted(x["aggregate"] for x in runs)
                rec.update({
                    "status": "screened",
                    "N": N_FULL,
                    "runs": runs,
                    "aggregate_median": aggs[1],
                    "aggregate_min": aggs[0],
                    "aggregate_max": aggs[2],
                    "seconds": round(time.time() - t0, 2),
                })
            f.write(json.dumps(rec) + "\n")
            f.flush()
            if n % 50 == 0:
                print(
                    f"[{n}/{len(reps)}] {rec['status']} "
                    f"pre_max={rec['prescreen_max_cell']} ({rec['seconds']}s)",
                    flush=True,
                )
    print("screen done", flush=True)


if __name__ == "__main__":
    main()
