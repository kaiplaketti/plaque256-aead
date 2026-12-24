"""Handoff run queue (2026-12-23). Serial GPU queue; each stage appends JSONL.

  python cryptanalysis/v03_routing/src/handoff_queue.py STAGE [STAGE ...]
stages: t5 t1 t4 t2_2e8 t2_2e9 setup
Seeds and N are fixed here as given in the handoff brief; nothing is tuned on results.
"""
import json
import os
import random
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
os.chdir(ROOT)
import handoff  # noqa: E402
from regroup_s4 import orbit_r1_pi_r2, is_valid  # noqa: E402

LOGD = os.path.join(HERE, "logs", "handoff")
os.makedirs(LOGD, exist_ok=True)
P = handoff.named()
PROV = handoff.provenance()
RANDOM_PICK_SEED = 20261223  # fixed before any T4 run


def log(out, tag, name, pi, mode, rounds, N, seed, dbit=31, nbit=31, chunk=None,
        rec_min=8, keep_cells=False):
    t0 = time.time()
    c, h, recs, nrec = handoff.run_table(pi, rounds, N, seed, mode, dbit, nbit, chunk, rec_min)
    s = handoff.summarize(c, h, recs, nrec, N, rec_min)
    if not keep_cells:
        s.pop("cells_nonzero")
    rec = {"tag": tag, "name": name, "pi_tab": list(pi), "mode": mode,
           "dbit": dbit if mode == "bits" else None, "nbit": nbit if mode == "bits" else None,
           "rounds": rounds, "N": N, "seed": seed, "chunk": chunk,
           "command": "python " + " ".join(sys.argv), "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
           "seconds": round(time.time() - t0, 2), **PROV, **s}
    with open(os.path.join(LOGD, out), "a") as f:
        f.write(json.dumps(rec) + "\n")
    print(f"{tag} {name} {mode} d{dbit} n{nbit} r{rounds} N={N} seed={seed} agg={s['aggregate']} "
          f"max={s['max_cell']}@{s['max_cell_at']} ge8={s['clusters_ge8']} t={rec['seconds']}s", flush=True)


def setup():
    """Orbits (T1) and the three random valid control routings (T4). Written once."""
    path = os.path.join(LOGD, "setup.json")
    if os.path.exists(path):
        return json.load(open(path))
    orbits = {}
    for n in ("id0", "g2_best"):
        orb = orbit_r1_pi_r2(P[n])
        orbits[n] = {"orbit_size": len(orb), "valid_members": sorted(list(p) for p in orb if is_valid(p))}
    excl = set()
    for n in ("current", "id0", "g2_best", "g4", "cand1"):
        excl |= orbit_r1_pi_r2(P[n])
    classes = json.load(open(os.path.join(HERE, "logs", "valid_classes.json")))
    pool = [c["rep"] for c in classes if is_valid(c["rep"]) and tuple(c["rep"]) not in excl]
    rnd = random.Random(RANDOM_PICK_SEED)
    picks = rnd.sample(pool, 3)
    d = {"orbit_rule": "regroup_s4.orbit_r1_pi_r2: {R1 o pi o R2 : R1,R2 row maps 4*sigma(j)+h, sigma in S4}; "
                       "members kept if regroup_s4.is_valid (perm, order 8, P^4 = half swap, rows spread)",
         "orbits": orbits,
         "random_controls": {"source": "logs/valid_classes.json reps passing is_valid, excluding the S4 orbits of "
                                       "current/id0/g2_best/g4/cand1",
                             "pool_size": len(pool), "python_random_seed": RANDOM_PICK_SEED,
                             "picks": picks}}
    json.dump(d, open(path, "w"), indent=1)
    return d


def t5():
    for n in ("current", "id0", "g2_best", "g4", "cand1"):
        for mode, R in (("msb", 4), ("randbits", 4), ("msb", 5), ("randbits", 5)):
            for seed in (201, 202, 203):
                log("t5.jsonl", "T5", n, P[n], mode, R, 20_000_000, seed,
                    keep_cells=(R == 4))


def t1():
    d = setup()
    for n in ("id0", "g2_best"):
        for k, pi in enumerate(d["orbits"][n]["valid_members"]):
            for seed in (201, 202, 203):
                log("t1.jsonl", f"T1:{n}:{k}", n, pi, "msb", 4, 2_000_000, seed)


def t4():
    d = setup()
    targets = [(n, P[n]) for n in ("current", "id0", "g2_best", "g4", "cand1")]
    targets += [(f"rand{i}", p) for i, p in enumerate(d["random_controls"]["picks"])]
    for n, pi in targets:
        for seed in (301, 302, 303):
            for b in range(32):
                log("t4.jsonl", "T4:delta", n, pi, "bits", 4, 2_000_000, seed, dbit=b, nbit=31)
            for b in range(31):
                log("t4.jsonl", "T4:nabla", n, pi, "bits", 4, 2_000_000, seed, dbit=31, nbit=b)


def t2(N, out):
    for n in ("current", "id0", "g2_best", "g4"):
        for seed in (201, 202, 203):
            log(out, "T2", n, P[n], "msb", 5, N, seed, chunk=20_000_000, keep_cells=True)


if __name__ == "__main__":
    for st in sys.argv[1:]:
        print("=== stage", st, time.strftime("%H:%M:%S"), flush=True)
        {"setup": setup, "t5": t5, "t1": t1, "t4": t4,
         "t2_2e8": lambda: t2(200_000_000, "t2_2e8.jsonl"),
         "t2_2e9": lambda: t2(2_000_000_000, "t2_2e9.jsonl")}[st]()
    print("=== done", time.strftime("%H:%M:%S"), flush=True)
