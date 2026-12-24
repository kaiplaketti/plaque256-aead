"""P3 MSB-weight test (2026-12-23), CPU (numpy, ref.py).

For each delta word wd (0..15): x random (numpy default_rng(seed)), x' = x with MSB of
word wd flipped; y = map119_forward(x, R, pi), y' likewise; D = y ^ y'.
Per wd, averaged over N samples:
  mean_hw[wd]               mean Hamming weight of the 512-bit D (ideal 256)
  msb_words_per_sample[wd]  mean number of output words with D[w] == 0x80000000 exactly
  zero_words_per_sample[wd] mean number of output words with D[w] == 0
mean_hw_avg and msb_words_avg are means over the 16 wd.
Usage: python handoff_msbweight.py N SEED  -> logs/handoff/p3_msbweight.jsonl
"""
import json
import os
import sys
import time

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
from ref import map119_forward  # noqa: E402

BATCH = 200_000
POP8 = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)


def popcount32(v):
    b = v.view(np.uint8).reshape(v.shape + (4,))
    return POP8[b].sum(axis=-1, dtype=np.int64)


def run(pi, R, N, seed):
    rng = np.random.default_rng(seed)
    hw = np.zeros(16); msb = np.zeros(16); zero = np.zeros(16)
    for wd in range(16):
        done = 0
        while done < N:
            m = min(BATCH, N - done)
            x = rng.integers(0, 2**32, size=(m, 16), dtype=np.uint32)
            x2 = x.copy(); x2[:, wd] ^= np.uint32(0x80000000)
            d = map119_forward(x, R, pi) ^ map119_forward(x2, R, pi)
            hw[wd] += popcount32(d).sum()
            msb[wd] += np.count_nonzero(d == np.uint32(0x80000000))
            zero[wd] += np.count_nonzero(d == 0)
            done += m
    hw /= N; msb /= N; zero /= N
    return {"mean_hw": hw.tolist(), "msb_words_per_sample": msb.tolist(),
            "zero_words_per_sample": zero.tolist(), "mean_hw_avg": float(hw.mean()),
            "msb_words_avg": float(msb.mean()), "zero_words_avg": float(zero.mean())}


def main():
    N = int(float(sys.argv[1])); seed = int(sys.argv[2])
    names = sys.argv[3].split(",") if len(sys.argv) > 3 else None
    os.chdir(ROOT)
    import handoff  # noqa: E402  (pi_tab sources; needs cupy only for provenance gpu name)
    P = handoff.named()
    setup = json.load(open(os.path.join(HERE, "logs", "handoff", "setup.json")))
    for i, p in enumerate(setup["random_controls"]["picks"]):
        P[f"rand{i}"] = p
    out = os.path.join(HERE, "logs", "handoff", "p3_msbweight.jsonl")
    prov = handoff.provenance()
    import hashlib
    prov["script_sha256"] = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
    for n, pi in P.items():
        if names and n not in names:
            continue
        for R in (4, 5):
            t0 = time.time()
            r = run(pi, R, N, seed)
            rec = {"test": "P3_msbweight", "name": n, "pi_tab": pi, "rounds": R, "N": N, "seed": seed,
                   "rng": "numpy.default_rng(seed), consumed wd=0..15 in order", "command": "python " + " ".join(sys.argv),
                   "seconds": round(time.time() - t0, 2), **prov, **r}
            with open(out, "a") as f:
                f.write(json.dumps(rec) + "\n")
            print(f"{n} r{R} hw_avg={r['mean_hw_avg']:.4f} min_hw={min(r['mean_hw']):.3f} "
                  f"msb_avg={r['msb_words_avg']:.6f} max_msb={max(r['msb_words_per_sample']):.6g} t={rec['seconds']}s", flush=True)


if __name__ == "__main__":
    main()
