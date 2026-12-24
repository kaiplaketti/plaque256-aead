"""Boomerang r-round counting, GPU kernel driver + CPU reference loop.

Cell (wd, wn, w): for quartet (p1, p1^delta_wd) -> (x1, x2),
(y3=x1^nabla_wn, y4=x2^nabla_wn) -> (q1, q2): event q1[w]^q2[w] == 0.
Differences applied at delta and nabla are MSB. A word return is the
zero difference. Per-cell ideal expectation remains lambda = N / 2^32.
"""
import sys
import numpy as np

import cupy as cp
from cupy import RawModule

HERE = "cryptanalysis/v03_routing"
_mod = None
def _module():
    global _mod
    if _mod is None:
        _mod = RawModule(code=open(f"{HERE}/gpu/kernels.cu").read())
    return _mod

def boom_counts_gpu(pi_tab, rounds, N, seed, blocks_x=64, threads=256):
    mod = _module()
    kern = mod.get_function("boomerang")
    pi = cp.asarray(pi_tab, dtype=cp.uint32)
    counts = cp.zeros(16 * 16 * 16, dtype=cp.uint64)
    grid = (blocks_x, 16, 16)
    kern(grid, (threads,), (np.int64(N), np.int32(rounds), np.uint64(seed),
                            pi, counts))
    return cp.asnumpy(counts).reshape(16, 16, 16)

def boom_counts_cpu(pi_tab, rounds, N, seed):
    sys.path.insert(0, f"{HERE}/src")
    from ref import map119_forward, map119_inverse
    rng = np.random.default_rng(seed)
    counts = np.zeros((16, 16, 16), dtype=np.uint64)
    BATCH = 20000
    done = 0
    while done < N:
        m = min(BATCH, N - done)
        p1 = rng.integers(0, 2**32, size=(m, 16), dtype=np.uint32)
        for wd in range(16):
            p2 = p1.copy()
            p2[:, wd] ^= np.uint32(0x80000000)
            x1 = map119_forward(p1, rounds, pi_tab=pi_tab)
            x2 = map119_forward(p2, rounds, pi_tab=pi_tab)
            for wn in range(16):
                y3 = x1.copy(); y4 = x2.copy()
                y3[:, wn] ^= np.uint32(0x80000000)
                y4[:, wn] ^= np.uint32(0x80000000)
                q1 = map119_inverse(y3, rounds, pi_tab=pi_tab)
                q2 = map119_inverse(y4, rounds, pi_tab=pi_tab)
                d = q1 ^ q2
                for w in range(16):
                    counts[wd, wn, w] += np.count_nonzero(d[:, w] == 0)
        done += m
    return counts

if __name__ == "__main__":
    sys.path.insert(0, f"{HERE}/src")
    from ref import pi_tab_current, PI_CAND1
    pi = pi_tab_current()
    N = int(sys.argv[1]) if len(sys.argv) > 1 else 200000
    t0 = __import__("time").time()
    g = boom_counts_gpu(pi, 4, N, seed=99)
    print(f"GPU current R=4 N={N}: aggregate={g.sum()} in {__import__('time').time()-t0:.2f}s, "
          f"max={g.max()} expect/cell {N/2**32:.2e} hit=zero-difference")
