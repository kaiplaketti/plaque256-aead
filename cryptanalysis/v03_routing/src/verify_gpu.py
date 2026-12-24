"""GPU <-> CPU verification for the v0.3 routing kernels (task rule 1).

1000 random states, rounds 1..12, forward and inverse, round-trip
F^-1(F(x)) = x, for the current routing, candidate 1 and the s/pi routing.
Also verifies the boomerang kernel's encryption path implicitly (same device
functions) and prints a small boomerang smoke test vs a CPU loop.
"""
import sys, time
import numpy as np

sys.path.insert(0, "cryptanalysis/v03_routing/src")
from ref import map119_forward, map119_inverse, pi_tab_current, PI_CAND1, pi_tab_sp

import cupy as cp
from cupy import RawModule

HERE = "cryptanalysis/v03_routing"
mod = RawModule(code=open(f"{HERE}/gpu/kernels.cu").read())
perm_batch = mod.get_function("perm_batch")

def gpu_perm(x, rounds, direction, pi_tab):
    n = x.shape[0]
    xin = cp.asarray(x, dtype=cp.uint32)
    out = cp.empty_like(xin)
    pi = cp.asarray(pi_tab, dtype=cp.uint32)
    BS = 256
    grid = ((n + BS - 1) // BS,)
    perm_batch(grid, (BS,), (xin, out, np.int32(n), np.int32(rounds),
                             np.int32(direction), pi))
    return cp.asnumpy(out)

def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 0xC0FFEE
    rng = np.random.default_rng(seed)
    x = rng.integers(0, 2**32, size=(1000, 16), dtype=np.uint32)
    routings = {
        "current": pi_tab_current(),
        "cand1": PI_CAND1,
        "spi": pi_tab_sp((0, 2, 1, 3), (3, 2, 0, 1)),
    }
    t0 = time.time()
    for name, pi in routings.items():
        for R in range(1, 13):
            g = gpu_perm(x, R, 0, pi)
            c = map119_forward(x, R, pi_tab=pi)
            assert np.array_equal(g, c), f"{name} R={R} forward GPU!=CPU"
            ginv = gpu_perm(g, R, 1, pi)
            assert np.array_equal(ginv, x), f"{name} R={R} round-trip FAIL"
            cinv = map119_inverse(c, R, pi_tab=pi)
            assert np.array_equal(ginv, cinv), f"{name} R={R} inverse GPU!=CPU"
        print(f"{name}: fwd/inv/round-trip OK for R = 1..12")
    # boomerang smoke: GPU vs CPU on small N for current routing R=4
    from boom import boom_counts_cpu, boom_counts_gpu
    pi = routings["current"]
    gc = boom_counts_gpu(pi, rounds=4, N=200000, seed=1234)
    cc = boom_counts_cpu(pi, rounds=4, N=200000, seed=1234)
    # RNGs differ between GPU and CPU paths; compare distribution shape only:
    lam = 200000 / 2**32
    for name, cnt in (("gpu", gc), ("cpu", cc)):
        agg = cnt.sum()
        print(f"boomerang smoke {name}: aggregate={agg} expect~{4096*lam:.3f} "
              f"maxcell={cnt.max()}")
    print(f"all GPU checks passed in {time.time()-t0:.1f}s")

if __name__ == "__main__":
    main()
