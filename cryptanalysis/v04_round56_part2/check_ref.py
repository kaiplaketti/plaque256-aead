"""Bit-exact check of the v04_round56_part2 C harnesses against ref/plaque256_ref.py.

Runs `<binary> --dump` and checks, for R = 1..12 (4 random blocks each):
  - perm:     ref.permute(x, R) == y;
  - inverse:  for random y, the binary's x' = perm_inv(y) satisfies
              ref.permute(x', R) == y (inverse checked against ref, q1 ^ q2 == 0);
  - roundtrip perm_inv(perm(x)) ^ x == 0 for 12 x 256 more blocks ("roundtrip 0").
Exits non-zero on any mismatch.
Run from the repository root: python3 cryptanalysis/v04_round56_part2/check_ref.py build/v0456b_... ...
"""
import subprocess, sys
from struct import pack, unpack

sys.path.insert(0, "ref")
import plaque256_ref as ref  # noqa: E402


def check(binary):
    out = subprocess.run([binary, "--dump"], check=True, capture_output=True, text=True).stdout
    n_perm = n_inv = bad = 0
    rt = None
    rs = set()
    for line in out.splitlines():
        f = line.split()
        if f[0] in ("perm", "inv"):
            R = int(f[1]); a = [int(v, 16) for v in f[2:18]]; b = [int(v, 16) for v in f[18:34]]
            if f[0] == "perm":
                got = list(unpack("<16I", ref.permute(pack("<16I", *a), R)))
                bad += any(g ^ w for g, w in zip(got, b)); n_perm += 1
            else:
                got = list(unpack("<16I", ref.permute(pack("<16I", *b), R)))
                bad += any(g ^ w for g, w in zip(got, a)); n_inv += 1
            rs.add(R)
        elif f[0] == "roundtrip":
            rt = int(f[1])
    ok = bad == 0 and rt == 0 and n_perm == 48 and n_inv == 48 and rs == set(range(1, 13))
    print(f"{binary}: perm {n_perm} + inverse {n_inv} vectors (R = 1..12) vs ref, "
          f"roundtrip mismatches {rt}: {'OK' if ok else 'MISMATCH'} ({bad} bad)")
    return ok


if __name__ == "__main__":
    r = [check(b) for b in sys.argv[1:]]
    sys.exit(0 if r and all(r) else 1)
