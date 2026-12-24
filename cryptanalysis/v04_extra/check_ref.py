"""Equivalence check of the extra-audit C harnesses against ref/plaque256_ref.py.

For every binary given, runs `<binary> --dump` and checks
  - V04_Y2 permutation, R = 1..8, 4 inputs each: ref.permute(block, R);
  - V03 permutation, R = 1..8: the v0.3.0 row (branch v0.3-dev ref), restated
    here from that file;
  - packets: state after premix + step(0x71), and the tag of
    ref.seal(key, nonce, b"", b"") (profile "normal").
Exits non-zero on any mismatch.

Run from the repository root: python3 cryptanalysis/v04_extra/check_ref.py build/v04x_rank4 ...
"""
import subprocess, sys
from struct import pack, unpack

sys.path.insert(0, "ref")
import plaque256_ref as ref  # noqa: E402


def permute_v03(block, rounds):
    """v0.3.0 row as in v0.3-dev:ref/plaque256_ref.py (a ^= d ^ rc, c ^= b)."""
    M = ref.MASK
    words = list(unpack("<16I", block))
    for r in range(rounds - 1, -1, -1):
        rows = []
        for j in range(4):
            a, b, c, d = words[4 * j:4 * j + 4]
            rc = 65 + 4 * r + j
            k = (ref.T[r & 7] + ref.PHI * rc) & M
            a ^= d ^ rc
            b = (b + ref.ror32((k + a + d) & M, ((a ^ rc) * ref.PHI & M) >> 27)) & M
            c ^= b
            d ^= ref.ror32((k + c + a) & M, ((c ^ rc) * ref.PHI & M) >> 27)
            rows.extend((a, b, c, d))
        words = [rows[ref.ORDER[i]] for i in range(16)]
    return pack("<16I", *words)


def s1_ref(key, nonce):
    rounds, magic = ref.PROFILES["normal"]
    raw = bytearray(magic + bytes(8) + nonce + bytes(4) + key)
    s = bytearray(pack("<16I", *ref.premix(unpack("<16I", raw))))
    s[60] ^= 0x71
    return unpack("<16I", ref.permute(bytes(s), rounds))


def check(binary):
    out = subprocess.run([binary, "--dump"], check=True, capture_output=True, text=True).stdout
    n_perm = n_pkt = bad = 0
    for line in out.splitlines():
        f = line.split()
        if f[0] == "perm":
            var, R = f[1], int(f[2])
            x = [int(v, 16) for v in f[3:19]]
            y = [int(v, 16) for v in f[19:35]]
            fn = ref.permute if var == "Y2" else permute_v03
            want = list(unpack("<16I", fn(pack("<16I", *x), R)))
            bad += want != y
            n_perm += 1
        elif f[0] == "packet":
            key, nonce = bytes.fromhex(f[1]), bytes.fromhex(f[2])
            s1 = [int(f[3][8 * i:8 * i + 8], 16) for i in range(16)]
            tag = bytes.fromhex(f[4])
            ct, want_tag = ref.seal(key, nonce, b"", b"")
            bad += (list(s1_ref(key, nonce)) != s1) + (want_tag != tag) + (ct != b"")
            n_pkt += 1
    ok = bad == 0 and n_perm == 64 and n_pkt == 4
    print(f"{binary}: {n_perm} permutation vectors (V04_Y2 + V03, R = 1..8), {n_pkt} packets: "
          f"{'OK' if ok else 'MISMATCH'} ({bad} bad)")
    return ok


if __name__ == "__main__":
    results = [check(b) for b in sys.argv[1:]]
    sys.exit(0 if results and all(results) else 1)
