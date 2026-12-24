"""Bit-exact check of the v04_targeted C harnesses against ref/plaque256_ref.py.

Runs `<binary> --dump` and checks
  - perm R = 1..8 (4 random blocks each) against ref.permute(block, R);
  - packets for a = 2, 3, 4, 5, 8 rounds per step (4 random key/nonce each):
    the state after premix + step(0x71) and the tag of seal(key, nonce, "", "")
    against ref, with ref.PROFILES["normal"] set to (a, b"PLQ4-n08")
    (a = 8 is the unmodified profile).
Exits non-zero on any mismatch.
Run from the repository root: python3 cryptanalysis/v04_targeted/check_ref.py build/v04t_dl3 ...
"""
import subprocess, sys
from struct import pack, unpack

sys.path.insert(0, "ref")
import plaque256_ref as ref  # noqa: E402

ORIG = dict(ref.PROFILES)


def s1_ref(key, nonce, a):
    raw = bytearray(b"PLQ4-n08" + bytes(8) + nonce + bytes(4) + key)
    s = bytearray(pack("<16I", *ref.premix(unpack("<16I", raw))))
    s[60] ^= 0x71
    return list(unpack("<16I", ref.permute(bytes(s), a)))


def check(binary):
    out = subprocess.run([binary, "--dump"], check=True, capture_output=True, text=True).stdout
    n_perm = n_pkt = bad = 0
    seen_a = set()
    for line in out.splitlines():
        f = line.split()
        if f[0] == "perm":
            R = int(f[1]); x = [int(v, 16) for v in f[2:18]]; y = [int(v, 16) for v in f[18:34]]
            bad += list(unpack("<16I", ref.permute(pack("<16I", *x), R))) != y
            n_perm += 1
        elif f[0] == "packet":
            a = int(f[1]); v = [int(t, 16) for t in f[2:]]
            key = pack("<8I", *v[0:8]); nonce = pack("<3I", *v[8:11])
            s1, tag = v[11:27], pack("<8I", *v[27:35])
            ref.PROFILES["normal"] = (a, b"PLQ4-n08")
            try:
                ct, want = ref.seal(key, nonce, b"", b"")
            finally:
                ref.PROFILES.clear(); ref.PROFILES.update(ORIG)
            bad += (s1_ref(key, nonce, a) != s1) + (want != tag)
            n_pkt += 1; seen_a.add(a)
    ok = bad == 0 and n_perm == 32 and n_pkt == 20 and seen_a == {2, 3, 4, 5, 8}
    print(f"{binary}: {n_perm} permutation vectors (R = 1..8), {n_pkt} packets (a = {sorted(seen_a)}, "
          f"S1 + tag): {'OK' if ok else 'MISMATCH'} ({bad} bad)")
    return ok


if __name__ == "__main__":
    r = [check(b) for b in sys.argv[1:]]
    sys.exit(0 if r and all(r) else 1)
