"""Bit-exact check of the v04_deep C harnesses against ref/plaque256_ref.py.

Runs `<binary> --dump` and checks
  - perm R = 1..8 (4 random blocks each) against ref.permute(block, R);
  - perm_inv(perm(x)) == x for those 32 blocks and 3072 more (R = 1..12),
    as reported by the binary ("inverse 0");
  - full multi-block AEAD seal: 60 packets with (|AD|, |PT|) in
    {(0,0),(1,0),(0,1),(31,33),(32,32),(64,96),(128,128),(100,200),(127,129),(255,1)}
    at R = 3, 4, 5, 8 with magic "PLQ4-n08", R = 8 with "PLQ4-x12" and
    R = 12 with "PLQ4-x12" (= profile extra_safe), ciphertext and tag against
    ref.seal with ref.PROFILES["normal"] set to (R, magic).
Exits non-zero on any mismatch.
Run from the repository root: python3 cryptanalysis/v04_deep/check_ref.py build/v04d_chain ...
"""
import subprocess, sys
from struct import pack, unpack

sys.path.insert(0, "ref")
import plaque256_ref as ref  # noqa: E402

ORIG = dict(ref.PROFILES)


def check(binary):
    out = subprocess.run([binary, "--dump"], check=True, capture_output=True, text=True).stdout
    n_perm = n_seal = bad = 0
    inv = None
    combos = set()
    for line in out.splitlines():
        f = line.split()
        if f[0] == "perm":
            R = int(f[1]); x = [int(v, 16) for v in f[2:18]]; y = [int(v, 16) for v in f[18:34]]
            bad += list(unpack("<16I", ref.permute(pack("<16I", *x), R))) != y
            n_perm += 1
        elif f[0] == "inverse":
            inv = int(f[1])
        elif f[0] == "seal":
            R = int(f[1]); magic = f[2].encode()
            key = bytes.fromhex(f[3]); nonce = bytes.fromhex(f[4])
            adl = int(f[5]); ad = bytes.fromhex(f[6][1:])
            ptl = int(f[7]); pt = bytes.fromhex(f[8][1:])
            ct = bytes.fromhex(f[9][1:]); tag = bytes.fromhex(f[10])
            assert len(ad) == adl and len(pt) == ptl and len(ct) == ptl
            ref.PROFILES["normal"] = (R, magic)
            try:
                want_ct, want_tag = ref.seal(key, nonce, ad, pt)
            finally:
                ref.PROFILES.clear(); ref.PROFILES.update(ORIG)
            if (R, magic) == (12, b"PLQ4-x12"):        # also the real profile name
                c2, t2 = ref.seal(key, nonce, ad, pt, "extra_safe")
                bad += (c2, t2) != (want_ct, want_tag)
            if (R, magic) == (8, b"PLQ4-n08"):
                c2, t2 = ref.seal(key, nonce, ad, pt)
                bad += (c2, t2) != (want_ct, want_tag)
            bad += (want_ct != ct) + (want_tag != tag)
            n_seal += 1; combos.add((R, magic))
    extra = ""
    if "symm" in binary:      # PractRand stream: 16 blocks at R = 4 and R = 8 against ref
        for R in (4, 8):
            got = subprocess.run([binary, "stream", str(R), "1024"], check=True, capture_output=True).stdout
            want = b""
            for ctr in range(16):
                w = [(0x9E3779B9 * (i + 1) + 0x1234567) & 0xFFFFFFFF for i in range(16)]
                w[0], w[1] = ctr & 0xFFFFFFFF, ctr >> 32
                want += ref.permute(pack("<16I", *w), R)
            bad += got != want
        extra = ", stream R = 4, 8 (16 blocks each)"
    ok = (bad == 0 and inv == 0 and n_perm == 32 and n_seal == 60 and len(combos) == 6)
    print(f"{binary}: {n_perm} permutation vectors (R = 1..8), inverse mismatches {inv}, "
          f"{n_seal} multi-block seals ({len(combos)} (R, magic) combos, CT + tag){extra}: "
          f"{'OK' if ok else 'MISMATCH'} ({bad} bad)")
    return ok


if __name__ == "__main__":
    r = [check(b) for b in sys.argv[1:]]
    sys.exit(0 if r and all(r) else 1)
