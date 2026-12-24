"""Python reference for the research candidates V04_Y1, V04_Y2 and V04_Y2_XOR.
SPDX-License-Identifier: MIT

permute(block, rounds, variant) mirrors ref/plaque256_ref.permute with the
Y row (see cryptanalysis/V04_CANDIDATE_EVAL.md section 7). install(variant)
replaces plaque256_ref.permute, so plaque256_ref.seal/open_packet then use
the candidate. Since v0.4.0, ref/plaque256_ref.permute is V04_Y2 itself
(domain PLQ4); this module keeps the research variants for the reports.
"""
from pathlib import Path
from struct import pack, unpack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ref"))
import plaque256_ref as R  # noqa: E402

M = 0xFFFFFFFF
VARIANTS = ("V03", "V04_Y1", "V04_Y2", "V04_Y2_XOR")
_REF = R.permute


def ror(v, i):
    i &= 31
    return ((v >> i) | (v << (32 - i))) & M


def rev32(x):
    return int.from_bytes(x.to_bytes(4, "little"), "big")


def words(v, s, rounds):
    s = list(s)
    for r in range(rounds - 1, -1, -1):
        rows = []
        for j in range(4):
            a, b, c, d = s[4 * j:4 * j + 4]
            q = 65 + 4 * r + j
            k = (R.T[r & 7] + R.PHI * q) & M
            idx = lambda x: (((x ^ q) * R.PHI) & M) >> 27
            if v == "V03":
                a = a ^ d ^ q
                b = (b + ror((k + a + d) & M, idx(a))) & M
                c = c ^ b
            else:
                if v == "V04_Y1":
                    F = rev32((((rev32(d) + c + q) & M) * R.PHI) & M)
                elif v in ("V04_Y2", "V04_Y2_XOR"):
                    F = ror((k + d + c) & M, ((((d + c + q) & M) * R.PHI) & M) >> 27)
                else:
                    raise ValueError(v)
                a = (a + F) & M
                b = (b + ror((k + a + d) & M, idx(a))) & M
                c = ((c + rev32(b)) & M) ^ a if v == "V04_Y2_XOR" else (c + rev32(b) + a) & M
            d = d ^ ror((k + c + a) & M, idx(c))
            rows += [a, b, c, d]
        s = [rows[R.ORDER[i]] for i in range(16)]
    return s


def permute(block, rounds=8, variant="V03"):
    return pack("<16I", *words(variant, unpack("<16I", block), rounds))


def install(variant):
    """Make plaque256_ref (seal, open_packet, permute) use variant."""
    if variant == "V04_Y2":
        R.permute = _REF
    else:
        R.permute = lambda block, rounds=8: permute(block, rounds, variant)
    return R


# The V04_Y2 path must equal the committed v0.4 reference.
assert permute(bytes(range(64)), 8, "V04_Y2") == _REF(bytes(range(64)), 8)
