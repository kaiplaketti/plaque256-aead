"""Mutation control for idverify.c (PREREG.md B4): copies the spec and, in the
first 20 S lines that have a Z word, turns the first Z into N ("difference is
nonzero"), which is false for that state.  `idverify states` on the mutated
spec must then report violations in those 20 states.
Usage: python3 mutate_spec.py SPEC OUT.  SPDX-License-Identifier: MIT"""
import sys

src, dst = sys.argv[1], sys.argv[2]
n = 0
with open(src) as f, open(dst, "w") as g:
    for line in f:
        if line.startswith("S ") and n < 20:
            head, sep, tail = line.partition(" | ")
            tok = head.split()
            for i in range(5, 21):
                if tok[i] == "Z":
                    tok[i] = "N"; n += 1
                    line = " ".join(tok) + sep + tail
                    break
        if line.startswith(("P ", "S ")):
            g.write(line)
print(f"mutated {n} states")
