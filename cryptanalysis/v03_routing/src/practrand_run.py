"""P2 PractRand runs (2026-12-23), new repo-bound stream definition.

Stream (src/practrand_stream.c, mode "perm" = koe164_keystream.c perm mode with
pi_tab and rounds as parameters): for counter c = 0, 1, 2, ...
  st[i] = 0x9e3779b9*(i+1) + 0x1234567 (mod 2^32), i = 0..15; st[0] = (u32)c; st[1] = (u32)(c>>32);
  st = map119_R(st) with routing pi_tab (countdown r = R-1..0, rc = 65+4r+j);
  output the 16 words little-endian (64 bytes).
This is NOT the stream of the earlier logs/practrand_r4/ logs (that generator is not in the repo).

  python practrand_run.py check            -> logs/handoff/practrand_check.json (exit 1 on mismatch)
  python practrand_run.py run NAME [...]   -> logs/handoff/practrand_<NAME>_r4.txt + .meta.json
Command per run:
  practrand_stream perm PI 4 5368709120 | RNG_test stdin64 -tlmin 256MB -tlmax 4GB
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
LOGD = os.path.join(HERE, "logs", "handoff")
GEN_SRC = os.path.join(HERE, "src", "practrand_stream.c")
RNG_TEST = os.path.expanduser("~/tools/PractRand-0.96/PractRand/RNG_test")
PR_ZIP = os.path.expanduser("~/tools/practrand_dl/PractRand_0.96.zip")
ROUNDS = 4
TOTAL = 5368709120  # 5 GiB > 4 GiB tlmax, as in EXP164
PI = {  # same pi_tab as HANDOFF_REPORT_2026-12-23.md section 3.3
    "current": [1, 6, 11, 12, 5, 10, 15, 0, 9, 14, 3, 4, 13, 2, 7, 8],
    "id0": [11, 2, 12, 5, 15, 6, 0, 9, 3, 10, 4, 13, 7, 14, 8, 1],
    "g2_best": [7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9],
}
REF_C = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
void map119(uint32_t s[16], unsigned rounds);
int main(int argc, char** argv){ unsigned R = atoi(argv[1]); unsigned long long n = strtoull(argv[2],0,10);
  for (unsigned long long c = 0; c < n; c++) { uint32_t st[16];
    for (int i = 0; i < 16; i++) st[i] = 0x9e3779b9u * (i + 1) + 0x1234567u;
    st[0] = (uint32_t)c; st[1] = (uint32_t)(c >> 32);
    map119(st, R); fwrite(st, 4, 16, stdout); } return 0; }
'''


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def sh(cmd):
    return subprocess.check_output(cmd, cwd=ROOT, text=True).strip()


def build():
    d = tempfile.mkdtemp()
    gen = os.path.join(d, "practrand_stream")
    subprocess.check_call(["gcc", "-O3", "-o", gen, GEN_SRC])
    return d, gen


def meta_base(gen):
    return {"git_head": sh(["git", "rev-parse", "HEAD"]),
            "git_dirty_files": sh(["git", "status", "--porcelain", "--untracked-files=no"]).splitlines(),
            "generator_source": "cryptanalysis/v03_routing/src/practrand_stream.c",
            "generator_source_sha256": sha(GEN_SRC), "generator_binary_sha256": sha(gen),
            "gcc": sh(["gcc", "--version"]).splitlines()[0],
            "runner_sha256": sha(__file__),
            "practrand_binary": RNG_TEST, "practrand_binary_sha256": sha(RNG_TEST),
            "practrand_zip_sha256": sha(PR_ZIP) if os.path.exists(PR_ZIP) else None,
            "stream_definition": __doc__.split("Stream")[1].split("This is NOT")[0].strip(),
            "not_comparable_note": "New repo-bound koe164 'perm' definition; not a direct comparison "
                                   "to the earlier logs/practrand_r4/ logs (their generator is not in the repo)."}


def check():
    d, gen = build()
    ref = os.path.join(d, "ref")
    open(os.path.join(d, "ref.c"), "w").write(REF_C)
    subprocess.check_call(["gcc", "-O2", "-o", ref, os.path.join(d, "ref.c"), os.path.join(ROOT, "src", "plaque256_perm.c")])
    res = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), **meta_base(gen), "checks": []}
    ok = True
    for R in (4, 8):
        for n in (1, 1000, 1 << 20):
            a = hashlib.sha256(subprocess.run([gen, "perm", ",".join(map(str, PI["current"])), str(R), str(64 * n)],
                                              capture_output=True, check=True).stdout).hexdigest()
            b = hashlib.sha256(subprocess.run([ref, str(R), str(n)], capture_output=True, check=True).stdout).hexdigest()
            res["checks"].append({"rounds": R, "counters": n, "bytes": 64 * n, "gen_sha256": a, "ref_sha256": b, "equal": a == b})
            ok &= a == b
    res["all_equal"] = ok
    json.dump(res, open(os.path.join(LOGD, "practrand_check.json"), "w"), indent=1)
    print(json.dumps(res["checks"], indent=1)); print("all_equal", ok)
    return ok


def run(name):
    chk = json.load(open(os.path.join(LOGD, "practrand_check.json")))
    d, gen = build()
    m = meta_base(gen)
    if not chk["all_equal"] or chk["generator_source_sha256"] != m["generator_source_sha256"] or chk["git_dirty_files"]:
        sys.exit("check not passed for this generator source on a clean tree; not running")
    pi = ",".join(map(str, PI[name]))
    cmd = f"practrand_stream perm {pi} {ROUNDS} {TOTAL} | RNG_test stdin64 -tlmin 256MB -tlmax 4GB"
    out = os.path.join(LOGD, f"practrand_{name}_r4.txt")
    t0 = time.time()
    with open(out, "w") as f:
        p1 = subprocess.Popen([gen, "perm", pi, str(ROUNDS), str(TOTAL)], stdout=subprocess.PIPE)
        p2 = subprocess.Popen([RNG_TEST, "stdin64", "-tlmin", "256MB", "-tlmax", "4GB"], stdin=p1.stdout, stdout=f,
                              stderr=subprocess.STDOUT)
        p1.stdout.close()
        rc2 = p2.wait(); rc1 = p1.wait()
    first = open(out).readline().strip()
    m.update({"name": name, "pi_tab": PI[name], "rounds": ROUNDS, "total_bytes_generated_max": TOTAL,
              "command": cmd, "practrand_version_line": first, "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
              "seconds": round(time.time() - t0, 1), "rng_test_exit": rc2, "generator_exit": rc1,
              "raw_log": os.path.relpath(out, ROOT)})
    json.dump(m, open(out.replace(".txt", ".meta.json"), "w"), indent=1)
    print(name, "done", m["seconds"], "s")


if __name__ == "__main__":
    if sys.argv[1] == "check":
        sys.exit(0 if check() else 1)
    for n in sys.argv[2:]:
        run(n)
