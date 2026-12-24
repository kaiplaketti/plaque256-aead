"""Unicorn checks for the research builds of V04_Y1 / V04_Y2 (src/v04).
SPDX-License-Identifier: MIT

  python -B cryptanalysis/v04_m0/check_v04.py m0 build/m0-v04y1 1   # Compact or Fast
  python -B cryptanalysis/v04_m0/check_v04.py m4 build/m4-v04y1 1
  python -B cryptanalysis/v04_m0/check_v04.py count-m0|count-m4 DIR 0   # counts only, any build (0 = V03)

Run through `make m0|m0-fast|check-m4 PLAQUE256_V04=1|2`. The v0.3 KAT
files do not apply, so the expected values come from ref_v04.py, which is
checked first against cryptanalysis/v04_redteam (`stream V R 64`) when that
binary exists. Checks:
  - the committed Compact bodies equal gen_compact.py output;
  - map119 == reference for 1024 states at R = 8 and 12, stack <= 32 B
    (M0) or 36 B (M4, push r4-r11, lr as in src/plaque256_m4.S);
  - r1, r2, r3, ip and lr are zero after map119 (r4..r11 restored);
  - identical PC and memory-address traces for 16 inputs at R = 8 and 12;
  - M0 only: the v0.3 packet tests of tests/test_m0.py that take their
    expected values from plaque256_ref.seal (now the candidate): empty
    packet, open_take arguments, stack paths, multi-block boundaries, and
    the RP2040 image open/work/private;
  - instruction count and cycle model (ldr/str 2, push/pop 1+n, taken
    branch 2, other 1) of map119 at R = 8 and 12. The cycle model is the
    Cortex-M0 one; for M4 only the instruction count is meaningful.
"""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
mode, out, v = sys.argv[1], Path(sys.argv[2]), int(sys.argv[3])
VARIANT = ("V03", "V04_Y1", "V04_Y2", "V04_Y2_XOR")[v]
sys.path.insert(0, str(HERE))
import ref_v04  # noqa: E402

ref_v04.install(VARIANT)
sys.argv = ["test_m0", str(out)]
sys.path.insert(0, str(ROOT / "tests"))
import test_m0 as T  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs  # noqa: E402
from unicorn import UC_HOOK_CODE  # noqa: E402
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_R1, UC_ARM_REG_R2,  # noqa: E402
                               UC_ARM_REG_R3, UC_ARM_REG_R12, UC_CPU_ARM_CORTEX_M4)


class Board(T.Board):
    """test_m0.Board, but argument registers a call does not set start at 0
    (tests/test_m0 calls plaque256_init(ctx, key) with the 64-bit `used`
    in r2:r3 left from the previous call)."""
    def call(self, name, *args, fill=0xA5):
        for i in range(len(args), 4):
            self.cpu.reg_write(T.UC_ARM_REG_R0 + i, 0)
        return super().call(name, *args, fill=fill)


def direct_m4(b):
    # As test_m0.direct_core; the M4 frame pushes r4-r11, lr (36 B).
    for rounds in (8, 12):
        for i in range(1024):
            block = hashlib.sha512(struct.pack("<I", i)).digest()
            b.write(T.PT, block)
            b.call("map119", T.PT, rounds)
            assert b.read(T.PT, 64) == ref_v04.R.permute(block, rounds), (rounds, i)
            assert b.watermark(0xa5) <= 36
    print("M4 map119 vs Python: 1024 states per profile PASS, stack <= 36 B")


def check_ref():
    exe = ROOT / "cryptanalysis" / "v04_redteam"
    if not exe.exists():
        print("ref_v04 vs v04_redteam: NOT RUN (binary missing)")
        return
    for R in (8, 12):
        got = subprocess.run([str(exe), "stream", VARIANT, str(R), "64"], capture_output=True,
                             check=True).stdout
        st = [(ref_v04.R.PHI * (i + 1) + 0x1234567) & ref_v04.M for i in range(16)]
        st[0] = st[1] = 0
        assert list(struct.unpack("<16I", got)) == ref_v04.words(VARIANT, st, R), R
    print(f"ref_v04 {VARIANT} == v04_redteam stream at R = 8 and 12 PASS")


def check_generated():
    gen = subprocess.run([sys.executable, str(HERE / "gen_compact.py"), VARIANT, "clear"],
                         capture_output=True, text=True, check=True).stdout
    assert (ROOT / "src" / "v04" / f"plaque256_compact_y{v}.inc").read_text() == gen
    print(f"src/v04/plaque256_compact_y{v}.inc == gen_compact.py {VARIANT} clear PASS")


def clears(b):
    c = b.cpu
    for r in (8, 12):
        for i in range(4):
            c.reg_write(UC_ARM_REG_R12, 0xdeadbeef)
            b.write(T.PT, hashlib.sha512(b"clear" + bytes([r, i])).digest())
            b.call("map119", T.PT, r)
            regs = [c.reg_read(x) for x in (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                            UC_ARM_REG_R12, UC_ARM_REG_LR)]
            assert regs == [0] * 5, (r, i, [hex(x) for x in regs])
    print("map119 returns with r1, r2, r3, ip, lr = 0 (r4..r11 restored) PASS")


def counts(b):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    trace = []
    h = b.cpu.hook_add(UC_HOOK_CODE, lambda cpu, pc, size, d: trace.append((pc, size)))
    res = []
    for r in (8, 12):
        trace.clear()
        b.write(T.PT, bytes(64))
        b.call("map119", T.PT, r)
        cyc = 0
        for pc, size in trace:
            ins = next(md.disasm(bytes(b.read(pc, size)), pc))
            m = ins.mnemonic
            if m.startswith(("ldr", "str")):
                cyc += 2
            elif m in ("push", "pop", "push.w", "pop.w"):
                cyc += 1 + ins.op_str.count(",") + 1
            elif m.startswith("b") and m not in ("bic", "bics"):
                cyc += 2
            else:
                cyc += 1
        res.append((len(trace), cyc))
    b.cpu.hook_del(h)
    print(f"{VARIANT} {mode} map119 instructions R=8: {res[0][0]} (cycle model {res[0][1]}) | "
          f"R=12: {res[1][0]} (cycle model {res[1][1]})")


if mode.startswith("count-"):
    model = UC_CPU_ARM_CORTEX_M4 if mode == "count-m4" else T.UC_CPU_ARM_CORTEX_M0
    counts(Board(out / "library.elf", model))
    raise SystemExit(0)
check_ref()
check_generated()
if mode == "m0":
    board = Board(out / "library.elf")
    T.direct_core(board)
    clears(board)
    T.take_arguments(board)
    T.empty_packet(board)
    T.stack_paths(board)
    T.packet_boundaries(board)
    T.check_trace(board)
    T.measured(Board(out / "measured.elf"))
    counts(Board(out / "library.elf"))
elif mode == "m4":
    board = Board(out / "library.elf", UC_CPU_ARM_CORTEX_M4)
    direct_m4(board)
    clears(board)
    T.check_trace(board)
    counts(Board(out / "library.elf", UC_CPU_ARM_CORTEX_M4))
else:
    raise SystemExit("mode must be m0 or m4")
print(f"{VARIANT} {mode} {out}: ALL PASS")
