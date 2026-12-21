"""Count modeled Thumb cycles by class for one map119 call per profile.

Pass a linked library.elf path. Older main builds have a different map119
signature and are detected from their exported init symbols.
"""
import collections
from pathlib import Path
import subprocess
import sys

from unicorn import UC_HOOK_CODE
from measure_m0 import Board, PT, costs

GROUPS = {
    "memory": "ldr str ldmia stmia",
    "add_sub": "add adds sub subs",
    "xor": "eors",
    "index_rotate": "muls lsrs rors",
    "move": "mov movs",
    "control_stack": "push pop cmp beq bne bmi b bx",
}
GROUP = {op: name for name, ops in GROUPS.items() for op in ops.split()}


def measure(image):
    board = Board(image)
    timing = costs(image)
    names = {}
    for line in subprocess.check_output(["arm-none-eabi-objdump", "-d", image], text=True).splitlines():
        p = line.split("\t")
        if len(p) >= 4:
            names[int(p[0].strip(" :"), 16)] = p[2].split(".")[0]
    totals = collections.Counter()
    fall = None

    def step(cpu, pc, size, data):
        nonlocal fall
        cost, _ = timing[pc]
        if fall is not None and fall != pc:
            totals["control_stack"] += 2
        fall = pc + size if cost < 0 else None
        totals[GROUP.get(names[pc], "other")] += abs(cost)

    board.cpu.hook_add(UC_HOOK_CODE, step)
    for n in ((8, 12) if "plaque256_init_ex" in board.fn else (8,)):
        totals.clear()
        fall = None
        board.write(PT, bytes(64))
        board.call("map119", PT, n)
        print(image, n, dict(totals), "total", sum(totals.values()))


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        measure(Path(arg))
