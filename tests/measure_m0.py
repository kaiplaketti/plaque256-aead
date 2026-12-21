"""Model direct M0 calls on zero-wait memory. Run with build/m0 or build/m0-fast."""
import csv
import subprocess
import sys
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR
from test_m0 import (AD, CT, CTX, DST, IV, KEY, OUT, PT, SP, TAG, WORK, Board, seal)


def costs(image):
    result = {}
    dis = subprocess.check_output(["arm-none-eabi-objdump", "-d", image], text=True)
    for line in dis.splitlines():
        p = line.split("\t")
        if len(p) < 4:
            continue
        op = p[2].split(".")[0]
        if op in ("push", "pop", "stmia", "ldmia"):
            count = p[3].split("{")[1].count(",") + 1
            cost = 1 + count + 2 * ("pc" in p[3])
        elif op.startswith(("ldr", "str")):
            cost = 2
        elif op == "bl":
            cost = 4
        elif op in ("b", "bx"):
            cost = 3
        elif op.startswith("b") and op not in ("bics", "bic"):
            cost = -1  # 1 cycle plus 2 if next PC is not fall-through
        else:
            cost = 1
        result[int(p[0].strip(" :"), 16)] = cost, op == "muls"
    return result


class Trace:
    def __init__(self, board):
        self.entry = board.fn["map119"] & ~1
        self.ops = costs(OUT / "library.elf")
        self.reset()
        board.cpu.hook_add(UC_HOOK_CODE, self.step)

    def reset(self):
        self.cycles = self.ins = self.mul = self.fall = 0
        self.low = SP
        self.return_pc = None
        self.core = self.calls = 0

    def step(self, cpu, pc, size, data):
        # Include the return instruction in map119, charge BL to its caller.
        if pc == self.return_pc:
            self.return_pc = None
        if pc == self.entry:
            self.return_pc = cpu.reg_read(UC_ARM_REG_LR) & ~1
            self.calls += 1
        before = self.cycles
        cost, mul = self.ops[pc]
        if self.fall and self.fall != pc:
            self.cycles += 2
        self.fall = pc + size if cost < 0 else 0
        self.cycles += abs(cost)
        if self.return_pc is not None:
            self.core += self.cycles - before
        self.mul += mul
        self.ins += 1
        self.low = min(self.low, cpu.reg_read(UC_ARM_REG_SP))


def run():
    b = Board(OUT / "library.elf")
    trace = Trace(b)
    w = csv.writer(sys.stdout, lineterminator="\n")
    w.writerow("profile bytes op instructions cycles_mul1 cycles_mul32 sp_bytes watermark calls core_mul1 other_mul1".split())
    key, iv, ad = (bytes(range(size)) for size in (32, 12, 16))
    for rounds, profile in ((8, "normal"), (12, "extra_safe")):
        for n in (0, 8, 64, 1024):
            pt = bytes(i & 255 for i in range(n))
            ct, tag = seal(key, iv, ad, pt, profile)
            b.inputs(key, iv, pt, ad)
            assert b.call("plaque256_init_ex", CTX, KEY, 0, 0, rounds) == 0
            for op in ("seal", "open", "open_work", "open_private", "open_take"):
                enc = op == "seal"
                extra = {"open_work": (WORK, n), "open_take": (n,)}.get(op, ())
                b.write(DST, b"X" * n)
                trace.reset()
                rc = b.call("plaque256_" + op, CTX, IV, AD, 16, PT if enc else CT,
                            n, CT if enc else DST, TAG, *extra)
                assert rc == (DST if op == "open_take" else 0)
                assert b.read(TAG, 16) == tag and b.read(CT, n) == ct
                if not enc:
                    assert b.read(DST, n) == pt
                assert b.watermark(0xa5) <= SP - trace.low <= 168
                w.writerow([profile, n, op, trace.ins, trace.cycles,
                            trace.cycles + 31 * trace.mul, SP - trace.low, b.watermark(0xa5),
                            trace.calls, trace.core, trace.cycles - trace.core])


if __name__ == "__main__":
    run()
