"""Build and measure generated Compact map119 variants in Unicorn (Cortex-M0).
SPDX-License-Identifier: MIT

  .venv/bin/python cryptanalysis/v04_m0/measure.py [--clear] V03 V04_Y1 V04_Y2
  (--clear also requires r1..r3 and ip to be zero on return)

For each variant:
  1. gen_compact.py -> build/v04_m0/<v>.S, assembled and linked at 0x1000.
  2. A Python reference is checked against cryptanalysis/v04_redteam
     (`stream V 8 64` and `stream V 12 64`, the counter-0 state).
  3. map119 is run in Unicorn for R = 8 and 12 on 4 random states; output
     must equal the reference.
  4. Instruction count, cycle model (ldr/str 2, push/pop 1+n, taken branch 2,
     other 1; the model of the v0.3 measurements), function size, peak stack.
  5. The PC trace and the memory-address trace must be identical for two
     different inputs.
"""
import os
import random
import struct
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R3, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_M0)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
OUT = os.path.join(ROOT, 'build', 'v04_m0')
M = 0xFFFFFFFF
PHI = 0x9E3779B9
T = (0x077CB531, 0xFB98B520, 0xA360AE4F, 0x65A9F710, 0x98F95DA0, 0x72DF5310, 0xEF89ACA0, 0x05193ADF)
ORDER = (7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9)
CODE, STATE, STACK_TOP, RET = 0x1000, 0x20000000, 0x20010000, 0x3000


def ror(v, i):
    i &= 31
    return ((v >> i) | (v << (32 - i))) & M


def rev32(x):
    return int.from_bytes(x.to_bytes(4, 'little'), 'big')


def perm(v, s, R):
    s = list(s)
    for r in range(R - 1, -1, -1):
        rows = []
        for j in range(4):
            a, b, c, d = s[4 * j:4 * j + 4]
            q = 65 + 4 * r + j
            k = (T[r & 7] + PHI * q) & M
            idx = lambda x: (((x ^ q) * PHI) & M) >> 27
            if v == 'V03':
                a = a ^ d ^ q
                b = (b + ror((k + a + d) & M, idx(a))) & M
                c = c ^ b
            else:
                if v == 'V04_Y1':
                    u = (rev32(d) + c + q) & M
                    F = rev32((u * PHI) & M)
                else:
                    u = (d + c + q) & M
                    F = ror((k + d + c) & M, ((u * PHI) & M) >> 27)
                a = (a + F) & M
                b = (b + ror((k + a + d) & M, idx(a))) & M
                c = ((c + rev32(b)) & M) ^ a if v == 'V04_Y2_XOR' else (c + rev32(b) + a) & M
            d = d ^ ror((k + c + a) & M, idx(c))
            rows += [a, b, c, d]
        s = [rows[ORDER[i]] for i in range(16)]
    return s


def check_ref(v):
    exe = os.path.join(ROOT, 'cryptanalysis', 'v04_redteam')
    for R in (8, 12):
        out = subprocess.run([exe, 'stream', v, str(R), '64'], capture_output=True, check=True).stdout
        st = [(PHI * (i + 1) + 0x1234567) & M for i in range(16)]
        st[0] = st[1] = 0
        if list(struct.unpack('<16I', out)) != perm(v, st, R):
            raise SystemExit(f'{v}: Python reference != v04_redteam at R={R}')


def build(v, clear):
    os.makedirs(OUT, exist_ok=True)
    src = os.path.join(OUT, f'{v}{"_clear" if clear else ""}.S')
    with open(src, 'w') as f:
        subprocess.run([sys.executable, os.path.join(ROOT, 'cryptanalysis', 'v04_m0', 'gen_compact.py'), v]
                       + (['clear'] if clear else []), stdout=f, check=True)
    obj, elf = src[:-2] + '.o', src[:-2] + '.elf'
    subprocess.run(['arm-none-eabi-gcc', '-mcpu=cortex-m0plus', '-mthumb', '-c', '-Wa,--fatal-warnings',
                    src, '-o', obj], check=True)
    subprocess.run(['arm-none-eabi-ld', '-Ttext=0x1000', '-e', 'map119', obj, '-o', elf], check=True)
    nm = subprocess.run(['arm-none-eabi-nm', '-S', elf], capture_output=True, text=True, check=True).stdout
    sym = [l.split() for l in nm.splitlines() if l.endswith(' map119')][0]
    size = int(subprocess.run(['arm-none-eabi-size', '-A', obj], capture_output=True, text=True,
                              check=True).stdout.split('.text.map119')[1].split()[0])
    binf = elf + '.bin'
    subprocess.run(['arm-none-eabi-objcopy', '-O', 'binary', elf, binf], check=True)
    return int(sym[0], 16), size, open(binf, 'rb').read()


def run(code, entry, state, R, trace=None):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M0)
    uc.mem_map(0, 0x10000)
    uc.mem_map(0x20000000, 0x20000)
    uc.mem_write(CODE, code)
    uc.mem_write(STATE, struct.pack('<16I', *state))
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.mem_write(STACK_TOP - 0x400, b'\xa5' * 0x400)
    uc.reg_write(UC_ARM_REG_R0, STATE)
    uc.reg_write(UC_ARM_REG_R1, R)
    uc.reg_write(UC_ARM_REG_LR, RET | 1)
    pcs, mem = [], []
    uc.hook_add(UC_HOOK_CODE, lambda u, a, s, d: pcs.append((a, s)))
    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, lambda u, acc, a, s, val, d: mem.append((acc, a)))
    uc.emu_start(entry | 1, RET)
    out = list(struct.unpack('<16I', uc.mem_read(STATE, 64)))
    stack = uc.mem_read(STACK_TOP - 0x400, 0x400)
    used = next((0x400 - i for i in range(0x400) if stack[i] != 0xa5), 0)
    return out, pcs, mem, used, uc


def cycles(uc, pcs):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    c = 0
    for pc, size in pcs:
        ins = next(md.disasm(bytes(uc.mem_read(pc, size)), pc))
        m = ins.mnemonic
        if m.startswith(('ldr', 'str')):
            c += 2
        elif m in ('push', 'pop'):
            c += 1 + ins.op_str.count(',') + 1
        elif m.startswith('b') and m not in ('bic', 'bics'):
            c += 2
        else:
            c += 1
    return c


def main():
    rnd = random.Random(0x20261224)
    clear = '--clear' in sys.argv
    for v in [a for a in sys.argv[1:] if not a.startswith('--')]:
        check_ref(v)
        entry, size, code = build(v, clear)
        res = {}
        for R in (8, 12):
            ok = True
            traces = []
            for t in range(4):
                st = [rnd.getrandbits(32) for _ in range(16)]
                out, pcs, mem, used, uc = run(code, entry, st, R)
                ok &= out == perm(v, st, R)
                if clear:
                    ok &= all(uc.reg_read(rg) == 0 for rg in (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12))
                traces.append((pcs, mem))
            ct = all(tr == traces[0] for tr in traces[1:])
            res[R] = (len(pcs), cycles(uc, pcs), used, ok, ct)
        print(f'{v + (" +clear" if clear else ""):14s} .text.map119 {size} B | R=8: {res[8][0]} instr, ~{res[8][1]} cyc, stack {res[8][2]} B, '
              f'output {"OK" if res[8][3] else "WRONG"}, PC+address trace {"identical" if res[8][4] else "DIFFERS"} | '
              f'R=12: {res[12][0]} instr, ~{res[12][1]} cyc, output {"OK" if res[12][3] else "WRONG"}, '
              f'trace {"identical" if res[12][4] else "DIFFERS"}')


if __name__ == '__main__':
    main()
