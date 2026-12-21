"""Run from the experiment folder with Unicorn, pyelftools and Capstone 5."""

from pathlib import Path
import csv, struct, sys, itertools
from m0 import CortexM0

if not __debug__:
    raise RuntimeError("Enable assertions")
base = Path(".")
root = Path(".")
sys.path.insert(0, str(base / "vectors"))
from check import records, LEGACY

raw = bytes.fromhex("649819a70f82e998214fb470c5adddc5") + b"".join(c + t for _, _, _, _, c, t in list(records(LEGACY))[-3:])


def measure(elf,shift):
    m = CortexM0(elf, ".")
    ctx, key, iv, ad, src, dst, tag, out, req, work = [m.RAM + 4096 * i for i in range(10)]

    src+=shift;dst+=shift;out+=shift;work+=shift
    def pat(n, k, b):
        return bytes((i * k + b) & 255 for i in range(n))

    plain = pat(1024, 31, 11)
    for p, x in [(key, pat(32, 13, 7)), (iv, pat(16, 29, 3)), (ad, pat(16, 7, 1)), (src, plain)]:
        m.write(p, x)
    pos = 0
    cycles = []
    stack = []
    for n in (0, 8, 64, 1024):
        for fn in ("seal","seal_inplace", "open_msg", "open_work", "open_private", "fallback", "inplace"):
            w = n if fn == "open_work" else 0
            m.write(
                req,
                struct.pack(
                    "<11I",
                    ctx,
                    key,
                    iv,
                    ad,
                    src if fn == "seal" else dst,
                    dst if fn == "seal" else out,
                    tag,
                    16,
                    n,
                    work if w else 0,
                    w,
                ),
            )
            m.call("init", req)
            if fn=="seal_inplace":
                m.write(dst, plain[:n] or bytes(1))
                m.write(req+20,struct.pack("<I",dst))
            if fn=="inplace": m.write(req+20,struct.pack("<I",dst))
            m.write(out,bytes([0xa5])*1024)
            r=m.call({"seal_inplace":"seal","inplace":"open_private","fallback":"open_work"}.get(fn,fn),req)
            assert m.cpu.reg_read(m.ar.UC_ARM_REG_R0) == 0
            if fn!="inplace": assert (m.read(dst, n) if n else b"") + m.read(tag, 16) == raw[pos : pos + n + 16]
            if fn=="inplace" and n: assert m.read(dst,n)==plain[:n]; m.write(dst,raw[pos:pos+n])
            elif n and fn not in ("seal","seal_inplace"):
                assert m.read(out, n) == plain[:n]
            print(Path(elf).parent.name,shift,n,fn,r["zero_wait_cycles_mul1"],r["zero_wait_cycles_mul32"],r["max_stack_bytes"],sep=",")
            cycles.append(r["zero_wait_cycles_mul1"])
            stack.append(r["max_stack_bytes"])
        pos += n + 16
    return m.flash_bytes, cycles, stack


print("variant,offset,bytes,op,cycles_mul1,cycles_mul32,stack")
for i in range(4):
 for shift in range(4): measure(f'build/lab/{i}/measured.elf',shift)
