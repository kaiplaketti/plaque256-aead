"""Run linked Thumb code with Unicorn. Checks functionality, not wall-clock cycles."""

import hashlib
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import (
    UC_ARM_REG_R0,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_SP,
    UC_CPU_ARM_CORTEX_M0,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vectors"))
from check import records, NORMAL, EXTRA

sys.path.insert(0, str(ROOT / "ref"))
from plaque256_ref import seal

if not __debug__:
    raise RuntimeError("test_m0 requires Python assertions")
OUT = Path(sys.argv[1])
RAM = 0x20000000
SP = RAM + 0x1F000
FLASH = 0x10000000
RETURN = FLASH + 0xF000
CTX, KEY, IV, AD, PT, CT, DST, TAG, WORK, PACKET = [RAM + i * 4096 for i in range(10)]
SAVED = [0x12340000 + i for i in range(8)]
TAGLEN = 32
PERM8 = (
    "550d873385d326581ba1244f692dec82d96f5ef35177d8a382cbd879530951c6"
    "ada87a260119ab5a9ad9648fbc573ad00ee83af5b9bce7aaeefd6d1a1585c353"
)
PERM12 = (
    "e9f8a6b58191595e7c09fe1811be615c83cf07304753b9a855b64da28fbc7abb"
    "97560e1d0553fc6cd0210d5ae020d712abd8179ef6055b99f2ababe8191a2af2"
)
DIRTY = 0xDEADBEEF


class Board:
    def __init__(self, path, model=UC_CPU_ARM_CORTEX_M0):
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.ctl_set_cpu_model(model)
        cpu.mem_map(FLASH, 65536, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_map(RAM, 131072)
        self.read, self.write = cpu.mem_read, cpu.mem_write
        with path.open("rb") as f:
            elf = ELFFile(f)
            self.fn = {
                s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()
            }
            for section in elf.iter_sections():
                if section["sh_flags"] & 2 and section.data_size:
                    self.write(section["sh_addr"], section.data())

    def call(self, name, *args, fill=0xA5):
        c = self.cpu
        self.write(SP - 4096, bytes([fill]) * 4096)
        c.reg_write(UC_ARM_REG_SP, SP)
        c.reg_write(UC_ARM_REG_LR, RETURN | 1)
        for i, v in enumerate(SAVED, 4):
            c.reg_write(UC_ARM_REG_R0 + i, v)
        for i, v in enumerate(args[:4]):
            c.reg_write(UC_ARM_REG_R0 + i, v)
        if len(args) > 4:
            self.write(SP, struct.pack("<" + "I" * len(args[4:]), *args[4:]))
        c.emu_start(self.fn[name] | 1, RETURN, count=4000000)
        assert c.reg_read(UC_ARM_REG_PC) == RETURN and c.reg_read(UC_ARM_REG_SP) == SP, name
        assert [c.reg_read(UC_ARM_REG_R0 + i) for i in range(4, 12)] == SAVED, name
        return c.reg_read(UC_ARM_REG_R0)

    def inputs(self, key, nonce, pt, ad, offset=0):
        for addr, value in ((KEY, key), (IV, nonce), (PT, pt), (AD, ad)):
            if value:
                self.write(addr + offset, value)

    def watermark(self, fill):
        return len(self.read(SP - 4096, 4096).lstrip(bytes([fill])))


def full_api(b):
    def call(fn, *args):
        return b.call("plaque256_" + fn, *args)

    cases = 0
    for path, rounds in ((NORMAL, 8), (EXTRA, 12)):
        for k, iv, pt, ad, ct, tag in records(path):
            offset = cases % 4
            n = len(pt)
            b.inputs(k, iv, pt, ad, offset)
            assert call("init_ex", CTX, KEY + offset, 0, 0, rounds) == 0
            base = (CTX, IV + offset, AD + offset, len(ad))
            assert call("seal", *base, PT + offset, n, CT + offset, TAG + offset) == 0
            assert b.read(CT + offset, n) == ct and b.read(TAG + offset, TAGLEN) == tag
            for method in ("open", "open_private", "open_work", "open_take"):
                b.write(DST + offset, b"X" * (n + 1))
                b.write(WORK + offset, b"Y" * (n + 1))
                extra = {"open_work": (WORK + offset, n), "open_take": (n,)}.get(method, ())
                rc = call(method, *base, CT + offset, n, DST + offset, TAG + offset, *extra)
                assert rc == (DST + offset if method == "open_take" else 0)
                assert b.read(DST + offset, n + 1) == pt + b"X"
                if method == "open_work":
                    assert b.read(WORK + offset, n + 1) == bytes(n) + b"Y"
            for pos in (0, TAGLEN - 1):
                b.write(TAG + offset, tag)
                b.write(TAG + offset + pos, bytes([tag[pos] ^ 1]))
                assert call("open", *base, CT + offset, n, DST + offset, TAG + offset) == 0xFFFFFFFF
                assert b.read(DST + offset, n) == bytes(n)
            call("forget", CTX)
            assert b.read(CTX, 48) == bytes(48)
            cases += 1
    assert cases == 2178
    print("Thumb: 2178 KAT, both profiles, all seven API functions, first/last tag byte rejection, ABI PASS")


def empty_packet(b):
    key, nonce, ad = bytes(range(32)), bytes(range(12)), bytes(range(16))
    pt = b""
    ct, tag = seal(key, nonce, ad, pt, "normal")
    b.inputs(key, nonce, pt, ad)
    assert b.call("plaque256_init", CTX, KEY) == 0
    base = (CTX, IV, AD, len(ad))
    assert b.call("plaque256_seal", *base, 0, 0, 0, TAG) == 0
    assert b.read(TAG, TAGLEN) == tag
    for bad in (False, True):
        if bad:
            b.write(TAG, b"X")
        for method, dst, extra in (("open", 0, ()), ("open_work", 0, (0, 0)),
                                   ("open_private", 0, ()), ("open_take", WORK, (0,))):
            for fill in (0xA5, 0x5A):
                rc = b.call("plaque256_" + method, *base, 0, 0, dst, TAG, *extra, fill=fill)
                expected = (0 if bad else WORK) if method == "open_take" else (0xffffffff if bad else 0)
                assert rc == expected, (method, rc)
                assert b.watermark(fill) <= 168, (method, b.watermark(fill))
    print("Empty packet success/rejection <=168 B and take argument checks PASS")


def measured(b):
    key, nonce, ad = bytes(range(32)), bytes(range(12)), bytes(range(16))
    for n in (8, 64, 1024):
        pt = bytes(i & 255 for i in range(n))
        ct, tag = seal(key, nonce, ad, pt, "normal")
        b.inputs(key, nonce, pt, ad)
        b.write(CT, ct)
        b.write(TAG, tag)
        sizes = []
        for method in ("open_msg", "open_work", "open_private"):
            work = WORK if method == "open_work" else 0
            b.write(
                PACKET,
                struct.pack(
                    "<11I", CTX, KEY, IV, AD, CT, DST, TAG, len(ad), n, work, n if work else 0
                ),
            )
            assert b.call("init", PACKET) == 0
            used = []
            for fill in (0x5A, 0xA5):
                b.write(DST, b"X" * n)
                assert b.call(method, PACKET, fill=fill) == 0 and b.read(DST, n) == pt
                used.append(b.watermark(fill))
            sizes.append(max(used))
            assert max(used) <= 168, (n, method, used)
        print(f"RP2040 image: {n} B open/work/private PASS, stack writes {sizes} B")


def stack_paths(b):
    peaks = {}
    for rounds in (8, 12):
        for offset in range(4):
            for n in (0, 1, 31, 32, 33, 64, 1024):
                an = 33 if offset else 16
                pt = bytes(i & 255 for i in range(n))
                b.inputs(bytes(range(32)), bytes(range(12)), pt, bytes(range(an)), offset)
                assert b.call("plaque256_init_ex", CTX, KEY+offset, 0, 0, rounds) == 0
                base = CTX, IV+offset, AD+offset, an
                ct, dst, tag, work = (addr+offset for addr in (CT, DST, TAG, WORK))
                assert b.call("plaque256_seal", *base, PT+offset, n, ct, tag) == 0
                peaks["seal"] = max(peaks.get("seal", 0), b.watermark(0xa5))
                ciphertext, mac = bytes(b.read(ct, n)), bytes(b.read(tag, TAGLEN))
                for method, out, extra in (
                    ("open_private", ct, ()), ("open_private", dst, ()),
                    ("open_work", dst, (0, 0)), ("open_work", ct, (0, 0)),
                    ("open_work", dst, (work, n)), ("open_work", ct, (work, n)),
                    ("open_take", dst, (n,)), ("open", ct, ()), ("open", dst, ()),
                ):
                    for bad in (False, True):
                        b.write(ct, ciphertext)
                        b.write(tag, bytes([mac[0] ^ bad]) + mac[1:])
                        fill = 0x5a if bad else 0xa5
                        rc = b.call("plaque256_" + method, *base, ct, n, out, tag, *extra, fill=fill)
                        want = (0 if bad else out) if method == "open_take" else (0xffffffff if bad else 0)
                        assert rc == want, (method, n, rc)
                        assert b.read(out, n) == (bytes(n) if bad else pt)
                        peaks[method] = max(peaks.get(method, 0), b.watermark(fill))
    print("M0 stack writes including aliases, NULL work and rejection:", peaks)
    assert max(peaks.values()) <= 168


def packet_boundaries(b):
    """Cover multi-block tails and independently aligned public buffers."""
    cases = 0
    key, iv = bytes(range(32)), bytes(range(12))
    for rounds, profile in ((8, "normal"), (12, "extra_safe")):
        for n in (7, 8, 15, 16, 33, 36, 47, 48, 63, 65, 68, 127, 1027):
            pt = bytes((i * 37 + n) & 255 for i in range(n))
            ad = bytes(range(48))
            ct, tag = seal(key, iv, ad, pt, profile)
            for x, y, z in ((0, 0, 0), (0, 1, 0), (1, 0, 2), (3, 2, 1)):
                b.inputs(key, iv, pt, ad, x)
                assert b.call("plaque256_init_ex", CTX, KEY+x, 0, 0, rounds) == 0
                base = (CTX, IV+x, AD+x, len(ad))
                # Encrypt in place. Check both ends of all variable-size writes.
                b.write(PT+x-1, b"L" + pt + b"R")
                assert b.call("plaque256_seal", *base, PT+x, n, PT+x, TAG+y) == 0
                assert b.read(PT+x-1, n+2) == b"L" + ct + b"R"
                assert b.read(TAG+y, TAGLEN) == tag
                for bad in (False, True):
                    b.write(TAG+y, bytes([tag[0] ^ bad]) + tag[1:])
                    for addr in (DST+y, WORK+z):
                        b.write(addr-1, b"L" + b"X"*n + b"R")
                    rc = b.call("plaque256_open_work", *base, PT+x, n, DST+y, TAG+y, WORK+z, n)
                    assert rc == (0xffffffff if bad else 0)
                    assert b.read(DST+y-1, n+2) == b"L" + (bytes(n) if bad else pt) + b"R"
                    assert b.read(WORK+z-1, n+2) == b"L" + bytes(n) + b"R"
                    assert b.watermark(0xa5) <= 168
                cases += 1
    print(f"Multi-block tails, independent alignment, copy and wipe bounds: {cases} PASS")


def check_trace(b):
    """Regression check only: compare instruction and data addresses, never data."""
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    events = []
    b.cpu.hook_add(UC_HOOK_CODE, lambda cpu, pc, size, data: events.append(pc))
    b.cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                   lambda cpu, kind, addr, size, val, data: events.append((kind, addr, size)))
    for r in (8, 12):
        for i in range(16):
            b.write(PT, hashlib.sha512(bytes([i])).digest())
            events.clear()
            b.call("map119", PT, r)
            if i == 0:
                reference = events.copy()
            assert events == reference, (r, i)
        print(f"map119 {r} rounds: identical PC and memory address traces for 16 inputs")


def direct_core(b, stack=32):
    from plaque256_ref import permute
    for rounds in (8, 12):
        for i in range(1024):
            block = hashlib.sha512(struct.pack("<I", i)).digest()
            b.write(PT, block)
            b.call("map119", PT, rounds)
            assert b.read(PT, 64) == permute(block, rounds), (rounds, i)
            assert b.watermark(0xa5) <= stack
    print(f"map119 vs Python: 1024 states per profile PASS, stack <= {stack} B")


def take_arguments(b):
    for rounds in (8, 12):
        assert b.call("plaque256_init_ex", CTX, KEY, 0, 0, rounds) == 0
        for work, capacity in ((0, 32), (CT, 32), (WORK, 31), (CT+1, 32), (TAG, 32)):
            before = bytes(b.read(CTX, 48))
            assert b.call("plaque256_open_take", CTX, IV, AD, 16, CT, 32,
                          work, TAG, capacity) == 0
            assert b.read(CTX, 48) == before
            assert b.watermark(0xa5) <= 168
    print("M0 open_take NULL, alias, short capacity and overlap rejection PASS")


def clears(b, asm_take=True):
    """Every assembly entry point returns with r1..r3 and ip zero; those that
    return with pop {pc} also clear lr (leaf bx lr paths keep the return
    address). The registers hold 0xDEADBEEF before each call."""
    from unicorn.arm_const import UC_ARM_REG_R12
    c = b.cpu

    def run(name, *args, lr_clear):
        if name not in b.fn:
            return 0
        for r in range(4):
            c.reg_write(UC_ARM_REG_R0 + r, DIRTY)
        c.reg_write(UC_ARM_REG_R12, DIRTY)
        b.call(name, *args)
        regs = [c.reg_read(UC_ARM_REG_R0 + r) for r in (1, 2, 3)] + [c.reg_read(UC_ARM_REG_R12)]
        assert regs == [0, 0, 0, 0], (name, [hex(x) for x in regs])
        lr = c.reg_read(UC_ARM_REG_LR)
        assert lr == 0 if lr_clear else lr in (0, RETURN | 1), (name, hex(lr))
        return 1

    n = 0
    for rounds in (8, 12):
        b.write(PT, hashlib.sha512(bytes([rounds])).digest())
        n += run("map119", PT, rounds, lr_clear=True)
    key, iv = bytes(range(32)), bytes(range(12))
    b.inputs(key, iv, bytes(range(64)), bytes(16))
    # plaque_seed marks a build with src/arch/cortex_m0/plaque256_ops.S
    # (elsewhere plaque256_copyout is the C function of the same name).
    ops = "plaque_seed" in b.fn
    n += ops and run("plaque_wipe64", CT, lr_clear=False)
    n += ops and run("plaque_inject", CT, KEY, lr_clear=False)
    for size in (0, 5, 16, 37):
        for off in (0, 1):
            n += ops and run("plaque_wipe_buffer", WORK + off, size, lr_clear=False)
            n += ops and run("plaque256_copyout", DST + off, PT, size, lr_clear=False)
    for dec in (0, 1):
        n += ops and run("plaque_block", CT, PT, DST, dec, lr_clear=False)
    for rounds in (8, 12):
        for off in (0, 1):
            b.write(IV + off, iv)
            n += ops and run("plaque_seed", CT, KEY, IV + off, rounds, lr_clear=False)
    if asm_take:   # src/arch/cortex_m0/plaque256_take.s (M0 builds); C on M4
        ct, tag = seal(key, iv, bytes(16), bytes(range(40)), "normal")
        b.write(CT, ct)
        b.write(TAG, tag)
        for work in (0, WORK):
            assert b.call("plaque256_init_ex", CTX, KEY, 0, 0, 8) == 0
            ok = run("plaque256_open_take", CTX, IV, AD, 16, CT, 40, work, TAG, 40,
                     lr_clear=not work)
            n += ok
    print(f"{n} assembly calls return with r1, r2, r3, ip = 0 (lr = 0 after pop {{pc}}) PASS")


def permutation(b, stack=32):
    b.write(PT, bytes(64))
    b.call("map119", PT, 8)
    assert b.watermark(0xA5) <= stack
    assert b.read(PT, 64).hex() == PERM8
    b.write(PT, bytes(64))
    b.call("map119", PT, 12)
    assert b.read(PT, 64).hex() == PERM12
    print("V2 countdown map119: 8- and 12-round zero-input vectors PASS")


if __name__ == "__main__":
    if "--m4" in sys.argv:
        from unicorn.arm_const import UC_CPU_ARM_CORTEX_M4
        m4 = Board(OUT / "library.elf", UC_CPU_ARM_CORTEX_M4)
        permutation(m4, 36)
        direct_core(m4, 36)
        clears(m4, asm_take=False)
        check_trace(m4)
        full_api(m4)
        sys.exit(0)
    board = Board(OUT / "library.elf")
    permutation(board)
    clears(board)
    direct_core(board)
    take_arguments(board)
    full_api(board)
    empty_packet(board)
    stack_paths(board)
    packet_boundaries(board)
    check_trace(board)
    measured(Board(OUT / "measured.elf"))
