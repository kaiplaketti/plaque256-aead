"""Run linked Thumb code with Unicorn. Checks functionality, not wall-clock cycles."""

import csv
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
from check import records, LWC, LEGACY

sys.path.insert(0, str(ROOT / "examples/pico"))
from build_image import GOLDEN

if not __debug__:
    raise RuntimeError("test_m0 requires Python assertions")
OUT = Path(sys.argv[1])
RAM = 0x20000000
SP = RAM + 0x1F000
FLASH = 0x10000000
RETURN = FLASH + 0xF000
CTX, KEY, IV, AD, PT, CT, DST, TAG, WORK, PACKET = [RAM + i * 4096 for i in range(10)]
SAVED = [0x12340000 + i for i in range(8)]
EXPECTED_CORE = "eb949654a41afc8aafd0319a94a9823a56cf6f49a11cddb33cc9697a255264f8"


class Board:
    def __init__(self, path):
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M0)
        cpu.mem_map(FLASH, 65536, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_map(RAM, 131072)
        self.read, self.write = cpu.mem_read, cpu.mem_write
        with path.open("rb") as f:
            elf = ELFFile(f)
            self.fn = {
                s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()
            }
            for name, addr in list(self.fn.items()):
                if name.startswith("plaque256_r_"):
                    self.fn[name.replace("plaque256_r_", "plaque256_", 1)] = addr
            for section in elf.iter_sections():
                if section["sh_flags"] & 2 and section.data_size:
                    self.write(section["sh_addr"], section.data())
        core = self.read(self.fn["map119"] & ~1, 696)
        assert hashlib.sha256(core).hexdigest() == EXPECTED_CORE, "155C core mismatch"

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
        c.emu_start(self.fn[name] | 1, RETURN, count=1000000)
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
    for path in (LWC, LEGACY):
        for k, iv, pt, ad, ct, tag in records(path):
            offset = cases % 4
            n = len(pt)
            b.inputs(k, iv, pt, ad, offset)
            assert call("init", CTX, KEY + offset, 0, 0) == 0
            base = (CTX, IV + offset, AD + offset, len(ad))
            assert call("seal", *base, PT + offset, n, CT + offset, TAG + offset) == 0
            assert b.read(CT + offset, n) == ct and b.read(TAG + offset, 16) == tag
            for method in ("open", "open_private", "open_work", "open_take"):
                b.write(DST + offset, b"X" * (n + 1))
                b.write(WORK + offset, b"Y" * (n + 1))
                extra = {"open_work": (WORK + offset, n), "open_take": (n,)}.get(method, ())
                rc = call(method, *base, CT + offset, n, DST + offset, TAG + offset, *extra)
                assert rc == (DST + offset if method == "open_take" else 0)
                assert b.read(DST + offset, n + 1) == pt + b"X"
                if method == "open_work":
                    assert b.read(WORK + offset, n + 1) == bytes(n) + b"Y"
            b.write(TAG + offset, bytes([tag[0] ^ 1]))
            assert call("open", *base, CT + offset, n, DST + offset, TAG + offset) == 0xFFFFFFFF
            assert b.read(DST + offset, n) == bytes(n)
            call("forget", CTX)
            assert b.read(CTX, 104) == bytes(104)
            cases += 1
    assert cases == 1103
    print("M0 Thumb: 1103 KAT, all seven API functions, rejection, ABI PASS")


def empty_packet(b):
    k, iv, pt, ad, ct, tag = list(records(LEGACY))[-3]
    b.inputs(k, iv, pt, ad)
    assert b.call("plaque256_init", CTX, KEY) == 0
    base = (CTX, IV, AD, len(ad))
    assert b.call("plaque256_seal", *base, 0, 0, 0, TAG) == 0
    assert b.read(TAG, 16).hex() == "649819a70f82e998214fb470c5adddc5"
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
    b.write(CT, ct)
    b.write(TAG, tag)
    for dst, cap in ((WORK, len(pt)-1), (CT, len(pt)), (CT+1, len(pt)), (0, len(pt))):
        assert b.call("plaque256_open_take", *base, CT, len(pt), dst, TAG, cap) == 0
        assert b.read(CT, len(ct)) == ct
    print("Empty packet success/rejection <=168 B and take argument checks PASS")


def measured(b):
    packets = []
    k, iv, pt, ad, ct, tag = list(records(LEGACY))[-3]
    packets.append((k, iv, b"", ad, b"", bytes.fromhex("649819a70f82e998214fb470c5adddc5")))
    packets.extend(list(records(LEGACY))[-3:])
    for k, iv, pt, ad, ct, tag in packets:
        n = len(pt)
        b.inputs(k, iv, pt if n else b"\x00", ad)
        if n:
            b.write(CT, ct)
        b.write(TAG, tag)
        sizes = []
        for method in ("open_msg", "open_work", "open_private"):
            work = WORK if method == "open_work" and n else 0
            src = CT if n else 0
            dst = DST if n else 0
            b.write(
                PACKET,
                struct.pack(
                    "<11I", CTX, KEY, IV, AD, src, dst, TAG, len(ad), n, work, n if work else 0
                ),
            )
            assert b.call("init", PACKET) == 0
            used = []
            for fill in (0x5A, 0xA5):
                if n:
                    b.write(DST, b"X" * n)
                    b.write(CT, ct)
                b.write(TAG, tag)
                rc = b.call(method, PACKET, fill=fill)
                assert rc == 0 and (not n or b.read(DST, n) == pt)
                used.append(b.watermark(fill))
            sizes.append(max(used))
        assert max(sizes) <= 168, (n, sizes)
        if hashlib.sha256((OUT / "measured.bin").read_bytes()).hexdigest() == GOLDEN:
            assert sizes == ([160, 160, 152] if n else [152, 160, 152]), (n, sizes)
        if n:
            for method, dest, limit in (("open_work", DST, 168), ("open_private", CT, 168)):
                b.write(CT, ct)
                b.write(PACKET, struct.pack("<11I", CTX, KEY, IV, AD, CT, dest, TAG, len(ad), n, 0, 0))
                assert b.call("init", PACKET) == 0
                assert b.call(method, PACKET) == 0 and b.read(dest, n) == pt
                assert b.watermark(0xA5) <= limit
            b.write(PACKET, struct.pack("<11I", CTX, KEY, IV, AD, CT, DST, TAG, len(ad), n, 0, 1))
            assert b.call("open_work", PACKET) == 0xfffffffe
        print(f"RP2040 image: {n} B open/work/private PASS, stack writes {sizes} B")


def permutation(b):
    b.write(PT, bytes(64))
    b.call("map119", PT)
    assert b.watermark(0xA5) == 32
    assert b.read(PT, 64).hex() == (
        "64ee1a6160ccf50a30c59b33ff488f571c88c553ed5d669ee4293d4775d37dc7"
        "f3301cb9d847f54111c551a3983cb1d969ded7dfc44cec82f19dc0643517f09f"
    )
    print("155C: exact 696-byte core, 32 B stack, known state PASS")
    if len(sys.argv) > 2:
        with open(sys.argv[2], newline="") as stream:
            rows = csv.reader(stream)
            next(rows)
            for i, (src, dst) in enumerate(rows, 1):
                b.write(PT, bytes.fromhex(src))
                b.call("map119", PT)
                assert b.read(PT, 64).hex() == dst, i
            assert i == 3075
            print(f"{i} archived permutation vectors PASS")


if __name__ == "__main__":
    board = Board(OUT / "library.elf")
    permutation(board)
    full_api(board)
    empty_packet(board)
    measured(Board(OUT / "measured.elf"))
