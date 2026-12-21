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
PERM8 = (
    "7e0743f0c25a6e54cd646505b50802189c0c0c3b9bce05c2acaab83d03f90ebb"
    "945e3d2de827e593c75ebfa6b708c1e24427f3a4fe4f7a3ad4ce37bbfadc4101"
)
PERM12 = (
    "7883f04daa0c13707228f48491f10321b624c1b0a44bfbf76c93f710aba6ed53"
    "2299551ecf91015501e046b262e859f430a79194a137a753ccd016e5b62c5508"
)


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
            assert b.read(CTX, 48) == bytes(48)
            cases += 1
    assert cases == 2178
    print("M0 Thumb: 2178 KAT, both profiles, all seven API functions, rejection, ABI PASS")


def empty_packet(b):
    key, nonce, ad = bytes(range(32)), bytes(range(12)), bytes(range(16))
    pt = b""
    ct, tag = seal(key, nonce, ad, pt, "normal")
    b.inputs(key, nonce, pt, ad)
    assert b.call("plaque256_init", CTX, KEY) == 0
    base = (CTX, IV, AD, len(ad))
    assert b.call("plaque256_seal", *base, 0, 0, 0, TAG) == 0
    assert b.read(TAG, 16) == tag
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


def permutation(b):
    b.write(PT, bytes(64))
    b.call("map119", PT, 8)
    assert b.watermark(0xA5) <= 32
    assert b.read(PT, 64).hex() == PERM8
    b.write(PT, bytes(64))
    b.call("map119", PT, 12)
    assert b.read(PT, 64).hex() == PERM12
    print("V2 countdown map119: 8- and 12-round zero-input vectors PASS")


if __name__ == "__main__":
    board = Board(OUT / "library.elf")
    permutation(board)
    full_api(board)
    empty_packet(board)
    measured(Board(OUT / "measured.elf"))
