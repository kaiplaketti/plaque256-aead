"""Verify UF2 transport, ELF contents and the linked functions. No device I/O."""

from pathlib import Path
import hashlib, io, struct, sys

if not __debug__:
    raise SystemExit("Assertions required, omit -O")
D = Path(sys.argv[1])

from elftools.elf.elffile import ELFFile
import unicorn as u
from unicorn import arm_const as a

elf = ELFFile(io.BytesIO((D / "pico_160.elf").read_bytes()))
uf = (D / "pico_160.uf2").read_bytes()
assert len(uf) % 512 == 0
flash = 0x10000000
ram = 0x20000000
image = bytearray()
for i in range(len(uf) // 512):
    page = uf[i * 512 : (i + 1) * 512]
    assert struct.unpack_from("<8I", page) == (
        0x0A324655,
        0x9E5D5157,
        0x2000,
        flash + 256 * i,
        256,
        i,
        len(uf) // 512,
        0xE48BFF56,
    )
    assert struct.unpack_from("<I", page, 508)[0] == 0xAB16F30
    image.extend(page[32:288])
raw = (D / "pico_160.bin").read_bytes()
assert image[: len(raw)] == raw and 0 <= len(image) - len(raw) < 256
cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB | u.UC_MODE_MCLASS)
cpu.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_M0)
cpu.mem_map(flash, 0x20000)
cpu.mem_map(ram, 0x42000)
cpu.mem_map(0x30000000, 4096)
cpu.mem_write(flash, bytes(image))
for s in elf.iter_segments():
    if s.header.p_type == "PT_LOAD" and s.header.p_filesz:
        pos = s.header.p_paddr - flash
        assert pos >= 0 and image[pos : pos + s.header.p_filesz] == s.data()
        cpu.mem_write(s.header.p_vaddr, s.data())
print(
    "RP2040 UF2, BIN and ELF loads match", len(uf) // 512, "pages", hashlib.sha256(uf).hexdigest()
)
symbols = {s.name: s.entry.st_value for s in elf.get_section_by_name(".symtab").iter_symbols()}
addr = lambda name: symbols[name] & ~1
assert ram <= addr("series") < ram + 0x42000


def read(p, n):
    return bytes(cpu.mem_read(p, n))


payload = (D / "cores/measured.bin").read_bytes()
for sym, lo, hi in [("image_xip", flash, flash + 0x20000), ("image_ram", ram, ram + 0x42000)]:
    ptr = addr(sym)
    assert lo <= ptr < ptr + len(payload) <= hi
    assert read(ptr, len(payload)) == payload
print("XIP and RAM match measured.bin")
cpu.mem_map(0xE000E000, 4096)
r = lambda i: cpu.reg_read(a.UC_ARM_REG_R0 + i)


def setr(i, v):
    cpu.reg_write(a.UC_ARM_REG_R0 + i, v & 0xFFFFFFFF)


def string(p):
    return read(p, 192).split(b"\0")[0].decode("ascii")


output = []
serial = []


def render(fmt):
    args = []
    for i, typ in enumerate(re.findall(r"%[-\d]*([su])", fmt)):
        val = (
            r(i + 1)
            if i < 3
            else struct.unpack("<I", read(cpu.reg_read(a.UC_ARM_REG_SP) + 4 * (i - 3), 4))[0]
        )
        args.append(string(val) if typ == "s" else val)
    return fmt % tuple(args)


import re


def mock(machine, pc, size, func):
    v = 0
    if func == "clock_get_hz":
        v = 125000000
    elif func == "__wrap_memcpy":
        machine.mem_write(r(0), read(r(1), r(2)))
        v = r(0)
    elif func == "__wrap_memset":
        machine.mem_write(r(0), bytes([r(1) & 255]) * r(2))
        v = r(0)
    elif func == "__wrap_printf":
        fmt = string(r(0))
        serial.append(render(fmt))
        if fmt.startswith("VERIFY"):
            output.append(("verify", string(r(1)), string(r(2))))
        if fmt.startswith("160 RESULT"):
            output.append(("end", string(r(1))))
        if fmt.startswith("%-11s"):
            output.append(("row", string(r(1)), r(2)))
    elif func == "__wrap_puts":
        serial.append(string(r(0)) + "\n")
    elif func == "__wrap___aeabi_uidiv":
        v, rem = divmod(r(0), r(1))
        setr(1, rem)
    elif func.startswith("__wrap___aeabi_"):
        x = r(0) + (r(1) << 32)
        y = r(2) + (r(3) << 32)
        if func.endswith("uldivmod"):
            v, rem = divmod(x, y)
            setr(2, rem)
            setr(3, rem >> 32)
        else:
            v = x * y
        setr(1, v >> 32)
    setr(0, v)
    machine.reg_write(a.UC_ARM_REG_PC, machine.reg_read(a.UC_ARM_REG_LR))


for f in [
    "stdio_init_all",
    "clock_get_hz",
    "__wrap_memset",
    "__wrap_memcpy",
    "__wrap_printf",
    "__wrap_puts",
    "fflush",
    "__wrap___aeabi_uidiv",
    "__wrap___aeabi_uldivmod",
    "__wrap___aeabi_lmul",
    "xip_cache_invalidate_all",
]:
    cpu.hook_add(u.UC_HOOK_CODE, mock, f, addr(f), addr(f))
ticks = 0


def counter(machine, access, position, size, value, user_data):
    global ticks
    ticks += 1
    machine.mem_write(
        position, struct.pack("<I", (-ticks * (2 if ticks <= 4000 else 10000)) & 0xFFFFFF)
    )


cpu.hook_add(u.UC_HOOK_MEM_READ, counter, None, 0xE000E018, 0xE000E018)
cpu.reg_write(a.UC_ARM_REG_SP, ram + 0x42000)
cpu.reg_write(a.UC_ARM_REG_XPSR, 1 << 24)
# main waits for a serial command after each run (examples/pico/main.c)
cpu.emu_start(addr("main") | 1, addr("stdio_getchar_timeout_us"), timeout=90000000)
assert cpu.reg_read(a.UC_ARM_REG_PC) == addr("stdio_getchar_timeout_us")
if len(sys.argv) == 4:
    profile, fast = sys.argv[2:]
    mode = "Fast" if fast == "ON" else "Compact"
    assert any(f"v0.4.0 {profile} {mode} |" in line for line in serial), serial[:3]
    assert len(payload) <= (6700 if fast == "ON" else 4150)  # v0.4 limits
    print(profile, mode, "packet image", len(payload), "bytes")
print(serial[-1].strip())
assert output[-1] == ("end", "PASS") and len(output) == 31, output
assert all(x[0] == "verify" and x[2] == "PASS" for x in output[:6])
assert len(set(output[6:-1])) == 24
assert ticks == 4000 + 24 * 2 * 64 * 2
print(
    "Full main loop with mocked Pico SDK I/O and counter PASS, 6 verification lines, 24 timing rows"
)
for i, name in enumerate(
    ["XIP-open", "XIP-work", "XIP-private", "RAM-open", "RAM-work", "RAM-private"]
):
    rows = list(struct.iter_unpack("<5I", read(addr("times") + 80 * i, 80)))
    assert all(0 < u[4] <= 168 for u in rows), (name, rows)
    print(name, "emulated stack watermark for 0 / 8 / 64 / 1024 B", *[u[4] for u in rows])
