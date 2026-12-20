#!/usr/bin/env python3
"""Deterministic Intel-UF2 writer for RP2040 (picotool-free) from ELF PT_LOAD segments."""

import struct
import sys
from elftools.elf.elffile import ELFFile

UF2_MAGIC0 = 0x0A324655
UF2_MAGIC1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_FAMILY_ID = 0x00002000
RP2040_FAMILY_ID = 0xE48BFF56
PAYLOAD = 256
FLASH_BASE = 0x10000000
FLASH_END = 0x11000000


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: elf_to_uf2.py <input.elf> <output.uf2>")
    pages = {}
    lo, hi = FLASH_END, FLASH_BASE
    with open(sys.argv[1], "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg.header.p_type != "PT_LOAD":
                continue
            addr = seg.header.p_paddr
            size = seg.header.p_filesz
            if size == 0 or not (FLASH_BASE <= addr < FLASH_END):
                continue
            data = seg.data()
            lo = min(lo, addr)
            hi = max(hi, addr + size)
            for i, b in enumerate(data):
                a = addr + i
                pg = (a - FLASH_BASE) & ~(PAYLOAD - 1)
                off = (a - FLASH_BASE) & (PAYLOAD - 1)
                pages.setdefault(pg, bytearray(b"\xff" * PAYLOAD))[off] = b

    if not pages:
        raise SystemExit("no flash PT_LOAD segments found")
    first = min(pages)
    last = max(pages)
    addrs = list(range(first, last + 1, PAYLOAD))
    with open(sys.argv[2], "wb") as out:
        for i, pg in enumerate(addrs):
            payload = bytes(pages.get(pg, bytearray(b"\xff" * PAYLOAD)))
            hdr = struct.pack(
                "<8I",
                UF2_MAGIC0,
                UF2_MAGIC1,
                UF2_FLAG_FAMILY_ID,
                FLASH_BASE + pg,
                PAYLOAD,
                i,
                len(addrs),
                RP2040_FAMILY_ID,
            )
            block = hdr + payload + b"\x00" * (508 - 32 - 256) + struct.pack("<I", UF2_MAGIC_END)
            assert len(block) == 512
            out.write(block)
    print(f"UF2 written: {sys.argv[2]} ({len(addrs)} blocks, flash 0x{lo:08x}..0x{hi:08x})")


if __name__ == "__main__":
    main()
