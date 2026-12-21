"""Link the experiment 167 entry points with the public sources, without SDK code."""

import hashlib
from pathlib import Path
import subprocess
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GOLDEN = "d78bd583b2b5aa035ef18ad518060bcebfd185efc3f815aeca7dc9535ca644f3"
CALLS = ("init", "seal", "open_msg", "open_work", "open_private")


def build(dest, compiler, extra=None):
    dest.mkdir(exist_ok=True, parents=True)
    elf = dest / "measured.elf"
    flags = [
        "-mcpu=cortex-m0plus",
        "-DPLAQUE256_CTX_REPLAY",
        "-mthumb",
        "-std=c11",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-Os",
        "-frename-registers",
        "-fno-move-loop-invariants",
        "-fno-tree-loop-distribute-patterns",
        "-Iinclude",
        "-Wl,-e,seal",
        "-flto",
        "-nostdlib",
        "-Wl,-T,examples/pico/image.ld,--gc-sections,--emit-relocs,--build-id=none,-z,noexecstack",
    ]
    subprocess.run(
        [
            compiler,
            *flags,
            *(extra if extra is not None else ["-DFAST_WIPE", "-DFAST_SEED", "-DFAST_INJECT","-DINJECT3","-DFAST_BUFFER_WIPE","-DBLOCK_ASM","-DBLOCK_JOIN","-DBLOCK_QUAD","-DBLOCK_KEEP","-DSAVE_STATE","-DSHORT_REPLAY","-DWORD_TAIL"]),
            *["-Wl,-u," + name for name in CALLS],
            "examples/pico/packet.c",
            "src/plaque256.c",
            "src/arch/cortex_m0/plaque256_block.S",
            "src/arch/cortex_m0/plaque256_ops.S",
            "-lgcc",
            "-o",
            str(elf),
        ],
        check=True,
        cwd=ROOT,
    )
    with elf.open("rb") as f:
        image = ELFFile(f)
        section = image.get_section_by_name(".image")
        blob = section.data()
        # Only internal PC-relative calls can be relocated by moving all bytes.
        for rel in image.get_section_by_name(".rel.image").iter_relocations():
            if rel["r_info_type"] == 3:  # R_ARM_REL32, local Thumb dispatch
                symbol = image.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
                if symbol.name in ("plaque_open_saved", "plaque_open_single", "plaque_open_buffer") and image.get_section(symbol["st_shndx"]).name == ".image":
                    continue
            if rel["r_info_type"] != 10:  # R_ARM_THM_CALL
                raise RuntimeError("unexpected relocation in position-independent image")
        offsets = {
            s.name: (s["st_value"] & ~1) - section["sh_addr"]
            for s in image.get_section_by_name(".symtab").iter_symbols()
        }
    digest = hashlib.sha256(blob).hexdigest()
    print(f"RP2040 packet image: {len(blob)} bytes, SHA-256 {digest}")
    print(
        "Exact experiment 167 image"
        if digest == GOLDEN
        else "Compiler output differs from experiment 167. Measure this build separately."
    )
    (dest / "measured.bin").write_bytes(blob)
    asm = [".syntax unified", ".cpu cortex-m0plus", ".thumb"]
    header = ["#pragma once", '#include "packet.h"', f"#define IMAGE_SIZE {len(blob)}u"]
    for place, area in (("xip", ".text"), ("ram", ".time_critical")):
        name = "image_" + place
        asm.extend(
            [
                f'.section {area}.{name},"ax",%progbits',
                ".balign 16",
                name + ":",
                f'.incbin "{(dest / "measured.bin").as_posix()}"',
            ]
        )
        for fn in CALLS:
            if not 0 <= offsets[fn] < len(blob):
                raise ValueError(f"{fn} is outside the image")
            label = place + "_" + fn
            asm.extend(
                [
                    f".global {label}",
                    f".type {label}, %function",
                    f".thumb_set {label}, {name}+{offsets[fn]}",
                ]
            )
            header.append(f"int {label}(packet *);")
    # Embed the three original board packets independently of the library.
    blocks = (ROOT / "vectors/experiment_158.txt").read_text().strip().split("\n\n")[-3:]
    asm.extend(['.section .rodata.known,"a",%progbits', ".balign 4", ".global known", "known:"])
    # Empty message with the same public key, nonce and 16-byte AAD.
    empty = bytes.fromhex("649819a70f82e998214fb470c5adddc5")
    asm.append(".byte " + ", ".join(str(x) for x in empty))
    for n, block in zip((8, 64, 1024), blocks):
        ct = bytes.fromhex(dict(line.split(" = ") for line in block.splitlines())["CT"])
        if len(ct) != n + 16:
            raise ValueError("unexpected board packet size")
        for start in range(0, len(ct), 16):
            asm.append(".byte " + ", ".join(str(x) for x in ct[start : start + 16]))
    asm.append('.section .note.GNU-stack,"",%progbits')
    (dest / "kernels.s").write_text("\n".join(asm) + "\n")
    (dest / "kernels.h").write_text("\n".join(header) + "\n")


if __name__ == "__main__":
    build(Path(sys.argv[1]).resolve(), sys.argv[2])
