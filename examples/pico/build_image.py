"""Link the experiment 160 entry points with the public sources, without SDK code."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GOLDEN = "221fe82f5e7cf9e2aa7a85830ac59e6ec25752f6e954db9ee3ba8a53d1e7a2c9"
CALLS = ("init", "seal", "open_msg", "open_work", "open_private")


def build(dest, compiler, fast=False, profile="normal", perm="V03"):
    # perm V04_Y1 / V04_Y2: research cores from src/v04 (not PLAQUE-256 v0.3)
    # and expected packets from cryptanalysis/v04_m0/ref_v04.py.
    v04 = {"V03": None, "V04_Y1": 1, "V04_Y2": 2}[perm]
    dest.mkdir(exist_ok=True, parents=True)
    elf = dest / "measured.elf"
    flags = [
        *(["-DPLAQUE256_DEFAULT_ROUNDS=12"] if profile == "extra_safe" else []),
        *(["-DPLAQUE256_M0_FAST"] if fast else []),
        *([f"-DPLAQUE256_V04={v04}"] if v04 else []),
        "-mcpu=cortex-m0plus",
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
        # GCC 15 IPA-VRP grows the inlined Fast open_private frame by
        # 8 bytes (176 > 168 budget); GCC 13.2 stays at 168 either way.
        *(["-fno-ipa-vrp"] if fast else []),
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
            *["-Wl,-u," + name for name in CALLS],
            "examples/pico/packet.c",
            "src/plaque256.c",
            "src/v04/plaque256_m0_v04.S" if v04 else "src/plaque256_m0.S",
            *(["src/arch/cortex_m0/plaque256_ops.S"] if fast else []),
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
            if rel["r_info_type"] != 10:  # R_ARM_THM_CALL
                raise RuntimeError("unexpected relocation in position-independent image")
        offsets = {
            s.name: (s["st_value"] & ~1) - section["sh_addr"]
            for s in image.get_section_by_name(".symtab").iter_symbols()
        }
    digest = hashlib.sha256(blob).hexdigest()
    print(f"RP2040 packet image: {len(blob)} bytes, SHA-256 {digest}")
    print(
        "Exact experiment 160 image"
        if digest == GOLDEN
        else "Compiler output differs from experiment 160. Measure this build separately."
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
    # One source for the board inputs, record layout and expected CT || tag.
    sys.path.insert(0, str(ROOT / "ref"))
    from plaque256_ref import seal
    if v04:
        sys.path.insert(0, str(ROOT / "cryptanalysis" / "v04_m0"))
        import ref_v04
        ref_v04.install(perm)

    key = bytes((13 * i + 7) & 255 for i in range(32))
    nonce = bytes((29 * i + 3) & 255 for i in range(12))
    ad = bytes((7 * i + 1) & 255 for i in range(16))
    plain = bytes((31 * i + 11) & 255 for i in range(1024))
    lengths = (0, 8, 64, 1024)
    packets = bytearray()
    offsets = []
    for n in lengths:
        offsets.append(len(packets))
        ct, tag = seal(key, nonce, ad, plain[:n], profile)
        if len(ct) != n or len(tag) != 32:
            raise ValueError("unexpected board packet size")
        packets.extend(ct + tag)

    def array(name, values, kind):
        header.append(f"static const {kind} {name}[] = {{")
        for pos in range(0, len(values), 16):
            header.append("    " + ", ".join(map(str, values[pos:pos + 16])) + ",")
        header.append("};")

    mode = "Fast" if fast else "Compact"
    header.append(f'#define BOARD_VARIANT "{profile} {mode}{" " + perm if v04 else ""}"')
    # v0.4 candidate limits: Compact <= 4150 B, Fast <= 6700 B.
    limit = (6700 if fast else 4150) if v04 else (6580 if fast else 4095)
    header.append(f"#define IMAGE_LIMIT {limit}u")
    array("lengths", lengths, "unsigned")
    array("offsets", offsets, "unsigned")
    for name, data in (("fixture_key", key), ("fixture_nonce", nonce),
                       ("fixture_ad", ad), ("fixture_plain", plain), ("known", packets)):
        array(name, data, "uint8_t")
    asm.append('.section .note.GNU-stack,"",%progbits')
    (dest / "kernels.s").write_text("\n".join(asm) + "\n")
    (dest / "kernels.h").write_text("\n".join(header) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dest", type=Path)
    parser.add_argument("compiler")
    parser.add_argument("--fast", action="store_true")
    parser.add_argument("--profile", choices=("normal", "extra_safe"), default="normal")
    parser.add_argument("--perm", choices=("V03", "V04_Y1", "V04_Y2"), default="V03")
    args = parser.parse_args()
    build(args.dest.resolve(), args.compiler, args.fast, args.profile, args.perm)
