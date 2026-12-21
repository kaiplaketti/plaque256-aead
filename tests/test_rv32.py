"""Run the linked ILP32 library against both KAT sets under qemu-riscv32."""
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "vectors"))
from check import NORMAL, EXTRA, records

dest = Path(sys.argv[1]).resolve()
arch, compiler = sys.argv[2:]
# Pack the records so no target libc or file I/O is needed.
data = bytearray()
for path, rounds in ((NORMAL, 8), (EXTRA, 12)):
    cases = list(records(path))
    if len(cases) != 1089:
        raise ValueError(path)
    for k, iv, pt, ad, ct, tag in cases:
        data.extend(bytes((rounds, len(pt), len(ad))) + k + iv + pt + ad + ct + tag)
(dest / "kat.bin").write_bytes(data)
(dest / "start.S").write_text("""
.section .rodata
.global vectors
vectors: .incbin "kat.bin"
.text
.global _start
_start:
    call run
    li a7,93
    ecall
""")
subprocess.run([compiler, "-march=" + arch, "-mabi=ilp32", "-Os", "-ffreestanding",
                "-nostdlib", "-static", "-Wl,--no-relax", "-I", root / "include",
                "start.S", root / "tests/test_rv32.c", "libplaque256.a", "-lgcc",
                "-o", "kat.elf"], cwd=dest, check=True)
subprocess.run(["qemu-riscv32", "kat.elf"], cwd=dest, check=True)
print(arch, "2178 seal/open/rejection PASS")
