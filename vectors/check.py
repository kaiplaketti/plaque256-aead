"""Regenerate or verify the public LWC-style fixtures against the Python model."""

from pathlib import Path
import argparse
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ref"))
from plaque256_ref import seal, open_packet

LWC = ROOT / "vectors/LWC_AEAD_KAT_256_96.txt"
LEGACY = ROOT / "vectors/experiment_158.txt"


def record(count, key, nonce, pt, ad, ct):
    names = ("Key", "Nonce", "PT", "AD", "CT")
    fields = zip(names, (key, nonce, pt, ad, ct))
    return f"Count = {count}\n" + "".join(f"{k} = {v.hex().upper()}\n" for k, v in fields) + "\n"


def generate():
    # Conventional incrementing public KAT inputs. Never use as real keys.
    data = bytes(range(32))
    for n in range(33):
        for an in range(33):
            ct, tag = seal(data, data[:12], data[:an], data[:n])
            yield record(1 + 33 * n + an, data, data[:12], data[:n], data[:an], ct + tag)


def records(path):
    for num, block in enumerate(path.read_text(encoding="ascii").strip().split("\n\n"), 1):
        lines = block.splitlines()
        if len(lines) != 6 or lines[0] != f"Count = {num}":
            raise ValueError(f"{path.name} record {num}: wrong field count or sequence")
        fields = []
        for name, line in zip(("Key", "Nonce", "PT", "AD", "CT"), lines[1:]):
            if not line.startswith(name + " = "):
                raise ValueError(f"{path.name} record {num}: invalid {name}")
            fields.append(bytes.fromhex(line.split(" = ")[1]))
        key, nonce, pt, ad, combined = fields
        if len(key) != 32 or len(nonce) != 12 or len(combined) != len(pt) + 16:
            raise ValueError(f"{path.name} record {num}: invalid length")
        yield key, nonce, pt, ad, combined[:-16], combined[-16:]


def verify():
    for path, expected in ((LWC, 1089), (LEGACY, 14)):
        count = 0
        for count, (key, iv, pt, ad, ct, tag) in enumerate(records(path), 1):
            if seal(key, iv, ad, pt) != (ct, tag) or open_packet(key, iv, ad, ct, tag) != pt:
                raise ValueError(f"{path.name} record {count}: mismatch")
            try:
                open_packet(key, iv, ad, ct, bytes([tag[0] ^ 1]) + tag[1:])
            except ValueError:
                continue
            raise ValueError(f"{path.name} record {count}: accepted invalid tag")
        if count != expected:
            raise ValueError(f"{path.name}: expected {expected} records, got {count}")
        print(f"Python {path.name}: {count} seal/open/rejection PASS")
    if LWC.read_text(encoding="ascii") != "".join(generate()):
        raise ValueError("noncanonical LWC corpus")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace only the LWC file")
    if parser.parse_args().write:
        LWC.write_bytes("".join(generate()).encode("ascii"))
    verify()
