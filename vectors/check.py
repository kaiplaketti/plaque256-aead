"""Regenerate or verify the public v0.4 fixtures against the Python model."""

from pathlib import Path
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ref"))
from plaque256_ref import seal, open_packet

NORMAL = ROOT / "vectors/LWC_AEAD_KAT_256_96_v040_normal.txt"
EXTRA = ROOT / "vectors/LWC_AEAD_KAT_256_96_v040_extra_safe.txt"
WYCHE = ROOT / "vectors/wycheproof_plaque256_v040.json"
TAG = 32


def record(count, key, nonce, pt, ad, ct):
    names = ("Key", "Nonce", "PT", "AD", "CT")
    fields = zip(names, (key, nonce, pt, ad, ct))
    return f"Count = {count}\n" + "".join(f"{k} = {v.hex().upper()}\n" for k, v in fields) + "\n"


def generate(profile):
    data = bytes(range(32))
    for n in range(33):
        for an in range(33):
            ct, tag = seal(data, data[:12], data[:an], data[:n], profile)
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
        if len(key) != 32 or len(nonce) != 12 or len(combined) != len(pt) + TAG:
            raise ValueError(f"{path.name} record {num}: invalid length")
        yield key, nonce, pt, ad, combined[:-TAG], combined[-TAG:]


def verify_lwc(path, profile, expected):
    count = 0
    for count, (key, iv, pt, ad, ct, tag) in enumerate(records(path), 1):
        if seal(key, iv, ad, pt, profile) != (ct, tag) or open_packet(key, iv, ad, ct, tag, profile) != pt:
            raise ValueError(f"{path.name} record {count}: mismatch")
        try:
            open_packet(key, iv, ad, ct, bytes([tag[0] ^ 1]) + tag[1:], profile)
        except ValueError:
            continue
        raise ValueError(f"{path.name} record {count}: accepted invalid tag")
    if count != expected:
        raise ValueError(f"{path.name}: expected {expected} records, got {count}")
    print(f"Python {path.name}: {count} seal/open/rejection PASS")
    if path.read_text(encoding="ascii") != "".join(generate(profile)):
        raise ValueError(f"noncanonical {path.name}")


def wycheproof_cases():
    data = bytes(range(32))
    cases = []
    tc = 1
    for profile, rounds in (("normal", 8), ("extra_safe", 12)):
        for n, an, comment in (
            (0, 0, "empty"),
            (1, 0, "one-byte message"),
            (8, 16, "board-sized packet"),
            (32, 32, "one full rate block"),
            (33, 31, "partial trailing block"),
        ):
            key, nonce, pt, ad = data, data[:12], data[:n], data[:an]
            ct, tag = seal(key, nonce, ad, pt, profile)
            cases.append((tc, profile, rounds, comment, key, nonce, ad, pt, ct, tag, "valid"))
            tc += 1
            bad = bytes([tag[0] ^ 1]) + tag[1:]
            cases.append((tc, profile, rounds, comment + " invalid tag", key, nonce, ad, pt, ct, bad, "invalid"))
            tc += 1
    return cases


def generate_wycheproof():
    groups = []
    for profile, rounds in (("normal", 8), ("extra_safe", 12)):
        tests = []
        for tc, prof, rnd, comment, key, nonce, ad, pt, ct, tag, result in wycheproof_cases():
            if prof != profile:
                continue
            tests.append({
                "tcId": tc,
                "comment": comment,
                "key": key.hex(),
                "iv": nonce.hex(),
                "aad": ad.hex(),
                "msg": pt.hex(),
                "ct": ct.hex(),
                "tag": tag.hex(),
                "result": result,
                "flags": [] if result == "valid" else ["ModifiedTag"],
            })
        groups.append({
            "profile": profile,
            "rounds": rounds,
            "type": "AeadTest",
            "tests": tests,
        })
    doc = {
        "algorithm": "PLAQUE-256",
        "generatorVersion": "0.4.0",
        "numberOfTests": sum(len(g["tests"]) for g in groups),
        "header": ["PLAQUE-256 v0.4 Wycheproof-style AEAD vectors"],
        "notes": {
            "normal": "8-round countdown V2_C profile, v0.4 row, domain PLQ4-n08, 256-bit tag",
            "extra_safe": "12-round countdown V2_C profile, v0.4 row, domain PLQ4-x12, 256-bit tag",
        },
        "testGroups": groups,
    }
    return json.dumps(doc, indent=2) + "\n"


def verify_wycheproof():
    doc = json.loads(WYCHE.read_text(encoding="ascii"))
    if doc.get("algorithm") != "PLAQUE-256" or doc.get("generatorVersion") != "0.4.0":
        raise ValueError("wycheproof header mismatch")
    count = 0
    for group in doc["testGroups"]:
        profile = group["profile"]
        for test in group["tests"]:
            count += 1
            key = bytes.fromhex(test["key"])
            nonce = bytes.fromhex(test["iv"])
            ad = bytes.fromhex(test["aad"])
            pt = bytes.fromhex(test["msg"])
            ct = bytes.fromhex(test["ct"])
            tag = bytes.fromhex(test["tag"])
            if test["result"] == "valid":
                if seal(key, nonce, ad, pt, profile) != (ct, tag):
                    raise ValueError(f"wycheproof tcId {test['tcId']}: seal mismatch")
                if open_packet(key, nonce, ad, ct, tag, profile) != pt:
                    raise ValueError(f"wycheproof tcId {test['tcId']}: open mismatch")
            elif test["result"] == "invalid":
                try:
                    open_packet(key, nonce, ad, ct, tag, profile)
                except ValueError:
                    continue
                raise ValueError(f"wycheproof tcId {test['tcId']}: accepted invalid tag")
            else:
                raise ValueError(f"wycheproof tcId {test['tcId']}: unknown result")
    if count != doc["numberOfTests"]:
        raise ValueError("wycheproof test count mismatch")
    if WYCHE.read_text(encoding="ascii") != generate_wycheproof():
        raise ValueError("noncanonical wycheproof corpus")
    print(f"Python {WYCHE.name}: {count} valid/invalid PASS")


def verify():
    verify_lwc(NORMAL, "normal", 1089)
    verify_lwc(EXTRA, "extra_safe", 1089)
    verify_wycheproof()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace the v0.4 vector files")
    if parser.parse_args().write:
        NORMAL.write_bytes("".join(generate("normal")).encode("ascii"))
        EXTRA.write_bytes("".join(generate("extra_safe")).encode("ascii"))
        WYCHE.write_text(generate_wycheproof(), encoding="ascii")
    verify()
