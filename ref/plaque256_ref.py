"""PLAQUE-256 v0.4 reference for public test vectors only. SPDX-License-Identifier: MIT"""
from hmac import compare_digest
from struct import pack, unpack

T = (0x077CB531, 0xFB98B520, 0xA360AE4F, 0x65A9F710,
     0x98F95DA0, 0x72DF5310, 0xEF89ACA0, 0x05193ADF)
ORDER = (7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9)
MASK = (1 << 32) - 1
PHI = 0x9E3779B9
PROFILES = {"normal": (8, b"PLQ4-n08"), "extra_safe": (12, b"PLQ4-x12")}
TAG_BYTES = 32


def ror32(v, i):
    i &= 31
    return ((v >> i) | (v << (32 - i))) & MASK


def premix(words):
    out = list(words)
    for k in range(8):
        out[k] = (out[k] + ror32(out[k + 8], 13)) & MASK
    return out


def rev32(x):
    return int.from_bytes(x.to_bytes(4, "little"), "big")


def permute(block, rounds=8):
    """v0.4 row (V04_Y2): a' = a + ror32(k + d + c, ((d + c + rc) * PHI) >> 27),
    b' = b + ror32(k + a' + d, i(a')), c' = c + rev32(b') + a',
    d' = d ^ ror32(k + c' + a', i(c')), i(x) = ((x ^ rc) * PHI) >> 27."""
    words = list(unpack("<16I", block))
    for r in range(rounds - 1, -1, -1):
        rows = []
        for j in range(4):
            a, b, c, d = words[4 * j:4 * j + 4]
            rc = 65 + 4 * r + j
            k = (T[r & 7] + PHI * rc) & MASK
            a = (a + ror32((k + d + c) & MASK, ((d + c + rc) * PHI & MASK) >> 27)) & MASK
            b = (b + ror32((k + a + d) & MASK, ((a ^ rc) * PHI & MASK) >> 27)) & MASK
            c = (c + rev32(b) + a) & MASK
            d ^= ror32((k + c + a) & MASK, ((c ^ rc) * PHI & MASK) >> 27)
            rows.extend((a, b, c, d))
        words = [rows[ORDER[i]] for i in range(16)]
    return pack("<16I", *words)


def _packet(key, nonce, ad, data, decrypt, profile="normal"):
    if profile not in PROFILES:
        raise ValueError("unknown profile")
    rounds, magic = PROFILES[profile]
    if len(key) != 32 or len(nonce) != 12 or max(len(ad), len(data)) > MASK:
        raise ValueError("invalid input length")
    raw = bytearray(magic + bytes(8) + nonce + bytes(4) + key)
    words = premix(unpack("<16I", raw))
    s = bytearray(pack("<16I", *words))

    def step(mark):
        s[60] ^= mark
        s[:] = permute(s, rounds)

    def inject(material):
        for i, b in enumerate(material):
            s[32 + i] ^= b

    step(0x71)
    inject(key)
    for j, b in enumerate(ad):
        s[j % 32] ^= b
        if j % 32 == 31:
            step(0x73)
    s[len(ad) % 32] ^= 1
    step(0x74)

    result = bytearray()
    for j, b in enumerate(data):
        result.append(b ^ s[j % 32])
        s[j % 32] = b if decrypt else result[-1]
        if j % 32 == 31:
            step(0x75)
    s[len(data) % 32] ^= 1
    inject(key)
    inject(pack("<QQ", len(ad), len(data)))
    step(0x76)
    tag = bytes(s[32 + i] ^ key[i] for i in range(TAG_BYTES))
    return bytes(result), tag


def seal(key, nonce, ad, plaintext, profile="normal"):
    return _packet(key, nonce, ad, plaintext, False, profile)


def open_packet(key, nonce, ad, ciphertext, tag, profile="normal"):
    plaintext, expected = _packet(key, nonce, ad, ciphertext, True, profile)
    if not compare_digest(expected, tag):
        raise ValueError("authentication failed")
    return plaintext
