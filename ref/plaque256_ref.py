"""PLAQUE-256 reference for public test vectors only. SPDX-License-Identifier: MIT"""
from hmac import compare_digest
from struct import pack, unpack

T = (0x077CB531, 0xFB98B520, 0xA360AE4F, 0x65A9F710,
     0x98F95DA0, 0x72DF5310, 0xEF89ACA0, 0x05193ADF)
MASK = (1 << 32) - 1


def lookup(t, x):
    i = ((x * 0x9E3779B9) & MASK) >> 27
    return ((t >> i) | (t << (32 - i))) & MASK


def permute(block):
    words = unpack("<16I", block)
    for r, t in enumerate(T):
        rows = []
        for j in range(4):
            a, b, c, d = words[4*j:4*j+4]
            a ^= d ^ (65 + 4*r + j)
            b = (b + lookup(t, a)) & MASK
            c ^= b
            d ^= lookup(t, c)
            rows.append((a, b, c, d))
        words = [rows[(j+h) % 4][(h+1) % 4] for j in range(4) for h in range(4)]
    return pack("<16I", *words)


def _packet(key, nonce, ad, data, decrypt):
    if len(key) != 32 or len(nonce) != 12 or max(len(ad), len(data)) > MASK:
        raise ValueError("invalid input length")
    s = bytearray(b"J7077-v2" + bytes(8) + nonce + bytes(4) + key)

    def step(mark):
        s[60] ^= mark
        s[:] = permute(s)

    def inject(material):
        for i, b in enumerate(material):
            s[32+i] ^= b

    step(0x71)
    step(0x72)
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
    step(0x77)
    tag = bytes(s[32+i] ^ key[i] for i in range(16))
    return bytes(result), tag


def seal(key, nonce, ad, plaintext):
    return _packet(key, nonce, ad, plaintext, False)


def open_packet(key, nonce, ad, ciphertext, tag):
    plaintext, expected = _packet(key, nonce, ad, ciphertext, True)
    if not compare_digest(expected, tag):
        raise ValueError("authentication failed")
    return plaintext
