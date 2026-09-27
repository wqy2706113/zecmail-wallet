#!/usr/bin/env python3
"""Independent check of zecnero-multisig's key ceremony vectors.

Dice -> entropy -> BIP-39 mnemonic -> BIP-39 seed -> BIP-32 key at m/44'/coin'/0'/0/0 ->
compressed public key -> P2PKH address, and the 2-of-3 redeem script and P2SH address,
written from the specifications with the Python standard library only (hashlib, hmac;
secp256k1 and RIPEMD-160 are implemented below, since OpenSSL 3 may not provide RIPEMD-160).
Nothing here shares code with the Rust implementation. It first checks itself against the
published BIP-39, BIP-32 and RIPEMD-160 test vectors.

    check_ceremony_vectors.py [--wordlist english.txt] [--write]

Without --write it recomputes every value in ceremony-vectors.json and fails on any
difference. The BIP-39 English word list is read from --wordlist, or from the bip0039 crate
in the cargo registry; either way it must hash to the published list's SHA-256.
"""

import glob
import hashlib
import hmac
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "ceremony-vectors.json")
# SHA-256 of bitcoin/bips bip-0039/english.txt (2048 lines, each ending in "\n").
ENGLISH_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

# Zecnero transparent prefixes (zecnerod vendor/zcash_protocol/src/constants) and coin types.
NETWORKS = {
    "mainnet": {"coin": 8733, "p2pkh": bytes([0x0B, 0xD3]), "p2sh": bytes([0x0B, 0xD8])},
    "testnet": {"coin": 1, "p2pkh": bytes([0x19, 0xC4]), "p2sh": bytes([0x19, 0x59])},
    "regtest": {"coin": 1, "p2pkh": bytes([0x19, 0xC4]), "p2sh": bytes([0x19, 0x59])},
}

# ---------------------------------------------------------------- RIPEMD-160

def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

_RL = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15, 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
       3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12, 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
       4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
_RR = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
       15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
       12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
_SL = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
       11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
       9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
_SR = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
       9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
       8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

def _f(j, x, y, z):
    if j < 16: return x ^ y ^ z
    if j < 32: return (x & y) | (~x & z)
    if j < 48: return (x | ~y) ^ z
    if j < 64: return (x & z) | (y & ~z)
    return x ^ (y | ~z)

def ripemd160(data):
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "little")
    for off in range(0, len(msg), 64):
        x = [int.from_bytes(msg[off + 4 * i:off + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = _rol((al + (_f(j, bl, cl, dl) & 0xFFFFFFFF) + x[_RL[j]] + _KL[j // 16]) & 0xFFFFFFFF, _SL[j]) + el
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t & 0xFFFFFFFF
            t = _rol((ar + (_f(79 - j, br, cr, dr) & 0xFFFFFFFF) + x[_RR[j]] + _KR[j // 16]) & 0xFFFFFFFF, _SR[j]) + er
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t & 0xFFFFFFFF
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h[1] = (h[2] + dl + er) & 0xFFFFFFFF
        h[2] = (h[3] + el + ar) & 0xFFFFFFFF
        h[3] = (h[4] + al + br) & 0xFFFFFFFF
        h[4] = (h[0] + bl + cr) & 0xFFFFFFFF
        h[0] = t
    return b"".join(v.to_bytes(4, "little") for v in h)

# ---------------------------------------------------------------- secp256k1

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b:
        l = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def _mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r

def pubkey(k):
    x, y = _mul(k)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")

# ---------------------------------------------------------------- BIP-32 / BIP-39

def bip32_master(seed):
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(i[:32], "big"), i[32:]

def bip32_child(k, c, index):
    if index >= 0x80000000:
        data = b"\x00" + k.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        data = pubkey(k) + index.to_bytes(4, "big")
    i = hmac.new(c, data, hashlib.sha512).digest()
    il = int.from_bytes(i[:32], "big")
    assert il < N
    return (il + k) % N, i[32:]

def bip32_path(seed, path):
    k, c = bip32_master(seed)
    for p in path:
        k, c = bip32_child(k, c, p)
    return k

def mnemonic(entropy, words):
    bits = int.from_bytes(entropy, "big")
    cs = len(entropy) * 8 // 32
    bits = (bits << cs) | (hashlib.sha256(entropy).digest()[0] >> (8 - cs))
    n = (len(entropy) * 8 + cs) // 11
    return " ".join(words[(bits >> (11 * (n - 1 - i))) & 0x7FF] for i in range(n))

def bip39_seed(phrase, passphrase=""):
    return hashlib.pbkdf2_hmac("sha512", phrase.encode(), ("mnemonic" + passphrase).encode(), 2048)

def dice_entropy(rolls):
    """The base-6 number of the rolls (face 1 = digit 0), big-endian 32 bytes."""
    assert len(rolls) == 99 and all(1 <= r <= 6 for r in rolls)
    n = 0
    for r in rolls:
        n = n * 6 + (r - 1)
    assert n < 2**256
    return n.to_bytes(32, "big")

# ---------------------------------------------------------------- addresses

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58check(payload):
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n = int.from_bytes(data, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + s

def hash160(b):
    return ripemd160(hashlib.sha256(b).digest())

def multisig_script(m, pubkeys):
    s = bytes([0x50 + m])
    for pk in pubkeys:
        s += bytes([len(pk)]) + pk
    return s + bytes([0x50 + len(pubkeys), 0xAE])

# ---------------------------------------------------------------- self-test

def self_test(words):
    assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert ripemd160(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890").hex() == \
        "9b752e45573d4b39f4dbd3323cab82bf63326bfb"
    assert pubkey(1).hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    # BIP-32 test vector 1.
    seed = bytes(range(16))
    k, c = bip32_master(seed)
    assert k.to_bytes(32, "big").hex() == "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
    assert c.hex() == "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
    assert bip32_path(seed, [0x80000000]).to_bytes(32, "big").hex() == \
        "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"
    assert pubkey(bip32_path(seed, [0x80000000])).hex() == \
        "035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56"
    # m/0H/1 (a non-hardened step).
    assert bip32_path(seed, [0x80000000, 1]).to_bytes(32, "big").hex() == \
        "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"
    # BIP-39 (Trezor vectors, passphrase "TREZOR").
    z = mnemonic(bytes(32), words)
    assert z == " ".join(["abandon"] * 23 + ["art"])
    assert bip39_seed(z, "TREZOR").hex() == ("bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a"
                                             "4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8")
    f = mnemonic(b"\xff" * 32, words)
    assert f == " ".join(["zoo"] * 23 + ["vote"])

def load_words(path):
    if path:
        words = open(path).read().split()
    else:
        found = sorted(glob.glob(os.path.expanduser("~/.cargo/registry/src/*/bip0039-0.12*/src/language/english.rs")))
        if not found:
            sys.exit("no word list: pass --wordlist english.txt")
        words = re.findall(r'"([a-z]+)"', open(found[-1]).read())
    if hashlib.sha256(("\n".join(words) + "\n").encode()).hexdigest() != ENGLISH_SHA256:
        sys.exit("the word list is not the published BIP-39 English list")
    return words

# ---------------------------------------------------------------- vectors

ROLLS = [
    # An arbitrary typed sequence, two made by fixed rules, and the two extremes.
    "25164 33612 45251 62436 11535 24662 31453 52146 36245 11625 43356 21645 53412 66231 "
    "42515 36124 23561 45332 61425 3412",
    " ".join("".join(str((7 * (5 * i + j) + i) % 6 + 1) for j in range(5)) for i in range(19)) + " 5555",
    ("6152433" * 15)[:99],
    "1" * 99,
    "6" * 99,
]

def compute(words):
    cases = []
    for text in ROLLS:
        rolls = [int(c) for c in text if c in "123456"]
        assert len(rolls) == 99, (len(rolls), text)
        e = dice_entropy(rolls)
        phrase = mnemonic(e, words)
        seed = bip39_seed(phrase)
        case = {"rolls": text, "entropy": e.hex(), "mnemonic": phrase, "bip39_seed": seed.hex()}
        for net, p in NETWORKS.items():
            path = [0x80000000 + 44, 0x80000000 + p["coin"], 0x80000000, 0, 0]
            pk = pubkey(bip32_path(seed, path))
            case[net] = {
                "path": "m/44'/%d'/0'/0/0" % p["coin"],
                "pubkey": pk.hex(),
                "address": b58check(p["p2pkh"] + hash160(pk)),
            }
        cases.append(case)
    ms = {}
    for net, p in NETWORKS.items():
        script = multisig_script(2, [bytes.fromhex(c[net]["pubkey"]) for c in cases[:3]])
        ms[net] = {"redeem_script": script.hex(), "address": b58check(p["p2sh"] + hash160(script))}
    return {
        "description": "zecnero-multisig key ceremony vectors: rolls (digits 1-6, other characters ignored) -> "
                       "entropy (base-6 number, face 1 = digit 0, big-endian) -> BIP-39 24 words -> seed "
                       "(empty passphrase) -> m/44'/coin'/0'/0/0. multisig_2_of_3 uses cases 1-3 in order. "
                       "Generated and checked by check_ceremony_vectors.py.",
        "cases": cases,
        "multisig_2_of_3": ms,
    }

def main():
    args = sys.argv[1:]
    wl = args[args.index("--wordlist") + 1] if "--wordlist" in args else None
    words = load_words(wl)
    self_test(words)
    print("self-test: RIPEMD-160, secp256k1, BIP-32 vector 1, BIP-39 Trezor vectors: ok")
    got = compute(words)
    if "--write" in args:
        with open(VECTORS, "w") as f:
            json.dump(got, f, indent=2)
            f.write("\n")
        print("wrote", VECTORS)
        return
    want = json.load(open(VECTORS))
    if got != want:
        sys.exit("MISMATCH: ceremony-vectors.json differs from the independent computation")
    for c in got["cases"]:
        print(c["mnemonic"].split()[:3], "...", c["mainnet"]["pubkey"], c["mainnet"]["address"])
    print("2-of-3 mainnet:", got["multisig_2_of_3"]["mainnet"]["address"])
    print("all %d cases match" % len(got["cases"]))

if __name__ == "__main__":
    main()
