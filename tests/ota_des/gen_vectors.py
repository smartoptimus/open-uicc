#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/ota_des: command packets (ETSI TS 102 225) with Triple
DES, DES and redundancy checks, in ENVELOPEs (SMS-PP DOWNLOAD), and the
response packets the card must give, for the keys of the test profile
(profile/perso.apdu, file a004). Computed here with an independent DES (the
Python package 'cryptography'), so that the card's DES, its MAC and the
packet layout are checked against another implementation.

    python3 tests/ota_des/gen_vectors.py > tests/ota_des/vectors.h
    clang-format -i tests/ota_des/vectors.h

Only needed when the vectors change; the test itself does not run Python.
"""

import warnings
import zlib

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, modes  # noqa: E402

KEYS = {
    # indication: (algorithm nibble, KIc, KID) of TAR B00011
    1: (0x9, "010203040506070811121314151617182122232425262728",
        "313233343536373841424344454647485152535455565758"),
    2: (0x5, "61626364656667687172737475767778", "81828384858687889192939495969798"),
    4: (0x1, "a1a2a3a4a5a6a7a8", "b1b2b3b4b5b6b7b8"),
    5: (0xD, "c1c2c3c4c5c6c7c8", None),
}


def tdes(key, data, decrypt=False, ecb=False):
    k = bytes.fromhex(key)
    k = k * 3 if len(k) == 8 else k
    c = Cipher(TripleDES(k), modes.ECB() if ecb else modes.CBC(b"\0" * 8))
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def mac(key, data):
    """CBC MAC, last block padded with '00' (TS 102 225 5.1.3.1)"""
    if len(data) % 8:
        data += b"\0" * (8 - len(data) % 8)
    return tdes(key, data)[-8:]


def crc16(d):
    c = 0xFFFF
    for b in d:
        for i in range(8):
            carry = c & 1
            c >>= 1
            if carry ^ ((b >> i) & 1):
                c ^= 0x8408
    c ^= 0xFFFF
    return bytes([c >> 8, c & 0xFF])


def crc32(d):
    return zlib.crc32(d).to_bytes(4, "big")


def integrity(kind, kid_byte, key, data):
    if kind == "rc":
        return crc16(data) if (kid_byte & 0x0F) == 0x1 else crc32(data)
    if kind == "cc":
        return mac(key, data)
    return b""


def envelope(tar, spi1, spi2, kic, kid, cntr, cmds, kic_key=None, kic_ecb=False, kid_key=None, bad=False):
    data = bytes.fromhex(cmds)
    kind = {0: None, 1: "rc", 2: "cc"}[spi1 & 3]
    ilen = 0 if not kind else 8 if kind == "cc" else (2 if (kid & 0x0F) == 1 else 4)
    cipher = spi1 & 0x04
    pad = (8 - (6 + ilen + len(data)) % 8) % 8 if cipher else 0
    sec_len = 6 + ilen + len(data) + pad
    hdr = bytes([0, 8 + sec_len, 13 + ilen, spi1, spi2, kic, kid]) + bytes.fromhex(tar) + cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    chk = integrity(kind, kid, kid_key, hdr + body)
    if bad:
        chk = bytes([chk[0] ^ 1]) + chk[1:]
    sec = hdr[10:] + chk + body
    if cipher:
        sec = tdes(kic_key, sec, ecb=kic_ecb)
    ud = bytes([0x02, 0x70, 0x00]) + hdr[:10] + sec
    tpdu = bytes.fromhex("6003912143" "7ff6" "62408011934280") + bytes([len(ud)]) + ud
    inner = bytes.fromhex("82028381" "860510426587f9" "8b") + bytes([len(tpdu)]) + tpdu
    assert len(inner) < 128
    env = bytes.fromhex("d1") + bytes([len(inner)]) + inner
    return bytes.fromhex("80c20000") + bytes([len(env)]) + env


def response(tar, spi2, kid, cntr, rsc, data, kic_key=None, kic_ecb=False, kid_key=None):
    """the response packet the card builds (padding '80' then '00')"""
    kind = {0: None, 1: "rc", 2: "cc"}[(spi2 >> 2) & 3]
    ilen = 0 if not kind else 8 if kind == "cc" else (2 if (kid & 0x0F) == 1 else 4)
    cipher = spi2 & 0x10
    pad = (8 - (5 + 2 + ilen + len(data)) % 8) % 8 if cipher else 0
    padding = (b"\x80" + b"\0" * (pad - 1)) if pad else b""
    total = 16 + ilen + len(data) + pad
    hdr = bytes([0x02, 0x71, 0x00]) + (total - 5).to_bytes(2, "big") + bytes([10 + ilen]) + bytes.fromhex(tar) + cntr.to_bytes(5, "big") + bytes([pad, rsc])
    chk = integrity(kind, kid, kid_key, hdr + data + padding)
    pkt = hdr + chk + data + padding
    if cipher:
        pkt = pkt[:9] + tdes(kic_key, pkt[9:], ecb=kic_ecb)
    return pkt


SELECT_MF = "00a4000c023f00"
OK_DATA = bytes.fromhex("019000")

cases = []


def case(name, sw, env, rsp=b""):
    cases.append((name, sw, env.hex(), rsp.hex()))


cntr = 0
for ind, (alg, kic_k, kid_k) in sorted(KEYS.items()):
    if kid_k is None:
        continue
    cntr += 1
    b = (ind << 4) | alg
    case(f"KIc/KID {b:02x}: ciphered, checksum, ciphered PoR with checksum", 0x9000,
         envelope("b00011", 0x16, 0x19, b, b, cntr, SELECT_MF, kic_k, False, kid_k),
         response("b00011", 0x19, b, cntr, 0x00, OK_DATA, kic_k, False, kid_k))
# algorithm '0': that of the key
cntr += 1
_, kic_k, kid_k = KEYS[1]
case("KIc/KID 10: the algorithm of the key", 0x9000,
     envelope("b00011", 0x16, 0x19, 0x10, 0x10, cntr, SELECT_MF, kic_k, False, kid_k),
     response("b00011", 0x19, 0x10, cntr, 0x00, OK_DATA, kic_k, False, kid_k))
# DES-ECB ciphering with the DES checksum of key version 4
cntr += 1
ecb = KEYS[5][1]
case("KIc 5d (DES-ECB), KID 41", 0x9000,
     envelope("b00011", 0x16, 0x19, 0x5D, 0x41, cntr, SELECT_MF, ecb, True, KEYS[4][2]),
     response("b00011", 0x19, 0x41, cntr, 0x00, OK_DATA, ecb, True, KEYS[4][2]))
# a wrong checksum: no PoR, the counter stays
case("KIc/KID 19, wrong checksum", 0x6200,
     envelope("b00011", 0x16, 0x19, 0x19, 0x19, cntr + 1, SELECT_MF, KEYS[1][1], False, KEYS[1][2], bad=True))
# a key version with another algorithm than the packet's: no key
case("KIc/KID 15: key version 1 is not two-key Triple DES", 0x6200,
     envelope("b00011", 0x16, 0x19, 0x15, 0x15, cntr + 1, SELECT_MF, KEYS[2][1], False, KEYS[2][2]))
# redundancy checks on TAR B00012 (MSL 01, no counter)
for kid in (0x01, 0x05):
    case(f"RC with KID {kid:02x}, PoR with RC", 0x9000,
         envelope("b00012", 0x01, 0x05, 0x00, kid, 0, SELECT_MF),
         response("b00012", 0x05, kid, 0, 0x00, OK_DATA))
case("RC wrong", 0x6200, envelope("b00012", 0x01, 0x05, 0x00, 0x05, 0, SELECT_MF, bad=True))
case("RC with an AES KID", 0x6200, envelope("b00012", 0x01, 0x05, 0x00, 0x02, 0, SELECT_MF))
case("RC for the command, CC for the PoR", 0x6200, envelope("b00012", 0x01, 0x09, 0x00, 0x05, 0, SELECT_MF))
# below the MSL of B00011 with only an RC: discarded
case("RC on TAR b00011 (MSL 16)", 0x6200, envelope("b00011", 0x01, 0x05, 0x00, 0x05, 0, SELECT_MF))

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, status word, ENVELOPE, response packet */")
print("static const struct vector {\n\tconst char *name;\n\tuint16_t sw;\n\tconst char *env;\n\tconst char *rsp;\n} vectors[] = {")
for name, sw, env, rsp in cases:
    print(f'\t{{ "{name}", 0x{sw:04x},\n\t  "{env}",\n\t  "{rsp}" }},')
print("};")
