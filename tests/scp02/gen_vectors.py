#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/scp02: a host side of Secure Channel Protocol '02'
(GlobalPlatform Card Specification v2.3.1 annex E, option '35') with the
DES of the Python package 'cryptography', and the responses the card must
give, for the SCP02 key set of the test profile (KVN 20, keys 40..4F).

    python3 tests/scp02/gen_vectors.py > tests/scp02/vectors.h
    python3 tests/scp02/gen_vectors.py ota > tests/scp02/vectors_ota.h
    clang-format -i tests/scp02/vectors.h tests/scp02/vectors_ota.h

With "ota": SCP02 on the OTA key set of key version 6 (EF a00f: KIc, KID,
KIK as ENC, MAC, DEK), PUT KEY of its KIc in the session, a session with
the new key and its counter, and key versions that give no SCP02 session.

The card challenge comes from ss_utils_random(), which the test replaces:
call n (from 1) gives the bytes n0 n1 n2 ... (high nibble n, low nibble the
position). Only needed when the vectors change.
"""

import sys
import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, modes  # noqa: E402

ISD = bytes.fromhex("a000000151000000")
KEYS20 = bytes.fromhex("404142434445464748494a4b4c4d4e4f")
NEW = [bytes.fromhex(x) for x in ("11223344556677881122334455667788", "2233445566778899aabbccddeeff0011",
                                   "33445566778899aabbccddeeff001122")]


def tdes(key, data, decrypt=False, cbc=True, iv=b"\0" * 8):
    k = key * 3 if len(key) == 8 else key
    c = Cipher(TripleDES(k), modes.CBC(iv) if cbc else modes.ECB())
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def des(key8, block):
    return tdes(key8, block, cbc=False)


def pad(data):
    data += b"\x80"
    return data + b"\0" * (-len(data) % 8)


def retail_mac(key, icv, msg):
    """single DES plus final Triple DES (ISO/IEC 9797-1 algorithm 3)"""
    m = pad(msg)
    chain = icv
    for i in range(0, len(m) - 8, 8):
        chain = des(key[:8], bytes(a ^ b for a, b in zip(chain, m[i:i + 8])))
    last = bytes(a ^ b for a, b in zip(chain, m[-8:]))
    return tdes(key, last, cbc=False)


def rand(n, length):
    return bytes(((n << 4) | i) & 0xFF for i in range(length))


class Host:
    def __init__(self, keys, seq, host_ch, card_ch):
        enc, mac, dek = keys
        d = lambda c: bytes.fromhex(c) + seq + b"\0" * 12  # noqa: E731
        self.s_enc = tdes(enc, d("0182"))
        self.c_mac = tdes(mac, d("0101"))
        self.s_dek = tdes(dek, d("0181"))
        self.r_mac = tdes(mac, d("0102"))
        self.r_icv = None
        self.seq, self.host_ch, self.card_ch = seq, host_ch, card_ch
        self.icv = None
        self.sl = 0

    def card_cryptogram(self):
        return tdes(self.s_enc, pad(self.host_ch + self.seq + self.card_ch))[-8:]

    def host_cryptogram(self):
        return tdes(self.s_enc, pad(self.seq + self.card_ch + self.host_ch))[-8:]

    def wrap(self, ins, p1, p2, data, first=False, bad_mac=False):
        """the APDU with C-MAC (and C-DECRYPTION at level 03)"""
        if first:
            icv = b"\0" * 8
        else:
            icv = des(self.c_mac[:8], self.icv)
        hdr = bytes([0x84, ins, p1, p2, len(data) + 8])
        mac = retail_mac(self.c_mac, icv, hdr + data)
        self.icv = mac
        if bad_mac:
            mac = bytes([mac[0] ^ 1]) + mac[1:]
        body = data
        if self.sl & 0x02 and data:
            body = tdes(self.s_enc, pad(data))
        return bytes([0x84, ins, p1, p2, len(body) + 8]) + body + mac

    def external_authenticate(self, sl):
        """not ciphered itself; the level counts from the next command"""
        apdu = self.wrap(0x82, sl, 0x00, self.host_cryptogram(), first=True)
        self.sl = sl
        self.r_icv = self.icv
        return apdu

    def rmac(self, ins, p1, p2, data, rsp, sw):
        """the R-MAC of a command and its response (E.4.5): the stripped
        command, Li and the data (success or warning) or '00', the SW"""
        msg = bytes([0x80, ins, p1, p2, len(data)]) + data
        if sw >> 8 in (0x90, 0x61, 0x62, 0x63):
            msg += bytes([len(rsp)]) + rsp
        else:
            msg += b"\0"
        msg += sw.to_bytes(2, "big")
        self.r_icv = retail_mac(self.r_mac, self.r_icv, msg)
        return self.r_icv


def kcv(key):
    return tdes(key, b"\0" * 8, cbc=False)[:3]


steps = []


def step(name, apdu, rsp):
    steps.append((name, apdu.hex(), rsp))


calls = 0


def initialize_update(kvn, keys, seq, host_ch):
    global calls
    calls += 1
    card_ch = rand(calls, 6)
    h = Host(keys, seq, host_ch, card_ch)
    rsp = (b"\0" * 10 + bytes([kvn, 0x02]) + seq + card_ch + h.card_cryptogram()).hex() + "9000"
    step(f"INITIALIZE UPDATE KVN {kvn:02x}, sequence counter {seq.hex()}",
         bytes([0x80, 0x50, kvn, 0x00, 0x08]) + host_ch, rsp)
    return h


OTA = len(sys.argv) > 1 and sys.argv[1] == "ota"
if OTA:
    k6 = tuple(bytes.fromhex(x) for x in ("d1d2d3d4d5d6d7d8e1e2e3e4e5e6e7e8", "c1c2c3c4c5c6c7c8d8d7d6d5d4d3d2d1",
                                         "9a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9"))
    step("SELECT ISD", bytes.fromhex("00a4040008") + ISD, None)
    h = initialize_update(0x06, k6, b"\0\0", bytes.fromhex("0102030405060708"))
    step("EXTERNAL AUTHENTICATE (SL 01)", h.external_authenticate(0x01), "9000")
    step("GET STATUS ISD (C-MAC)", h.wrap(0xF2, 0x80, 0x02, bytes.fromhex("4f00")),
         "e3134f08" + ISD.hex() + "9f70010fc5039efe80" + "9000")
    new_kic = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    put = bytes([0x06, 0x80, 0x10]) + tdes(h.s_dek, new_kic, cbc=False) + bytes([0x03]) + kcv(new_kic)
    step("PUT KEY KIc of OTA key set 6", h.wrap(0xD8, 0x06, 0x01, put), "06" + kcv(new_kic).hex() + "9000")
    h = initialize_update(0x06, (new_kic, k6[1], k6[2]), b"\0\x01", bytes.fromhex("1112131415161718"))
    step("EXTERNAL AUTHENTICATE with the new KIc", h.external_authenticate(0x01), "9000")
    step("INITIALIZE UPDATE KVN 08 (AES key set)", bytes.fromhex("8050080008" "2122232425262728"), "6a88")
    step("INITIALIZE UPDATE KVN 09 (none)", bytes.fromhex("8050090008" "3132333435363738"), "6a88")
else:
    step("SELECT ISD", bytes.fromhex("00a4040008") + ISD, None)
if not OTA:
    k20 = (KEYS20, KEYS20, KEYS20)
    h = initialize_update(0x20, k20, b"\0\0", bytes.fromhex("0102030405060708"))
    step("EXTERNAL AUTHENTICATE (SL 03)", h.external_authenticate(0x03), "9000")
    step("GET STATUS ISD (C-MAC, C-DECRYPTION)", h.wrap(0xF2, 0x80, 0x02, bytes.fromhex("4f00")),
         "e3134f08" + ISD.hex() + "9f70010fc5039efe80" + "9000")
    put = bytes([0x21])
    for k in NEW:
        put += bytes([0x80, 0x10]) + tdes(h.s_dek, k, cbc=False) + bytes([0x03]) + kcv(k)
    step("PUT KEY new DES key set 21", h.wrap(0xD8, 0x00, 0x81, put),
         "21" + "".join(kcv(k).hex() for k in NEW) + "9000")
    step("GET STATUS with a wrong C-MAC", h.wrap(0xF2, 0x80, 0x02, bytes.fromhex("4f00"), bad_mac=True), "6982")
    step("C-MAC after the session was closed", h.wrap(0xF2, 0x80, 0x02, bytes.fromhex("4f00")), "6982")

    h = initialize_update(0x20, k20, b"\0\x01", bytes.fromhex("1112131415161718"))
    step("EXTERNAL AUTHENTICATE (SL 01)", h.external_authenticate(0x01), "9000")
    def keys(kvn, t):
        return "".join(f"c004{kid:02x}{kvn:02x}{t}10" for kid in (1, 2, 3))
    # the PSK TLS key set 40 of SCP81: the PSK (type 85) and an AES DEK
    info = keys(0x30, "88") + keys(0x20, "80") + "c004014085" "10" "c004024088" "10" + keys(0x21, "80")
    step("GET DATA key information (C-MAC)", h.wrap(0xCA, 0x00, 0xE0, b""), "e0%02x" % (len(info) // 2) + info + "9000")
    step("plain command in the session", bytes.fromhex("80f28002024f00"), "6982")

    h = initialize_update(0x21, tuple(NEW), b"\0\0", bytes.fromhex("2122232425262728"))
    step("EXTERNAL AUTHENTICATE with the new keys", h.external_authenticate(0x01), "9000")

    h = initialize_update(0x20, k20, b"\0\x02", bytes.fromhex("3132333435363738"))
    h.seq = b"\0\x03"  # a host cryptogram from a wrong counter
    step("EXTERNAL AUTHENTICATE, wrong host cryptogram", h.external_authenticate(0x01), "6300")
    # R-MAC with EXTERNAL AUTHENTICATE (SL 11): in each response, also of
    # an error; END R-MAC SESSION returns the last one and is not in it
    status = bytes.fromhex("e3134f08" + ISD.hex() + "9f70010fc5039efe80")
    h = initialize_update(0x20, k20, b"\0\x02", bytes.fromhex("4142434445464748"))
    step("EXTERNAL AUTHENTICATE with R-MAC (SL 11)", h.external_authenticate(0x11), "9000")
    q = bytes.fromhex("4f00")
    step("GET STATUS ISD (C-MAC, R-MAC)", h.wrap(0xF2, 0x80, 0x02, q),
         (status + h.rmac(0xF2, 0x80, 0x02, q, status, 0x9000)).hex() + "9000")
    q = bytes.fromhex("4f05a0000000ee")
    # an error has no data field: its R-MAC is in the chain only
    step("GET STATUS of no application (R-MAC of an error)", h.wrap(0xF2, 0x40, 0x02, q), "6a88")
    h.rmac(0xF2, 0x40, 0x02, q, b"", 0x6A88)
    q = bytes.fromhex("0401020304")
    step("BEGIN R-MAC SESSION in an R-MAC session", h.wrap(0x7A, 0x10, 0x01, q), "6985")
    h.rmac(0x7A, 0x10, 0x01, q, b"", 0x6985)
    step("END R-MAC SESSION, the R-MAC kept", h.wrap(0x78, 0x00, 0x01, b""), h.r_icv.hex() + "9000")
    step("END R-MAC SESSION, ended", h.wrap(0x78, 0x00, 0x03, b""), h.r_icv.hex() + "9000")
    step("GET STATUS without R-MAC", h.wrap(0xF2, 0x80, 0x02, bytes.fromhex("4f00")), status.hex() + "9000")
    step("END R-MAC SESSION without one", h.wrap(0x78, 0x00, 0x03, b""), "6a88")

    # BEGIN R-MAC SESSION '00': the R-MAC only in the answer to END R-MAC
    # SESSION; the BEGIN command is the first in it
    h = initialize_update(0x20, k20, b"\0\x03", bytes.fromhex("5152535455565758"))
    step("EXTERNAL AUTHENTICATE (SL 01)", h.external_authenticate(0x01), "9000")
    q = bytes.fromhex("0411223344")
    step("BEGIN R-MAC SESSION (P1 00)", h.wrap(0x7A, 0x00, 0x01, q), "9000")
    h.rmac(0x7A, 0x00, 0x01, q, b"", 0x9000)
    q = bytes.fromhex("4f00")
    step("GET STATUS ISD in the R-MAC session", h.wrap(0xF2, 0x80, 0x02, q), status.hex() + "9000")
    h.rmac(0xF2, 0x80, 0x02, q, status, 0x9000)
    step("END R-MAC SESSION: the R-MAC", h.wrap(0x78, 0x00, 0x03, b""), h.r_icv.hex() + "9000")
    step("BEGIN R-MAC SESSION, data too long", h.wrap(0x7A, 0x00, 0x01, bytes([25]) + b"\0" * 25), "6a80")
    step("BEGIN R-MAC SESSION, wrong P1", h.wrap(0x7A, 0x20, 0x01, bytes.fromhex("00")), "6a86")

    # BEGIN R-MAC SESSION '10' at level 03: R-MAC in each response after
    # it, over the clear data
    h = initialize_update(0x20, k20, b"\0\x04", bytes.fromhex("6162636465666768"))
    step("EXTERNAL AUTHENTICATE (SL 03)", h.external_authenticate(0x03), "9000")
    q = bytes.fromhex("00")
    step("BEGIN R-MAC SESSION (P1 10)", h.wrap(0x7A, 0x10, 0x01, q), "9000")
    h.rmac(0x7A, 0x10, 0x01, q, b"", 0x9000)
    q = bytes.fromhex("4f00")
    step("GET STATUS ISD (C-DECRYPTION, R-MAC)", h.wrap(0xF2, 0x80, 0x02, q),
         (status + h.rmac(0xF2, 0x80, 0x02, q, status, 0x9000)).hex() + "9000")
    initialize_update(0x20, k20, b"\0\x05", bytes.fromhex("7172737475767778"))
    step("EXTERNAL AUTHENTICATE level 12 refused", bytes.fromhex("84821200100000000000000000" "0000000000000000"),
         "6a86")

sc_steps = []


def sc_step(kind, name, apdu, rsp):
    """for the SecureChannel of an application: P processSecurity(), U
    unwrap() and wrap() of the command and '9000', L setSecurityLevel()"""
    sc_steps.append((kind, name, apdu.hex(), rsp))


if not OTA:
    # the SecureChannel of an application on SCP02 (the services of
    # GPSystem.getSecureChannel()): R-MAC from EXTERNAL AUTHENTICATE, with
    # setSecurityLevel(), with BEGIN and END R-MAC SESSION
    host_ch = bytes.fromhex("8182838485868788")
    calls += 1
    card_ch = rand(calls, 6)
    h = Host(k20, b"\0\x05", host_ch, card_ch)
    sc_step("P", "INITIALIZE UPDATE", bytes([0x80, 0x50, 0x20, 0x00, 0x08]) + host_ch,
            (b"\0" * 10 + bytes([0x20, 0x02]) + b"\0\x05" + card_ch + h.card_cryptogram()).hex() + "9000")
    sc_step("P", "EXTERNAL AUTHENTICATE (SL 01)", h.external_authenticate(0x01), "9000")
    echo = bytes.fromhex("803a010200")
    sc_step("U", "unwrap and wrap without R-MAC", h.wrap(0x3A, 0x01, 0x02, b""), echo.hex() + "9000")
    sc_step("L", "setSecurityLevel C-MAC and R-MAC", bytes([0x11]), "9000")
    plain = bytes.fromhex("cafebabe")
    echo = bytes.fromhex("803a000004") + plain
    sc_step("U", "unwrap and wrap (R-MAC)", h.wrap(0x3A, 0x00, 0x00, plain),
            (echo + h.rmac(0x3A, 0x00, 0x00, plain, echo, 0x9000)).hex() + "9000")
    sc_step("L", "setSecurityLevel C-MAC only", bytes([0x01]), "9000")
    sc_step("L", "setSecurityLevel below the session's", bytes([0x00]), "6985")
    q = bytes.fromhex("0155")
    sc_step("P", "BEGIN R-MAC SESSION (P1 10)", h.wrap(0x7A, 0x10, 0x01, q), "9000")
    # the chain goes on from the last R-MAC
    h.rmac(0x7A, 0x10, 0x01, q, b"", 0x9000)
    echo = bytes.fromhex("803a00000101")
    sc_step("U", "unwrap and wrap in the R-MAC session", h.wrap(0x3A, 0x00, 0x00, bytes([1])),
            (echo + h.rmac(0x3A, 0x00, 0x00, bytes([1]), echo, 0x9000)).hex() + "9000")
    sc_step("P", "END R-MAC SESSION", h.wrap(0x78, 0x00, 0x03, b""), h.r_icv.hex() + "9000")
    echo = bytes.fromhex("803a00000102")
    sc_step("U", "unwrap and wrap after it", h.wrap(0x3A, 0x00, 0x00, bytes([2])), echo.hex() + "9000")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command, response (data and SW; NULL: any data, 9000) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
if sc_steps:
    print("static const struct sc_step {\n\tchar kind;\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;"
          "\n} sc_steps[] = {")
    for kind, name, apdu, rsp in sc_steps:
        print(f'\t{{ \'{kind}\', "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
    print("};")
