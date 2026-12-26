#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/ssd: Supplementary Security Domains (GlobalPlatform Card
Specification v2.3.1, 7.2 and chapter 11) as an off-card entity sees them.

The ISD makes them in an SCP02 session (KVN 20, security level 01, on the
basic channel) and gives one its first key set with INSTALL [for
personalization] and STORE DATA (DGI '00B9' and '8113', 11.11.4.1, the keys
encrypted with the DEK session key); the security domain then opens its own
SCP03 session on logical channel 1 (Amendment D, card challenge from its own
AID), becomes PERSONALIZED, installs an application, sees only what is
associated with it in GET STATUS, adds a key set with PUT KEY and moves
content with INSTALL [for extradition]; an application's SecureChannel
(ss_gp_sc_process()) uses the keys of its security domain; DELETE of a
security domain with content, and its key sets going with it.

The answers are worked out here from the specifications with the DES, AES
and CMAC of the Python package 'cryptography', not with the card's code.

    python3 -I tests/ssd/gen_vectors.py > tests/ssd/vectors.h
    clang-format -i tests/ssd/vectors.h

ss_utils_random() is replaced by the test: call n (from 1) gives the bytes
n0 n1 n2 ... The card asks for one value at each SCP02 INITIALIZE UPDATE
(card challenge); SCP03 derives its card challenge.
"""

import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.cmac import CMAC  # noqa: E402

ISD = bytes.fromhex("a000000151000000")
KEYS20 = bytes.fromhex("404142434445464748494a4b4c4d4e4f")
SD_ELF = bytes.fromhex("a0000001515350")
SD_MODULE = bytes.fromhex("a000000151535041")
ARA_ELF = bytes.fromhex("a00000015141434c")
ARA_M = bytes.fromhex("a00000015141434c00")
SSD1 = bytes.fromhex("a00000015153443101")
SSD2 = bytes.fromhex("a00000015153443102")
APP = bytes.fromhex("a0000001514143430101")
# the key set KVN 31 of SSD1 (AES-128) and KVN 32 that PUT KEY adds
ENC31, MAC31, DEK31 = bytes(range(0x50, 0x60)), bytes(range(0x60, 0x70)), bytes(range(0x70, 0x80))
ENC32, MAC32, DEK32 = bytes(range(0x80, 0x90)), bytes(range(0x90, 0xA0)), bytes(range(0xA0, 0xB0))
# card recognition data of the card (GP H.2)
CRD = bytes.fromhex("733c06072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03"
                    "640b06092a864886fc6b040370640b06092a864886fc6b040235")


# ------------------------------------------------------------- DES, SCP02
def tdes(key, data, cbc=True):
    c = Cipher(TripleDES(key * 3 if len(key) == 8 else key), modes.CBC(b"\0" * 8) if cbc else modes.ECB())
    o = c.encryptor()
    return o.update(data) + o.finalize()


def pad8(data):
    data += b"\x80"
    return data + b"\0" * (-len(data) % 8)


def retail_mac(key, icv, msg):
    m = pad8(msg)
    chain = icv
    for i in range(0, len(m) - 8, 8):
        chain = tdes(key[:8], bytes(a ^ b for a, b in zip(chain, m[i:i + 8])), cbc=False)
    return tdes(key, bytes(a ^ b for a, b in zip(chain, m[-8:])), cbc=False)


calls = 0


def rand(length):
    """the next value of the test's ss_utils_random()"""
    global calls
    calls += 1
    return bytes(((calls << 4) | i) & 0xFF for i in range(length))


class Scp02:
    """a session on the ISD's key set KVN 20, security level 01"""

    def __init__(self, seq, host_ch):
        d = lambda c: bytes.fromhex(c) + seq + b"\0" * 12  # noqa: E731
        self.s_enc = tdes(KEYS20, d("0182"))
        self.c_mac = tdes(KEYS20, d("0101"))
        self.dek = tdes(KEYS20, d("0181"))
        self.seq, self.host_ch, self.card_ch = seq, host_ch, rand(6)
        self.icv = None

    def open(self):
        step("SELECT ISD", "00a4040c08" + ISD.hex())
        step("INITIALIZE UPDATE", "8050200008" + self.host_ch.hex(),
             (b"\0" * 10 + bytes([0x20, 0x02]) + self.seq + self.card_ch
              + tdes(self.s_enc, pad8(self.host_ch + self.seq + self.card_ch))[-8:]).hex() + "9000")
        step("EXTERNAL AUTHENTICATE (SL 01)",
             self.wrap(0x82, 0x01, 0x00, tdes(self.s_enc, pad8(self.seq + self.card_ch + self.host_ch))[-8:],
                       first=True))

    def wrap(self, ins, p1, p2, data, first=False):
        icv = b"\0" * 8 if first else tdes(self.c_mac[:8], self.icv, cbc=False)
        hdr = bytes([0x84, ins, p1, p2, len(data) + 8])
        self.icv = retail_mac(self.c_mac, icv, hdr + data)
        return hdr + data + self.icv

    def encrypt(self, key):
        return tdes(self.dek, key, cbc=False)


# ------------------------------------------------------------- AES, SCP03
def cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def kdf(key, constant, context, bits):
    """Amendment D 4.1.5: KDF in counter mode with CMAC"""
    out = b""
    i = 1
    while len(out) * 8 < bits:
        out += cmac(key, bytes(11) + bytes([constant, 0]) + bits.to_bytes(2, "big") + bytes([i]) + context)
        i += 1
    return out[:bits // 8]


def aes_cbc(key, data):
    c = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    return c.update(data) + c.finalize()


def kcv_aes(key):
    return aes_cbc(key, b"\x01" * 16)[:3]


class Scp03:
    """a session of a security domain at security level 01, on logical
    channel ch; the card challenge from the sequence counter and the AID
    of the security domain (Amendment D 6.2.2.1)"""

    def __init__(self, enc, mac, kvn, seq, aid, host_ch, ch):
        self.kvn, self.seq, self.ch = kvn, seq.to_bytes(3, "big"), ch
        self.card_ch = kdf(enc, 0x02, self.seq + aid, 64)
        ctx = host_ch + self.card_ch
        self.s_mac = kdf(mac, 0x06, ctx, 128)
        self.card_crypt = kdf(self.s_mac, 0x00, ctx, 64)
        self.host_crypt = kdf(self.s_mac, 0x01, ctx, 64)
        self.host_ch = host_ch
        self.mcv = bytes(16)

    def open(self, name):
        step(name + ": INITIALIZE UPDATE", bytes([0x80 | self.ch, 0x50, self.kvn, 0x00, 8]) + self.host_ch,
             (bytes(10) + bytes([self.kvn, 0x03, 0x70]) + self.card_ch + self.card_crypt + self.seq).hex()
             + "9000")
        step(name + ": EXTERNAL AUTHENTICATE (SL 01)", self.wrap(0x82, 0x01, 0x00, self.host_crypt))

    def wrap(self, ins, p1, p2, data):
        """C-MAC over the class byte without the channel number"""
        hdr = bytes([0x84, ins, p1, p2, len(data) + 8])
        self.mcv = cmac(self.s_mac, self.mcv + hdr + data)
        return bytes([0x84 | self.ch]) + hdr[1:] + data + self.mcv[:8]


steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp))


# ------------------------------------------------------------- coding
def tlv(tag, value):
    t = tag.to_bytes(2, "big") if tag > 0xFF else bytes([tag])
    return t + bytes([len(value)]) + value


def lv(v):
    return bytes([len(v)]) + v


def install_data(elf, module, aid, priv, params=b"\xc9\x00"):
    """INSTALL [for install] data: load file, module, application,
    privileges, install parameters, no token"""
    return lv(elf) + lv(module) + lv(aid) + lv(priv) + lv(params) + b"\0"


def entry(aid, lifecycle, priv, elf, sd):
    """a GET STATUS entry of an application in the TLV format"""
    return tlv(0xE3, tlv(0x4F, aid) + tlv(0x9F70, bytes([lifecycle])) + tlv(0xC5, priv) + tlv(0xC4, elf)
               + tlv(0xCC, sd))


def fci(aid):
    return tlv(0x6F, tlv(0x84, aid) + tlv(0xA5, CRD + bytes.fromhex("9f6501ff")))


def crt(kid, kvn, key):
    return tlv(0xB9, tlv(0x95, b"\x18") + tlv(0x80, b"\x88") + tlv(0x81, b"\x10") + tlv(0x82, bytes([kid]))
               + tlv(0x83, bytes([kvn])) + tlv(0x84, kcv_aes(key)))


def dgi(tag, value):
    return tag.to_bytes(2, "big") + bytes([len(value)]) + value


SD_PRIV = bytes.fromhex("804000")  # Security Domain, Authorized Management
STATUS_ALL = "4f00"

# ------------------------------------------------------------- the ISD makes them
s = Scp02(b"\0\0", bytes.fromhex("0102030405060708"))
s.open()
step("INSTALL: the security domain module without the SD privilege",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, SSD1, b"\0\0\0")), "6a80")
step("INSTALL: another module with the SD privilege",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, SSD1, b"\x80\0\0")), "6a80")
step("INSTALL: Delegated Management (no tokens)",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, SSD1, b"\xa0\0\0")), "6a80")
step("INSTALL [for install and make selectable] SSD1 (SD, AM)",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, SSD1, SD_PRIV)), "009000")
step("INSTALL [for install] SSD2 (SD)",
     s.wrap(0xE6, 0x04, 0x00, install_data(SD_ELF, SD_MODULE, SSD2, b"\x80\0\0")), "009000")
step("SELECT SSD2 while INSTALLED", "00a4040009" + SSD2.hex(), "6a82")
step("INSTALL [for make selectable] SSD2", s.wrap(0xE6, 0x08, 0x00, b"\0\0" + lv(SSD2) + b"\0\0\0"), "009000")
step("GET STATUS of the SSDs", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, SSD1[:8])),
     (entry(SSD1, 0x07, SD_PRIV, SD_ELF, ISD) + entry(SSD2, 0x07, b"\x80\0\0", SD_ELF, ISD)).hex() + "9000")
step("GET STATUS of the load file of the SSDs", s.wrap(0xF2, 0x20, 0x02, tlv(0x4F, SD_ELF)),
     tlv(0xE3, tlv(0x4F, SD_ELF) + tlv(0x9F70, b"\x01") + tlv(0xCC, ISD)).hex() + "9000")

# ------------------------------------------------------------- SSD1 without keys
step("MANAGE CHANNEL open 1", "0070000001", "019000")
step("SELECT SSD1 on channel 1", "01a4040009" + SSD1.hex(), fci(SSD1).hex() + "9000")
step("SSD1: INITIALIZE UPDATE without key sets", "8150000008" + bytes(8).hex(), "6a88")
step("SSD1: GET DATA key information", "81ca00e000", "e0009000")
step("SSD1: GET STATUS without a session", "81f2400202" + STATUS_ALL, "6982")

# ------------------------------------------------------------- its first keys from the ISD
# without INSTALL [for personalization] the keys go to the ISD itself
# (11.11.4.1): a CRT without its DGI '8113'
step("STORE DATA to the ISD: a CRT without its key",
     s.wrap(0xE2, 0x88, 0x00, dgi(0x00B9, crt(1, 0x31, ENC31))), "6a80")
step("INSTALL [for personalization] SSD1", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(SSD1) + b"\0\0\0"), "009000")
step("STORE DATA: key check value wrong",
     s.wrap(0xE2, 0x88, 0x00, dgi(0x00B9, crt(1, 0x31, ENC32)) + dgi(0x8113, s.encrypt(ENC31))), "6982")
step("INSTALL [for personalization] SSD1", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(SSD1) + b"\0\0\0"), "009000")
step("STORE DATA: not the DGI format", s.wrap(0xE2, 0x80, 0x00, dgi(0x00B9, crt(1, 0x31, ENC31))), "6a86")
step("INSTALL [for personalization] SSD1", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(SSD1) + b"\0\0\0"), "009000")
step("STORE DATA: a key without its DGI '8113'",
     s.wrap(0xE2, 0x88, 0x00, dgi(0x00B9, crt(1, 0x31, ENC31) + crt(2, 0x31, MAC31))
            + dgi(0x8113, s.encrypt(ENC31))), "6a80")
step("INSTALL [for personalization] SSD1", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(SSD1) + b"\0\0\0"), "009000")
step("STORE DATA: KID 1 and 2 of KVN 31",
     s.wrap(0xE2, 0x08, 0x00, dgi(0x00B9, crt(1, 0x31, ENC31) + crt(2, 0x31, MAC31))
            + dgi(0x8113, s.encrypt(ENC31)) + dgi(0x8113, s.encrypt(MAC31))))
step("STORE DATA (last block): KID 3 of KVN 31",
     s.wrap(0xE2, 0x88, 0x01, dgi(0x00B9, crt(3, 0x31, DEK31)) + dgi(0x8113, s.encrypt(DEK31))))

# ------------------------------------------------------------- SSD1 with its keys
step("SSD1: GET DATA key information", "81ca00e000",
     tlv(0xE0, b"".join(tlv(0xC0, bytes([kid, 0x31, 0x88, 0x10])) for kid in (1, 2, 3))).hex() + "9000")
t = Scp03(ENC31, MAC31, 0x31, 1, SSD1, bytes.fromhex("1112131415161718"), 1)
t.open("SSD1")
step("SSD1: INSTALL while SELECTABLE",
     t.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP, b"\0\0\0")), "6985")
step("SSD1: GET STATUS of the ISD", t.wrap(0xF2, 0x80, 0x02, bytes.fromhex(STATUS_ALL)), "6a88")
step("SSD1: GET STATUS of the applications: only itself", t.wrap(0xF2, 0x40, 0x02, bytes.fromhex(STATUS_ALL)),
     entry(SSD1, 0x07, SD_PRIV, SD_ELF, ISD).hex() + "9000")
step("SSD1: SET STATUS of SSD2", t.wrap(0xF0, 0x40, 0x0F, SSD2), "6a88")
step("SSD1: SET STATUS lock itself", t.wrap(0xF0, 0x40, 0x80, SSD1), "6985")
step("SSD1: SET STATUS itself PERSONALIZED", t.wrap(0xF0, 0x40, 0x0F, SSD1))
step("SSD1: SET STATUS the card locked (no Card Lock privilege)", t.wrap(0xF0, 0x80, 0x7F, b""), "6985")
step("SSD1: INSTALL [for install and make selectable] an application",
     t.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP, b"\0\0\0")), "009000")
step("SSD1: GET STATUS of the applications", t.wrap(0xF2, 0x40, 0x02, bytes.fromhex(STATUS_ALL)),
     (entry(SSD1, 0x0F, SD_PRIV, SD_ELF, ISD) + entry(APP, 0x07, b"\0\0\0", ARA_ELF, SSD1)).hex() + "9000")
step("SSD1: SET STATUS lock the application", t.wrap(0xF0, 0x40, 0x80, APP))
step("SSD1: SET STATUS unlock the application", t.wrap(0xF0, 0x40, 0x00, APP))
step("SSD1: DELETE the ARA-M of the ISD", t.wrap(0xE4, 0x00, 0x00, tlv(0x4F, ARA_M)), "6a88")
step("SSD1: DELETE SSD2", t.wrap(0xE4, 0x00, 0x00, tlv(0x4F, SSD2)), "6a88")
step("SSD1: DELETE the load file of the ISD", t.wrap(0xE4, 0x00, 0x00, tlv(0x4F, ARA_ELF)), "6a88")
step("SSD1: PUT KEY of an OTA key set", t.wrap(0xD8, 0x00, 0x81, bytes.fromhex("01")), "6a80")
step("SSD1: PUT KEY a new key set KVN 32",
     t.wrap(0xD8, 0x00, 0x81, b"\x32" + b"".join(b"\x88\x10" + aes_cbc(DEK31, k) + b"\x03" + kcv_aes(k)
                                                  for k in (ENC32, MAC32, DEK32))),
     (b"\x32" + kcv_aes(ENC32) + kcv_aes(MAC32) + kcv_aes(DEK32)).hex() + "9000")
step("SSD1: GET DATA key information", t.wrap(0xCA, 0x00, 0xE0, b""),
     tlv(0xE0, b"".join(tlv(0xC0, bytes([kid, kvn, 0x88, 0x10])) for kvn in (0x31, 0x32) for kid in (1, 2, 3))).hex()
     + "9000")
step("SSD1: STORE DATA keys to itself: KVN 33",
     t.wrap(0xE2, 0x88, 0x00, dgi(0x00B9, crt(1, 0x33, ENC32) + crt(2, 0x33, MAC32) + crt(3, 0x33, DEK32))
            + b"".join(dgi(0x8113, aes_cbc(DEK31, k)) for k in (ENC32, MAC32, DEK32))))
step("SSD1: INSTALL [for extradition] the application to the ISD",
     t.wrap(0xE6, 0x10, 0x00, lv(ISD) + b"\0" + lv(APP) + b"\0\0\0"), "009000")
step("SSD1: GET STATUS of the applications: only itself again",
     t.wrap(0xF2, 0x40, 0x02, bytes.fromhex(STATUS_ALL)), entry(SSD1, 0x0F, SD_PRIV, SD_ELF, ISD).hex() + "9000")
step("SSD1: INSTALL [for extradition] it back", t.wrap(0xE6, 0x10, 0x00, lv(SSD1) + b"\0" + lv(APP) + b"\0\0\0"),
     "6a88")

# ------------------------------------------------------------- the ISD moves content
step("INSTALL [for extradition] the application to SSD1",
     s.wrap(0xE6, 0x10, 0x00, lv(SSD1) + b"\0" + lv(APP) + b"\0\0\0"), "009000")
step("INSTALL [for extradition] SSD2 to SSD1", s.wrap(0xE6, 0x10, 0x00, lv(SSD1) + b"\0" + lv(SSD2) + b"\0\0\0"),
     "009000")
step("INSTALL [for extradition] SSD1 to SSD2 (a loop)",
     s.wrap(0xE6, 0x10, 0x00, lv(SSD2) + b"\0" + lv(SSD1) + b"\0\0\0"), "6985")
step("INSTALL [for extradition] to an unknown security domain",
     s.wrap(0xE6, 0x10, 0x00, lv(SSD1[:-1] + b"\x09") + b"\0" + lv(APP) + b"\0\0\0"), "6a88")
step("GET STATUS of the applications", s.wrap(0xF2, 0x40, 0x02, bytes.fromhex(STATUS_ALL)),
     (entry(ARA_M, 0x07, b"\0\0\0", ARA_ELF, ISD) + entry(SSD1, 0x0F, SD_PRIV, SD_ELF, ISD)
      + entry(SSD2, 0x07, b"\x80\0\0", SD_ELF, SSD1) + entry(APP, 0x07, b"\0\0\0", ARA_ELF, SSD1)).hex() + "9000")
step("SSD1: GET STATUS sees SSD2 now", t.wrap(0xF2, 0x40, 0x02, tlv(0x4F, SSD2)),
     entry(SSD2, 0x07, b"\x80\0\0", SD_ELF, SSD1).hex() + "9000")

# ------------------------------------------------------------- an application's SecureChannel
u = Scp03(ENC32, MAC32, 0x32, 1, SSD1, bytes.fromhex("2122232425262728"), 0)
step("the application's SecureChannel: INITIALIZE UPDATE with the keys of SSD1",
     "sc:" + APP.hex() + ":" + (bytes([0x80, 0x50, 0x32, 0x00, 8]) + u.host_ch).hex(),
     (bytes(10) + bytes([0x32, 0x03, 0x70]) + u.card_ch + u.card_crypt + u.seq).hex() + "9000")
step("the application's SecureChannel ends", "sc-end", None)

# ------------------------------------------------------------- DELETE
step("DELETE SSD1 while selected", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, SSD1)), "6985")
step("MANAGE CHANNEL close 1", "00708001")
step("DELETE SSD1 with content", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, SSD1)), "6985")
step("DELETE the application", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP)), "009000")
step("INSTALL [for extradition] SSD2 to the ISD", s.wrap(0xE6, 0x10, 0x00, lv(ISD) + b"\0" + lv(SSD2) + b"\0\0\0"),
     "009000")
step("DELETE SSD1", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, SSD1)), "009000")
step("INSTALL [for install and make selectable] SSD1 again",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, SSD1, SD_PRIV)), "009000")
step("MANAGE CHANNEL open 1", "0070000001", "019000")
step("SELECT SSD1 on channel 1", "01a4040c09" + SSD1.hex())
step("SSD1: GET DATA key information: its old keys are gone", "81ca00e000", "e0009000")

# ------------------------------------------------------------- after a reset
step("card reset", "reset", None)
step("SELECT SSD2", "00a4040009" + SSD2.hex(), fci(SSD2).hex() + "9000")
step("SSD2: GET DATA key information", "80ca00e000", "e0009000")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset; 'sc:<AID>:<command>': the SecureChannel")
print(" * of an application on channel 0; 'sc-end': its end), response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
