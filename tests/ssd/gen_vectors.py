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
CASD_ELF = bytes.fromhex("a000000151535043415344")
ARA_ELF = bytes.fromhex("a00000015141434c")
ARA_M = bytes.fromhex("a00000015141434c00")
SSD1 = bytes.fromhex("a00000015153443101")
SSD2 = bytes.fromhex("a00000015153443102")
APP = bytes.fromhex("a0000001514143430101")
# the key set KVN 31 of SSD1 (AES-128) and KVN 32 that PUT KEY adds
ENC31, MAC31, DEK31 = bytes(range(0x50, 0x60)), bytes(range(0x60, 0x70)), bytes(range(0x70, 0x80))
ENC32, MAC32, DEK32 = bytes(range(0x80, 0x90)), bytes(range(0x90, 0xA0)), bytes(range(0xA0, 0xB0))
# card recognition data of the card (GP H.2)
CRD = bytes.fromhex("734906072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03"
                    "640b06092a864886fc6b040370640b06092a864886fc6b040235640b06092a864886fc6b04110b")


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


def entry(aid, lifecycle, priv, elf, sd, cf=b""):
    """a GET STATUS entry of an application in the TLV format, with its
    Implicit Selection parameters cf (table 11-36)"""
    return tlv(0xE3, tlv(0x4F, aid) + tlv(0x9F70, bytes([lifecycle])) + tlv(0xC5, priv)
               + b"".join(tlv(0xCF, bytes([c])) for c in cf) + tlv(0xC4, elf) + tlv(0xCC, sd))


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
step("INSTALL: Delegated Management with Authorized Management",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, SSD1, b"\xa0\x40\0")), "6a80")
step("INSTALL [for install and make selectable] SSD1 (SD, AM)",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, SSD1, SD_PRIV)), "009000")
step("INSTALL [for install] SSD2 (SD)",
     s.wrap(0xE6, 0x04, 0x00, install_data(SD_ELF, SD_MODULE, SSD2, b"\x80\0\0")), "009000")
step("SELECT SSD2 while INSTALLED", "00a4040009" + SSD2.hex(), "6a82")
step("INSTALL [for make selectable] SSD2", s.wrap(0xE6, 0x08, 0x00, b"\0\0" + lv(SSD2) + b"\0\0\0"), "009000")
step("GET STATUS of the SSDs", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, SSD1[:8])),
     (entry(SSD1, 0x07, SD_PRIV, SD_ELF, ISD) + entry(SSD2, 0x07, b"\x80\0\0", SD_ELF, ISD)).hex() + "9000")
# the AID of the load file of the CASD (GP Amendment A 3.1) begins with it
step("GET STATUS of the load files of the SSDs", s.wrap(0xF2, 0x20, 0x02, tlv(0x4F, SD_ELF)),
     (tlv(0xE3, tlv(0x4F, SD_ELF) + tlv(0x9F70, b"\x01") + tlv(0xCC, ISD))
      + tlv(0xE3, tlv(0x4F, CASD_ELF) + tlv(0x9F70, b"\x01") + tlv(0xCC, ISD))).hex() + "9000")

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

# --------------------------------- Delegated Management (9.3.2, annex C)
# SSD3 with the Delegated Management privilege; the ISD's token key (KVN
# '70') and receipt key (KVN '71'), AES; tokens and receipts with CMAC
SSD3 = bytes.fromhex("a00000015153443103")
APP2 = bytes.fromhex("a0000001514143430102")
APP3 = bytes.fromhex("a0000001514143430103")
TOKEN_KEY, RECEIPT_KEY = bytes(range(0xC0, 0xD0)), bytes(range(0xD0, 0xE0))
IIN = bytes.fromhex("894901")
CIN = bytes.fromhex(open(__import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(
    __file__)), "..", "..", "files", "3f00", "2fe2")).read().strip())
DM_PRIV = bytes.fromhex("a00000")
step("GET DATA IIN of the ISD", s.wrap(0xCA, 0x00, 0x42, b""), tlv(0x42, IIN).hex() + "9000")
step("GET DATA CIN of the ISD", s.wrap(0xCA, 0x00, 0x45, b""), tlv(0x45, CIN).hex() + "9000")
step("INSTALL [for install and make selectable] SSD3 (SD, DM)",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, SSD3, DM_PRIV)), "009000")
step("INSTALL [for personalization] SSD3", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(SSD3) + b"\0\0\0"), "009000")
step("STORE DATA: KVN 31 of SSD3",
     s.wrap(0xE2, 0x88, 0x00, dgi(0x00B9, crt(1, 0x31, ENC31) + crt(2, 0x31, MAC31) + crt(3, 0x31, DEK31))
            + b"".join(dgi(0x8113, s.encrypt(k)) for k in (ENC31, MAC31, DEK31))))
step("PUT KEY: the token key, KVN 70",
     s.wrap(0xD8, 0x00, 0x01, b"\x70" + b"\x88\x10" + s.encrypt(TOKEN_KEY) + b"\x03" + kcv_aes(TOKEN_KEY)),
     (b"\x70" + kcv_aes(TOKEN_KEY)).hex() + "9000")
step("PUT KEY: the token key again", s.wrap(0xD8, 0x00, 0x01, b"\x70" + b"\x88\x10" + s.encrypt(TOKEN_KEY)
                                             + b"\x03" + kcv_aes(TOKEN_KEY)), "6a80")
step("MANAGE CHANNEL open 2", "0070000002", "029000")
step("SELECT SSD3 on channel 2", "02a4040009" + SSD3.hex(), fci(SSD3).hex() + "9000")
v = Scp03(ENC31, MAC31, 0x31, 1, SSD3, bytes.fromhex("3132333435363738"), 2)
v.open("SSD3")
step("SSD3: SET STATUS itself PERSONALIZED", v.wrap(0xF0, 0x40, 0x0F, SSD3))


def token_part(p1, p2, data):
    """P1, P2, the length of the data without the token (one byte, three
    from 256 on) and that data (C.4)"""
    n = bytes([len(data)]) if len(data) < 256 else b"\x00" + len(data).to_bytes(2, "big")
    return bytes([p1, p2]) + n + data


def token(p1, p2, data):
    """over P1, P2, Lc without the token and that data (C.4)"""
    return cmac(TOKEN_KEY, token_part(p1, p2, data))


def ber_lv(v):
    """a length of 1 to 3 bytes (11.5.2.3) and the value"""
    if len(v) < 0x80:
        return bytes([len(v)]) + v
    if len(v) < 0x100:
        return b"\x81" + bytes([len(v)]) + v
    return b"\x82" + len(v).to_bytes(2, "big") + v


counter = 0


def confirmation(tail, token_id=b"", sign=None):
    """the length, the receipt and the confirmation data (11.1.6, C.5);
    sign: the receipt key's signature of its input, else the CMAC with the
    AES receipt key"""
    global counter
    counter += 1
    cd = b"\x02" + counter.to_bytes(2, "big") + lv(IIN + CIN) + (lv(token_id) if token_id else b"")
    c = ber_lv((sign or (lambda m: cmac(RECEIPT_KEY, m)))(cd + tail)) + cd
    return ber_lv(c)


def install_dm(p1, elf, module, aid, priv=b"\0\0\0", params=b"\xc9\x00", good=True):
    d = lv(elf) + lv(module) + lv(aid) + lv(priv) + lv(params)
    t = token(p1, 0x00, d)
    if not good:
        t = bytes([t[0] ^ 1]) + t[1:]
    return d + lv(t)


step("SSD3: INSTALL without a token",
     v.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP2, b"\0\0\0")), "6982")
step("SSD3: INSTALL with a wrong token",
     v.wrap(0xE6, 0x0C, 0x00, install_dm(0x0C, ARA_ELF, ARA_M, APP2, good=False)), "6982")
# without a receipt key the delegated operation fails (C.1.1.2)
step("SSD3: INSTALL [for install and make selectable] APP2 with its token, no receipt key",
     v.wrap(0xE6, 0x0C, 0x00, install_dm(0x0C, ARA_ELF, ARA_M, APP2)), "6a88")
step("PUT KEY: the receipt key, KVN 71",
     s.wrap(0xD8, 0x00, 0x01, b"\x71" + b"\x88\x10" + s.encrypt(RECEIPT_KEY) + b"\x03" + kcv_aes(RECEIPT_KEY)),
     (b"\x71" + kcv_aes(RECEIPT_KEY)).hex() + "9000")
step("SSD3: INSTALL [for install and make selectable] APP2 with its token: the receipt",
     v.wrap(0xE6, 0x0C, 0x00, install_dm(0x0C, ARA_ELF, ARA_M, APP2)),
     confirmation(lv(ARA_ELF) + lv(APP2)).hex() + "9000")
step("SSD3: INSTALL [for install] APP3: the Install Receipt",
     v.wrap(0xE6, 0x04, 0x00, install_dm(0x04, ARA_ELF, ARA_M, APP3)),
     confirmation(lv(ARA_ELF) + lv(APP3)).hex() + "9000")
d = b"\0\0" + lv(APP3) + b"\0\0"
step("SSD3: INSTALL [for make selectable] APP3: the Make Selectable Receipt",
     v.wrap(0xE6, 0x08, 0x00, d + lv(token(0x08, 0x00, d))), confirmation(lv(ARA_ELF) + lv(APP3)).hex() + "9000")
d = lv(ISD) + b"\0" + lv(APP3) + b"\0\0"
step("SSD3: INSTALL [for extradition] APP3 to the ISD: the Extradition Receipt",
     v.wrap(0xE6, 0x10, 0x00, d + lv(token(0x10, 0x00, d))), confirmation(lv(SSD3) + lv(APP3) + lv(ISD)).hex()
     + "9000")
d = tlv(0x4F, APP2) + tlv(0xB6, tlv(0x93, b"\x00\x07"))
step("SSD3: DELETE APP2 with a wrong token", v.wrap(0xE4, 0x00, 0x00, d + tlv(0x9E, bytes(16))), "6982")
step("SSD3: DELETE APP2 without a token", v.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP2)), "6982")
step("SSD3: DELETE APP2: the Delete Receipt with the token identifier",
     v.wrap(0xE4, 0x00, 0x00, d + tlv(0x9E, token(0x00, 0x00, d))),
     confirmation(lv(APP2), b"\x00\x07").hex() + "9000")
step("DELETE APP3 by the ISD: no receipt", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP3)), "009000")
# a delegated load: the Load Token over the INSTALL [for load] fields, the
# Load File Data Block Hash (SHA-1) of the 'C4' value, the Load Receipt
ELF3 = bytes.fromhex("a00000015141434c03")
LFDB = bytes(range(0x00, 0x90))
LOAD_FILE = tlv(0xE2, tlv(0x4F, ISD) + tlv(0xC3, bytes(8))) + b"\xc4\x81" + bytes([len(LFDB)]) + LFDB
lfdbh = __import__("hashlib").sha1(LFDB).digest()
params = tlv(0xB6, tlv(0x93, b"\x00\x09"))
d = lv(ELF3) + lv(SSD3) + lv(lfdbh) + lv(params)
step("SSD3: INSTALL [for load] without the hash", v.wrap(0xE6, 0x02, 0x00, lv(ELF3) + lv(SSD3) + b"\0"
                                                         + lv(params) + lv(token(0x02, 0, lv(ELF3) + lv(SSD3)
                                                                                 + b"\0" + lv(params)))), "6a80")
step("SSD3: INSTALL [for load] with the Load Token", v.wrap(0xE6, 0x02, 0x00, d + lv(token(0x02, 0x00, d))),
     "009000")
step("SSD3: LOAD block 0", v.wrap(0xE8, 0x00, 0x00, LOAD_FILE[:100]), "009000")
step("SSD3: LOAD block 1 (last): the Load Receipt", v.wrap(0xE8, 0x80, 0x01, LOAD_FILE[100:]),
     confirmation(lv(ELF3) + lv(SSD3), b"\x00\x09").hex() + "9000")
step("SSD3: INSTALL [for load] again", v.wrap(0xE6, 0x02, 0x00, d + lv(token(0x02, 0x00, d))), "009000")
step("SSD3: LOAD a block that is not the hash's", v.wrap(0xE8, 0x80, 0x00, LOAD_FILE[:-1] + b"\x00"), "6a80")

# --------------------------------- INSTALL [for registry update] (9.4.2,
# 11.5.2.3.5, C.4.5, C.5.4): privileges, extradition, the Restrict
# Parameter ('D9', table 11-53)
APP4 = bytes.fromhex("a0000001514143430104")
APP5 = bytes.fromhex("a0000001514143430105")


def ru(app, priv=b"", params=b"", sd=b""):
    """INSTALL [for registry update] data without the token"""
    return lv(sd) + b"\0" + lv(app) + lv(priv) + lv(params)


step("INSTALL [for install and make selectable] APP4",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP4, b"\0\0\0")), "009000")
step("INSTALL [for registry update] the privileges of APP4",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, b"\x02\x00\x00") + b"\0"), "009000")
step("GET STATUS of APP4: the new privileges", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP4)),
     entry(APP4, 0x07, b"\x02\0\0", ARA_ELF, ISD).hex() + "9000")
step("INSTALL [for registry update] one byte of privileges",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, b"\x10") + b"\0"), "009000")
step("GET STATUS of APP4: bytes 2 and 3 none", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP4)),
     entry(APP4, 0x07, b"\x10\0\0", ARA_ELF, ISD).hex() + "9000")
step("INSTALL [for registry update] with a token, no Delegated Management",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, b"\x02\0\0") + lv(bytes(16))), "6a80")
step("INSTALL [for registry update] two bytes of privileges",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, b"\x02\0") + b"\0"), "6a80")
step("INSTALL [for registry update] the Security Domain privilege for an application",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, b"\x80\0\0") + b"\0"), "6a80")
step("INSTALL [for registry update] Delegated with Authorized Management",
     s.wrap(0xE6, 0x40, 0x00, ru(SSD2, b"\xa0\x40\0") + b"\0"), "6a80")
step("INSTALL [for registry update] an unknown application",
     s.wrap(0xE6, 0x40, 0x00, ru(APP5, b"\x02\0\0") + b"\0"), "6a88")
step("INSTALL [for registry update] implicit selection (not implemented)",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, params=tlv(0xCF, b"\x81")) + b"\0"), "6a80")
step("INSTALL [for registry update] Global Service Parameters of a native application",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, params=tlv(0xCB, b"\x81\x00")) + b"\0"), "6a80")
step("INSTALL [for registry update] the Restrict Parameter of an application",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, params=tlv(0xD9, b"\x04")) + b"\0"), "6a80")
step("INSTALL [for registry update] an unknown parameter",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, params=tlv(0xC9, b"")) + b"\0"), "6a80")
step("INSTALL [for registry update] a byte too many",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, b"\x02\0\0") + b"\0\0"), "6a80")
step("INSTALL [for registry update] APP4 to SSD2 (extradition)",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, sd=SSD2) + b"\0"), "009000")
step("GET STATUS of APP4: with SSD2", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP4)),
     entry(APP4, 0x07, b"\x10\0\0", ARA_ELF, SSD2).hex() + "9000")
step("INSTALL [for registry update] APP4 back with privileges, parameters length '81 80'",
     s.wrap(0xE6, 0x40, 0x00, lv(ISD) + b"\0" + lv(APP4) + lv(b"\0\0\0") + b"\x81\x80"
            + tlv(0xEF, bytes(126)) + b"\0"), "009000")
step("GET STATUS of APP4: with the ISD, no privileges", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP4)),
     entry(APP4, 0x07, b"\0\0\0", ARA_ELF, ISD).hex() + "9000")

# by SSD3 with Delegated Management: the Registry Update Token and Receipt
step("SSD3: INSTALL [for install and make selectable] APP5",
     v.wrap(0xE6, 0x0C, 0x00, install_dm(0x0C, ARA_ELF, ARA_M, APP5)), confirmation(lv(ARA_ELF) + lv(APP5)).hex()
     + "9000")
d = ru(APP5, b"\x02\0\0")
step("SSD3: INSTALL [for registry update] without a token", v.wrap(0xE6, 0x40, 0x00, d + b"\0"), "6982")
step("SSD3: INSTALL [for registry update] with a wrong token", v.wrap(0xE6, 0x40, 0x00, d + lv(bytes(16))), "6982")
step("SSD3: INSTALL [for registry update] the privileges of APP5: the Registry Update Receipt",
     v.wrap(0xE6, 0x40, 0x00, d + lv(token(0x40, 0x00, d))),
     confirmation(b"\0" + lv(APP5) + b"\0" + lv(b"\x02\0\0") + b"\0").hex() + "9000")
params = tlv(0xB6, tlv(0x93, b"\x00\x0a"))
d = ru(APP5, b"\x10\0\0", params)
step("SSD3: INSTALL [for registry update] with a token identifier",
     v.wrap(0xE6, 0x40, 0x00, d + lv(token(0x40, 0x00, d))),
     confirmation(b"\0" + lv(APP5) + b"\0" + lv(b"\x10\0\0") + lv(params), b"\x00\x0a").hex() + "9000")
d = ru(APP4, b"\x02\0\0")
step("SSD3: INSTALL [for registry update] an application of the ISD",
     v.wrap(0xE6, 0x40, 0x00, d + lv(token(0x40, 0x00, d))), "6a88")
d = ru(b"", params=tlv(0xD9, b"\x01"))
step("SSD3: INSTALL [for registry update] the Restrict Parameter of the OPEN (no Global Lock)",
     v.wrap(0xE6, 0x40, 0x00, d + lv(token(0x40, 0x00, d))), "6985")
d = ru(APP5, sd=ISD)
step("SSD3: INSTALL [for registry update] APP5 to the ISD: the receipt with the security domains",
     v.wrap(0xE6, 0x40, 0x00, d + lv(token(0x40, 0x00, d))),
     confirmation(lv(SSD3) + lv(APP5) + lv(ISD) + b"\0\0").hex() + "9000")
step("GET STATUS of APP5: with the ISD", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP5)),
     entry(APP5, 0x07, b"\x10\0\0", ARA_ELF, ISD).hex() + "9000")

# the Restrict Parameter of a security domain, and of the OPEN for good
step("INSTALL [for registry update] SSD3 may not install",
     s.wrap(0xE6, 0x40, 0x00, ru(SSD3, params=tlv(0xD9, b"\x04")) + b"\0"), "009000")
step("SSD3: INSTALL with its token while it may not",
     v.wrap(0xE6, 0x0C, 0x00, install_dm(0x0C, ARA_ELF, ARA_M, APP2)), "6985")
step("INSTALL [for registry update] SSD3 may again",
     s.wrap(0xE6, 0x40, 0x00, ru(SSD3, params=tlv(0xD9, b"\x00")) + b"\0"), "009000")
step("SSD3: INSTALL [for install and make selectable] APP2 again",
     v.wrap(0xE6, 0x0C, 0x00, install_dm(0x0C, ARA_ELF, ARA_M, APP2)), confirmation(lv(ARA_ELF) + lv(APP2)).hex()
     + "9000")
step("INSTALL [for registry update] the ISD may not delete",
     s.wrap(0xE6, 0x40, 0x00, ru(ISD, params=tlv(0xD9, b"\x01")) + b"\0"), "009000")
step("DELETE APP4 while the ISD may not", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP4)), "6985")
step("INSTALL [for registry update] the ISD may delete again",
     s.wrap(0xE6, 0x40, 0x00, ru(ISD, params=tlv(0xD9, b"\x00")) + b"\0"), "009000")
step("DELETE APP4", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP4)), "009000")

# ---------------------------- Implicit Selection parameter ('CF', 11.1.7,
# 6.4.1): the contact interface ('40'), logical channels of the card
APP6 = bytes.fromhex("a0000001514143430106")
step("INSTALL [for install] with 'CF': only with make selectable",
     s.wrap(0xE6, 0x04, 0x00, install_data(ARA_ELF, ARA_M, APP4, b"\0\0\0", b"\xc9\x00\xcf\x01\x41")), "6a80")
step("INSTALL [for install and make selectable] APP4, implicitly selectable on channel 1",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP4, b"\0\0\0", b"\xc9\x00\xcf\x01\x41")), "009000")
step("GET STATUS of APP4: 'CF' 41", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP4)),
     entry(APP4, 0x07, b"\0\0\0", ARA_ELF, ISD, b"\x41").hex() + "9000")
step("INSTALL [for install and make selectable] APP6 on channel 1 too: taken",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP6, b"\0\0\0", b"\xc9\x00\xcf\x01\x41")), "6985")
step("INSTALL [for install and make selectable] APP6, the contactless interface (not on this card)",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP6, b"\0\0\0", b"\xc9\x00\xcf\x01\x81")), "6a80")
step("INSTALL [for install and make selectable] APP6, the RFU bit",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP6, b"\0\0\0", b"\xc9\x00\xcf\x01\x60")), "6a80")
step("INSTALL [for install and make selectable] APP6, channel 31",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP6, b"\0\0\0", b"\xc9\x00\xcf\x01\x5f")), "6a80")
step("INSTALL [for install and make selectable] APP6, 'CF' of 2 bytes",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP6, b"\0\0\0", b"\xc9\x00\xcf\x02\x41\x42")), "6a80")
step("INSTALL [for registry update] APP4: channel 2 added",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, params=tlv(0xCF, b"\x42")) + b"\0"), "009000")
step("INSTALL [for registry update] APP4: explicit selection only",
     s.wrap(0xE6, 0x40, 0x00, ru(APP4, params=tlv(0xCF, b"\x03")) + b"\0"), "009000")
step("GET STATUS of APP4: 'CF' 41, 42, 00", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP4)),
     entry(APP4, 0x07, b"\0\0\0", ARA_ELF, ISD, b"\x41\x42\x00").hex() + "9000")
step("INSTALL [for registry update] the OPEN with 'CF'",
     s.wrap(0xE6, 0x40, 0x00, ru(b"", params=tlv(0xD9, b"\x00") + tlv(0xCF, b"\x41")) + b"\0"), "6a80")
# INSTALL [for install], then INSTALL [for make selectable] with 'CF'
step("INSTALL [for install] APP6", s.wrap(0xE6, 0x04, 0x00, install_data(ARA_ELF, ARA_M, APP6, b"\0\0\0")),
     "009000")
step("INSTALL [for make selectable] APP6 on channel 2: taken",
     s.wrap(0xE6, 0x08, 0x00, b"\0\0" + lv(APP6) + b"\0" + lv(tlv(0xCF, b"\x42")) + b"\0"), "6985")
step("INSTALL [for make selectable] APP6, another parameter",
     s.wrap(0xE6, 0x08, 0x00, b"\0\0" + lv(APP6) + b"\0" + lv(tlv(0xC9, b"")) + b"\0"), "6a80")
step("INSTALL [for make selectable] APP6 on channel 3",
     s.wrap(0xE6, 0x08, 0x00, b"\0\0" + lv(APP6) + b"\0" + lv(tlv(0xEF, b"") + tlv(0xCF, b"\x43")) + b"\0"),
     "009000")
step("GET STATUS of APP6: 'CF' 43", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP6)),
     entry(APP6, 0x07, b"\0\0\0", ARA_ELF, ISD, b"\x43").hex() + "9000")
step("DELETE APP6", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP6)), "009000")
# the Card Reset privilege without 'CF': the basic channel of the contact
# interface when no other application has it
step("INSTALL [for install and make selectable] APP6 with the Card Reset privilege",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP6, b"\x04\0\0")), "009000")
step("GET STATUS of APP6: 'CF' 40", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP6)),
     entry(APP6, 0x07, b"\x04\0\0", ARA_ELF, ISD, b"\x40").hex() + "9000")
# a deleted application gives its channels back
step("DELETE APP4 with its implicit selection", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP4)), "009000")
# Card Reset: one application at a time, the ISD gives it up (6.6.2)
APP7 = bytes.fromhex("a0000001514143430107")
step("GET STATUS of the ISD: without Card Reset while APP6 has it", s.wrap(0xF2, 0x80, 0x02, tlv(0x4F, b"")),
     tlv(0xE3, tlv(0x4F, ISD) + tlv(0x9F70, b"\x0f") + tlv(0xC5, bytes.fromhex("9afe80"))).hex() + "9000")
step("INSTALL [for install and make selectable] APP7 with Card Reset too",
     s.wrap(0xE6, 0x0C, 0x00, install_data(ARA_ELF, ARA_M, APP7, b"\x04\0\0")), "6985")
step("INSTALL [for install] APP7", s.wrap(0xE6, 0x04, 0x00, install_data(ARA_ELF, ARA_M, APP7, b"\0\0\0")),
     "009000")
step("INSTALL [for make selectable] APP7 with Card Reset: APP6 has it",
     s.wrap(0xE6, 0x08, 0x00, b"\0\0" + lv(APP7) + b"\x01\x04\0\0"), "6985")
step("INSTALL [for make selectable] APP7, other privileges ignored",
     s.wrap(0xE6, 0x08, 0x00, b"\0\0" + lv(APP7) + b"\x01\x80\0\0"), "009000")
step("GET STATUS of APP7: no privileges", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP7)),
     entry(APP7, 0x07, b"\0\0\0", ARA_ELF, ISD).hex() + "9000")
step("DELETE APP7", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
step("INSTALL [for registry update] APP6: channel 1, free again",
     s.wrap(0xE6, 0x40, 0x00, ru(APP6, params=tlv(0xCF, b"\x41")) + b"\0"), "009000")
step("GET STATUS of APP6: 'CF' 40, 41", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP6)),
     entry(APP6, 0x07, b"\x04\0\0", ARA_ELF, ISD, b"\x40\x41").hex() + "9000")
step("DELETE APP6", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP6)), "009000")
step("GET STATUS of the ISD: Card Reset back", s.wrap(0xF2, 0x80, 0x02, tlv(0x4F, b"")),
     tlv(0xE3, tlv(0x4F, ISD) + tlv(0x9F70, b"\x0f") + tlv(0xC5, bytes.fromhex("9efe80"))).hex() + "9000")

# ------------------- chains of INSTALL commands (11.5.2.1) and the combined
# INSTALL [for load, install and make selectable] (11.5.2.2, C.4.7, C.5.6)
# with the load file A00000015141434C04 of the test's module
ELF4 = bytes.fromhex("a00000015141434c04")
MOD4 = ELF4 + b"\x01"
d = lv(ELF4) + lv(MOD4) + lv(APP7) + lv(b"\0\0\0") + ber_lv(b"\xc9\x81\xe6" + bytes(range(230))) + b"\0"
step("INSTALL [for install and make selectable] of %d bytes: the first command" % len(d),
     s.wrap(0xE6, 0x8C, 0x00, d[:200]), "009000")
step("INSTALL [for install and make selectable]: the last command", s.wrap(0xE6, 0x0C, 0x00, d[200:]), "009000")
step("GET STATUS of APP7 of the chain", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP7)),
     entry(APP7, 0x07, b"\0\0\0", ELF4, ISD).hex() + "9000")
step("DELETE APP7", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
step("INSTALL chain: the first command", s.wrap(0xE6, 0x8C, 0x00, d[:200]), "009000")
step("INSTALL chain: the last command with another P1", s.wrap(0xE6, 0x04, 0x00, d[200:]), "6a86")
step("INSTALL chain: the last command without its first", s.wrap(0xE6, 0x0C, 0x00, d[200:]), "6a80")
# the chain of SSD3 with Delegated Management: the token over the whole data
# field, its length on three bytes
d = lv(ELF4) + lv(MOD4) + lv(APP7) + lv(b"\0\0\0") + ber_lv(b"\xc9\x81\xe6" + bytes(range(230)))
dt = d + lv(token(0x0C, 0x00, d))
step("SSD3: INSTALL [for install and make selectable] in two commands: the first",
     v.wrap(0xE6, 0x8C, 0x00, dt[:200]), "009000")
step("SSD3: INSTALL [for install and make selectable]: the last, the Install Receipt",
     v.wrap(0xE6, 0x0C, 0x00, dt[200:]), confirmation(lv(ELF4) + lv(APP7)).hex() + "9000")
step("DELETE APP7 by the ISD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
# the combined process by the ISD: no tokens, '00' to each command
dl = lv(ELF4) + b"\0\0\0"
step("INSTALL [for load, install and make selectable]: the first command, P2 '01'",
     s.wrap(0xE6, 0x0E, 0x01, dl + b"\0"), "009000")
step("LOAD of the combined process: no receipt", s.wrap(0xE8, 0x80, 0x00, LOAD_FILE), "009000")
di = lv(ELF4) + lv(MOD4) + lv(APP7) + lv(b"\0\0\0") + lv(b"\xc9\x00")
step("INSTALL [for load, install and make selectable]: the last command, P2 '03'",
     s.wrap(0xE6, 0x0E, 0x03, di + b"\0"), "009000")
step("GET STATUS of APP7 of the combined process", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP7)),
     entry(APP7, 0x07, b"\0\0\0", ELF4, ISD).hex() + "9000")
step("DELETE APP7", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
step("INSTALL [for load, install and make selectable] P2 '03' without the first",
     s.wrap(0xE6, 0x0E, 0x03, di + b"\0"), "6985")
step("INSTALL [for load, install and make selectable] P2 '02'", s.wrap(0xE6, 0x0E, 0x02, dl + b"\0"), "6a86")
# by SSD3 with Delegated Management: no Load Token in the first command, the
# Load File Data Block Hash, no Load Receipt; the token of the last command
# over both (C.4.7), the combined receipt with the security domain (C.5.6)
dl = lv(ELF4) + lv(SSD3) + lv(lfdbh) + lv(b"")
step("SSD3: combined process with a Load Token in the first command",
     v.wrap(0xE6, 0x0E, 0x01, dl + lv(token(0x0E, 0x01, dl))), "6a80")
step("SSD3: INSTALL [for load, install and make selectable], P2 '01'", v.wrap(0xE6, 0x0E, 0x01, dl + b"\0"),
     "009000")
step("SSD3: LOAD block 0 of the combined process", v.wrap(0xE8, 0x00, 0x00, LOAD_FILE[:100]), "009000")
step("SSD3: LOAD block 1 (last): no Load Receipt", v.wrap(0xE8, 0x80, 0x01, LOAD_FILE[100:]), "009000")
params = tlv(0xC9, b"") + tlv(0xB6, tlv(0x93, b"\x00\x0b"))
di = lv(ELF4) + lv(MOD4) + lv(APP7) + lv(b"\0\0\0") + lv(params)
good = cmac(TOKEN_KEY, token_part(0x0E, 0x01, dl) + token_part(0x0E, 0x03, di))
step("SSD3: P2 '03' with the token of the last command alone",
     v.wrap(0xE6, 0x0E, 0x03, di + lv(token(0x0E, 0x03, di))), "6982")
step("GET STATUS of the load file after the token: back with the ISD", s.wrap(0xF2, 0x20, 0x02, tlv(0x4F, ELF4)),
     tlv(0xE3, tlv(0x4F, ELF4) + tlv(0x9F70, b"\x01") + tlv(0xCC, ISD)).hex() + "9000")
step("SSD3: P2 '01' again", v.wrap(0xE6, 0x0E, 0x01, dl + b"\0"), "009000")
step("SSD3: LOAD block 0 again", v.wrap(0xE8, 0x00, 0x00, LOAD_FILE[:100]), "009000")
step("SSD3: LOAD block 1 again", v.wrap(0xE8, 0x80, 0x01, LOAD_FILE[100:]), "009000")
step("SSD3: P2 '03' with the token over both commands: the combined receipt",
     v.wrap(0xE6, 0x0E, 0x03, di + lv(good)), confirmation(lv(ELF4) + lv(APP7) + lv(SSD3), b"\x00\x0b").hex()
     + "9000")
step("GET STATUS of APP7: with SSD3", s.wrap(0xF2, 0x40, 0x02, tlv(0x4F, APP7)),
     entry(APP7, 0x07, b"\0\0\0", ELF4, SSD3).hex() + "9000")
step("DELETE APP7 by the ISD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
step("INSTALL [for registry update] the Restrict Parameter with b8",
     s.wrap(0xE6, 0x40, 0x00, ru(b"", params=tlv(0xD9, b"\x80")) + b"\0"), "6a80")
step("INSTALL [for registry update] the OPEN without the Restrict Parameter",
     s.wrap(0xE6, 0x40, 0x00, ru(b"") + b"\0"), "6a80")
step("INSTALL [for registry update] the OPEN: no more registry updates",
     s.wrap(0xE6, 0x40, 0x00, ru(b"", params=tlv(0xD9, b"\x40")) + b"\0"), "009000")
step("INSTALL [for registry update] after it", s.wrap(0xE6, 0x40, 0x00, ru(APP5, b"\0\0\0") + b"\0"), "6985")
d = ru(APP2, b"\0\0\0")
step("SSD3: INSTALL [for registry update] after it", v.wrap(0xE6, 0x40, 0x00, d + lv(token(0x40, 0x00, d))), "6985")

# ------------------------------- RSA and ECC tokens and receipts (C.1.1,
# table C-1, B.3, B.4): the keys by PUT KEY (11.8.2.3) after DELETE [key]
# of the AES ones (11.2.2.3.2); the private components under the DEK of the
# session
import hashlib  # noqa: E402

SHA1_INFO = bytes.fromhex("3021300906052b0e03021a05000414")


class Rsa:
    def __init__(self, p, q, e=65537):
        self.p, self.q, self.e, self.n = p, q, e, p * q
        self.k = (self.n.bit_length() + 7) // 8
        self.d = pow(e, -1, (p - 1) * (q - 1))

    def b(self, x, n=None):
        return x.to_bytes(n or (x.bit_length() + 7) // 8, "big")

    def raw(self, m):
        return self.b(pow(int.from_bytes(m, "big"), self.d, self.n), self.k)

    def v15(self, msg):
        """RSASSA-PKCS1-v1_5 with SHA-1 (B.3.1.1)"""
        t = SHA1_INFO + hashlib.sha1(msg).digest()
        return self.raw(b"\x00\x01" + b"\xff" * (self.k - len(t) - 3) + b"\x00" + t)

    def pss(self, msg, salt=bytes(range(32))):
        """RSASSA-PSS with SHA-256, MGF1 of SHA-256, a salt of 32 bytes
        (B.3.2.1)"""
        bits = self.n.bit_length() - 1
        em_len = (bits + 7) // 8
        h = hashlib.sha256(b"\0" * 8 + hashlib.sha256(msg).digest() + salt).digest()
        db = b"\0" * (em_len - len(salt) - 32 - 2) + b"\x01" + salt
        mask, c = b"", 0
        while len(mask) < len(db):
            mask += hashlib.sha256(h + c.to_bytes(4, "big")).digest()
            c += 1
        db = bytes(x ^ y for x, y in zip(db, mask))
        db = bytes([db[0] & (0xFF >> (8 * em_len - bits))]) + db[1:]
        return self.raw(db + h + b"\xbc")


RSA1 = Rsa(0xef3996c0458d29b43192553fc0ae8e2f4ca91ff87bfbd84eebafdd736fc41871af8c17abf0671f22cf52356189310ac4c3fcfd4c006e2420142b34de6f8d1367,
           0xc3e82adabcea839aa0a3a79b2c8becb54b08afc6b408719a03b17d45120093cdc727e5741c4e658ed747d3ee9fa671edcf2121ff7da86e19c3b0fcf08a2617e9)
RSA2 = Rsa(0xdbbd2403235fbf40c470d3d5bb30471ece87bed257b27b4767516c9f3b59807cd9a1e015065275e4cce07bba0605ce01d6d1d5a577fc873c3d7f7821fba8f37646b9dca2cfdd8a36633fe0157a36e72f6dce012dd992aec1f7de3dc7eee2b4716c403dbff1dd397bbe1493d1903ca3537ad41f99b74efb837139b6795c88155d,
           0xb962145ec07e1b0e63b28be48898db807b2eae46795c4ca216e3553449c47c1187a6508c1b8c6015893c3b68c183d1404e51a2bcd42475617d2d2a40a8d46e109c8e20011e917fd7f71debd703d5541fced9df4e452c81d10ba8831efbd0784329a96cd7eee6c9bfbe9ce19265721e647cc21180eb0264042e0809780a52db95)

# P-256 (FIPS 186-4 D.1.2.3, key parameter reference '00')
EC_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
EC_A = EC_P - 3
EC_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
EC_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % EC_P == 0:
        return None
    if p1 == p2:
        m = (3 * p1[0] * p1[0] + EC_A) * pow(2 * p1[1], -1, EC_P) % EC_P
    else:
        m = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, EC_P) % EC_P
    x = (m * m - p1[0] - p2[0]) % EC_P
    return (x, (m * (p1[0] - x) - p1[1]) % EC_P)


def ec_mul(k, pt=EC_G):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return r


def ecdsa(d, msg, k):
    """ECDSA with SHA-256, r || s (B.4.3)"""
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    r = ec_mul(k)[0] % EC_N
    s_ = pow(k, -1, EC_N) * (e + r * d) % EC_N
    return r.to_bytes(32, "big") + s_.to_bytes(32, "big")


def rand_k():
    """the card's next ss_utils_random() of 32 bytes (the test's: (call << 4)
    | (i & 15))"""
    global calls
    calls += 1
    return int.from_bytes(bytes(((calls << 4) | (i & 15)) & 0xFF for i in range(32)), "big")


EC_D_TOKEN = 0x1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988
EC_D_RECEIPT = 0x2a3b4c5d6e7f80912a3b4c5d6e7f80912a3b4c5d6e7f80912a3b4c5d6e7f8091


def ec_pub(d):
    q = ec_mul(d)
    return b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")


def del_key(kvn):
    return s.wrap(0xE4, 0x00, 0x00, tlv(0xD2, bytes([kvn])))


def put_key(kvn, comps, p1=0x00):
    """PUT KEY of KID 1: the components (type, value, private) in the basic
    format, no key check value"""
    d = bytes([kvn])
    for t, val, private in comps:
        d += bytes([t]) + ber_lv(s.encrypt(val) if private else val)
    return d + b"\x00"


def chained(name, sess, ins, p1, p2, d, rsp, part=200):
    """the command in commands of part bytes, P1 b8 set on all but the last
    (11.1.5.1)"""
    n = (len(d) + part - 1) // part
    for i in range(n):
        last = i == n - 1
        step("%s, command %d of %d" % (name, i + 1, n) if n > 1 else name,
             sess.wrap(ins, p1 | (0 if last else 0x80), p2, d[i * part:(i + 1) * part]),
             rsp if last else ("00" if ins == 0xE6 or ins == 0xE4 else "") + "9000")


step("DELETE [key] of the AES token key", del_key(0x70), "009000")
step("DELETE [key] of KVN 70 again", del_key(0x70), "6a88")
step("DELETE [key] with a key identifier 2", s.wrap(0xE4, 0x00, 0x00, tlv(0xD0, b"\x02") + tlv(0xD2, b"\x71")), "6a80")
step("DELETE [key] of the AES receipt key", del_key(0x71), "009000")
d = put_key(0x70, [(0xA1, RSA1.b(RSA1.n), False), (0xA0, b"\x01\x00\x01", False)])
step("PUT KEY: an RSA public key of 1024 bits as the token key", s.wrap(0xD8, 0x00, 0x01, d), "709000")
step("PUT KEY: KVN 70 as a new key again", s.wrap(0xD8, 0x00, 0x01, d), "6a80")
step("PUT KEY: an AES key in place of the RSA token key",
     s.wrap(0xD8, 0x00, 0x01, b"\x70" + b"\x88\x10" + s.encrypt(TOKEN_KEY) + b"\x03" + kcv_aes(TOKEN_KEY)), "6a80")
step("PUT KEY: an RSA public key without its exponent",
     s.wrap(0xD8, 0x70, 0x01, put_key(0x70, [(0xA1, RSA1.b(RSA1.n), False)])), "6a80")
chained("PUT KEY: an RSA private key as the token key", s, 0xD8, 0x70, 0x01,
        put_key(0x70, [(0xA2, RSA1.b(RSA1.n), False), (0xA3, RSA1.b(RSA1.d, 128), True)]), "6a80")
d = put_key(0x71, [(0xA4, RSA1.b(RSA1.p), True), (0xA5, RSA1.b(RSA1.q), True),
                   (0xA6, RSA1.b(pow(RSA1.q, -1, RSA1.p), 64), True), (0xA7, RSA1.b(RSA1.d % (RSA1.p - 1), 64), True),
                   (0xA8, RSA1.b(RSA1.d % (RSA1.q - 1), 64), True)])
chained("PUT KEY: an RSA private key of 1024 bits in the Chinese remainder form as the receipt key",
        s, 0xD8, 0x00, 0x01, d, "719000")
d = install_dm(0x0C, ELF4, MOD4, APP7)[:-17]
step("SSD3: INSTALL with an AES token: wrong", v.wrap(0xE6, 0x0C, 0x00, d + lv(token(0x0C, 0x00, d))), "6982")
step("SSD3: INSTALL with the RSA token (PKCS #1 v1.5): the RSA receipt",
     v.wrap(0xE6, 0x0C, 0x00, d + ber_lv(RSA1.v15(token_part(0x0C, 0x00, d)))),
     confirmation(lv(ELF4) + lv(APP7), sign=RSA1.v15).hex() + "9000")
step("DELETE APP7 by the ISD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
bad = RSA1.v15(token_part(0x0C, 0x00, d))
step("SSD3: INSTALL with a wrong RSA token",
     v.wrap(0xE6, 0x0C, 0x00, d + ber_lv(bytes([bad[0] ^ 1]) + bad[1:])), "6982")
# RSA of 2048 bits (scheme 2, PSS): PUT KEY and INSTALL in two commands each
step("DELETE [key] of the RSA token key", del_key(0x70), "009000")
d = put_key(0x70, [(0xA1, RSA2.b(RSA2.n), False), (0xA0, b"\x01\x00\x01", False)])
chained("PUT KEY: an RSA public key of 2048 bits", s, 0xD8, 0x00, 0x01, d, "709000")
d = install_dm(0x0C, ELF4, MOD4, APP7)[:-17]
dt = d + ber_lv(RSA2.pss(token_part(0x0C, 0x00, d)))
chained("SSD3: INSTALL with the RSA-PSS token", v, 0xE6, 0x0C, 0x00, dt,
        confirmation(lv(ELF4) + lv(APP7), sign=RSA1.v15).hex() + "9000")
# a DELETE of two commands with the token of 256 bytes
dd = tlv(0x4F, APP7)
dt = dd + b"\x9e\x82\x01\x00" + RSA2.pss(token_part(0x00, 0x00, dd))
chained("SSD3: DELETE APP7 with the RSA-PSS token: the RSA receipt", v, 0xE4, 0x00, 0x00, dt,
        confirmation(lv(APP7), sign=RSA1.v15).hex() + "9000")
# an RSA receipt key of 2048 bits: PSS with SHA-256 and a random salt
# (table C-1, B.3.2.1), the receipt longer than 255 bytes ('82 01 00') in a
# response of more than 256 bytes (11.1.5.2)
def card_rand(n):
    """the card's next ss_utils_random() of n bytes: (call << 4) | (i & 15)"""
    global calls
    calls += 1
    return bytes(((calls << 4) | (i & 15)) & 0xFF for i in range(n))


step("DELETE [key] of the RSA receipt key of 1024 bits", del_key(0x71), "009000")
d = put_key(0x71, [(0xA4, RSA2.b(RSA2.p), True), (0xA5, RSA2.b(RSA2.q), True),
                   (0xA6, RSA2.b(pow(RSA2.q, -1, RSA2.p), 128), True), (0xA7, RSA2.b(RSA2.d % (RSA2.p - 1), 128), True),
                   (0xA8, RSA2.b(RSA2.d % (RSA2.q - 1), 128), True)])
chained("PUT KEY: an RSA private key of 2048 bits as the receipt key", s, 0xD8, 0x00, 0x01, d, "719000")
d = install_dm(0x0C, ELF4, MOD4, APP7)[:-17]
dt = d + ber_lv(RSA2.pss(token_part(0x0C, 0x00, d)))
salt = card_rand(32)
chained("SSD3: INSTALL with the RSA-PSS token: a receipt of 2048 bits (PSS)", v, 0xE6, 0x0C, 0x00, dt,
        confirmation(lv(ELF4) + lv(APP7), sign=lambda m: RSA2.pss(m, salt)).hex() + "9000")
step("DELETE APP7 by the ISD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
step("DELETE [key] of the RSA receipt key of 2048 bits", del_key(0x71), "009000")
d = put_key(0x71, [(0xA4, RSA1.b(RSA1.p), True), (0xA5, RSA1.b(RSA1.q), True),
                   (0xA6, RSA1.b(pow(RSA1.q, -1, RSA1.p), 64), True), (0xA7, RSA1.b(RSA1.d % (RSA1.p - 1), 64), True),
                   (0xA8, RSA1.b(RSA1.d % (RSA1.q - 1), 64), True)])
chained("PUT KEY: the RSA receipt key of 1024 bits again", s, 0xD8, 0x00, 0x01, d, "719000")

# ECC on P-256 (key parameter reference '00'): ECDSA tokens and receipts
step("DELETE [key] of the RSA token key", del_key(0x70), "009000")
step("PUT KEY: an ECC public key on a curve the card does not have ('09')",
     s.wrap(0xD8, 0x00, 0x01, put_key(0x70, [(0xB0, ec_pub(EC_D_TOKEN), False), (0xF0, b"\x09", False)])), "6a80")
step("PUT KEY: an ECC public key not on the curve",
     s.wrap(0xD8, 0x00, 0x01, put_key(0x70, [(0xB0, ec_pub(EC_D_TOKEN)[:-1] + b"\x00", False),
                                             (0xF0, b"\x00", False)])), "6a80")
step("PUT KEY: an ECC public key on P-256 as the token key",
     s.wrap(0xD8, 0x00, 0x01, put_key(0x70, [(0xB0, ec_pub(EC_D_TOKEN), False), (0xF0, b"\x00", False)])), "709000")
step("DELETE [key] of the RSA receipt key", del_key(0x71), "009000")
step("PUT KEY: an ECC private key on P-256 as the receipt key",
     s.wrap(0xD8, 0x00, 0x01, put_key(0x71, [(0xB1, EC_D_RECEIPT.to_bytes(32, "big"), True),
                                             (0xF0, b"\x00", False)])), "719000")
d = install_dm(0x0C, ELF4, MOD4, APP7)[:-17]
k = rand_k()
step("SSD3: INSTALL with the ECDSA token: the ECDSA receipt",
     v.wrap(0xE6, 0x0C, 0x00, d + ber_lv(ecdsa(EC_D_TOKEN, token_part(0x0C, 0x00, d), 0x1234567))),
     confirmation(lv(ELF4) + lv(APP7), sign=lambda m: ecdsa(EC_D_RECEIPT, m, k)).hex() + "9000")
step("DELETE APP7 by the ISD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
step("SSD3: INSTALL with an ECDSA token of another key",
     v.wrap(0xE6, 0x0C, 0x00, d + ber_lv(ecdsa(EC_D_RECEIPT, token_part(0x0C, 0x00, d), 0x1234567))), "6982")

# ECC keys on curves of their own (11.8.2.3.5, table 11-74) and on curve
# parameters loaded under a key parameter reference (tables 11-72, 11-73;
# B.4.2): secp256k1 (SEC 2 2.4.1), which table B-2 does not have. Each check
# of own or loaded parameters takes one value of the card's random source.
K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
K1_G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
        0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)


def k1_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % K1_P == 0:
        return None
    if p1 == p2:
        m = 3 * p1[0] * p1[0] * pow(2 * p1[1], -1, K1_P) % K1_P
    else:
        m = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, K1_P) % K1_P
    x = (m * m - p1[0] - p2[0]) % K1_P
    return (x, (m * (p1[0] - x) - p1[1]) % K1_P)


def k1_mul(k, pt=K1_G):
    r = None
    while k:
        if k & 1:
            r = k1_add(r, pt)
        pt = k1_add(pt, pt)
        k >>= 1
    return r


def k1_ecdsa(d, msg, k):
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    r = k1_mul(k)[0] % K1_N
    s_ = pow(k, -1, K1_N) * (e + r * d) % K1_N
    return r.to_bytes(32, "big") + s_.to_bytes(32, "big")


def pt(q):
    return b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")


K1_D = 0x0c0ffee0c0ffee0c0ffee0c0ffee0c0ffee0c0ffee0c0ffee0c0ffee0c0ffee
K1_PARAMS = [(0xB2, K1_P.to_bytes(32, "big"), False), (0xB3, bytes(32), False), (0xB4, (7).to_bytes(32, "big"), False),
             (0xB5, pt(K1_G), False), (0xB6, K1_N.to_bytes(32, "big"), False), (0xB7, b"\x01", False)]


def check():
    """the seed of a check of curve parameters"""
    card_rand(32)


step("DELETE [key] of the ECC token key", del_key(0x70), "009000")
chained("PUT KEY: an ECC public key with its own parameters and a reference", s, 0xD8, 0x00, 0x01,
        put_key(0x70, [(0xB0, pt(k1_mul(K1_D)), False), (0xF0, b"\x00", False)] + K1_PARAMS), "6a80")
bad = [(t, v if t != 0xB4 else (8).to_bytes(32, "big"), f) for t, v, f in K1_PARAMS]
check()
chained("PUT KEY: an ECC public key with its own parameters, G not on the curve", s, 0xD8, 0x00, 0x01,
        put_key(0x70, [(0xB0, pt(k1_mul(K1_D)), False)] + bad), "6a80")
bad = [(t, v if t != 0xB6 else (K1_N + 2).to_bytes(32, "big"), f) for t, v, f in K1_PARAMS]
check()
chained("PUT KEY: an ECC public key with its own parameters, the order not a prime", s, 0xD8, 0x00, 0x01,
        put_key(0x70, [(0xB0, pt(k1_mul(K1_D)), False)] + bad), "6a80")
check()
chained("PUT KEY: an ECC public key on secp256k1 with its own parameters as the token key", s, 0xD8, 0x00, 0x01,
        put_key(0x70, [(0xB0, pt(k1_mul(K1_D)), False)] + K1_PARAMS), "709000")
d = install_dm(0x0C, ELF4, MOD4, APP7)[:-17]
k = rand_k()
step("SSD3: INSTALL with an ECDSA token on secp256k1: the ECDSA receipt",
     v.wrap(0xE6, 0x0C, 0x00, d + ber_lv(k1_ecdsa(K1_D, token_part(0x0C, 0x00, d), 0x7654321))),
     confirmation(lv(ELF4) + lv(APP7), sign=lambda m: ecdsa(EC_D_RECEIPT, m, k)).hex() + "9000")
step("DELETE APP7 by the ISD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
# a set of parameters under the global reference '40'
chained("PUT KEY: curve parameters under an RFU reference ('09')", s, 0xD8, 0x00, 0x01,
        put_key(0x73, [(0xF0, b"\x09", False)] + K1_PARAMS), "6a80")
chained("PUT KEY: curve parameters under the preloaded reference '00'", s, 0xD8, 0x00, 0x01,
        put_key(0x73, [(0xF0, b"\x00", False)] + K1_PARAMS), "6a80")
check()
chained("PUT KEY: secp256k1 under the global reference '40'", s, 0xD8, 0x00, 0x01,
        put_key(0x73, [(0xF0, b"\x40", False)] + K1_PARAMS), "739000")
check()
chained("PUT KEY: reference '40' again as a new one", s, 0xD8, 0x00, 0x01,
        put_key(0x73, [(0xF0, b"\x40", False)] + K1_PARAMS), "6a80")
check()
chained("PUT KEY: replace the parameters of '41', which has none", s, 0xD8, 0x73, 0x01,
        put_key(0x73, [(0xF0, b"\x41", False)] + K1_PARAMS), "6a88")
check()
chained("PUT KEY: replace the parameters of '40'", s, 0xD8, 0x73, 0x01,
        put_key(0x73, [(0xF0, b"\x40", False)] + K1_PARAMS), "739000")
step("DELETE [key] of the token key on its own parameters", del_key(0x70), "009000")
chained("PUT KEY: an ECC public key on the reference '41', which names no curve", s, 0xD8, 0x00, 0x01,
        put_key(0x70, [(0xB0, pt(k1_mul(K1_D)), False), (0xF0, b"\x41", False)]), "6a80")
chained("PUT KEY: an ECC public key on the loaded reference '40' as the token key", s, 0xD8, 0x00, 0x01,
        put_key(0x70, [(0xB0, pt(k1_mul(K1_D)), False), (0xF0, b"\x40", False)]), "709000")
k = rand_k()
step("SSD3: INSTALL with an ECDSA token on the curve of reference '40': the ECDSA receipt",
     v.wrap(0xE6, 0x0C, 0x00, d + ber_lv(k1_ecdsa(K1_D, token_part(0x0C, 0x00, d), 0x7654321))),
     confirmation(lv(ELF4) + lv(APP7), sign=lambda m: ecdsa(EC_D_RECEIPT, m, k)).hex() + "9000")
step("DELETE APP7 by the ISD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP7)), "009000")
step("MANAGE CHANNEL close 2", "00708002")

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
