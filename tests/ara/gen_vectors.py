#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/ara: the Access Rule Application of the test profile
(GlobalPlatform Secure Element Access Control v1.1) as a device Access
Control Enforcer (GET DATA on logical channels 1 and 2) and a remote
administration server (INSTALL [for personalization] and STORE DATA in an
SCP02 session of the ISD, KVN 20, security level 01) see it.

The rules, the answers and the order of the rules are worked out here from
the specification, with the coding of the data objects written out by hand;
SCP02 uses the DES of the Python package 'cryptography'.

    python3 tests/ara/gen_vectors.py > tests/ara/vectors.h
    clang-format -i tests/ara/vectors.h

ss_utils_random() is replaced by the test: call n (from 1) gives the bytes
n0 n1 n2 ... The card asks for one value at each INITIALIZE UPDATE (card
challenge) and each new refresh tag.
"""

import hashlib
import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, modes  # noqa: E402

ISD = bytes.fromhex("a000000151000000")
KEYS20 = bytes.fromhex("404142434445464748494a4b4c4d4e4f")
ARA_M = bytes.fromhex("a00000015141434c00")
ARA_ELF = bytes.fromhex("a00000015141434c")
ARA_C1 = bytes.fromhex("a0000001514143430101")
ARA_C2 = bytes.fromhex("a0000001514143430102")


def tdes(key, data, cbc=True):
    c = Cipher(TripleDES(key * 3 if len(key) == 8 else key), modes.CBC(b"\0" * 8) if cbc else modes.ECB())
    o = c.encryptor()
    return o.update(data) + o.finalize()


def pad(data):
    data += b"\x80"
    return data + b"\0" * (-len(data) % 8)


def retail_mac(key, icv, msg):
    m = pad(msg)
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
    def __init__(self, seq, host_ch):
        d = lambda c: bytes.fromhex(c) + seq + b"\0" * 12  # noqa: E731
        self.s_enc = tdes(KEYS20, d("0182"))
        self.c_mac = tdes(KEYS20, d("0101"))
        self.seq, self.host_ch, self.card_ch = seq, host_ch, rand(6)
        self.icv = None

    def wrap(self, ins, p1, p2, data, first=False):
        icv = b"\0" * 8 if first else tdes(self.c_mac[:8], self.icv, cbc=False)
        hdr = bytes([0x84, ins, p1, p2, len(data) + 8])
        self.icv = retail_mac(self.c_mac, icv, hdr + data)
        return hdr + data + self.icv


steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp))


# ------------------------------------------------------------- coding
def ln(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, value):
    t = tag.to_bytes(2, "big") if tag > 0xFF else bytes([tag])
    return t + ln(len(value)) + value


def aid_ref(aid):
    return tlv(0x4F, aid)


def dev_ref(h):
    return tlv(0xC1, h)


def ref_do(a, d):
    return tlv(0xE1, a + d)


def ar_do(apdu=None, nfc=None, perm=None):
    v = b""
    if apdu is not None:
        v += tlv(0xD0, apdu)
    if nfc is not None:
        v += tlv(0xD1, bytes([nfc]))
    if perm is not None:
        v += tlv(0xDB, perm)
    return tlv(0xE3, v)


# ------------------------------------------------------------- model
class Ara:
    """rules of one ARA: REF-DO value -> [APDU rule, NFC rule, PERM-AR-DO], None if absent"""

    def __init__(self):
        self.rules = {}

    def store(self, ref, apdu, nfc, perm=None):
        old = self.rules.get(ref, [None, None, None])
        self.rules[ref] = [apdu if apdu is not None else old[0], nfc if nfc is not None else old[1],
                           perm if perm is not None else old[2]]

    def coded(self):
        return b"".join(tlv(0xE2, tlv(0xE1, r) + ar_do(*v)) for r, v in self.rules.items())


aram = Ara()
clients = {}
registered = []
tag = bytes(8)


def new_tag():
    global tag
    tag = rand(8)


arf_rules = []
arf_tag = None


def merge(rules):
    """the rules of the same REF-DO combined into the first (3.4.1)"""
    out = {}
    for ref, v in rules:
        if ref not in out:
            out[ref] = list(v)
            continue
        r = out[ref]
        a, n, p = v
        if a is not None and r[0] != b"\0":
            if r[0] is None or a == b"\0" or (len(r[0]) == 1 and len(a) > 1):
                r[0] = a
            elif len(r[0]) > 1 and len(a) > 1:
                r[0] = r[0] + a
        if n is not None and (r[1] is None or n == 0):
            r[1] = n
        if p is not None and r[2] is None:
            r[2] = p
    return b"".join(tlv(0xE2, tlv(0xE1, r) + ar_do(*v)) for r, v in out.items())


def all_rules():
    own = list(aram.rules.items())
    for c in registered:
        if c in clients:
            own += list(clients[c].rules.items())
    return merge(own + arf_rules)


def get_all(name):
    """GET DATA [All] on channel 1, then [Next] until the whole answer is read"""
    whole = tlv(0xFF40, all_rules())
    step(name, ch(1, "80caff4000"), whole[:256].hex() + "9000")
    for off in range(256, len(whole), 256):
        step(name + ", [Next]", ch(1, "80caff6000"), whole[off:off + 256].hex() + "9000")


def ch(n, apdu):
    """the command on logical channel n (CLA '8n' or '0n')"""
    b = bytearray(bytes.fromhex(apdu))
    b[0] |= n
    return bytes(b)


# ------------------------------------------------------------- rules
APP1 = bytes.fromhex("a0000000041010")
APP2 = bytes.fromhex("a0000000031010")
HASH1 = bytes(range(0x30, 0x44))
HASH2 = bytes(range(0x60, 0x74))
REF1 = aid_ref(APP1) + dev_ref(HASH1)
REF2 = aid_ref(b"") + dev_ref(b"")
REF3 = aid_ref(APP2) + dev_ref(HASH2)
REF4 = tlv(0xC0, b"") + dev_ref(HASH1)
FILTERS = bytes.fromhex("80ca0000ffff0000" "00a40400ffffff00")

step("MANAGE CHANNEL open 1", "0070000001", "019000")
step("MANAGE CHANNEL open 2", "0070000002", "029000")

# ------------------------------------------------------------- device side, no rules
step("SELECT ARA-M on channel 1", ch(1, "00a4040009" + ARA_M.hex() + "00"))
step("GET DATA [Config] right after SELECT", ch(1, "80cadf2107e405e60301010000"),
     tlv(0xDF21, tlv(0xE5, tlv(0xE6, bytes([1, 1, 0])))).hex() + "9000")
step("GET DATA [Config] later", ch(1, "80cadf2107e405e60301010000"), "6985")
step("GET DATA [Refresh tag]", ch(1, "80cadf2000"), tlv(0xDF20, tag).hex() + "9000")
step("GET DATA [All], no rules", ch(1, "80caff4000"), "6a88")
step("GET DATA [Next] without [All]", ch(1, "80caff6000"), "6985")
step("GET DATA, unknown P1 P2", ch(1, "80caff7000"), "6a86")
step("GET DATA, class '0X'", ch(1, "00caff4000"), "6e00")
step("STORE DATA (Store) on the channel, not allowed", ch(1, "80e2900004" + tlv(0xF0, tlv(0xE2, b"")).hex()), "6982")
step("STORE DATA (Get) on the channel", ch(1, "80e2910002f30000"), "ff40009000")
step("STORE DATA, P1 without BER-TLV", ch(1, "80e2810002f30000"), "6a86")

# ------------------------------------------------------------- ISD session
step("SELECT ISD", "00a4040c08" + ISD.hex())
s = Scp02(b"\0\0", bytes.fromhex("0102030405060708"))
step("INITIALIZE UPDATE", "8050200008" + s.host_ch.hex(),
     (b"\0" * 10 + bytes([0x20, 0x02]) + s.seq + s.card_ch
      + tdes(s.s_enc, pad(s.host_ch + s.seq + s.card_ch))[-8:]).hex() + "9000")
step("EXTERNAL AUTHENTICATE (SL 01)", s.wrap(0x82, 0x01, 0x00, tdes(s.s_enc, pad(s.seq + s.card_ch + s.host_ch))[-8:],
                                             first=True))


def perso(aid, name="INSTALL [for personalization]"):
    step(name, s.wrap(0xE6, 0x20, 0x00, b"\0\0" + bytes([len(aid)]) + aid + b"\0\0\0"), "009000")


def store(name, p1, p2, data, sw="9000"):
    step(name, s.wrap(0xE2, p1, p2, data), sw)


# without INSTALL [for personalization] STORE DATA is for the ISD itself:
# not its TLV '85', not in the DGI format of its keys
step("STORE DATA without INSTALL [for personalization]", s.wrap(0xE2, 0x90, 0x00, tlv(0xF2, b"")), "6a86")
step("INSTALL [for personalization] of an unknown application",
     s.wrap(0xE6, 0x20, 0x00, b"\0\0\x09" + bytes.fromhex("a00000015141434c99") + b"\0\0\0"), "6a88")
perso(ARA_M)
r1 = tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + ar_do(apdu=b"\x01"))
store("STORE DATA (Store): APDU ALWAYS for APP1 and HASH1", 0x90, 0x00, tlv(0xF0, r1))
aram.store(REF1, b"\x01", None)
new_tag()
# after the last block STORE DATA is for the ISD again
step("STORE DATA after the last block", s.wrap(0xE2, 0x90, 0x00, tlv(0xF2, b"")), "6a86")
step("GET DATA [Refresh tag], new", ch(1, "80cadf2000"), tlv(0xDF20, tag).hex() + "9000")
step("GET DATA [All]", ch(1, "80caff4000"), tlv(0xFF40, all_rules()).hex() + "9000")

perso(ARA_M)
store("STORE DATA (Store): generic rule, two APDU filters", 0x10, 0x00,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(b""), dev_ref(b"")) + ar_do(apdu=FILTERS))))
aram.store(REF2, FILTERS, None)
new_tag()
store("STORE DATA (Store): an unknown data object is left out", 0x10, 0x01,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP2), dev_ref(HASH2)) + tlv(0xE3, tlv(0xD1, b"\x01") + tlv(0xCC, b"\x55")))),
      "6382")
aram.store(REF3, None, 1)
new_tag()
store("STORE DATA (Store): NFC rule added to the APDU rule (table 5-3)", 0x10, 0x02,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + ar_do(nfc=0))))
aram.store(REF1, None, 0)
new_tag()
store("STORE DATA (Store): DeviceAppID-REF-DO missing", 0x10, 0x03,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, aid_ref(APP1)) + ar_do(apdu=b"\x01"))), "6a80")
store("STORE DATA (Store): APDU-AR-DO of 3 bytes", 0x10, 0x04,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + ar_do(apdu=b"\x01\x02\x03"))), "6a80")
store("STORE DATA (Store): AID of 4 bytes", 0x10, 0x05,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP1[:4]), dev_ref(HASH1)) + ar_do(apdu=b"\x01"))), "6a80")
store("STORE DATA (Store): P1 b1 set", 0x91, 0x06,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + ar_do(apdu=b"\x01"))), "6a86")
step("GET DATA [Refresh tag] after four changes", ch(1, "80cadf2000"), tlv(0xDF20, tag).hex() + "9000")

# GET DATA [All] in parts, [Next]
whole = tlv(0xFF40, all_rules())
step("GET DATA [All], Le 32", ch(1, "80caff4020"), whole[:32].hex() + "9000")
off = 32
while off < len(whole):
    step(f"GET DATA [Next] from {off}", ch(1, "80caff6020"), whole[off:off + 32].hex() + "9000")
    off += 32
step("GET DATA [Next] after the end", ch(1, "80caff6000"), "6985")
step("GET DATA [Specific] APP1 HASH1", ch(1, "80caff50" + "%02x" % len(ref_do(aid_ref(APP1), dev_ref(HASH1)))
                                         + ref_do(aid_ref(APP1), dev_ref(HASH1)).hex() + "00"),
     tlv(0xFF50, ar_do(b"\x01", 0)).hex() + "9000")
step("GET DATA [Specific], no such rule", ch(1, "80caff50" + "%02x" % len(ref_do(aid_ref(APP2), dev_ref(HASH1)))
                                            + ref_do(aid_ref(APP2), dev_ref(HASH1)).hex() + "00"), "6a88")

# the rules change while the enforcer reads them
step("GET DATA [All], Le 16", ch(1, "80caff4010"), whole[:16].hex() + "9000")
perso(ARA_M)
store("STORE DATA (Update-Refresh-Tag)", 0x90, 0x00, tlv(0xF2, b""))
new_tag()
step("GET DATA [Next]: rules updated", ch(1, "80caff6010"), "6984")
step("GET DATA [Next] after the error", ch(1, "80caff6010"), "6985")

# a REF-AR-DO over two STORE DATA commands
perso(ARA_M)
r4 = tlv(0xE2, ref_do(tlv(0xC0, b""), dev_ref(HASH1)) + ar_do(apdu=FILTERS, nfc=1))
cmd = tlv(0xF0, r4)
store("STORE DATA (Store), first block", 0x10, 0x00, cmd[:20])
store("STORE DATA, next block, wrong number", 0x10, 0x02, cmd[20:], "6a86")
perso(ARA_M)
store("STORE DATA (Store), first block", 0x10, 0x00, cmd[:20])
store("STORE DATA, last block before the whole rule", 0x90, 0x01, cmd[20:30], "6a80")
perso(ARA_M)
store("STORE DATA (Store), first block", 0x10, 0x00, cmd[:20])
store("STORE DATA, second block", 0x10, 0x01, cmd[20:30])
store("STORE DATA, last block", 0x90, 0x02, cmd[30:])
aram.store(REF4, FILTERS, 1)
new_tag()

# a REF-AR-DO in blocks over two INSTALL [for personalization] sessions
# (Block-DO, figure E-13)
r5 = tlv(0xE2, ref_do(aid_ref(APP2), dev_ref(HASH1)) + ar_do(apdu=b"\x00"))
part = 12
perso(ARA_M)
store("STORE DATA (Block-DO offset 0, Store)", 0x90, 0x00,
      tlv(0xE7, bytes([0, 0, part])) + tlv(0xF0, r5)[:2 + part])
perso(ARA_M)
store("STORE DATA without Block-DO in the block session", 0x90, 0x00, tlv(0xF2, b""), "6985")
perso(ARA_M)
store("STORE DATA (Block-DO offset 0, Store) again", 0x90, 0x00,
      tlv(0xE7, bytes([0, 0, part])) + tlv(0xF0, r5)[:2 + part])
perso(ARA_M)
store("STORE DATA (Block-DO, wrong offset)", 0x10, 0x00,
      tlv(0xE7, bytes([0, part + 1, len(r5) - part])) + r5[part:], "6a80")
store("STORE DATA (Block-DO, rest)", 0x90, 0x01, tlv(0xE7, bytes([0, part, len(r5) - part])) + r5[part:])
aram.store(aid_ref(APP2) + dev_ref(HASH1), b"\x00", None)
new_tag()

# retrieval over the security domain
perso(ARA_M)
store("STORE DATA (Get-All), Block-DO length 40", 0x91, 0x00, tlv(0xE7, bytes([0, 0, 40])) + tlv(0xF4, b""),
      tlv(0xFF40, all_rules())[:40].hex() + "9000")
whole = tlv(0xFF40, all_rules())
perso(ARA_M)
store("STORE DATA (Get-Next), Block-DO", 0x11, 0x00, tlv(0xE7, bytes([0, 40, 40])) + tlv(0xF5, b""),
      whole[40:80].hex() + "9000")
store("STORE DATA (Get-Next), the same block again", 0x11, 0x01, tlv(0xE7, bytes([0, 40, 40])) + tlv(0xF5, b""),
      whole[40:80].hex() + "9000")
store("STORE DATA (Get-Next), wrong offset", 0x11, 0x02, tlv(0xE7, bytes([0, 100, 40])) + tlv(0xF5, b""), "6a80")
store("STORE DATA (Get-Next) without Block-DO", 0x11, 0x03, tlv(0xF5, b""), "6985")
store("STORE DATA (Get-Next), Block-DO past the rest", 0x11, 0x04,
      tlv(0xE7, bytes([0, 80, 0xFF])) + tlv(0xF5, b""), whole[80:80 + 0xFF].hex() + "9000")
store("STORE DATA (Get-All)", 0x11, 0x05, tlv(0xF4, b""), whole[:256].hex() + "9000")
store("STORE DATA, Block-DO cut short", 0x11, 0x06, tlv(0xE7, bytes([0, 0, 40]))[:3], "6a80")
store("STORE DATA (Get-Client-AIDs), none", 0x11, 0x06, tlv(0xF6, b""), "ff70009000")
store("STORE DATA (Get-Device-Config)", 0x11, 0x07, tlv(0xF8, b""),
      tlv(0xFF7F, tlv(0xE4, tlv(0xE6, bytes([1, 1, 0])))).hex() + "9000")
store("STORE DATA (Delete) with Block-DO", 0x90, 0x08, tlv(0xE7, bytes([0, 0, 2])) + tlv(0xF1, b""), "6985")

# an enforcer without GET DATA [Config] (version 1.0.0)
step("SELECT ARA-M on channel 2", ch(2, "00a4040009" + ARA_M.hex() + "00"))
step("GET DATA [Refresh tag] on channel 2", ch(2, "80cadf2000"), tlv(0xDF20, tag).hex() + "9000")
perso(ARA_M)
store("STORE DATA (Get-Device-Config), two enforcers", 0x91, 0x00, tlv(0xF8, b""),
      tlv(0xFF7F, tlv(0xE4, tlv(0xE6, bytes([1, 1, 0]))) + tlv(0xE4, tlv(0xE6, bytes([1, 0, 0])))).hex() + "9000")

# ARA-Cs
def inst(aid, params):
    """INSTALL [for install and make selectable] data: load file, module,
    application, privileges, install parameters, no token"""
    return (bytes([len(ARA_ELF)]) + ARA_ELF + bytes([len(ARA_M)]) + ARA_M + bytes([len(aid)]) + aid + b"\x01\x00"
            + bytes([2 + len(params)]) + tlv(0xC9, params) + b"\0")



step("INSTALL ARA-C 1", s.wrap(0xE6, 0x0C, 0x00, inst(ARA_C1, b"")), "009000")
clients[ARA_C1] = Ara()
perso(ARA_C1)
store("STORE DATA (Store) to an ARA-C not registered", 0x90, 0x00,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP2), dev_ref(HASH2)) + ar_do(apdu=b"\x01"))), "6985")
perso(ARA_C1)
store("STORE DATA (Register-Client-AIDs) to an ARA-C", 0x90, 0x00, tlv(0xF7, aid_ref(ARA_C1)), "6981")
perso(ARA_M)
store("STORE DATA (Register-Client-AIDs): ARA-C 1 and an unknown AID", 0x90, 0x00,
      tlv(0xF7, aid_ref(ARA_C1) + aid_ref(ARA_C2)))
registered.append(ARA_C1)
new_tag()
perso(ARA_M)
store("STORE DATA (Get-Client-AIDs)", 0x91, 0x00, tlv(0xF6, b""), tlv(0xFF70, aid_ref(ARA_C1)).hex() + "9000")
perso(ARA_C1)
store("STORE DATA (Store) to ARA-C 1: REF-DO of a rule of the ARA-M", 0x10, 0x00,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + ar_do(apdu=b"\x00"))), "6a89")
store("STORE DATA (Store) to ARA-C 1", 0x10, 0x01,
      tlv(0xF0, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH2)) + ar_do(apdu=b"\x01"))))
clients[ARA_C1].store(aid_ref(APP1) + dev_ref(HASH2), b"\x01", None)
new_tag()
store("STORE DATA (Get) of ARA-C 1", 0x11, 0x02, tlv(0xF3, b""),
      tlv(0xFF40, clients[ARA_C1].coded()).hex() + "9000")
store("STORE DATA (Get-All) to an ARA-C", 0x91, 0x03, tlv(0xF4, b""), "6981")
perso(ARA_M)
store("STORE DATA (Get) of the ARA-M", 0x11, 0x00, tlv(0xF3, b""), tlv(0xFF40, aram.coded()).hex() + "9000")
store("STORE DATA (Get) of ARA-C 1 from the ARA-M", 0x11, 0x01, tlv(0xF3, aid_ref(ARA_C1)),
      tlv(0xFF40, clients[ARA_C1].coded()).hex() + "9000")
store("STORE DATA (Get) of an ARA-C not registered", 0x91, 0x02, tlv(0xF3, aid_ref(ARA_C2)), "6a88")
step("SELECT ARA-C 1 on channel 2", ch(2, "00a404000a" + ARA_C1.hex() + "00"))
step("GET DATA to an ARA-C", ch(2, "80cadf2000"), "6d00")
step("GET DATA [All] with the rules of ARA-C 1", ch(1, "80caff4000"), tlv(0xFF40, all_rules())[:256].hex() + "9000")

# Command-Delete
perso(ARA_M)
store("STORE DATA (Delete) the NFC rule of APP1 HASH1", 0x10, 0x00,
      tlv(0xF1, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + tlv(0xE3, tlv(0xD1, b"")))))
aram.rules[REF1][1] = None
new_tag()
store("STORE DATA (Delete) the same again", 0x10, 0x01,
      tlv(0xF1, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + tlv(0xE3, tlv(0xD1, b"")))), "6a88")
store("STORE DATA (Delete) by AID-REF-DO of APP2", 0x10, 0x02, tlv(0xF1, aid_ref(APP2)))
for r in [r for r in aram.rules if r.startswith(aid_ref(APP2))]:
    del aram.rules[r]
new_tag()
store("STORE DATA (Delete) by REF-DO, generic rule", 0x10, 0x03, tlv(0xF1, ref_do(aid_ref(b""), dev_ref(b""))))
del aram.rules[REF2]
new_tag()
store("STORE DATA (Delete), AR-DO not empty", 0x90, 0x04,
      tlv(0xF1, tlv(0xE2, ref_do(aid_ref(APP1), dev_ref(HASH1)) + ar_do(apdu=b"\x01"))), "6a80")
# rules in the form of Android's UICC carrier privileges
# (source.android.com/docs/core/connect/uicc): no AID-REF-DO, a package name,
# a SHA-256 hash, PERM-AR-DO
AND_HASH = bytes.fromhex("abcd92cbb156b280fa4e1429a6eceeb6e5c1bfe4")
PKG = b"com.google.android.apps.myapp"
REF_AND = dev_ref(AND_HASH) + tlv(0xCA, PKG)
SHA256 = bytes(range(0x80, 0xA0))
REF_256 = dev_ref(SHA256)
perso(ARA_M)
store("STORE DATA (Store): carrier privilege rule of the Android example", 0x10, 0x00,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, REF_AND) + ar_do(perm=bytes.fromhex("0000000000000001")))))
aram.store(REF_AND, None, None, bytes.fromhex("0000000000000001"))
new_tag()
store("STORE DATA (Store): SHA-256 DeviceAppID, APDU rule and PERM-AR-DO", 0x10, 0x01,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, REF_256) + ar_do(apdu=b"\x01", perm=bytes(8)))))
aram.store(REF_256, b"\x01", None, bytes(8))
new_tag()
store("STORE DATA (Store): APDU rule added to the carrier privilege rule", 0x10, 0x02,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, REF_AND) + ar_do(apdu=b"\x01"))))
aram.store(REF_AND, b"\x01", None)
new_tag()
store("STORE DATA (Store): PKG-REF-DO without DeviceAppID-REF-DO", 0x10, 0x03,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, tlv(0xCA, PKG)) + ar_do(apdu=b"\x01"))), "6a80")
store("STORE DATA (Store): PERM-AR-DO of 4 bytes", 0x10, 0x04,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, REF_256) + tlv(0xE3, tlv(0xDB, bytes(4))))), "6a80")
store("STORE DATA (Store): DeviceAppID of 16 bytes", 0x10, 0x05,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, dev_ref(bytes(16))) + ar_do(apdu=b"\x01"))), "6a80")
store("STORE DATA (Delete) the PERM-AR-DO of the SHA-256 rule", 0x10, 0x06,
      tlv(0xF1, tlv(0xE2, tlv(0xE1, REF_256) + tlv(0xE3, tlv(0xDB, b"")))))
aram.rules[REF_256][2] = None
new_tag()
store("STORE DATA (Delete) by the empty AID-REF-DO: none, the Android rules have none", 0x90, 0x07,
      tlv(0xF1, aid_ref(b"")), "6a88")
# the hash of SHA-256 together with a package name, as Android allows
PKG2 = b"org.example.carrierapp"
REF_256_PKG = dev_ref(bytes(range(0xA0, 0xC0))) + tlv(0xCA, PKG2)
perso(ARA_M)
store("STORE DATA (Store): carrier privilege rule with a SHA-256 hash and a package name", 0x90, 0x00,
      tlv(0xF0, tlv(0xE2, tlv(0xE1, REF_256_PKG) + ar_do(perm=bytes.fromhex("0000000000000001")))))
aram.store(REF_256_PKG, None, None, bytes.fromhex("0000000000000001"))
new_tag()
step("GET DATA [Specific] of the rule with a SHA-256 hash and a package name",
     ch(1, "80caff50" + "%02x" % len(tlv(0xE1, REF_256_PKG)) + tlv(0xE1, REF_256_PKG).hex() + "00"),
     tlv(0xFF50, ar_do(*aram.rules[REF_256_PKG])).hex() + "9000")
step("GET DATA [Specific] of the carrier privilege rule", ch(1, "80caff50" + "%02x" % len(tlv(0xE1, REF_AND))
                                                          + tlv(0xE1, REF_AND).hex() + "00"),
     tlv(0xFF50, ar_do(*aram.rules[REF_AND])).hex() + "9000")
get_all("GET DATA [All] after the deletions")

# a card reset: the rules and the refresh tag stay
step("reset", "reset", None)
step("MANAGE CHANNEL open 1", "0070000001", "019000")
step("SELECT ARA-M on channel 1", ch(1, "00a4040009" + ARA_M.hex() + "00"))
step("GET DATA [Refresh tag] after the reset", ch(1, "80cadf2000"), tlv(0xDF20, tag).hex() + "9000")
get_all("GET DATA [All] after the reset")

# an ARA-C that takes STORE DATA on its channel (install parameter '01'),
# then DELETE of ARA-C 1
step("SELECT ISD", "00a4040c08" + ISD.hex())
s = Scp02(b"\0\x01", bytes.fromhex("1112131415161718"))
step("INITIALIZE UPDATE", "8050200008" + s.host_ch.hex(),
     (b"\0" * 10 + bytes([0x20, 0x02]) + s.seq + s.card_ch
      + tdes(s.s_enc, pad(s.host_ch + s.seq + s.card_ch))[-8:]).hex() + "9000")
step("EXTERNAL AUTHENTICATE (SL 01)", s.wrap(0x82, 0x01, 0x00, tdes(s.s_enc, pad(s.seq + s.card_ch + s.host_ch))[-8:],
                                             first=True))
step("INSTALL ARA-C 2, STORE DATA on its channel allowed", s.wrap(0xE6, 0x0C, 0x00, inst(ARA_C2, b"\x01")), "009000")
clients[ARA_C2] = Ara()
perso(ARA_M)
store("STORE DATA (Register-Client-AIDs): ARA-C 2", 0x90, 0x00, tlv(0xF7, aid_ref(ARA_C2)))
registered.append(ARA_C2)
new_tag()
step("MANAGE CHANNEL open 2", "0070000002", "029000")
step("SELECT ARA-C 2 on channel 2", ch(2, "00a404000a" + ARA_C2.hex() + "00"))
r6 = tlv(0xE2, ref_do(aid_ref(APP2), dev_ref(HASH2)) + ar_do(apdu=b"\x01", nfc=1))
step("STORE DATA (Store) on the channel of ARA-C 2", ch(2, "80e29000" + "%02x" % len(tlv(0xF0, r6))
                                                       + tlv(0xF0, r6).hex()))
clients[ARA_C2].store(aid_ref(APP2) + dev_ref(HASH2), b"\x01", 1)
new_tag()
get_all("GET DATA [All] with both ARA-Cs")
step("DELETE ARA-C 1", s.wrap(0xE4, 0x00, 0x00, aid_ref(ARA_C1)), "009000")
del clients[ARA_C1]
registered.remove(ARA_C1)
new_tag()
step("GET DATA [Refresh tag] after DELETE", ch(1, "80cadf2000"), tlv(0xDF20, tag).hex() + "9000")
get_all("GET DATA [All] without ARA-C 1")
perso(ARA_M)
store("STORE DATA (Get-Client-AIDs) after DELETE", 0x91, 0x00, tlv(0xF6, b""),
      tlv(0xFF70, aid_ref(ARA_C2)).hex() + "9000")

# ------------------------------------------------------------- ARF
# access rules in the file system (chapter 7) that the ARA-M adds to its
# answers: a PKCS#15 DF made with ADM, found by its DF name or through
# EF.DIR; the rules of the same REF-DO combined (3.4.1), the attributes
# left out filled in as table G-2 says, the refresh tag of the ARA-M and
# that of the ACMF hashed together
PKCS15 = bytes.fromhex("a000000063504b43532d3135")
OID = bytes.fromhex("2a864886fc6b81480101")
RULE_ADM_ALL = "80017fa40683010a9501088401d4a40683010a950108" + "ff" * 18
F1 = bytes.fromhex("00b00000ff000000")
F2 = bytes.fromhex("00b20000ff000000")
F3 = bytes.fromhex("80ca9f7fffffffff")
F4 = bytes.fromhex("80ca9f7effffffff")
def shown_tag():
    return tag if arf_tag is None else hashlib.sha256(tag + arf_tag).digest()[:8]


def path(fid, index=None, length=None):
    v = tlv(0x04, fid.to_bytes(2, "big"))
    if index is not None:
        v += tlv(0x02, bytes([index])) + tlv(0x80, bytes([length]))
    return tlv(0x30, v)


def create_ef(fid, data, size=None):
    size = size or len(data)
    fcp = tlv(0x62, bytes.fromhex("82024121") + tlv(0x83, fid.to_bytes(2, "big")) + bytes.fromhex("8a01058b032f0608")
              + tlv(0x80, size.to_bytes(2, "big")) + bytes.fromhex("8800"))
    step(f"CREATE FILE {fid:04x}", "00e00000" + "%02x" % len(fcp) + fcp.hex())
    step(f"UPDATE BINARY {fid:04x}", "00d60000" + "%02x" % len(data) + data.hex())


def specific(name, ref, rsp):
    step(name, ch(1, "80caff50" + "%02x" % len(tlv(0xE1, ref)) + tlv(0xE1, ref).hex() + "00"), rsp)


def acmf(t):
    return tlv(0x30, tlv(0x04, t) + path(0x4310))


step("SELECT MF", "00a4000c023f00")
step("VERIFY ADM", "0020000a0831323334ffffffff")
step("SELECT EF.ARR", "00a4000c022f06")
step("UPDATE RECORD 15: administration of the MF with ADM", "00dc0f0428" + RULE_ADM_ALL)
step("UPDATE RECORD 8: new EFs with ADM", "00dc080428" + RULE_ADM_ALL)
step("SELECT MF", "00a4000c023f00")
fcp = tlv(0x62, bytes.fromhex("8202782183027f50") + tlv(0x84, PKCS15) + bytes.fromhex("8a01058b032f060f")
          + bytes.fromhex("c60990012083010183010a"))
step("CREATE FILE: DF 7F50 with the PKCS#15 AID as its DF name", "00e00000" + "%02x" % len(fcp) + fcp.hex())
get_all("GET DATA [All], a PKCS#15 DF without ODF")

accf1 = (tlv(0x30, tlv(0x04, HASH1) + tlv(0xA0, tlv(0xA0, tlv(0xA1, tlv(0x04, F1)))))
         + tlv(0x30, tlv(0x04, HASH2) + tlv(0xA0, tlv(0xA1, tlv(0x80, b"\x00"))))
         + tlv(0x30, b""))
create_ef(0x4311, accf1 + b"\xff\xff")
create_ef(0x4312, b"\xff" * 4)
accf3 = tlv(0x30, tlv(0x04, HASH1) + tlv(0xA0, tlv(0xA0, tlv(0xA1, tlv(0x04, F2) + tlv(0x04, F3)))))
create_ef(0x4313, accf3)
acrf = (tlv(0x30, tlv(0xA0, tlv(0x04, APP1)) + path(0x4311))
        + tlv(0x30, tlv(0x82, b"") + path(0x4312))
        + tlv(0x30, tlv(0x81, b"") + path(0x4313)))
create_ef(0x4310, acrf + b"\xff" * 3)
ARF_TAG = bytes.fromhex("0102030405060708")
create_ef(0x4300, acmf(ARF_TAG) + b"\x55\x55\x55\x55")
dodf = (tlv(0x30, tlv(0x30, b"") + tlv(0x30, b"") + tlv(0xA1, tlv(0x30, tlv(0x04, b"\x40\x00"))))
        + tlv(0xA1, tlv(0x30, b"") + tlv(0x30, tlv(0x0C, b"GP SE Acc Ctl"))
              + tlv(0xA1, tlv(0x30, tlv(0x06, OID) + path(0x4300, 0, len(acmf(ARF_TAG)))))))
create_ef(0x5207, dodf + b"\xff" * 2)
get_all("GET DATA [All], ODF missing")
create_ef(0x5031, tlv(0xA5, path(0x4400)) + tlv(0xA7, path(0x5207)))
arf_tag = ARF_TAG
arf_rules = [
    (aid_ref(APP1) + dev_ref(HASH1), (F1, 1, None)),
    (aid_ref(APP1) + dev_ref(HASH2), (b"\x00", 0, None)),
    (aid_ref(APP1) + dev_ref(b""), (b"\x01", 1, None)),
    (aid_ref(b"") + dev_ref(b""), (b"\x00", 0, None)),
    (tlv(0xC0, b"") + dev_ref(HASH1), (F2 + F3, 1, None)),
]
step("GET DATA [Refresh tag] with the ARF", ch(1, "80cadf2000"), tlv(0xDF20, shown_tag()).hex() + "9000")
get_all("GET DATA [All] with the ARF")
specific("GET DATA [Specific] APP1 HASH1: ALWAYS and the filter of the ARF", aid_ref(APP1) + dev_ref(HASH1),
         tlv(0xFF50, ar_do(F1, 1)).hex() + "9000")
specific("GET DATA [Specific] APP1 for all device applications", aid_ref(APP1) + dev_ref(b""),
         tlv(0xFF50, ar_do(b"\x01", 1)).hex() + "9000")
specific("GET DATA [Specific] others, an empty ACCF", aid_ref(b"") + dev_ref(b""),
         tlv(0xFF50, ar_do(b"\x00", 0)).hex() + "9000")
specific("GET DATA [Specific] default HASH1: the filters of both", tlv(0xC0, b"") + dev_ref(HASH1),
         tlv(0xFF50, ar_do(FILTERS + F2 + F3, 1)).hex() + "9000")

step("SELECT ACMF", "00a4000c024300")
ARF_TAG2 = bytes.fromhex("1112131415161718")
step("UPDATE BINARY: new refresh tag of the ACMF", "00d6000408" + ARF_TAG2.hex())
arf_tag = ARF_TAG2
step("GET DATA [Refresh tag] after the change of the ACMF", ch(1, "80cadf2000"),
     tlv(0xDF20, shown_tag()).hex() + "9000")
whole = tlv(0xFF40, all_rules())
step("GET DATA [All], Le 16", ch(1, "80caff4010"), whole[:16].hex() + "9000")
step("SELECT ACCF 4313", "00a4000c024313")
step("UPDATE BINARY: other filter, the refresh tag kept", "00d6002a08" + F4.hex())
arf_rules[4] = (tlv(0xC0, b"") + dev_ref(HASH1), (F2 + F4, 1, None))
step("GET DATA [Next]: the ARF changed", ch(1, "80caff6010"), "6984")
get_all("GET DATA [All] after the change of the ACCF")

step("SELECT ACCF 4312", "00a4000c024312")
step("UPDATE BINARY: DeviceAppID of no bytes", "00d600000430020400")
step("GET DATA [All], wrong coding of the ARF", ch(1, "80caff4000"), "6f00")
specific("GET DATA [Specific], wrong coding of the ARF", aid_ref(APP1) + dev_ref(HASH1), "6f00")
step("GET DATA [Refresh tag], wrong coding of the ARF: that of the ARA-M", ch(1, "80cadf2000"),
     tlv(0xDF20, tag).hex() + "9000")
step("UPDATE BINARY: the empty ACCF back", "00d6000004ffffffff")

step("SELECT MF", "00a4000c023f00")
step("SELECT EF.DIR", "00a4000c022f00")
rec = lambda p: (tlv(0x61, tlv(0x4F, PKCS15) + tlv(0x50, b"P15") + tlv(0x51, p)) + b"\xff" * 50)[:50]  # noqa: E731
step("UPDATE RECORD 3: PKCS#15 at a path that is not there", "00dc030432" + rec(bytes.fromhex("3f007f5f")).hex())
step("GET DATA [All], EF.DIR names a PKCS#15 DF that is not there", ch(1, "80caff4000"), "6f00")
step("UPDATE RECORD 3: PKCS#15 at 7F50", "00dc030432" + rec(bytes.fromhex("7f50")).hex())
get_all("GET DATA [All], PKCS#15 DF from EF.DIR")
step("UPDATE RECORD 3: the CSIM back", "00dc030432" + "61194f10a0000003431002ffffffff890709000050054353696d31"
     + "ff" * 23)

# an ARA-M installed with parameter '02' does not read the ARF
step("MANAGE CHANNEL close 1", "00708001")
step("SELECT ISD", "00a4040c08" + ISD.hex())
s = Scp02(b"\0\x02", bytes.fromhex("2122232425262728"))
step("INITIALIZE UPDATE", "8050200008" + s.host_ch.hex(),
     (b"\0" * 10 + bytes([0x20, 0x02]) + s.seq + s.card_ch
      + tdes(s.s_enc, pad(s.host_ch + s.seq + s.card_ch))[-8:]).hex() + "9000")
step("EXTERNAL AUTHENTICATE (SL 01)", s.wrap(0x82, 0x01, 0x00, tdes(s.s_enc, pad(s.seq + s.card_ch + s.host_ch))[-8:],
                                             first=True))
step("DELETE ARA-M", s.wrap(0xE4, 0x00, 0x00, aid_ref(ARA_M)), "009000")
aram = Ara()
registered = []
new_tag()
step("INSTALL ARA-M, the ARF not read", s.wrap(0xE6, 0x0C, 0x00, inst(ARA_M, b"\x02")), "009000")
arf_tag = None
arf_rules = []
step("MANAGE CHANNEL open 1", "0070000001", "019000")
step("SELECT ARA-M on channel 1 again", ch(1, "00a4040009" + ARA_M.hex() + "00"))
step("GET DATA [Refresh tag], the ARF not read", ch(1, "80cadf2000"), tlv(0xDF20, shown_tag()).hex() + "9000")
step("GET DATA [All], the ARF not read", ch(1, "80caff4000"), "6a88")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset), response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
