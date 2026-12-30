#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/csim: the CSIM of the test profile (3GPP2 C.S0065-C)
with the CAVE, the AKA and the OTASP commands, as a handset and a network
see them.

CAVE (3GPP2 S.S0053-0 section 2), the SHA-1 based AKA functions (S.S0055-A
2.2.2, f0 too), ESP_AES (S.S0055-A 2.3.2.2) and UMAC_Generation (S.S0078-B
2.1.2.3) are written here a second time from the specifications and checked
first with their test vectors; the inputs of the commands follow C.S0023
4.4, 4.5, 4.12, C.S0004 2.1.1.1.2.1 and C.S0005 2.3.12.1, 2.3.12.5.2; the
SQN check TS 33.102 Annex C; the OTASP messages, parameter blocks and key
exchanges C.S0016-D 3.3, 3.5, 4.5 and 5 (both sides with Python's
integers), AES from the cryptography package.

    python3 tests/csim/gen_vectors.py > tests/csim/vectors.h
    clang-format -i tests/csim/vectors.h

ss_utils_random() is replaced by the test: call n (from 1) gives the bytes
n0 n1 n2 ... (n and the low four bits of the index). The card asks for one
value at each BASE STATION CHALLENGE, MS KEY REQUEST (X), SECURE MODE start
(the first FRESH) and OTAPA REQUEST start with the NAM locked (RAND_OTAPA).
"""

import hashlib

TABLE = bytes.fromhex(
    "d9235fe6ca6897b07bf20c3411a58d4e0a46778d109f5e62f134eca5c9b3d82b"
    "5947e3d2ffae64ca158b7d3821bc96004956231597e4cb6ff2703c88bad10dae"
    "e238ba449f835d1cdeabc765f1760920 86bd0af13ca72993cb455fe8107462de"
    "b87780d11226ac6de9cff3543a0b954eb130a496f857498e051f627cc32bdaed"
    "bb860d7a97136c4e5130e5f22fd8c4a99176f01743382984a2dbef655eca0dbc"
    "e7fad8816f001442257c5dc99eb633ab5a6f9bd9fe7144c537a2882d00b613ec"
    "4e96a85ab5d7c38d3ff2ec0460711b290479e3c71b66814a259ddc5f3eb0f8a2"
    "9134f65c678973 0522aacbeebf18d04df536ae012f94c3498bbd5812e0776cda".replace(" ", ""))
assert len(TABLE) == 256 and TABLE[0x12] == 0x77
AAV = 0xC7


class Cave:
    """the state of 2.1: LFSR stages A..D (A first), R00..R15, offsets"""

    def __init__(self, lfsr, regs, off1=128, off2=128):
        self.lfsr = list(lfsr)
        self.r = list(regs)
        self.off = [off1, off2]

    def cycle(self):
        a, b, c, d = self.lfsr
        bit = ((b >> 6) ^ (d >> 2) ^ (d >> 1) ^ d) & 1
        v = (a << 24 | b << 16 | c << 8 | d) >> 1 | bit << 31
        self.lfsr = [(v >> s) & 0xFF for s in (24, 16, 8, 0)]

    def pick(self, k, reg):
        mask = 0x0F if k == 0 else 0xF0
        for tries in range(32):
            self.off[k] = (self.off[k] + (self.lfsr[k] ^ reg)) & 0xFF
            n = TABLE[self.off[k]] & mask
            if n != reg & mask:
                return n
            self.cycle()
        self.lfsr[3] = (self.lfsr[3] + 1) & 0xFF
        return n

    def rounds(self, n):
        for rnd in range(n - 1, -1, -1):
            r0 = self.r[0]
            for i in range(16):
                t = self.pick(0, self.r[i]) | self.pick(1, self.r[i])
                self.r[i] = (r0 if i == 15 else self.r[i + 1]) ^ t
                self.cycle()
            v = int.from_bytes(bytes(self.r), "big")
            v = (v >> 1) | ((v & 1) << 127)
            self.r = list(v.to_bytes(16, "big"))
            t = [0] * 16
            for i in range(16):
                t[TABLE[16 * rnd + i] & 0x0F] = self.r[i]
            self.r = t


def lfsr(v, alt):
    return v if any(v) else alt


def xor(*bs):
    out = bytes(len(bs[0]))
    for b in bs:
        out = bytes(x ^ y for x, y in zip(out, b))
    return out


def sig(c):
    r = c.r
    return ((r[0] ^ r[13]) << 16 | (r[1] ^ r[14]) << 8 | (r[2] ^ r[15])) & 0x3FFFF


def ssd_gen(akey, randssd, esn):
    c = Cave(lfsr(xor(randssd[3:], akey[:4], akey[4:]), randssd[3:]), akey + bytes([AAV]) + randssd[:3] + esn)
    c.rounds(8)
    return bytes(c.r[:8]), bytes(c.r[8:])


def auth_sig(rand, esn, data, ssd_auth):
    c = Cave(lfsr(xor(rand, ssd_auth[:4], ssd_auth[4:]), rand), ssd_auth + bytes([AAV]) + data + esn)
    c.rounds(8)
    return sig(c), (bytes(c.lfsr), c.off[0], c.off[1], rand, data)


def key_vpm(saved, ssd_b, esn):
    s_lfsr, o1, o2, s_rand, s_data = saved
    c = Cave(lfsr(xor(s_lfsr, ssd_b[:4], ssd_b[4:]), s_rand), ssd_b + bytes([AAV]) + s_data + esn, o1, o2)
    c.rounds(8)
    key, vpm = b"", b""
    for it in range(13):
        c.lfsr = list(lfsr(bytes([c.r[0], c.r[1], c.r[14], c.r[15]]), s_rand))
        c.rounds(4)
        if it < 2:
            key += bytes(c.r[4 + j] ^ c.r[8 + j] for j in range(4))
        else:
            vpm += bytes(c.r[2 + j] ^ c.r[8 + j] for j in range(6 if it < 12 else 5))
    return key, vpm


# S.S0053 3.1
AKEY = bytes.fromhex("C442F56BE9E17158")
ESN = bytes.fromhex("D75A96EC")
SSD_A, SSD_B = ssd_gen(AKEY, bytes.fromhex("4D18EEAA05895C"), ESN)
assert SSD_A.hex() == "cc3812949f4dcd0d" and SSD_B.hex() == "31050234580e63b4"
for r, s, k, v in (("34A2B05F", 0x366F6, "A07B1CD102756914", "189394824A1A2F99"),
                   ("5375DF99", 0x0255A, "F006A85A05CDB32A", "2038016B893CF8A0"),
                   ("6C000258", 0x08A8A, "5AC8042532FB2D54", "EDA7AA6327EAF83D")):
    got, saved = auth_sig(bytes.fromhex(r), ESN, bytes.fromhex("792971"), SSD_A)
    key, vpm = key_vpm(saved, SSD_B, ESN)
    assert got == s and key.hex().upper() == k and vpm[:8].hex().upper() == v and len(vpm) == 65

# ------------------------------------------------------------- AKA of 3GPP2
SHA_IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
POLY_A = int("9DE9C9C8EFD5781148231401901F2D493F4C6365", 16)
POLY_B = int("75EFD15C4B8F8F514EF3BCC3794A765E7EEC45E0", 16)
FMK = bytes.fromhex("41484147")


def sha1_compress(state, block):
    w = list(int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4))
    for t in range(16, 80):
        x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]
        w.append(((x << 1) | (x >> 31)) & 0xFFFFFFFF)
    a, b, c, d, e = state
    for t in range(80):
        if t < 20:
            f, k = (b & c) | (~b & d), 0x5A827999
        elif t < 40:
            f, k = b ^ c ^ d, 0x6ED9EBA1
        elif t < 60:
            f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            f, k = b ^ c ^ d, 0xCA62C1D6
        tmp = (((a << 5) | (a >> 27)) + (f & 0xFFFFFFFF) + e + k + w[t]) & 0xFFFFFFFF
        a, b, c, d, e = tmp, a, ((b << 30) | (b >> 2)) & 0xFFFFFFFF, c, d
    return b"".join(((x + y) & 0xFFFFFFFF).to_bytes(4, "big") for x, y in zip(state, (a, b, c, d, e)))


def keyed_iv(k):
    iv = b"".join(v.to_bytes(4, "big") for v in SHA_IV)
    iv = xor(iv, k + bytes(4))
    return [int.from_bytes(iv[i:i + 4], "big") for i in range(0, 20, 4)]


def whiten(x):
    """(A X + B) mod T^160 + T^5 + T^3 + T^2 + 1 over GF(2)"""
    p, xv, a = 0, int.from_bytes(x, "big"), POLY_A
    while xv:
        if xv & 1:
            p ^= a
        a <<= 1
        xv >>= 1
    for i in range(p.bit_length() - 1, 159, -1):
        if p >> i & 1:
            p ^= ((1 << 160) | 0x2D) << (i - 160)
    return (p ^ POLY_B).to_bytes(20, "big")


def aka_fn(k, fi, places):
    blk = bytearray([0x5C] * 64)
    for off, val in places + [(12, FMK), (11, bytes([fi]))]:
        for i, v in enumerate(val):
            blk[off + i] ^= v
    return whiten(sha1_compress(keyed_iv(k), bytes(blk)))


def f1(k, r, sqn, amf, star=False):
    return aka_fn(k, 0x43 if star else 0x42, [(16, r), (34, sqn), (42, amf)])[:8]


def f_twice(k, fi, r):
    return b"".join(aka_fn(k, fi, [(24, r)] + [(o, bytes([j])) for o in (3, 19, 35, 51)])[:8] for j in range(2))


def f5(k, r, star=False):
    return aka_fn(k, 0x48 if star else 0x47, [(16, r)])[:6]


def umac(uak, mac):
    return sha1_compress(keyed_iv(uak), mac + b"\x80" + bytes(63 - len(mac)))[:len(mac)]


AK_K = bytes.fromhex("ad1b5a159be86b2ca66c7ae40bba9b9d")
AK_R = bytes.fromhex("4b052b20e2a06c8ff700da512b4e111e")
assert f1(AK_K, AK_R, bytes.fromhex("000000000001"), b"\x00\x01").hex() == "6abdc4da73c61b8d"
assert f1(AK_K, AK_R, bytes.fromhex("000000000001"), b"\x00\x01", True).hex() == "b017359d5da881a0"
assert f_twice(AK_K, 0x44, AK_R).hex() == "d82e282adc13c0f1686566339bf27eb6"
assert f_twice(AK_K, 0x45, AK_R).hex() == "6efdd832f6ffd4dca84a5496fa6e2993"
assert f_twice(AK_K, 0x46, AK_R).hex() == "c1436525fa607f1792fca89fb2a7bc4a"
assert f5(AK_K, AK_R).hex() == "594cc7c17c06" and f5(AK_K, AK_R, True).hex() == "b2d637365cea"
assert f_twice(AK_K, 0x50, AK_R).hex() == "5501c020869b8fef7a33bb12a0d02e63"
assert umac(bytes.fromhex("5501c020869b8fef7a33bb12a0d02e63"),
            bytes.fromhex("703bded1343d73e980e76a229bc374cd43bbc2e6")).hex() == \
    "c10454af0b8f6b6b00b43254c28a5a363790ee16"

# ------------------------------------------------------------- the profile
AID = bytes.fromhex("A0000003431002FFFFFFFF8907090000")
IMSI = "001010000000001"
ICCID = "00112233445566778899"


def d3(s):
    d = [10 if c == "0" else int(c) for c in s]
    return 100 * d[0] + 10 * d[1] + d[2] - 111


S = IMSI[-10:]
IMSI_S2 = d3(S[:3])
IMSI_S1 = d3(S[3:6]) << 14 | (10 if S[6] == "0" else int(S[6])) << 10 | d3(S[7:])
UIMID = bytes([0x80]) + hashlib.sha1(bytes.fromhex(ICCID)).digest()[-3:]

calls = 0


def rand(n):
    global calls
    calls += 1
    return bytes(((calls << 4) | (i & 0x0F)) & 0xFF for i in range(n))


steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp if isinstance(rsp, str) else rsp.hex()))


def b3(v):
    return v.to_bytes(3, "big")


def esn_me(esn):
    return esn[::-1] + bytes(3)


def run_cave(randtype, r, diglen, digits, pc, esn):
    data = bytes([randtype]) + r + bytes([diglen]) + b3(digits) + bytes([pc]) + esn_me(esn)
    return bytes([0x00, 0x88, 0x00, 0x80, len(data)]) + data + b"\x03"


def expect_cave(randtype, r, diglen, digits, ssd_a, esn):
    rc = r if randtype == 0 else r[1:] + bytes([IMSI_S2 & 0xFF])
    mask = (1 << diglen) - 1
    return auth_sig(rc, esn, b3((IMSI_S1 & ~mask) | (digits & mask)), ssd_a)


step("SELECT ADF.CSIM", "00a4040c10" + AID.hex())
step("GENERATE KEY/VPM before RUN CAVE: out of sequence", "808e00000200400049", "9834")
step("UPDATE SSD before BASE STATION CHALLENGE", "80820000" + "0f" + "4d18eeaa05895c00" + esn_me(ESN).hex(), "9834")
step("CONFIRM SSD before UPDATE SSD", "8082000103000000", "9834")

# RUN CAVE with the inputs of S.S0053 3.1 (AUTH_DATA: six digits)
s1, saved1 = expect_cave(0, bytes.fromhex("34A2B05F"), 24, 0x792971, SSD_A, ESN)
assert s1 == 0x366F6
step("RUN CAVE (RAND, 6 digits, save): S.S0053 vector 1", run_cave(0, bytes.fromhex("34A2B05F"), 24, 0x792971,
                                                                    0x10, ESN), b3(s1).hex() + "9000")
key, vpm = key_vpm(saved1, SSD_B, ESN)
step("GENERATE KEY/VPM, the whole VPM", "808e0000020040" + "49", (key + vpm).hex() + "9000")
step("GENERATE KEY/VPM, no VPM", "808e000002ffff08", key.hex() + "9000")
step("GENERATE KEY/VPM, octets 10..12", "808e0000020a0c0b", (key + vpm[10:13]).hex() + "9000")
step("GENERATE KEY/VPM, last before first", "808e0000020c0a00", "6a80")
step("GENERATE KEY/VPM, past the VPM", "808e000002004100", "6a80")
for r, d in (("5375DF99", 0x792971), ("6C000258", 0x792971)):
    s, _ = expect_cave(0, bytes.fromhex(r), 24, d, SSD_A, ESN)
    step("RUN CAVE without save: S.S0053 RAND %s" % r, run_cave(0, bytes.fromhex(r), 24, d, 0x00, ESN),
         b3(s).hex() + "9000")
step("GENERATE KEY/VPM: still the saved registers of vector 1", "808e000002ffff08", key.hex() + "9000")

# AUTH_DATA from IMSI_S1: no digits (registration), three digits, unique
# challenge with RANDU and IMSI_S2
s, _ = expect_cave(0, bytes.fromhex("01020304"), 0, 0, SSD_A, ESN)
step("RUN CAVE, no digits: AUTH_DATA is IMSI_S1", run_cave(0, bytes.fromhex("01020304"), 0, 0, 0, ESN),
     b3(s).hex() + "9000")
s, _ = expect_cave(0, bytes.fromhex("01020304"), 12, 0x123, SSD_A, ESN)
step("RUN CAVE, digits 123: the low 12 bits of IMSI_S1 replaced",
     run_cave(0, bytes.fromhex("01020304"), 12, 0x123, 0, ESN), b3(s).hex() + "9000")
s, _ = expect_cave(1, bytes.fromhex("00A1B2C3"), 0, 0, SSD_A, ESN)
step("RUN CAVE, unique challenge: RANDU and the low bits of IMSI_S2",
     run_cave(1, bytes.fromhex("00A1B2C3"), 0, 0, 0, ESN), b3(s).hex() + "9000")
step("RUN CAVE, RANDTYPE 2", run_cave(2, bytes(4), 0, 0, 0, ESN), "6a80")
step("RUN CAVE, DigLength 25", run_cave(0, bytes(4), 25, 0, 0, ESN), "6a80")
step("AUTHENTICATE, P2 '83'", "008800830411223344", "6b00")
step("RUN CAVE, wrong Lc", "0088008010" + bytes(16).hex() + "03", "6700")

# the SSD update of C.S0005 2.3.12.1.5
RANDSSD = bytes.fromhex("0123456789ABCD")
NEW_A, NEW_B = ssd_gen(AKEY, RANDSSD, ESN)
seed = bytes.fromhex("A1A2A3A4")
randbs = xor(rand(4), seed)
step("BASE STATION CHALLENGE: RANDBS", "808a000004" + seed.hex() + "04", randbs.hex() + "9000")
step("UPDATE SSD", "808200000f" + RANDSSD.hex() + "00" + esn_me(ESN).hex())
authbs, _ = auth_sig(randbs, ESN, b3(IMSI_S1), NEW_A)
step("CONFIRM SSD, a wrong AUTHBS", "8082000103" + b3(authbs ^ 1).hex(), "6982")
step("CONFIRM SSD again: the sequence ended", "8082000103" + b3(authbs).hex(), "9834")
s, _ = expect_cave(0, bytes.fromhex("34A2B05F"), 24, 0x792971, SSD_A, ESN)
step("RUN CAVE: the old SSD", run_cave(0, bytes.fromhex("34A2B05F"), 24, 0x792971, 0, ESN), b3(s).hex() + "9000")
seed = bytes.fromhex("A1A2A3A4")
randbs = xor(rand(4), seed)
step("BASE STATION CHALLENGE, the same RANDSeed: another RANDBS", "808a000004" + seed.hex() + "04",
     randbs.hex() + "9000")
step("UPDATE SSD, OTASP commit trigger without key generation",
     "808200000f" + RANDSSD.hex() + "04" + esn_me(ESN).hex(), "9834")
randbs = xor(rand(4), seed)
step("BASE STATION CHALLENGE", "808a000004" + seed.hex() + "04", randbs.hex() + "9000")
step("UPDATE SSD", "808200000f" + RANDSSD.hex() + "00" + esn_me(ESN).hex())
authbs, _ = auth_sig(randbs, ESN, b3(IMSI_S1), NEW_A)
step("CONFIRM SSD with the right AUTHBS", "8082000103" + b3(authbs).hex())
s, saved = expect_cave(0, bytes.fromhex("34A2B05F"), 24, 0x792971, NEW_A, ESN)
step("RUN CAVE with the new SSD_A, save", run_cave(0, bytes.fromhex("34A2B05F"), 24, 0x792971, 0x10, ESN),
     b3(s).hex() + "9000")
key, vpm = key_vpm(saved, NEW_B, ESN)
step("GENERATE KEY/VPM with the new SSD_B", "808e000002ffff08", key.hex() + "9000")

# STORE ESN_MEID_ME
step("STORE ESN_MEID_ME (ESN_ME): changed", "80de000008" + "84" + esn_me(ESN)[:4].hex() + "00000001", "019000")
step("STORE ESN_MEID_ME, the same ESN_ME: unchanged", "80de000008" + "84" + esn_me(ESN)[:4].hex() + "00000001",
     "009000")
step("SELECT EF.ESN_MEID_ME", "00a4000c026f38")
step("READ BINARY EF.ESN_MEID_ME", "00b0000008", ("04" + esn_me(ESN)[:4].hex() + "000000") + "9000")
MEID = bytes.fromhex("A0000012345678")
step("STORE ESN_MEID_ME (MEID_ME): changed", "80de010008" + "07" + MEID[::-1].hex() + "01", "019000")
step("STORE ESN_MEID_ME, a wrong length", "80de000008" + "07" + bytes(7).hex() + "01", "6a80")

# the UIMID instead of ESN_ME (EF.USGIND bit 1)
step("VERIFY ADM1", "0020000a08" + "31323334ffffffff")
step("SELECT EF.USGIND", "00a4000c026f42")
step("UPDATE BINARY EF.USGIND: the UIMID for CAVE", "00d600000101")
uimid_esn = UIMID
s, _ = expect_cave(0, bytes.fromhex("34A2B05F"), 0, 0, NEW_A, uimid_esn)
step("RUN CAVE with the UIMID (the ESN_ME of the command ignored)",
     run_cave(0, bytes.fromhex("34A2B05F"), 0, 0, 0, ESN), b3(s).hex() + "9000")
step("STORE ESN_MEID_ME: the usage indicator says UIMID", "80de000008" + "84" + esn_me(ESN)[:4].hex() + "00000001",
     "119000")

# AKA of 3GPP2 with the root key and the WLAN root key (a018), the SQN of
# TS 33.102 Annex C (a019: SEQ_MS per IND, delta 2^28)
K3G = AK_K
KWLAN = bytes.fromhex("0f0e0d0c0b0a09080706050403020100")
RES_LEN = 8


class Seq:
    def __init__(self):
        self.seq = [0] * 32

    def fresh(self):
        return ((max(self.seq) + 1) << 5).to_bytes(6, "big")

    def accept(self, sqn):
        v = int.from_bytes(sqn, "big")
        self.seq[v & 31] = v >> 5

    def ms(self, sqn):
        return ((max(self.seq) << 5) | (int.from_bytes(sqn, "big") & 31)).to_bytes(6, "big")


def autn(k, r, sqn, amf=b"\x80\x00", bad=False):
    mac = f1(k, r, sqn, amf)
    return xor(sqn, f5(k, r)) + amf + (xor(mac, b"\x01" + bytes(7)) if bad else mac)


def aka_cmd(p2, r, a):
    return bytes([0x00, 0x88, 0x00, p2, 33]) + r + b"\x10" + a + b"\x00"


seq3g, seqwlan = Seq(), Seq()
R1 = bytes(range(0x60, 0x70))
sqn = seq3g.fresh()
ok = b"\x00" + f_twice(K3G, 0x45, R1) + f_twice(K3G, 0x46, R1) + bytes([RES_LEN]) + f_twice(K3G, 0x44, R1)[:RES_LEN]
step("UMAC GENERATION before any AKA: no UAK", "805e00000401020304" + "05", "009000")
step("CONFIRM_KEYS without AKA", "805c0000", "9834")
step("3G ACCESS AKA: CK, IK, RES of 8 bytes", aka_cmd(0x81, R1, autn(K3G, R1, sqn)), ok.hex() + "9000")
seq3g.accept(sqn)
step("3G ACCESS AKA, the same AUTN: AUTS",
     aka_cmd(0x81, R1, autn(K3G, R1, sqn)),
     "01" + (xor(seq3g.ms(sqn), f5(K3G, R1, True)) + f1(K3G, R1, seq3g.ms(sqn), b"\x00\x00", True)).hex() + "9000")
step("3G ACCESS AKA, a wrong MAC-A", aka_cmd(0x81, R1, autn(K3G, R1, seq3g.fresh(), bad=True)), "9862")
step("3G ACCESS AKA, AUTN of 15 bytes", "0088008120" + R1.hex() + "0f" + bytes(15).hex() + "00", "6a80")
step("3G ACCESS AKA, Lc not that of the AUTN length", "0088008121" + R1.hex() + "0f" + bytes(16).hex() + "00", "6700")
step("CONFIRM_KEYS: CK and IK into EF.3GCIK, UAK kept", "805c0000")
step("SELECT EF.3GCIK", "00a4000c026f6b")
step("READ BINARY EF.3GCIK", "00b0000020", (f_twice(K3G, 0x45, R1) + f_twice(K3G, 0x46, R1)).hex() + "9000")
step("CONFIRM_KEYS again", "805c0000", "9834")
uak = f_twice(K3G, 0x50, R1)
mac_i = bytes.fromhex("a1b2c3d4")
step("UMAC GENERATION with the UAK of the AKA", "805e000004" + mac_i.hex() + "05", "01" + umac(uak, mac_i).hex() + "9000")
R2 = bytes(range(0x70, 0x80))
sqn = seqwlan.fresh()
okw = b"\x00" + f_twice(KWLAN, 0x45, R2) + f_twice(KWLAN, 0x46, R2) + bytes([RES_LEN]) + f_twice(KWLAN, 0x44, R2)[:RES_LEN]
step("EAP AKA with the WLAN root key and its own SQN", aka_cmd(0x82, R2, autn(KWLAN, R2, sqn)), okw.hex() + "9000")
seqwlan.accept(sqn)
step("CONFIRM_KEYS after EAP AKA only", "805c0000", "9834")
step("EAP AKA, an AUTN of the root key", aka_cmd(0x82, R1, autn(K3G, R1, seq3g.fresh())), "9862")
step("UMAC GENERATION, Lc 3", "805e00000301020305", "6700")
step("SELECT EF.CSIM_ST", "00a4000c026f32")
step("UPDATE BINARY EF.CSIM_ST: no AKA", "00d600000260" + "02")
step("3G ACCESS AKA without service 16", aka_cmd(0x81, R1, autn(K3G, R1, seq3g.fresh())), "6985")
step("UPDATE BINARY EF.CSIM_ST: AKA again", "00d600000260" + "82")

# a reset: the saved registers are gone; PIN1 enabled
step("card reset", "reset", "")
step("SELECT ADF.CSIM", "00a4040c10" + AID.hex())
step("GENERATE KEY/VPM after a reset", "808e000002ffff08", "9834")
step("ENABLE PIN1", "0028000108" + "31323334ffffffff")
step("card reset", "reset", "")
step("SELECT ADF.CSIM", "00a4040c10" + AID.hex())
step("RUN CAVE without PIN1", run_cave(0, bytes(4), 0, 0, 0, ESN), "6982")
step("BASE STATION CHALLENGE without PIN1", "808a000004a1a2a3a404", "6982")
step("VERIFY PIN1", "0020000108" + "31323334ffffffff")
s, _ = expect_cave(0, bytes(4), 0, 0, NEW_A, UIMID)
step("RUN CAVE with PIN1", run_cave(0, bytes(4), 0, 0, 0, ESN), b3(s).hex() + "9000")
step("DISABLE PIN1", "0026000108" + "31323334ffffffff")
step("SELECT ADF.USIM", "00a4040c10a0000000871002ffffffff8907090000")
step("BASE STATION CHALLENGE in the USIM: no such command", "808a000004a1a2a3a404", "6d00")


# ------------------------------------------------------------- OTASP, OTAPA
# C.S0016-D 3.3.1, 3.5, 4.5 and 5 as the network and the handset see them;
# the commands coded as C.S0023-D 4.5 with C.S0065-C table 1
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

P1024 = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22"
            "514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6"
            "F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
            "FFFFFFFFFFFFFFFF", 16)
MS_PW = b"OPEN-UICC MS_PW!"
SKGK = bytes.fromhex("534B474B")


def aka_fn_fmk(k, fi, fmk, places):
    blk = bytearray([0x5C] * 64)
    for off, val in places + [(12, fmk), (11, bytes([fi]))]:
        for i, v in enumerate(val):
            blk[off + i] ^= v
    return whiten(sha1_compress(keyed_iv(k), bytes(blk)))


def f0(seed, fmk, n):
    """S.S0055 2.2.2.2: the 64-bit counter from 0 at bytes 0, 16, 32, 48"""
    out = b""
    for c in range(n):
        cb = c.to_bytes(8, "big")
        out += aka_fn_fmk(seed, 0x41, fmk, [(0, cb), (16, cb), (32, cb), (48, cb)])[:8]
    return out


def f3_fmk(k, r, fmk):
    return b"".join(aka_fn_fmk(k, 0x45, fmk, [(24, r)] + [(o, bytes([j])) for o in (3, 19, 35, 51)])[:8]
                    for j in range(2))


assert f0(bytes.fromhex("b0abb99d6ac6a74eb98eb6c2dab1a551"), FMK, 2).hex() == "4b052b20e2a06c8ff700da512b4e111e"
assert f3_fmk(AK_K, AK_R, FMK) == f_twice(AK_K, 0x45, AK_R)


def esp(key, fresh, data):
    """ESP_AES of S.S0055 2.3.2.2 from bit 0: AES of fresh and the counter
    bytes (i mod 4 of the 32-bit counter, most significant first)"""
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    stream, c = b"", 0
    while len(stream) < len(data):
        blk = fresh + bytes((c >> (8 * (3 - i % 4))) & 0xFF for i in range(len(fresh), 16))
        stream += enc.update(blk)
        c += 1
    return xor(data, stream[:len(data)])


# exhibit 4-1, bit offset 0
assert esp(b"Test key 128bits", bytes(7) + b"\x01", bytes(41)).hex() == \
    "ad2308ad191d9371d950f4d7a3a1480c7b9cce3d629a33396167e6a2a0ec3cc67b3a2a73b5f89b0a98"


def sm_fresh(fresh, from_network, block):
    return ((fresh << 9) | (from_network << 8) | block).to_bytes(3, "big")


class Bits:
    def __init__(s):
        s.b = []

    def put(s, v, n):
        s.b += [(v >> (n - 1 - i)) & 1 for i in range(n)]
        return s

    def bytes(s):
        b = s.b + [0] * (-len(s.b) % 8)
        return bytes(int("".join(map(str, b[i:i + 8])), 2) for i in range(0, len(b), 8))


def crc16(data):
    r = 0xFFFF
    for byte in data:
        for i in range(8):
            fb = ((r >> 15) ^ (byte >> (7 - i))) & 1
            r = ((r << 1) & 0xFFFF) ^ (0x1021 if fb else 0)
    return r ^ 0xFFFF


def prl(pr_id, channel, sid):
    def body(size):
        b = Bits()
        b.put(size, 16).put(pr_id, 16).put(0, 1).put(1, 8).put(1, 9).put(1, 14)
        b.put(6, 4).put(1, 5).put(channel, 11)
        b.put(sid, 15).put(0, 2).put(1, 1).put(0, 1).put(0, 1).put(0, 9).put(1, 8)
        return b.bytes()
    n = len(body(0)) + 2
    p = body(n)
    return p + crc16(p).to_bytes(2, "big")


PRL1 = prl(1, 25, 1)


def nbytes(v, n):
    return v.to_bytes(n, "big")


class Card:
    """what the card holds: the profile and the changes of the test so far"""
    a_key = AKEY
    ssd = NEW_A + NEW_B
    k = K3G
    kwlan = KWLAN
    imsi_m = dict(cls=0, addr=0, mcc=d3("001"), i1112=(10 * 10 + 1 - 11) & 0x7F, s2=IMSI_S2, s1=IMSI_S1)
    imsi_t = dict(imsi_m)
    cdmahome = [(1, 0xFFFF, 1)]
    accolc, term, mecrp = 1, 7, bytes(3)
    mdn = "5551234567"
    prl = PRL1
    spc = "000000"


def imsi_bits(b, m):
    b.put(m["cls"], 1).put(m["addr"], 3).put(m["mcc"], 10).put(m["i1112"], 7).put(m["s2"], 10).put(m["s1"], 24)


def nam_config(block):
    b = Bits()
    if block == 1:
        b.put(len(Card.mdn), 4)
        for c in Card.mdn:
            b.put(10 if c == "0" else int(c), 4)
        return b.bytes()
    if block == 3:
        imsi_bits(b, Card.imsi_t)
        return b.put(0, 1).bytes()
    if block == 0:
        b.put(0, 11).put(0, 15).put(0, 1).put(Card.mecrp[0], 8).put(Card.mecrp[1], 8)
    else:
        b.put(0, 2).put((Card.mecrp[0] >> 5) & 1, 1).put(0, 5).put(Card.mecrp[1], 8)
    imsi_bits(b, Card.imsi_m)
    b.put(Card.accolc, 4).put((Card.mecrp[2] >> (0 if block == 0 else 1)) & 1, 1)
    b.put((Card.term >> 2) & 1, 1).put((Card.term >> 1) & 1, 1).put(Card.term & 1, 1)
    used = [r for r in Card.cdmahome if r[0] != 0x7FFF + 0x8000]
    b.put(len(Card.cdmahome), 8).put(len(used), 8)
    for sid, nid, band in used:
        b.put(sid, 15).put(nid, 16)
    return b.bytes()


def prl_dims(extended_rev=None):
    b = Bits().put(1024, 16).put(len(Card.prl), 16).put(int.from_bytes(Card.prl[2:4], "big"), 16)
    if extended_rev:
        b.put(extended_rev, 8)
    h = int.from_bytes(Card.prl[4:8], "big")
    b.put(0, 1).put((h >> 14) & 0x1FF, 9).put(h & 0x3FFF, 14)
    return b.bytes()


def esn_otasp():
    return UIMID


def imsi_s1_now():
    m = Card.imsi_m
    return m["s1"]


def cfg(block):
    return "8054000001%02x" % block + "00"


def cfg_rsp(block, data, rc=0, key=None, fresh=None):
    if key is not None and data:
        data = esp(key, sm_fresh(fresh, 0, block), data)
    return "%02x%02x%02x" % (block, len(data), rc) + data.hex() + "9000"


def dl(p2, block, data, key=None, fresh=None):
    if key is not None and data:
        data = esp(key, sm_fresh(fresh, 1, block), data)
    return bytes([0x80, 0x56, 0x00, p2, 2 + len(data), block, len(data)]) + data + b"\x00"


def validate(block, data):
    return bytes([0x80, 0xCE, 0x00, 0x00, 2 + len(data), block, len(data)]) + data + b"\x02"


def ms_key(rev, seed, p=b"", g=b""):
    d = seed + bytes([rev, len(p), len(g)]) + p + g
    return bytes([0x80, 0x50, 0x00, 0x00, len(d)]) + d + b"\x01"


def key_gen(bs):
    return bytes([0x80, 0x50, 0x00, 0x01, 1 + len(bs), len(bs)]) + bs + b"\x00"


def pw_hash(prefix, pw, sha256):
    out = b""
    if sha256:
        for i in range(1, 6):
            d = hashlib.sha256(nbytes(prefix, 4) + nbytes(i, 4) + pw).digest()
            out += d if i < 5 else d[16:]
    else:
        for i in range(1, 10):
            out += hashlib.sha1(nbytes(prefix, 4) + nbytes(i, 4) + pw).digest()[4:]
    assert len(out) == 144
    return int.from_bytes(out, "big")


def key_exchange(rev, seed, y, p=None, g=None):
    """the card's X from the test's random bytes, MS_RESULT, the network's
    BS_RESULT and the keys of the exchange"""
    xlen = {2: 20, 3: 32, 4: 32, 7: 32, 5: 48, 8: 48}[rev]
    x = bytearray(rand(xlen))
    for i in range(min(20, xlen)):
        x[i] ^= seed[i]
    x[0] |= 0x80
    x = int.from_bytes(x, "big")
    if rev == 2:
        plen = len(p)
        P, G = int.from_bytes(p, "big"), int.from_bytes(g, "big")
    else:
        plen, P, G = 128, P1024, (13 if rev in (5, 8) else 2)
    gx = pow(G, x, P)
    if rev in (5, 8):
        sha256 = rev == 8
        ms = pw_hash(1, MS_PW, sha256) * gx % P
        bs = pw_hash(2, MS_PW, sha256) * pow(G, y, P) % P
        # the network's side (5.6.3, 5.10.3)
        t = ms * pow(pw_hash(1, MS_PW, sha256), -1, P) % P
        param = MS_PW + nbytes(t, 128) + nbytes(pow(G, y, P), 128) + nbytes(pow(t, y, P), 128)
        h = hashlib.sha256 if sha256 else hashlib.sha1
        key = h(nbytes(3, 4) + nbytes(len(param) * 8, 4) + param + param).digest()[-16:]
        return nbytes(ms, plen), nbytes(bs, plen), {"rk" if rev == 5 else "ehrpd": key}
    ms = gx
    bs = pow(G, y, P)
    k = nbytes(pow(ms, y, P), plen)
    if rev == 2:
        keys = {"a_key": k[-8:]}
    elif rev == 3:
        out = f0(k[-16:], FMK, 3)
        keys = {"a_key": out[:8], "rk": out[8:]}
    elif rev == 4:
        keys = {"rk": k[-16:]}
    else:
        keys = {"ehrpd": k[-16:]}
    return nbytes(ms, plen), nbytes(bs, plen), keys


def aka_ok(k, r):
    return "00" + (f_twice(k, 0x45, r) + f_twice(k, 0x46, r) + bytes([RES_LEN]) + f_twice(k, 0x44, r)[:RES_LEN]).hex()


step("SELECT ADF.CSIM", "00a4040c10" + AID.hex())
step("VERIFY ADM1", "0020000a08" + "31323334ffffffff")

# configuration: the NAM blocks of the profile (C.S0023 annex F)
for blk, nm in ((0, "CDMA/Analog NAM"), (1, "Mobile Directory Number"), (2, "CDMA NAM"), (3, "IMSI_T")):
    step("CONFIGURATION REQUEST, %s" % nm, cfg(blk), cfg_rsp(blk, nam_config(blk)))
step("CONFIGURATION REQUEST, eHRPD IMSI: not supported", cfg(4), cfg_rsp(4, b"", 0x07))
step("CONFIGURATION REQUEST, Lc 2", "805400000202000000", "6700")
step("SSPR CONFIGURATION REQUEST, PRL dimensions", "80540001040000000000",
     "0000%02x" % len(prl_dims()) + prl_dims().hex() + "9000")
assert len(PRL1) == 18
step("SSPR CONFIGURATION REQUEST, PRL from 0, at most 16 octets", "80540001040100001000",
     "010014" + "000000" + "10" + PRL1[:16].hex() + "9000")
step("SSPR CONFIGURATION REQUEST, PRL from 8 to the end", "805400010401000810" + "00",
     "0100%02x" % (4 + len(PRL1) - 8) + "01" + "0008" + "%02x" % (len(PRL1) - 8) + PRL1[8:].hex() + "9000")
step("SSPR CONFIGURATION REQUEST, PRL offset past the end", "8054000104010100" + "10" + "00",
     "010204" + "00" + "0100" + "00" + "9000")
step("SSPR CONFIGURATION REQUEST, extended dimensions without EF.EPRL: those of EF.PRL",
     "80540001040200000000", "0200%02x" % len(prl_dims(1)) + prl_dims(1).hex() + "9000")
step("SSPR CONFIGURATION REQUEST, block 3", "80540001040300000000", "030700" + "9000")

# validation: the default SPC, SPASM in a user-initiated session
step("VALIDATE, Verify SPC 000000", validate(0, bytes(3)), "00009000")
step("VALIDATE, Verify SPC 999999: invalid SPC", validate(0, bytes.fromhex("999999")), "000b9000")
step("VALIDATE, Verify SPC not BCD", validate(0, bytes.fromhex("00000a")), "00049000")
step("VALIDATE, Verify SPC of 2 octets", validate(0, bytes(2)), "00029000")
step("VALIDATE, Validate SPASM in a user-initiated session", validate(2, b"\x40"), "020e9000")
step("VALIDATE, block 3", validate(3, b"\x00"), "03079000")

# key exchanges
step("KEY GENERATION REQUEST before MS KEY REQUEST", key_gen(b"\x02"), "06009000")
step("MS KEY REQUEST, A_KEY_P_REV 9: protocol version mismatch", ms_key(9, bytes(20)), "039000")
# '00000110' is Service Key Generation in Table 3.5.1.7-1 (C.S0016-D),
# not a key exchange the MS Key Request names (4.5.1.3)
step("MS KEY REQUEST, A_KEY_P_REV 6: protocol version mismatch", ms_key(6, bytes(20)), "039000")
step("MS KEY REQUEST, A_KEY_P_REV 3 with P", ms_key(3, bytes(20), b"\x05", b"\x02"), "6a80")
step("MS KEY REQUEST, Lc not that of P and G", "8050000017" + bytes(20).hex() + "02" + "0101" + "01", "6700")
P512 = (1 << 511) | int.from_bytes(hashlib.sha256(b"P").digest() * 2, "big") | 1
P512 = P512 & ((1 << 512) - 1)
G160 = int.from_bytes(hashlib.sha1(b"G").digest(), "big")
seed = bytes(range(0xB0, 0xC4))
ms, bs, keys = key_exchange(2, seed, 0x1234567890ABCDEF, nbytes(P512, 64), nbytes(G160, 20))
step("MS KEY REQUEST, A_KEY_P_REV 2 with P and G of the network", ms_key(2, seed, nbytes(P512, 64), nbytes(G160, 20)),
     "009000")
step("KEY GENERATION REQUEST, BS_RESULT zero", key_gen(bytes(64)), "01009000")
step("KEY GENERATION REQUEST after a failed one: not expected", key_gen(bs), "06009000")
ms, bs, keys = key_exchange(2, seed, 0x1234567890ABCDEF, nbytes(P512, 64), nbytes(G160, 20))
step("MS KEY REQUEST, A_KEY_P_REV 2", ms_key(2, seed, nbytes(P512, 64), nbytes(G160, 20)), "009000")
step("KEY GENERATION REQUEST: MS_RESULT", key_gen(bs), "0040" + ms.hex() + "9000")
step("KEY GENERATION REQUEST again: not expected", key_gen(bs), "06009000")
step("COMMIT: the A-key", "80cc000001", "009000")
Card.a_key = keys["a_key"]
seed4 = bytes.fromhex("B1B2B3B4")
randbs = xor(rand(4), seed4)
step("BASE STATION CHALLENGE", "808a000004" + seed4.hex() + "04", randbs.hex() + "9000")
step("UPDATE SSD with the committed A-key", "808200000f" + RANDSSD.hex() + "00" + esn_me(ESN).hex())
na, nb = ssd_gen(Card.a_key, RANDSSD, UIMID)
authbs, _ = auth_sig(randbs, UIMID, b3(IMSI_S1), na)
step("CONFIRM SSD: the SSD of the new A-key", "8082000103" + b3(authbs).hex())
Card.ssd = na + nb

# A_KEY_P_REV 3: the A-key and the root key; the SSD update of OTASP waits
# for COMMIT (process control bit 3)
seed = bytes(range(0xC0, 0xD4))
ms, bs, keys = key_exchange(3, seed, 0xA5A5A5A5A5A5A5A5A5A5)
step("MS KEY REQUEST, A_KEY_P_REV 3", ms_key(3, seed), "009000")
step("KEY GENERATION REQUEST, A-key and root key", key_gen(bs), "0080" + ms.hex() + "9000")
randbs = xor(rand(4), seed4)
step("BASE STATION CHALLENGE", "808a000004" + seed4.hex() + "04", randbs.hex() + "9000")
step("UPDATE SSD of OTASP: the A-key of the exchange", "808200000f" + RANDSSD.hex() + "04" + esn_me(ESN).hex())
ta, tb = ssd_gen(keys["a_key"], RANDSSD, UIMID)
authbs, _ = auth_sig(randbs, UIMID, b3(IMSI_S1), ta)
step("CONFIRM SSD: the new SSD waits for COMMIT", "8082000103" + b3(authbs).hex())
s, saved = expect_cave(0, bytes.fromhex("0A0B0C0D"), 0, 0, ta, UIMID)
step("RUN CAVE of the re-authentication (bit 3, save): the new SSD",
     run_cave(0, bytes.fromhex("0A0B0C0D"), 0, 0, 0x14, ESN), b3(s).hex() + "9000")
key, vpm = key_vpm(saved, tb, UIMID)
step("GENERATE KEY/VPM: the new SSD_B", "808e000002ffff08", key.hex() + "9000")
s, _ = expect_cave(0, bytes.fromhex("0A0B0C0D"), 0, 0, Card.ssd[:8], UIMID)
step("RUN CAVE without bit 3: the SSD in use", run_cave(0, bytes.fromhex("0A0B0C0D"), 0, 0, 0, ESN),
     b3(s).hex() + "9000")
step("COMMIT: A-key, SSD and root key", "80cc000001", "009000")
Card.a_key, Card.ssd, Card.k = keys["a_key"], ta + tb, keys["rk"]
s, _ = expect_cave(0, bytes.fromhex("0A0B0C0D"), 0, 0, Card.ssd[:8], UIMID)
step("RUN CAVE: the committed SSD", run_cave(0, bytes.fromhex("0A0B0C0D"), 0, 0, 0, ESN), b3(s).hex() + "9000")
seq3g = Seq()
R3 = bytes(range(0x80, 0x90))
sqn = seq3g.fresh()
step("3G ACCESS AKA with the root key of the exchange, its SQN from the start", aka_cmd(0x81, R3, autn(Card.k, R3, sqn)),
     aka_ok(Card.k, R3) + "9000")
seq3g.accept(sqn)

# A_KEY_P_REV 4 and 5: root keys
for rev, y in ((4, 0x77777777777777777777777777), (5, 0x5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A)):
    seed = bytes(range(rev, rev + 20))
    ms, bs, keys = key_exchange(rev, seed, y)
    step("MS KEY REQUEST, A_KEY_P_REV %d" % rev, ms_key(rev, seed), "009000")
    step("KEY GENERATION REQUEST, A_KEY_P_REV %d" % rev, key_gen(bs), "0080" + ms.hex() + "9000")
    step("COMMIT: the root key", "80cc000001", "009000")
    Card.k = keys["rk"]
    seq3g = Seq()
    r = bytes([rev]) * 16
    sqn = seq3g.fresh()
    step("3G ACCESS AKA with the root key of A_KEY_P_REV %d" % rev, aka_cmd(0x81, r, autn(Card.k, r, sqn)),
         aka_ok(Card.k, r) + "9000")
    seq3g.accept(sqn)

# A_KEY_P_REV 7 and 8: the eHRPD root key
for rev, y in ((7, 0x31415926535897932384626433832795), (8, 0x2718281828459045235360287471352662497757)):
    seed = bytes(range(0x40 + rev, 0x40 + rev + 20))
    ms, bs, keys = key_exchange(rev, seed, y)
    step("MS KEY REQUEST, A_KEY_P_REV %d" % rev, ms_key(rev, seed), "009000")
    step("KEY GENERATION REQUEST, eHRPD root key", key_gen(bs), "0080" + ms.hex() + "9000")
    step("COMMIT: the eHRPD root key", "80cc000001", "009000")

# service keys from the root key (C.S0016 3.3.10): the WLAN root key for EAP
itm = f0(Card.k, SKGK, 2)
step("SERVICE KEY GENERATION REQUEST, Lc 1", "805000020180" + "01", "6700")
step("SERVICE KEY GENERATION REQUEST: IMS, BCMCS and WLAN root keys", "8050000202e000" + "01", "009000")
step("COMMIT: the service keys", "80cc000001", "009000")
Card.kwlan = f3_fmk(itm, b"WLAN" + bytes(12), SKGK)
# the BCMCS root key too (the test profile had B0..BF)
Card.kbcmcs = f3_fmk(itm, b"BCMCS" + bytes(11), SKGK)
seqwlan = Seq()
r = bytes([0x99]) * 16
sqn = seqwlan.fresh()
step("EAP AKA with the WLAN root key of the service keys", aka_cmd(0x82, r, autn(Card.kwlan, r, sqn)),
     aka_ok(Card.kwlan, r) + "9000")
step("GENERIC KEY GENERATION REQUEST, P2 '03'", "805000030100" + "01", "6b00")

# secure mode (C.S0016 3.3.8): SMCK from the SSD or the root key, FRESH, the
# parameter data encrypted with ESP_AES
step("FRESH without the secure mode", "804c0100" + "02", "9862")
rand_sm = bytes.fromhex("0102030405060708")
r2 = rand(2)
fresh = (r2[0] << 8 | r2[1]) & 0x7FFF
smck = f3_fmk(Card.ssd, rand_sm * 2, FMK)
step("SECURE MODE start, KEY_IN_USE 0 (SSD)", "804a000008" + rand_sm.hex() + "01", "009000")
step("CONFIGURATION REQUEST in the secure mode before FRESH", cfg(3), "9834")
step("FRESH get", "804c0100" + "02", "%04x" % fresh + "9000")
step("CONFIGURATION REQUEST, IMSI_T encrypted", cfg(3), cfg_rsp(3, nam_config(3), key=smck, fresh=fresh))
step("CONFIGURATION REQUEST, MDN encrypted with the same FRESH", cfg(1), cfg_rsp(1, nam_config(1), key=smck, fresh=fresh))
step("FRESH get: the next value", "804c0100" + "02", "%04x" % (fresh + 1) + "9000")
fresh += 1
step("SSPR CONFIGURATION REQUEST, PRL dimensions encrypted", "80540001040000000000",
     "0000%02x" % len(prl_dims()) + esp(smck, sm_fresh(fresh, 0, 0), prl_dims()).hex() + "9000")
new_t = dict(cls=0, addr=0, mcc=d3("310"), i1112=(10 * 1 + 4 - 11) & 0x7F, s2=d3("555"),
             s1=d3("123") << 14 | 4 << 10 | d3("567"))
tb = Bits()
imsi_bits(tb, new_t)
imsi_t_block = tb.put(0, 1).bytes()
step("FRESH put: the network's crypto-sync", "804c00000212" + "34")
step("DOWNLOAD REQUEST, IMSI_T encrypted", dl(0, 3, imsi_t_block, smck, 0x1234), "03009000")
step("SECURE MODE stop", "804a0100" + "01", "009000")
step("COMMIT: IMSI_T", "80cc000001", "009000")
Card.imsi_t = new_t
step("CONFIGURATION REQUEST, IMSI_T in clear", cfg(3), cfg_rsp(3, nam_config(3)))
step("SELECT EF.IMSI_T", "00a4000c026f23")
step("READ BINARY EF.IMSI_T: programmed", "00b000000a",
     bytes([0, new_t["s2"] & 0xFF, new_t["s2"] >> 8, new_t["s1"] & 0xFF, (new_t["s1"] >> 8) & 0xFF,
            new_t["s1"] >> 16, new_t["i1112"], 0x80, new_t["mcc"] & 0xFF, new_t["mcc"] >> 8]).hex() + "9000")
r2 = rand(2)
fresh = (r2[0] << 8 | r2[1]) & 0x7FFF
smck = f3_fmk(Card.k, b"\x11" * 16, FMK)
step("SECURE MODE start, KEY_IN_USE 1 (root key)", "804a000108" + "11" * 8 + "01", "009000")
step("FRESH get", "804c0100" + "02", "%04x" % fresh + "9000")
step("CONFIGURATION REQUEST, CDMA NAM encrypted with the SMCK of the root key", cfg(2),
     cfg_rsp(2, nam_config(2), key=smck, fresh=fresh))
step("SECURE MODE, KEY_IN_USE 2", "804a000208" + "11" * 8 + "01", "6b00")
step("SECURE MODE stop", "804a0100" + "01", "009000")

# OTAPA (C.S0016 3.3.1.11) and SPASM (3.3.7)
otapa_esn = esn_me(ESN)
step("OTAPA REQUEST in a user-initiated session", "80ee00000c" + "80" + "01020304" + otapa_esn.hex() + "06",
     "06009000")
step("SELECT EF.NAMLOCK", "00a4000c026f35")
step("UPDATE BINARY EF.NAMLOCK: a network-initiated session", "00d600000104")
step("OTAPA REQUEST start: the NAM not locked", "80ee00000c" + "80" + "01020304" + otapa_esn.hex() + "06",
     "00009000")
step("VALIDATE, Validate SPASM: NAM_LOCK 1, no AUTH_OTAPA", validate(2, b"\x40"), "02009000")
step("COMMIT: NAM_LOCK", "80cc000001", "009000")
step("READ BINARY EF.NAMLOCK: NAM_LOCK set", "00b0000001", "069000")
step("UPDATE BINARY EF.NAMLOCK with bits 1 and 2 cleared: kept", "00d600000104")
step("READ BINARY EF.NAMLOCK", "00b0000001", "069000")
step("OTAPA REQUEST stop", "80ee00000c" + "00" + "01020304" + otapa_esn.hex() + "06", "00009000")
seed4 = bytes.fromhex("0A0B0C0D")
rand_otapa = xor(rand(4), seed4)
auth_otapa, _ = auth_sig(rand_otapa, UIMID, b3(imsi_s1_now()), xor(Card.ssd[:8], Card.a_key))
step("OTAPA REQUEST start: NAM_LOCK_STATE 1, RAND_OTAPA",
     "80ee00000c" + "80" + seed4.hex() + otapa_esn.hex() + "06", "0001" + rand_otapa.hex() + "9000")
step("READ BINARY EF.NAMLOCK: NAM locked", "00b0000001", "079000")
step("CONFIGURATION REQUEST, the NAM locked", cfg(2), cfg_rsp(2, b"", 0x0A))
step("COMMIT, the NAM locked", "80cc000001", "0a9000")
step("SECURE MODE, the NAM locked", "804a000008" + rand_sm.hex() + "01", "0a9000")


def spasm(auth, nam_lock):
    return Bits().put(1, 1).put(auth, 18).put(nam_lock, 1).bytes()


step("VALIDATE, Validate SPASM without AUTH_OTAPA", validate(2, b"\x00"), "020d9000")
step("VALIDATE, Validate SPASM, a wrong AUTH_OTAPA", validate(2, spasm(auth_otapa ^ 1, 0)), "020d9000")
step("VALIDATE, Validate SPASM of 2 octets", validate(2, spasm(auth_otapa, 0)[:2]), "02029000")
step("VALIDATE, Validate SPASM: AUTH_OTAPA, NAM_LOCK 0", validate(2, spasm(auth_otapa, 0)), "02009000")
step("READ BINARY EF.NAMLOCK: unlocked for the session", "00b0000001", "069000")
step("CONFIGURATION REQUEST, unlocked", cfg(3), cfg_rsp(3, nam_config(3)))
step("COMMIT: NAM_LOCK 0", "80cc000001", "009000")
step("READ BINARY EF.NAMLOCK", "00b0000001", "049000")
step("SELECT EF.OTAPASPC", "00a4000c026f34")
step("UPDATE BINARY EF.OTAPASPC: OTAPA not allowed, SPC change denied", "00d600000111")
step("OTAPA REQUEST, OTAPA not allowed by the user", "80ee00000c" + "80" + seed4.hex() + otapa_esn.hex() + "06",
     "06009000")

# the service programming lock (C.S0016 3.3.6)
step("SELECT EF.NAMLOCK", "00a4000c026f35")
step("UPDATE BINARY EF.NAMLOCK: a user-initiated session", "00d600000100")
step("VALIDATE, Change SPC from the default: denied by the user", validate(1, bytes.fromhex("123456")), "010c9000")
step("SELECT EF.OTAPASPC", "00a4000c026f34")
step("UPDATE BINARY EF.OTAPASPC: OTAPA and SPC change allowed", "00d600000100")
step("VALIDATE, Change SPC 123456", validate(1, bytes.fromhex("123456")), "01009000")
step("COMMIT: the SPC", "80cc000001", "009000")
step("SELECT EF.SPC", "00a4000c026f33")
step("READ BINARY EF.SPC", "00b0000003", "1234569000")
step("SELECT EF.SPCS", "00a4000c026f46")
step("READ BINARY EF.SPCS: not the default", "00b0000001", "019000")
step("SELECT EF.NAMLOCK", "00a4000c026f35")
step("UPDATE BINARY EF.NAMLOCK: a new session, SP locked", "00d600000100")
step("CONFIGURATION REQUEST, SP locked", cfg(0), cfg_rsp(0, b"", 0x0A))
step("SSPR CONFIGURATION REQUEST, SP locked", "80540001040000000000", "000a00" + "9000")
step("VALIDATE, Change SPC while SP locked", validate(1, bytes(3)), "010a9000")
step("COMMIT, SP locked", "80cc000001", "0a9000")
step("VALIDATE, Verify SPC 000000: invalid", validate(0, bytes(3)), "000b9000")
step("VALIDATE, Verify SPC 123456", validate(0, bytes.fromhex("123456")), "00009000")
step("CONFIGURATION REQUEST, unlocked", cfg(1), cfg_rsp(1, nam_config(1)))
step("VALIDATE, Change SPC back to 000000", validate(1, bytes(3)), "01009000")
step("COMMIT: the default SPC", "80cc000001", "009000")
step("SELECT EF.SPCS", "00a4000c026f46")
step("READ BINARY EF.SPCS: the default", "00b0000001", "009000")

# NAM download (C.S0016 4.5.2, C.S0023 annex F)
new_m = dict(cls=0, addr=0, mcc=d3("311"), i1112=(10 * 2 + 1 - 11) & 0x7F, s2=d3("987"),
             s1=d3("654") << 14 | 3 << 10 | d3("219"))


def cdma_nam(m, accolc, local, term, pairs, analog=False):
    b = Bits()
    if analog:
        b.put(283, 11).put(4321, 15).put(1, 1)
    imsi_bits(b, m)
    b.put(accolc, 4).put(local, 1).put((term >> 2) & 1, 1).put((term >> 1) & 1, 1).put(term & 1, 1)
    b.put(len(pairs), 8)
    for sid, nid in pairs:
        b.put(sid, 15).put(nid, 16)
    return b.bytes()


blk = cdma_nam(new_m, 9, 1, 5, [(4660, 22136)])
step("DOWNLOAD REQUEST, CDMA NAM with 2 SID/NID pairs: one record", dl(0, 2, cdma_nam(new_m, 9, 1, 5,
                                                                                     [(1, 2), (3, 4)])), "02059000")
step("DOWNLOAD REQUEST, CDMA NAM one octet short", dl(0, 2, blk[:-1]), "02029000")
bad = dict(new_m, i1112=120)
step("DOWNLOAD REQUEST, CDMA NAM with IMSI_M_11_12 120", dl(0, 2, cdma_nam(bad, 9, 1, 5, [(4660, 22136)])), "02049000")
step("DOWNLOAD REQUEST, block 5", dl(0, 5, b"\x00"), "05079000")
step("DOWNLOAD REQUEST, Lc not that of the block", "8056000004020300000000", "6700")
step("DOWNLOAD REQUEST, CDMA NAM", dl(0, 2, blk), "02009000")
mdn_blk = Bits().put(7, 4)
for c in "8005551":
    mdn_blk.put(10 if c == "0" else int(c), 4)
step("DOWNLOAD REQUEST, MDN 8005551", dl(0, 1, mdn_blk.bytes()), "01009000")
step("COMMIT: the NAM", "80cc000001", "009000")
Card.imsi_m, Card.accolc, Card.term = new_m, 9, 5
Card.cdmahome = [(4660, 22136, 1)]
Card.mecrp = bytes([0, 0, 0x02])
Card.mdn = "8005551"
for blk_id in (0, 1, 2):
    step("CONFIGURATION REQUEST after COMMIT, block %d" % blk_id, cfg(blk_id), cfg_rsp(blk_id, nam_config(blk_id)))
step("SELECT EF.CDMAHOME", "00a4000c026f28")
step("READ RECORD EF.CDMAHOME: the pair, the band class kept", "00b2010405", "3412785601" + "9000")
step("SELECT EF.MDN", "00a4000c026f44")
step("READ RECORD EF.MDN: the digits, 0 coded 10", "00b201040b", "07" + "a85a55f1" + "ffffffff" + "0000" + "9000")
s = auth_sig(bytes.fromhex("A1B2C3") + bytes([new_m["s2"] & 0xFF]), UIMID, b3(new_m["s1"]), Card.ssd[:8])[0]
step("RUN CAVE, unique challenge: IMSI_S of the new IMSI_M", run_cave(1, bytes.fromhex("00A1B2C3"), 0, 0, 0, ESN),
     b3(s).hex() + "9000")
zero = dict(cls=0, addr=0, mcc=999, i1112=99, s2=999, s1=999 << 14 | 10 << 10 | 999)
zb = Bits()
imsi_bits(zb, zero)
step("DOWNLOAD REQUEST, IMSI_T of zeros", dl(0, 3, zb.put(0, 1).bytes()), "03009000")
step("COMMIT", "80cc000001", "009000")
step("SELECT EF.IMSI_T", "00a4000c026f23")
step("READ BINARY EF.IMSI_T: not programmed", "00b000000a",
     bytes([0, 999 & 0xFF, 999 >> 8, zero["s1"] & 0xFF, (zero["s1"] >> 8) & 0xFF, zero["s1"] >> 16, 99, 0x00,
            999 & 0xFF, 999 >> 8]).hex() + "9000")

# SSPR download: a new PRL in two segments, its CRC (C.S0016 3.3.1.9)
PRL2 = prl(2, 300, 4660)


def sspr(last, off, data):
    return bytes([last]) + off.to_bytes(2, "big") + bytes([len(data)]) + data


step("SSPR DOWNLOAD REQUEST, EPRL without EF.EPRL", dl(1, 1, sspr(1, 0, PRL2)), "0107" + "000000" + "9000")
step("SSPR DOWNLOAD REQUEST, block 2", dl(1, 2, sspr(1, 0, PRL2)), "0207" + "9000")
step("SSPR DOWNLOAD REQUEST, PRL segment 1", dl(1, 0, sspr(0, 0, PRL2[:8])), "0000" + "000008" + "9000")
bad = bytearray(PRL2)
bad[-1] ^= 1
step("SSPR DOWNLOAD REQUEST, last segment with a wrong CRC", dl(1, 0, sspr(1, 8, bytes(bad[8:]))),
     "0009" + "0008%02x" % (len(PRL2) - 8) + "9000")
step("SSPR DOWNLOAD REQUEST, a segment past EF.MAXPRL", dl(1, 0, sspr(0, 1020, b"\x00" * 8)), "0008" + "03fc08" + "9000")
step("SSPR DOWNLOAD REQUEST, segment 1 again", dl(1, 0, sspr(0, 0, PRL2[:8])), "0000" + "000008" + "9000")
step("SSPR DOWNLOAD REQUEST, block size not that of the segment", dl(1, 0, bytes([1, 0, 8, 5]) + PRL2[8:]),
     "0002" + "000805" + "9000")
step("SSPR DOWNLOAD REQUEST, last segment", dl(1, 0, sspr(1, 8, PRL2[8:])), "0000" + "0008%02x" % (len(PRL2) - 8) + "9000")
step("COMMIT: the PRL", "80cc000001", "009000")
Card.prl = PRL2
step("SSPR CONFIGURATION REQUEST, PRL dimensions of the new PRL", "80540001040000000000",
     "0000%02x" % len(prl_dims()) + prl_dims().hex() + "9000")
step("SSPR CONFIGURATION REQUEST, the new PRL", "805400010401000040" + "00",
     "0100%02x" % (4 + len(PRL2)) + "01" + "0000" + "%02x" % len(PRL2) + PRL2.hex() + "9000")
step("COMMIT with P1 '01'", "80cc010001", "6b00")
step("COMMIT with P2 '01'", "80cc000101", "6b00")


# ------------------------------------------------------------- 3GPD and IP
# authentication (C.S0016 3.5.8, 4.5.7; C.S0023 4.5.12, 4.5.13, 4.8.1)
def nai_entry(b, idx, nai):
    b.put(idx, 4).put(len(nai), 8)
    for c in nai:
        b.put(c, 8)


def sipupp(entries):
    b = Bits().put(len(entries), 4)
    for idx, nai, auth in entries:
        nai_entry(b, idx, nai)
        b.put(auth, 4)
    return b.bytes()


def ss_block(entries, mip=False):
    b = Bits().put(len(entries), 4)
    for e in entries:
        b.put(e[0], 4).put(len(e[1]), 5)
        for c in e[1]:
            b.put(c, 8)
        if mip:
            b.put(len(e[2]), 5)
            for c in e[2]:
                b.put(c, 8)
    return b.bytes()


SIPCAP = Bits().put(2, 4).put(72, 8).put(16, 5).put(0xC0, 8).put(0, 7).bytes()
MIPCAP = Bits().put(2, 4).put(72, 8).put(16, 5).put(0x80, 8).put(16, 5).put(0x80, 8).put(0, 2).bytes()
HRPDCAP = Bits().put(72, 8).put(16, 5).put(0, 3).put(0x80, 8).bytes()
mb = Bits().put(0, 1).put(1, 4)
nai_entry(mb, 0, b"mip@open-uicc.test")
mb.put(1, 1).put(0, 32).put(0x0A000001, 32).put(0x0A000002, 32).put(1, 4).put(1, 1).put(2, 32).put(1, 4).put(1, 1).put(3, 32)
MIPUPP = mb.bytes()
hb = Bits().put(19, 8)
for c in b"hrpd@open-uicc.test":
    hb.put(c, 8)
HRPDUPP = hb.put(1, 4).put(0, 4).bytes()
CHAP_SS = {0: b"chap-secret-0000"}
MIP_SS = {0: (b"mn-aaa-secret-00", b"mn-ha-secret-000")}
HRPD_SS = b"hrpd-secret-0000"
SIP_ENTRIES = [(0, b"sip@open-uicc.test", 1)]


def cfg3(block):
    return "8054000301%02x" % block + "00"


step("SELECT EF.ME3GPDOPC", "00a4000c026f48")
step("UPDATE BINARY EF.ME3GPDOPC: the ME has Simple IP, Mobile IP and the fallback", "00d600000107")
for blk, data, nm in ((0, b"\xe0", "operation capability"), (1, b"\x00", "operation mode"),
                      (2, SIPCAP, "Simple IP capability"), (3, MIPCAP, "Mobile IP capability"),
                      (4, sipupp(SIP_ENTRIES), "Simple IP user profile"), (5, MIPUPP, "Mobile IP user profile"),
                      (6, b"\x00", "Simple IP status"), (7, b"\x00", "Mobile IP status"),
                      (0x0B, HRPDCAP, "HRPD capability"), (0x0C, HRPDUPP, "HRPD user profile"),
                      (0x0E, b"\x00", "eHRPD AKA algorithms")):
    step("3GPD CONFIGURATION REQUEST, %s" % nm, cfg3(blk), cfg_rsp(blk, data))
step("3GPD CONFIGURATION REQUEST, CHAP secrets without the secure mode", cfg3(9), "6982")
step("3GPD CONFIGURATION REQUEST, eHRPD MILENAGE: none", cfg3(0x0F), "6982")
step("3GPD CONFIGURATION REQUEST, block 16", cfg3(0x10), cfg_rsp(0x10, b"", 0x07))
step("3GPD DOWNLOAD REQUEST, CHAP secrets without the secure mode", dl(3, 9, ss_block([(1, b"x")])), "6982")
r2 = rand(2)
fresh = (r2[0] << 8 | r2[1]) & 0x7FFF
smck = f3_fmk(Card.ssd, rand_sm * 2, FMK)
step("SECURE MODE start", "804a000008" + rand_sm.hex() + "01", "009000")
step("FRESH get", "804c0100" + "02", "%04x" % fresh + "9000")
step("3GPD CONFIGURATION REQUEST, CHAP secrets encrypted", cfg3(9),
     cfg_rsp(9, ss_block([(0, CHAP_SS[0])]), key=smck, fresh=fresh))
step("3GPD CONFIGURATION REQUEST, Mobile IP secrets encrypted", cfg3(0x0A),
     cfg_rsp(0x0A, ss_block([(0, MIP_SS[0][0], MIP_SS[0][1])], True), key=smck, fresh=fresh))
step("3GPD CONFIGURATION REQUEST, HRPD secret encrypted", cfg3(0x0D),
     cfg_rsp(0x0D, Bits().put(len(HRPD_SS), 5).put(int.from_bytes(HRPD_SS, "big"), 8 * len(HRPD_SS)).put(0, 3).bytes(),
             key=smck, fresh=fresh))
step("FRESH put", "804c00000200" + "07")
step("3GPD DOWNLOAD REQUEST, CHAP secret of NAI 1", dl(3, 9, ss_block([(1, b"chap-secret-one!")]), smck, 7),
     "09009000")
step("3GPD DOWNLOAD REQUEST, CHAP secret of NAI 2: index mismatch", dl(3, 9, ss_block([(2, b"x")]), smck, 7),
     "09209000")
step("3GPD DOWNLOAD REQUEST, CHAP secret of 17 octets", dl(3, 9, ss_block([(1, b"x" * 17)]), smck, 7), "09189000")
step("3GPD DOWNLOAD REQUEST, Mobile IP secrets of NAI 1",
     dl(3, 0x0A, ss_block([(1, b"aaa-one", b"ha-one")], True), smck, 7), "0a009000")
step("SECURE MODE stop", "804a0100" + "01", "009000")
step("3GPD DOWNLOAD REQUEST, Simple IP NAI 1", dl(3, 1, sipupp([(1, b"two@open-uicc.test", 2)])), "01009000")
step("3GPD DOWNLOAD REQUEST, Simple IP NAI 2: too many", dl(3, 1, sipupp([(2, b"x", 1)])), "01139000")
step("3GPD DOWNLOAD REQUEST, Simple IP NAI of 73 octets", dl(3, 1, sipupp([(1, b"x" * 73, 1)])), "01149000")
step("3GPD DOWNLOAD REQUEST, Simple IP block one octet short", dl(3, 1, sipupp(SIP_ENTRIES)[:-1]), "01029000")
step("3GPD DOWNLOAD REQUEST, operation mode Mobile IP only", dl(3, 0, b"\x80"), "00009000")
step("3GPD DOWNLOAD REQUEST, operation mode 3", dl(3, 0, b"\xc0"), "00049000")
step("3GPD DOWNLOAD REQUEST, Simple IP status NAI 1", dl(3, 6, b"\x10"), "06009000")
step("3GPD DOWNLOAD REQUEST, Mobile IP status NAI 3", dl(3, 7, b"\x30"), "071e9000")
step("COMMIT: the 3GPD blocks", "80cc000001", "009000")
SIP_ENTRIES.append((1, b"two@open-uicc.test", 2))
CHAP_SS[1] = b"chap-secret-one!"
MIP_SS[1] = (b"aaa-one", b"ha-one")
step("3GPD CONFIGURATION REQUEST, Simple IP user profile with NAI 1", cfg3(4), cfg_rsp(4, sipupp(SIP_ENTRIES)))
step("3GPD CONFIGURATION REQUEST, operation mode", cfg3(1), cfg_rsp(1, b"\x80"))
step("3GPD CONFIGURATION REQUEST, Simple IP status", cfg3(6), cfg_rsp(6, b"\x10"))
step("SELECT EF.ME3GPDOPC", "00a4000c026f48")
step("UPDATE BINARY EF.ME3GPDOPC: Simple IP only", "00d600000101")
step("3GPD DOWNLOAD REQUEST, operation mode Mobile IP only: mismatch", dl(3, 0, b"\x80"), "00129000")

# COMPUTE IP AUTHENTICATION with MD5
step("SELECT EF.CSIM_ST", "00a4000c026f32")
step("UPDATE BINARY EF.CSIM_ST: HRPD, 3GPD SIP and MIP, AKA", "00d6000002e0e2")
for idx in (0, 1):
    chal = bytes(range(16 + idx))
    step("COMPUTE IP AUTHENTICATION, CHAP of NAI %d" % idx,
         "8080000012" + "%02x" % (0x42 + idx) + "%02x" % idx + chal[:16].hex() + "10",
         hashlib.md5(bytes([0x42 + idx]) + CHAP_SS[idx] + chal[:16]).hexdigest() + "9000")
step("COMPUTE IP AUTHENTICATION, CHAP of NAI 5: no secret", "80800000030005aa10", "6a88")
step("COMPUTE IP AUTHENTICATION, HRPD", "8080040005" + "07" + "01020304" + "10",
     hashlib.md5(b"\x07" + HRPD_SS + bytes([1, 2, 3, 4])).hexdigest() + "9000")
rrq = bytes(range(0x20, 0x50))
step("COMPUTE IP AUTHENTICATION, MIP-RRQ hash before MN-HA", "8080020210" + rrq[:16].hex(), "9834")
reg = bytes(range(0x30, 0x30 + 200))
step("COMPUTE IP AUTHENTICATION, MN-HA first block", "80800100%02x" % 101 + "01" + reg[:100].hex())
step("COMPUTE IP AUTHENTICATION, MN-HA last block", "80800103%02x" % 100 + reg[100:].hex() + "10",
     hashlib.md5(MIP_SS[1][1] + reg + MIP_SS[1][1]).hexdigest() + "9000")
hdr = bytes.fromhex("2412000000000002")
step("COMPUTE IP AUTHENTICATION, MIP-RRQ hash, single block", "80800202%02x" % (len(rrq) + 8) + (rrq + hdr).hex())
rrq_hash = hashlib.md5(rrq + hdr).digest()
chal = bytes((0x90 + i) & 0xFF for i in range(238))
step("COMPUTE IP AUTHENTICATION, MN-AAA with a challenge of 238 octets", "80800300ef" + "01" + chal.hex() + "10",
     hashlib.md5(chal[:1] + MIP_SS[1][0] + rrq_hash + chal[1:]).hexdigest() + "9000")
step("COMPUTE IP AUTHENTICATION, MN-AAA again: out of sequence", "8080030005" + "00" + "01020304" + "10", "9834")
step("COMPUTE IP AUTHENTICATION, MN-HA next block without a first", "8080010104" + "01020304", "9834")
step("COMPUTE IP AUTHENTICATION, MN-HA single block", "80800102%02x" % 21 + "00" + reg[:20].hex() + "10",
     hashlib.md5(MIP_SS[0][1] + reg[:20] + MIP_SS[0][1]).hexdigest() + "9000")
step("COMPUTE IP AUTHENTICATION, MIP-RRQ hash first block", "80800200%02x" % 20 + rrq[:20].hex())
step("COMPUTE IP AUTHENTICATION, MIP-RRQ hash last block", "80800203%02x" % (len(rrq) - 20 + 8) + (rrq[20:] + hdr).hex())
chal = bytes(range(0x10, 0x10 + 20))
step("COMPUTE IP AUTHENTICATION, MN-AAA of NAI 0", "8080030015" + "00" + chal.hex() + "10",
     hashlib.md5(chal[:1] + MIP_SS[0][0] + rrq_hash + chal).hexdigest() + "9000")
step("COMPUTE IP AUTHENTICATION, P1 '05'", "8080050003010203" + "10", "6b00")
step("UPDATE BINARY EF.CSIM_ST: no 3GPD SIP", "00d6000002e0c2")
step("COMPUTE IP AUTHENTICATION, CHAP without service 14", "80800000030000aa10", "6985")

# ------------------------------------------------------------- System Tag
# (C.S0016 3.3.1.19, 3.3.1.20, 3.5.10, 3.5.11, 4.5.9; C.S0023 4.5.21, 4.5.22)
def cfg5(block, off=0, mx=0x20):
    return "8054000504%02x%04x%02x" % (block, off, mx) + "00"


def tag_list(list_id, rev=1, enc=2):
    body = bytes([0, 0]) + list_id.to_bytes(2, "big") + bytes([rev, enc, 0])
    body = (len(body) + 2).to_bytes(2, "big") + body[2:]
    return body + crc16(body).to_bytes(2, "big")


def tag_seg(last, off, data, rev=1):
    return bytes([rev, last]) + off.to_bytes(2, "big") + bytes([len(data)]) + data


home = bytes([0x00, 0x49]) + b"OPEN-UICC"
step("SYSTEM TAG CONFIGURATION REQUEST, home system tag", cfg5(0), "0000%02x" % len(home) + home.hex() + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, group tag list dimensions", cfg5(1), "010008" + "0100" + "0000" * 3 + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, specific tag list dimensions", cfg5(3), "030009" + "0100" + "0000" * 2 + "00" * 3 + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, call prompt list dimensions", cfg5(5), "050008" + "0080" + "0000" * 2 + "00" * 2 + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, an empty group tag list", cfg5(2), "020205" + "0000000000" + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, block 7", cfg5(7), "070700" + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, Lc 1", "805400050102" + "00", "6700")
newhome = bytes([0x00, 0x43]) + b"ABC"
step("SYSTEM TAG DOWNLOAD REQUEST, home system tag ABC", dl(5, 0, newhome), "00009000")
step("SYSTEM TAG DOWNLOAD REQUEST, home system tag one octet short", dl(5, 0, newhome[:-1]), "00029000")
GT = tag_list(5)
step("SYSTEM TAG DOWNLOAD REQUEST, group tag list segment 1", dl(5, 1, tag_seg(0, 0, GT[:4])), "0100" + "000004" + "9000")
step("SYSTEM TAG DOWNLOAD REQUEST, specific tag list: another list", dl(5, 2, tag_seg(0, 0, GT[:4])), "022a" + "000000" + "9000")
step("SYSTEM TAG DOWNLOAD REQUEST, group tag list segment 1 again", dl(5, 1, tag_seg(0, 0, GT[:4])), "0100" + "000004" + "9000")
bad = bytearray(GT)
bad[-1] ^= 0x80
step("SYSTEM TAG DOWNLOAD REQUEST, last segment with a wrong CRC", dl(5, 1, tag_seg(1, 4, bytes(bad[4:]))),
     "0109" + "0004%02x" % (len(GT) - 4) + "9000")
step("SYSTEM TAG DOWNLOAD REQUEST, a segment past the EF", dl(5, 1, tag_seg(0, 0x00FC, bytes(8))), "012b" + "00fc08" + "9000")
step("SYSTEM TAG DOWNLOAD REQUEST, group tag list in one segment", dl(5, 1, tag_seg(1, 0, GT)), "0100" + "0000%02x" % len(GT) + "9000")
step("SYSTEM TAG DOWNLOAD REQUEST, block 4", dl(5, 4, b"\x00"), "0407" + "9000")
step("COMMIT: the home tag and the group tag list", "80cc000001", "009000")
step("SYSTEM TAG CONFIGURATION REQUEST, the new home system tag", cfg5(0), "0000%02x" % len(newhome) + newhome.hex() + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, group tag list dimensions after COMMIT", cfg5(1),
     "010008" + "0100" + "%04x" % len(GT) + "0005" + "01" + "00" + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, the group tag list", cfg5(2),
     "0200%02x" % (5 + len(GT)) + "01" + "01" + "0000" + "%02x" % len(GT) + GT.hex() + "9000")
step("SYSTEM TAG CONFIGURATION REQUEST, the group tag list from octet 4, 2 octets", cfg5(2, 4, 2),
     "020007" + "01" + "00" + "0004" + "02" + GT[4:6].hex() + "9000")
CP = bytearray(tag_list(9))
CP[6], CP[7] = 0x40, 0x0C  # NUM_CALL_PRMPT_RECS 0x103 (14 bits), RESERVED
CP = bytes(CP[:-2]) + crc16(bytes(CP[:-2])).to_bytes(2, "big")
step("SYSTEM TAG DOWNLOAD REQUEST, call prompt list of 0x103 records", dl(5, 3, tag_seg(1, 0, CP)), "0300" + "0000%02x" % len(CP) + "9000")
step("COMMIT: the call prompt list", "80cc000001", "009000")
step("SYSTEM TAG CONFIGURATION REQUEST, call prompt list dimensions after COMMIT", cfg5(5),
     "050008" + "0080" + "%04x" % len(CP) + "0009" + "01" + "ff" + "9000")

# ------------------------------------------------------------------ PUZL
# (C.S0016 3.3.1.12, 3.3.1.13, 3.5.6, 3.5.7, 4.5.6; C.S0023 4.5.10, 4.5.11)
def uz_entry(info, prio, uz_id, sid, name, rev, uz_type, elements):
    b = Bits()
    b.put(info, 1).put(prio, 4).put(uz_id, 16)
    if info:
        b.put(sid, 15).put(2, 8).put(len(name), 5)
        for c in name:
            b.put(c, 8)
        b.put(1, 1)
    b.put(1, 3).put(0, 1)
    if info:
        b.put(0, 1)
    b.put(rev, 4).put(uz_type, 3).put(len(elements), 4)
    for v, n in elements:
        b.put(v, n)
    d = b.bytes()
    return d + crc16(d).to_bytes(2, "big")


def with_prio(e, prio):
    d = bytes([(e[0] & 0x87) | prio << 3]) + e[1:-2]
    return d + crc16(d).to_bytes(2, "big")


class Puzl:
    def __init__(s, entries):
        s.hdr = bytes.fromhex("0001010000")
        s.e = list(entries)  # (id, sid, octets)

    def size(s):
        return (52 + 8 * sum(len(e[2]) for e in s.e) + 7) // 8

    def dims(s):
        f = s.hdr[3]
        b = Bits().put(int.from_bytes(s.hdr[:3], "big"), 24).put(512, 24).put(s.size(), 24)
        b.put(16, 12).put(len(s.e), 12).put(505, 12).put((f >> 4) & 1, 1).put((f >> 5) & 1, 1).put(f & 0x0F, 4)
        b.put(s.hdr[4], 8).put(0x1FF, 9).put(0, 5)
        return b.bytes()

    def prios(s, idx, mx):
        n = min(mx, len(s.e) - idx)
        b = Bits().put(1 if idx + n == len(s.e) else 0, 1).put(idx, 16).put(n, 8)
        for uid, sid, d in s.e[idx:idx + n]:
            b.put(uid, 16).put(sid, 15).put((d[0] >> 3) & 0x0F, 4)
        return b.bytes()


def cfg2(data):
    return bytes([0x80, 0x54, 0x00, 0x02, len(data)]) + data + b"\x00"


def cfg2_rsp(block, data, rc=0):
    return "%02x%02x%02x" % (block, rc, len(data)) + data.hex() + "9000"


def ids(uid, sid):
    return uid.to_bytes(2, "big") + (sid << 1).to_bytes(2, "big")


def uz_seg(uid, sid, last, seq, data):
    return uid.to_bytes(2, "big") + ((sid << 1) | last).to_bytes(2, "big") + bytes([seq, len(data)]) + data


def dl2_rsp(block, rc, uid=None, sid=None):
    if uid is None:
        return "%02x%02x00" % (block, rc) + "9000"
    return "%02x%02x01" % (block, rc) + "%04x%04x" % (uid, sid) + "9000"


UZ_HOME = uz_entry(1, 0, 1, 0x1234, b"HOME", 1, 2, [((0 << 5) | (3 << 1), 8)])
# WORK: a mobile specific geo-based user zone, a circle
CIRCLE = Bits().put(0, 3).put(0x123456, 23).put(0x2ABCDE, 22).put(100, 16).put(5, 9).put(50, 10).put(2, 4).put(0, 1)
UZ_WORK = uz_entry(1, 2, 2, 0x1234, b"WORK", 1, 3, [(int.from_bytes(CIRCLE.bytes(), "big"), 88)])
# an HRPD user zone without a SID: type 6, a record of 6 octets
UZ_HRPD = uz_entry(0, 3, 0x8003, 0, b"", 2, 5, [(0x0006ABCDEF01, 48)])
PZ = Puzl([(1, 0x1234, UZ_HOME)])
step("PUZL CONFIGURATION REQUEST, PUZL dimensions", cfg2(b"\x00"), cfg2_rsp(0, PZ.dims()))
step("PUZL CONFIGURATION REQUEST, PUZL priorities from 0", cfg2(bytes.fromhex("01000005")),
     cfg2_rsp(1, PZ.prios(0, 5)))
step("PUZL CONFIGURATION REQUEST, PUZL priorities from 1: no such user zone", cfg2(bytes.fromhex("01000105")),
     cfg2_rsp(1, Bits().put(0, 1).put(1, 16).put(0, 8).bytes(), 2))
step("PUZL CONFIGURATION REQUEST, user zone HOME", cfg2(bytes([2]) + ids(1, 0x1234)[:2] + (0x1234).to_bytes(2, "big") + bytes.fromhex("000040")),
     cfg2_rsp(2, ids(1, 0x1234)[:3] + bytes([((0x1234 << 1) & 0xFF) | 1]) + bytes([0, 0, len(UZ_HOME)]) + UZ_HOME))
step("PUZL CONFIGURATION REQUEST, user zone HOME from octet 3, 4 octets", cfg2(bytes.fromhex("0200011234000304")),
     cfg2_rsp(2, ids(1, 0x1234) + bytes([0, 3, 4]) + UZ_HOME[3:7]))
step("PUZL CONFIGURATION REQUEST, user zone HOME past its end", cfg2(bytes.fromhex("02000112340100ff")),
     cfg2_rsp(2, ids(1, 0x1234) + bytes([1, 0, 0]), 2))
step("PUZL CONFIGURATION REQUEST, user zone 2: not in the list", cfg2(bytes.fromhex("0200021234000040")), cfg2_rsp(2, b"", 0x10))
step("PUZL CONFIGURATION REQUEST, the list from user zone 0, octet 2, 3 octets", cfg2(bytes.fromhex("030000000203")),
     cfg2_rsp(3, bytes([1, 0, 0, 2, 3]) + UZ_HOME[2:5]))
step("PUZL CONFIGURATION REQUEST, the list from user zone 1", cfg2(bytes.fromhex("030001000040")),
     cfg2_rsp(3, bytes([1, 0, 0, 0, 0]), 2))
step("PUZL CONFIGURATION REQUEST, block 4", cfg2(b"\x04"), cfg2_rsp(4, b"", 7))
step("PUZL CONFIGURATION REQUEST, priorities with Lc 1", cfg2(b"\x01"), "6700")
step("PUZL DOWNLOAD REQUEST, insert WORK, segment 0", dl(2, 0, uz_seg(2, 0x1234, 0, 0, UZ_WORK[:10])), dl2_rsp(0, 0, 2, 0x1234))
step("PUZL DOWNLOAD REQUEST, insert WORK, segment 1, the last", dl(2, 0, uz_seg(2, 0x1234, 1, 1, UZ_WORK[10:])),
     dl2_rsp(0, 0, 2, 0x1234))
step("PUZL DOWNLOAD REQUEST, insert HOME: already in the list", dl(2, 0, uz_seg(1, 0x1234, 1, 0, UZ_HOME)),
     dl2_rsp(0, 0x0F, 1, 0x1234))
step("PUZL DOWNLOAD REQUEST, update user zone 9: not in the list", dl(2, 1, uz_seg(9, 0x1234, 1, 0, UZ_HOME)),
     dl2_rsp(1, 0x10, 9, 0x1234))
step("PUZL DOWNLOAD REQUEST, insert HRPD, segment 1 first", dl(2, 0, uz_seg(0x8003, 0, 1, 1, UZ_HRPD)), dl2_rsp(0, 4))
bad = UZ_HRPD[:-1] + bytes([UZ_HRPD[-1] ^ 1])
step("PUZL DOWNLOAD REQUEST, insert HRPD with a wrong CRC", dl(2, 0, uz_seg(0x8003, 0, 1, 0, bad)), dl2_rsp(0, 9))
step("PUZL DOWNLOAD REQUEST, insert HRPD under another UZ_ID", dl(2, 0, uz_seg(0x8004, 0, 1, 0, UZ_HRPD)), dl2_rsp(0, 4))
step("PUZL DOWNLOAD REQUEST, insert HRPD", dl(2, 0, uz_seg(0x8003, 0, 1, 0, UZ_HRPD)), dl2_rsp(0, 0, 0x8003, 0))
step("PUZL DOWNLOAD REQUEST, priority of HOME to 5", dl(2, 3, ids(1, 0x1234) + bytes([5 << 5])), dl2_rsp(3, 0, 1, 0x1234))
step("PUZL DOWNLOAD REQUEST, PUZL flags", dl(2, 4, bytes.fromhex("0002011107")), dl2_rsp(4, 0))
step("PUZL DOWNLOAD REQUEST, delete user zone 9", dl(2, 2, ids(9, 0x1234)), dl2_rsp(2, 0x10, 9, 0x1234))
step("PUZL DOWNLOAD REQUEST, delete of 3 octets", dl(2, 2, ids(9, 0x1234)[:3]), dl2_rsp(2, 2))
step("PUZL DOWNLOAD REQUEST, block 5", dl(2, 5, b"\x00"), dl2_rsp(5, 7))
step("COMMIT: the PUZL", "80cc000001", "009000")
PZ.hdr = bytes.fromhex("0002011107")
PZ.e = [(1, 0x1234, with_prio(UZ_HOME, 5)), (2, 0x1234, UZ_WORK), (0x8003, 0, UZ_HRPD)]
step("PUZL CONFIGURATION REQUEST, PUZL dimensions after COMMIT", cfg2(b"\x00"), cfg2_rsp(0, PZ.dims()))
step("PUZL CONFIGURATION REQUEST, PUZL priorities after COMMIT", cfg2(bytes.fromhex("01000010")), cfg2_rsp(1, PZ.prios(0, 16)))
allz = b"".join(bytes([1, 0, 0, len(e[2])]) + e[2] for e in PZ.e)
step("PUZL CONFIGURATION REQUEST, the whole list", cfg2(bytes.fromhex("0300000000ff")), cfg2_rsp(3, bytes([3]) + allz))
step("PUZL CONFIGURATION REQUEST, the list from user zone 0, 20 octets", cfg2(bytes.fromhex("030000000014")),
     cfg2_rsp(3, bytes([2, 1, 0, 0, len(PZ.e[0][2])]) + PZ.e[0][2] +
              bytes([0, 0, 0, 20 - len(PZ.e[0][2])]) + PZ.e[1][2][:20 - len(PZ.e[0][2])]))
UZ_HRPD2 = uz_entry(0, 3, 0x8003, 0, b"", 3, 5, [(0x0005123456, 40)])
step("PUZL DOWNLOAD REQUEST, delete WORK", dl(2, 2, ids(2, 0x1234)), dl2_rsp(2, 0, 2, 0x1234))
step("PUZL DOWNLOAD REQUEST, update HRPD", dl(2, 1, uz_seg(0x8003, 0, 1, 0, UZ_HRPD2)), dl2_rsp(1, 0, 0x8003, 0))
step("COMMIT: WORK deleted, HRPD updated", "80cc000001", "009000")
PZ.e = [(1, 0x1234, with_prio(UZ_HOME, 5)), (0x8003, 0, UZ_HRPD2)]
step("PUZL CONFIGURATION REQUEST, PUZL dimensions after the second COMMIT", cfg2(b"\x00"), cfg2_rsp(0, PZ.dims()))
step("PUZL CONFIGURATION REQUEST, user zone HRPD", cfg2(bytes.fromhex("0280030000000040")),
     cfg2_rsp(2, ids(0x8003, 0)[:3] + b"\x01" + bytes([0, 0, len(UZ_HRPD2)]) + UZ_HRPD2))
# -------------------------------------------------------------------- MMS
# (C.S0016 3.3.1.22, 3.3.1.23, 3.5.12, 4.5.10; C.S0023 4.5.19, 4.5.20)
def cfg4(block):
    return "8054000401%02x" % block + "00"


def cfg4_rsp(block, data, rc=0):
    return "%02x%02x%02x" % (block, len(data), rc) + data.hex() + "9000"


def mms_uris(uris):
    b = Bits().put(len(uris), 4)
    for i, u in uris:
        b.put(i, 4).put(len(u), 8)
        for c in u:
            b.put(c, 8)
    return b.bytes()


MMS1 = b"http://mms.open-uicc.test/"
step("MMS CONFIGURATION REQUEST, MMS URIs", cfg4(0), cfg4_rsp(0, mms_uris([(0, MMS1)])))
step("MMS CONFIGURATION REQUEST, MMS URI capabilities", cfg4(1), cfg4_rsp(1, bytes.fromhex("464000")))
step("MMS CONFIGURATION REQUEST, block 2", cfg4(2), cfg4_rsp(2, b"", 7))
step("MMS CONFIGURATION REQUEST, Lc 4", "805400040400000000" + "00", "6700")
MMS2 = b"http://mmsc.example/mms"
step("MMS DOWNLOAD REQUEST, URI 2 after the last set", dl(4, 0, mms_uris([(2, MMS2)])), "00049000")
step("MMS DOWNLOAD REQUEST, 5 URIs", dl(4, 0, mms_uris([(i, b"x") for i in range(5)])), "002c9000")
step("MMS DOWNLOAD REQUEST, a URI of 101 octets", dl(4, 0, mms_uris([(0, b"h" * 101)])), "002d9000")
step("MMS DOWNLOAD REQUEST, a URI with a space", dl(4, 0, mms_uris([(0, b"http://a b/")])), "002e9000")
step("MMS DOWNLOAD REQUEST, an octet more", dl(4, 0, mms_uris([(0, MMS2)]) + b"\x00"), "00029000")
step("MMS DOWNLOAD REQUEST, block 1", dl(4, 1, b"\x00"), "01079000")
step("MMS DOWNLOAD REQUEST, URI 0 and a new set 1", dl(4, 0, mms_uris([(1, b"sip:mms@open-uicc.test"), (0, MMS2)])), "00009000")
step("COMMIT: the MMS URIs", "80cc000001", "009000")
step("MMS CONFIGURATION REQUEST, MMS URIs after COMMIT", cfg4(0),
     cfg4_rsp(0, mms_uris([(0, MMS2), (1, b"sip:mms@open-uicc.test")])))
icp = (bytes.fromhex("ab") + bytes([3 + 2 + len(MMS2)]) + bytes.fromhex("800101") + bytes([0x81, len(MMS2)]) + MMS2 +
       bytes.fromhex("ab") + bytes([3 + 2 + 22]) + bytes.fromhex("800101") + bytes([0x81, 22]) + b"sip:mms@open-uicc.test")
step("SELECT EF.MMSICP", "00a4000c02" + "6f67")
step("READ BINARY EF.MMSICP: the sets", "00b00000%02x" % (len(icp) + 1), icp.hex() + "ff9000")

# ------------------------------------------------------------------- MMSS
# (C.S0016 3.3.1.24, 3.3.1.25, 3.5.13, 3.5.14, 4.5.11; C.S0065 9.4.2.4 g,
# 9.4.2.5 g; C.S0074-B 3.1)
def cfg6(block, off=0, mx=0x40):
    return "8054000604%02x%04x%02x" % (block, off, mx) + "00"


def mmss_list(body):
    d = (len(body) + 4).to_bytes(2, "big") + body
    return d + crc16(d).to_bytes(2, "big")


MLPL = mmss_list(Bits().put(1, 8).put(1, 16).put(1, 8).put(1, 8).put(0x01, 8).put(0x001, 12).put(0, 8).bytes())
MSPL = mmss_list(Bits().put(1, 8).put(1, 16).put(1, 8).put(0, 8).put(2, 8)
                 .put(7, 8).put(0, 4).put(1, 1).put(0, 3).put(0, 1).put(3, 8).put(0, 4).put(0, 1).put(1, 3).put(0, 1).bytes())
step("MMSS CONFIGURATION REQUEST, AIR_INT_TYPE supported", cfg6(0), "000008" + "3e00000000000000" + "9000")
step("MMSS CONFIGURATION REQUEST, MMSS mode settings", cfg6(1), "010001" + "07" + "9000")
step("MMSS CONFIGURATION REQUEST, the MLPL", cfg6(2),
     "0200%02x" % (4 + len(MLPL)) + "01" + "0000" + "%02x" % len(MLPL) + MLPL.hex() + "9000")
step("MMSS CONFIGURATION REQUEST, the MSPL from octet 4, 3 octets", cfg6(3, 4, 3),
     "030007" + "00" + "0004" + "03" + MSPL[4:7].hex() + "9000")
step("MMSS CONFIGURATION REQUEST, the MSPL past its end", cfg6(3, 0x40), "030204" + "00004000" + "9000")
step("MMSS CONFIGURATION REQUEST, WLAN parameters", cfg6(4), "040700" + "9000")
step("MMSS CONFIGURATION REQUEST, Lc 1", "8054000601" + "00" + "00", "6700")


def mseg(last, off, data):
    return bytes([last]) + off.to_bytes(2, "big") + bytes([len(data)]) + data


MSPL2 = mmss_list(Bits().put(1, 8).put(2, 16).put(1, 8).put(0, 8).put(1, 8)
                  .put(4, 8).put(0, 4).put(1, 1).put(2, 3).put(1, 1).put(0, 6).bytes())
step("MMSS DOWNLOAD REQUEST, mode: manual only", dl(6, 0, b"\x01"), "0000" + "000000" + "9000")
step("MMSS DOWNLOAD REQUEST, mode with a reserved bit", dl(6, 0, b"\x09"), "0004" + "000000" + "9000")
step("MMSS DOWNLOAD REQUEST, mode of 2 octets", dl(6, 0, b"\x01\x00"), "0002" + "000000" + "9000")
step("MMSS DOWNLOAD REQUEST, MSPL segment 1", dl(6, 2, mseg(0, 0, MSPL2[:5])), "0200" + "000005" + "9000")
step("MMSS DOWNLOAD REQUEST, MSPL past the EF", dl(6, 2, mseg(0, 0x7E, b"\x00\x00\x00")), "0235" + "007e03" + "9000")
bad = MSPL2[:-1] + bytes([MSPL2[-1] ^ 0x10])
step("MMSS DOWNLOAD REQUEST, MSPL last segment with a wrong CRC", dl(6, 2, mseg(1, 5, bad[5:])),
     "0209" + "0005%02x" % (len(MSPL2) - 5) + "9000")
step("MMSS DOWNLOAD REQUEST, MSPL segment 1 again", dl(6, 2, mseg(0, 0, MSPL2[:5])), "0200" + "000005" + "9000")
step("MMSS DOWNLOAD REQUEST, MSPL last segment", dl(6, 2, mseg(1, 5, MSPL2[5:])), "0200" + "0005%02x" % (len(MSPL2) - 5) + "9000")
step("MMSS DOWNLOAD REQUEST, MLPL past the EF", dl(6, 1, mseg(1, 0x80, b"\x00")), "0134" + "008001" + "9000")
step("MMSS DOWNLOAD REQUEST, WLAN parameters", dl(6, 3, b"\x00"), "0307" + "000000" + "9000")
step("COMMIT: the MMSS mode and MSPL", "80cc000001", "009000")
step("MMSS CONFIGURATION REQUEST, the mode after COMMIT", cfg6(1), "010001" + "01" + "9000")
step("MMSS CONFIGURATION REQUEST, the MSPL after COMMIT", cfg6(3),
     "0300%02x" % (4 + len(MSPL2)) + "01" + "0000" + "%02x" % len(MSPL2) + MSPL2.hex() + "9000")
step("MMSS CONFIGURATION REQUEST, the MLPL unchanged", cfg6(2),
     "0200%02x" % (4 + len(MLPL)) + "01" + "0000" + "%02x" % len(MLPL) + MLPL.hex() + "9000")

# ------------------------------------------------------------------ BCMCS
# (C.S0023 4.9; S.S0083-A 4.5; S.S0078-A 3.3; X.S0022-A 11.3.2; RFC 3711 4.3)
import hmac


def bits_of(data, off, n):
    return [(data[(off + i) // 8] >> (7 - (off + i) % 8)) & 1 for i in range(n)]


def from_bits(b):
    b = b + [0] * (-len(b) % 8)
    return bytes(int("".join(map(str, b[i:i + 8])), 2) for i in range(0, len(b), 8))


def sha1_state(state, data_bits, prefix_bits):
    """SHA-1 padding of data_bits after prefix_bits already compressed"""
    total = prefix_bits + len(data_bits)
    b = data_bits + [1]
    b += [0] * (-(len(b) + 64) % 512)
    b += [int(c) for c in format(total, "064b")]
    st = state
    for i in range(0, len(b), 512):
        blk = from_bits(b[i:i + 512])
        st = [int.from_bytes(x, "big") for x in
              (lambda o: [o[j:j + 4] for j in range(0, 20, 4)])(sha1_compress(st, blk))]
    return b"".join(x.to_bytes(4, "big") for x in st)


def ehmac(key, msg, off, n):
    """EHMAC-SHA-1 of S.S0078-A 3.3 (the reference code of exhibit 3-17)"""
    if len(key) > 64:
        key = hashlib.sha1(key).digest()
    iv = list(SHA_IV)

    def kblock(pad):
        out = sha1_compress(iv, bytes(pad ^ (key[i] if i < len(key) else 0) for i in range(64)))
        return [int.from_bytes(out[j:j + 4], "big") for j in range(0, 20, 4)]
    bits = bits_of(msg, off, n)
    if n <= 510:
        return sha1_compress(kblock(0x5C), from_bits(bits + [1] + [0] * (511 - n)))
    inner = sha1_state(kblock(0x36), bits[:n - 351], 512)
    return sha1_compress(kblock(0x5C), from_bits(bits_of(inner, 0, 160) + bits[n - 351:] + [1]))


EH_IK = bytes.fromhex("c1436525fa607f1792fca89fb2a7bc4a")
EH_MSG = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopqopqrpqrsqrx"
assert ehmac(EH_IK, EH_MSG, 0, 12).hex() == "f36135219151515d4e5d5711b47962dd79c0052b"
assert ehmac(EH_IK, EH_MSG, 8, 520).hex() == "92b122c27c4e15bb33b80dbb07341662001625c3"
assert ehmac(EH_IK, EH_MSG, 0, 511).hex() == "02815067aca02977ae2e7313fdd6f9d055be37fa"

BC_RK = Card.kbcmcs
BCGK = bytes.fromhex("4243474b")


def tlv1(t, v):
    return bytes([t, len(v)]) + v


def bcmcs(p1, data, le=True):
    return bytes([0x80, 0x58, p1, 0x00, len(data) + 1, 0x01]) + data + (b"\x00" if le else b"")


FLOW, BAKID, EXPIRE = bytes.fromhex("0102"), b"\x05", bytes.fromhex("5f5e1000")
BAK = bytes(range(0x30, 0x40))
TK_RAND = bytes.fromhex("1122334455667788")
TK = f3_fmk(BC_RK, TK_RAND * 2, BCGK)
ENC_BAK = esp(TK, TK_RAND, BAK)
SK_RAND = bytes.fromhex("a1b2c3d4")
ids_fb = tlv1(0x80, FLOW) + tlv1(0x81, BAKID)
step("BCMCS Retrieve SK: no BAK of the flow", bcmcs(0, ids_fb + tlv1(0x82, SK_RAND)), "9404")
step("BCMCS Update BAK", bcmcs(1, ids_fb + tlv1(0x83, EXPIRE) + tlv1(0x82, TK_RAND) + ENC_BAK, False))
rec = (bytes([len(FLOW)]) + FLOW + bytes([1]) + BAKID + bytes([4]) + EXPIRE).ljust(12, b"\xff")
step("SELECT EF.UpBAKPARA", "00a4000c026f64")
step("READ RECORD EF.UpBAKPARA 1: the BAK delivered", "00b201040c", rec.hex() + "9000")
step("BCMCS Retrieve SK: another BAK_ID", bcmcs(0, tlv1(0x80, FLOW) + tlv1(0x81, b"\x06") + tlv1(0x82, SK_RAND)), "9402")
step("BCMCS Retrieve SK", bcmcs(0, ids_fb + tlv1(0x82, SK_RAND)),
     "8510" + f3_fmk(BAK, SK_RAND * 4, BCGK).hex() + "9000")
step("READ RECORD EF.UpBAKPARA 1: none after the first use", "00b201040c", "ff" * 12 + "9000")
step("SELECT EF.BAKPARA", "00a4000c026f63")
step("READ RECORD EF.BAKPARA 1: the BAK in use", "00b201040c", rec.hex() + "9000")
srtp = Cipher(algorithms.AES(BAK), modes.ECB()).encryptor().update(bytes(10) + SK_RAND + bytes(2))
step("BCMCS Retrieve SRTP SK", bcmcs(3, ids_fb + tlv1(0x82, SK_RAND) + tlv1(0x84, bytes.fromhex("000000010203"))),
     "8510" + srtp.hex() + "9000")
TS = bytes.fromhex("4b5a6978")
step("BCMCS Generate Authorization Signature", bcmcs(4, ids_fb + tlv1(0x86, TS)),
     "8704" + ehmac(BAK, TS, 0, 32)[:4].hex() + "9000")
CHAL = hashlib.md5(b"<bcmcs entity body>").digest()
step("BCMCS Authentication", bcmcs(5, tlv1(0x82, TS) + tlv1(0x88, CHAL)),
     "8910" + f3_fmk(BC_RK, hashlib.md5(CHAL + TS).digest(), bytes.fromhex("42494141")).hex() + "9000")
BAK2 = bytes(range(0x50, 0x60))
TK_RAND2 = bytes.fromhex("8877665544332211")
ids_fb2 = tlv1(0x80, FLOW) + tlv1(0x81, b"\x06")
step("BCMCS Update BAK: the next BAK of the flow",
     bcmcs(1, ids_fb2 + tlv1(0x83, EXPIRE) + tlv1(0x82, TK_RAND2) +
           esp(f3_fmk(BC_RK, TK_RAND2 * 2, BCGK), TK_RAND2, BAK2), False))
step("BCMCS Retrieve SK with the old BAK", bcmcs(0, ids_fb + tlv1(0x82, SK_RAND)),
     "8510" + f3_fmk(BAK, SK_RAND * 4, BCGK).hex() + "9000")
step("BCMCS Retrieve SK with the new BAK", bcmcs(0, ids_fb2 + tlv1(0x82, SK_RAND)),
     "8510" + f3_fmk(BAK2, SK_RAND * 4, BCGK).hex() + "9000")
step("BCMCS Retrieve SK with the old BAK: forgotten", bcmcs(0, ids_fb + tlv1(0x82, SK_RAND)), "9402")
step("BCMCS Delete BAK", bcmcs(2, ids_fb2, False))
step("BCMCS Delete BAK again: no BAK of the flow", bcmcs(2, ids_fb2, False), "9404")
step("READ RECORD EF.BAKPARA 1: empty", "00b201040c", "ff" * 12 + "9000")
step("BCMCS: Service Type 02", "805800000302800100", "6a80")
step("BCMCS Update BAK: TK_RAND of 4 octets",
     bcmcs(1, ids_fb + tlv1(0x83, EXPIRE) + tlv1(0x82, TK_RAND[:4]) + ENC_BAK, False), "6a80")

# ------------------------------------------------------ APPLICATION AUTHENTICATION
# (C.S0023 4.10; RFC 2195, RFC 2617, RFC 2831)
APP_USER, APP_PW = b"mms-user", b"mms-secret"
REALM, SNONCE, CNONCE = b"mms.open-uicc.test", b"<1896.697170952@mms.open-uicc.test>", b"0a4f113b"


def app_auth(mech, app=0, realm=REALM, nonce=SNONCE, cnonce=CNONCE):
    d = bytes([mech, app])
    for v in (realm, nonce, cnonce):
        d += len(v).to_bytes(2, "big") + v
    return bytes([0x80, 0x5A, 0x00, 0x00, len(d)]) + d + b"\x00"


def app_rsp(resp, keys=()):
    out = bytes([len(resp)]) + resp
    for i in range(2):
        k = keys[i] if i < len(keys) else b""
        out += len(k).to_bytes(2, "big") + k
    return out.hex() + "9000"


HA1 = hashlib.md5(APP_USER + b":" + REALM + b":" + APP_PW).digest()
HA1S = hashlib.md5(HA1 + b":" + SNONCE + b":" + CNONCE).digest()
step("APPLICATION AUTHENTICATION CRAM-MD5", app_auth(0),
     app_rsp(hmac.new(APP_PW, SNONCE, hashlib.md5).digest()))
step("APPLICATION AUTHENTICATION HTTP Digest (MD5)", app_auth(1), app_rsp(HA1))
step("APPLICATION AUTHENTICATION HTTP Digest (MD5-sess)", app_auth(2), app_rsp(HA1S, [HA1S]))
step("APPLICATION AUTHENTICATION SASL DIGEST-MD5", app_auth(5),
     app_rsp(HA1S, [hashlib.md5(HA1S + b"Digest session key to client-to-server signing key magic constant").digest(),
                    hashlib.md5(HA1S + b"Digest session key to server-to-client signing key magic constant").digest()]))
step("APPLICATION AUTHENTICATION HTTP Digest (AKAv1-MD5): not on the card", app_auth(3), "9804")
step("APPLICATION AUTHENTICATION for application 1: not in EF.AuthCapability", app_auth(0, 1), "9804")
bad = bytearray(app_auth(0))
bad[-2 - len(CNONCE) - 1] += 1
step("APPLICATION AUTHENTICATION with a client nonce length past the data", bytes(bad), "6700")

# -------------------------------------------------------------------- LCS
# (S.S0110-0; C.S0065 9.4.8; RFC 2246 5, 6.3, 7.4.9, 8.1)
LCS_ROOT = bytes(range(0xC0, 0xD0))
LCSK = bytes.fromhex("004b4352")


def f4_fmk(k, r, fmk):
    return b"".join(aka_fn_fmk(k, 0x46, fmk, [(24, r)] + [(o, bytes([j])) for o in (3, 19, 35, 51)])[:8]
                    for j in range(2))


def tls_prf(secret, label, seed, n):
    def p_hash(h, sec):
        out, a = b"", label + seed
        while len(out) < n:
            a = hmac.new(sec, a, h).digest()
            out += hmac.new(sec, a + label + seed, h).digest()
        return out[:n]
    half = (len(secret) + 1) // 2
    return xor(p_hash(hashlib.md5, secret[:half]), p_hash(hashlib.sha1, secret[len(secret) - half:]))


def s_safe(data, cipher=1, mac_ok=True, version=1):
    sk = f3_fmk(LCS_ROOT, b"LCS_UIM_S_SAFE_K", LCSK)
    rnd = bytes(range(0x60, 0x70))
    ck, ik = f3_fmk(sk, rnd, LCSK), f4_fmk(sk, rnd, LCSK)
    payload = esp(ck, b"", data) if cipher else data
    head = bytes.fromhex("5f5e1000") + b"\x07" + bytes([version])
    alg = bytes([1, cipher])
    mac = ehmac(ik, head + alg + rnd + len(payload).to_bytes(2, "big") + payload, 0,
                8 * (len(head) + 2 + 16 + 2 + len(payload)))[:8]
    if not mac_ok:
        mac = bytes([mac[0] ^ 1]) + mac[1:]
    env = head + (26 + len(payload)).to_bytes(2, "big") + alg + rnd + payload + mac
    return bytes([0x80, 0x40, 0x00, 0x00, len(env)]) + env + b"\x00"


LCS_DATA = b"<lcs position request from the H-PS>"
step("S-SAFE VERIFICATION AND DECRYPTION, ESP_AES", s_safe(LCS_DATA),
     len(LCS_DATA).to_bytes(2, "big").hex() + LCS_DATA.hex() + "9000")
step("S-SAFE VERIFICATION AND DECRYPTION, NULL encryption", s_safe(LCS_DATA, 0),
     len(LCS_DATA).to_bytes(2, "big").hex() + LCS_DATA.hex() + "9000")
step("S-SAFE VERIFICATION AND DECRYPTION, a wrong MAC", s_safe(LCS_DATA, 1, False), "9862")
step("S-SAFE VERIFICATION AND DECRYPTION, version 2", s_safe(LCS_DATA, 1, True, 2), "6985")

PSK_A = f3_fmk(LCS_ROOT, b"LCS_UIM_HPS_TLS_", LCSK)
OTHER = (16).to_bytes(2, "big") + bytes(16)
MCR, MSR = bytes(range(0x00, 0x20)), bytes(range(0x80, 0xA0))
MS_A = tls_prf(OTHER + (16).to_bytes(2, "big") + PSK_A, b"master secret", MCR + MSR, 48)
tls_a = b"\x00\x01" + tlv1(0x80, b"\x03\x01") + tlv1(0x82, OTHER) + tlv1(0x83, MCR) + tlv1(0x84, MSR)
step("TLS GENERATE MASTER SECRET, Session-A, one block",
     bytes([0x80, 0x42, 0x00, 0x02, len(tls_a)]) + tls_a + b"\x00", "0001" + "9000")
DIG_C = hashlib.md5(b"handshake").digest() + hashlib.sha1(b"handshake").digest()
step("TLS GENERATE VERIFY DATA", bytes([0x80, 0x44, 0x00, 0x00, 1 + 4 + 2 + 36, 0x00]) + tlv1(0x8A, b"\x00\x01") +
     tlv1(0x89, DIG_C) + b"\x00", "000c" + tls_prf(MS_A, b"client finished", DIG_C, 12).hex() + "9000")
step("TLS GENERATE VERIFY DATA, index 9", bytes([0x80, 0x44, 0x00, 0x00, 1 + 4 + 2 + 36, 0x00]) +
     tlv1(0x8A, b"\x00\x09") + tlv1(0x89, DIG_C) + b"\x00", "6a88")
DIG_S = hashlib.md5(b"handshake+finished").digest() + hashlib.sha1(b"handshake+finished").digest()
CCR, CSR = bytes(range(0x20, 0x40)), bytes(range(0xA0, 0xC0))


def key_block(vd, n=104):
    d = b"\x00" + tlv1(0x80, b"\x03\x01") + tlv1(0x8A, b"\x00\x01") + tlv1(0x85, CCR) + tlv1(0x86, CSR) + \
        tlv1(0x87, DIG_S) + tlv1(0x88, vd) + n.to_bytes(2, "big")
    return bytes([0x80, 0x46, 0x00, 0x00, len(d)]) + d + b"\x00"


VD_S = tls_prf(MS_A, b"server finished", DIG_S, 12)
step("TLS VERIFICATION AND GENERATE KEY BLOCK", key_block(VD_S),
     "0068" + tls_prf(MS_A, b"key expansion", CSR + CCR, 104).hex() + "9000")
step("TLS VERIFICATION AND GENERATE KEY BLOCK, the server's verify data wrong",
     key_block(bytes([VD_S[0] ^ 0x80]) + VD_S[1:]), "9862")
PSK_RAND = bytes(range(0x70, 0x80))
PSK_B = f3_fmk(f3_fmk(LCS_ROOT, b"LCS_UIM_PDE_ROOT", LCSK), PSK_RAND, LCSK)
OTHER_B = bytes(range(256)) * 2
tls_b = b"\x00\x02" + tlv1(0x8B, b"\x01") + tlv1(0x8C, bytes.fromhex("5f5f0000")) + tlv1(0x8D, PSK_RAND) + \
    tlv1(0x8E, b"") + tlv1(0x80, b"\x03\x01") + b"\x82\x82\x02\x00" + OTHER_B + tlv1(0x83, MCR) + tlv1(0x84, MSR)
MS_B = tls_prf(OTHER_B + (16).to_bytes(2, "big") + PSK_B, b"master secret", MCR + MSR, 48)
step("TLS GENERATE MASTER SECRET, a next block first", bytes([0x80, 0x42, 0x00, 0x11, 1]) + tls_b[:1], "9834")
step("TLS GENERATE MASTER SECRET, Session-B, first block", bytes([0x80, 0x42, 0x00, 0x00, 0xF0]) + tls_b[:0xF0])
step("TLS GENERATE MASTER SECRET, Session-B, next block", bytes([0x80, 0x42, 0x00, 0x01, 0xF0]) + tls_b[0xF0:0x1E0])
step("TLS GENERATE MASTER SECRET, Session-B, last block",
     bytes([0x80, 0x42, 0x00, 0x03, len(tls_b) - 0x1E0]) + tls_b[0x1E0:] + b"\x00", "0002" + "9000")
step("TLS GENERATE VERIFY DATA, Session-B", bytes([0x80, 0x44, 0x00, 0x00, 1 + 4 + 2 + 36, 0x00]) +
     tlv1(0x8A, b"\x00\x02") + tlv1(0x89, DIG_C) + b"\x00",
     "000c" + tls_prf(MS_B, b"client finished", DIG_C, 12).hex() + "9000")
step("SELECT EF.CSIM_ST", "00a4000c026f32")
step("UPDATE BINARY EF.CSIM_ST byte 3: no service 17", "00d6000201" + "26")
step("S-SAFE VERIFICATION AND DECRYPTION without service 17", s_safe(LCS_DATA), "6985")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset), response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
print("};")
