#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/csim: the CSIM of the test profile (3GPP2 C.S0065-C)
with the CAVE and the AKA commands, as a handset and a network see them.

CAVE (3GPP2 S.S0053-0 section 2), the SHA-1 based AKA functions (S.S0055-A
2.2.2) and UMAC_Generation (S.S0078-B 2.1.2.3) are written here a second
time from the specifications and checked first with their test vectors;
the inputs of the commands follow C.S0023 4.4, 4.12, C.S0004 2.1.1.1.2.1
and C.S0005 2.3.12.1, 2.3.12.5.2; the SQN check TS 33.102 Annex C.

    python3 tests/csim/gen_vectors.py > tests/csim/vectors.h
    clang-format -i tests/csim/vectors.h

ss_utils_random() is replaced by the test: call n (from 1) gives the bytes
n0 n1 n2 ... The card asks for one value at each BASE STATION CHALLENGE.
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
    return bytes(((calls << 4) | i) & 0xFF for i in range(n))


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

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset), response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
print("};")
