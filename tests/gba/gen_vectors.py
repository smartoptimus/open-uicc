#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/gba: GBA_U of the USIM and the ISIM of the test profile
(3GPP TS 31.102 7.1.1.4, 7.1.1.5, TS 31.103 7.1.1.2, 7.1.1.3), as a BSF, a
NAF and a terminal see them.

Worked out here from the specifications: MILENAGE (TS 35.206) on the AES of
the Python package 'cryptography' (first checked with test set 19 of TS
35.208), the MAC modification of TS 33.220 5.3.2 with hashlib, the KDF of
TS 33.220 B.2 and B.3 with hmac.

    python3 tests/gba/gen_vectors.py > tests/gba/vectors.h
    clang-format -i tests/gba/vectors.h
"""

import base64
import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# the test profile: K and OPc of 3f00/a001 (the ISIM has no keys of its own)
K = bytes(range(16))
OPC = bytes(range(16, 32))
USIM_AID = bytes.fromhex("a0000000871002ffffffff8907090000")
ISIM_AID = bytes.fromhex("a0000000871004ffffffff8907090000")
IMPI = b"001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
GBANL_LEN = 100


def aes(key, block):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def rot(x, r):
    r //= 8
    return x[r:] + x[:r]


def milenage(k, opc, rand, sqn=bytes(6), amf=bytes(2)):
    """f1, f1*, f2 (RES), f3 (CK), f4 (IK), f5 (AK), f5* (TS 35.206 4.1)"""
    temp = aes(k, xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = xor(aes(k, xor(temp, rot(xor(in1, opc), 64))), opc)
    c = lambda n: bytes(15) + bytes([n])  # noqa: E731
    out = [xor(aes(k, xor(rot(xor(temp, opc), r), c(n))), opc) for r, n in ((0, 1), (32, 2), (64, 4), (96, 8))]
    o2, o3, o4, o5 = out
    return {"mac_a": out1[:8], "mac_s": out1[8:], "res": o2[8:], "ak": o2[:6], "ck": o3, "ik": o4, "ak_s": o5[:6]}


def selfcheck():
    # TS 35.208 test set 19
    m = milenage(bytes.fromhex("5122250214c33e723a5dd523fc145fc0"), bytes.fromhex("981d464c7c52eb6e5036234984ad0bcf"),
                 bytes.fromhex("81e92b6c0ee0e12ebceba8d92a99dfa5"), bytes.fromhex("16f3b3f70fc2"),
                 bytes.fromhex("c3ab"))
    assert m["res"].hex() == "28d7b0f2a2ec3de5"
    assert m["ck"].hex() == "5349fbe098649f948f5d2e973a81c00f"
    assert m["ik"].hex() == "9744871ad32bf9bbd1dd5ce54e3e2e5a"
    assert m["mac_a"].hex() == "2a5c23d15ee351d5"


selfcheck()


def kdf(key, fc, *params):
    """TS 33.220 B.2: HMAC-SHA-256(key, FC || P0 || L0 || P1 || L1 ...)"""
    s = bytes([fc])
    for p in params:
        s += p + len(p).to_bytes(2, "big")
    return hmac.new(key, s, hashlib.sha256).digest()


class Seq:
    """SEQ_MS for each IND of the card"""

    def __init__(self):
        self.seq = [0] * 32

    def sqn(self, ind=0):
        return (((max(self.seq) + 1) << 5) | ind).to_bytes(6, "big")

    def accept(self, sqn):
        v = int.from_bytes(sqn, "big")
        self.seq[v & 31] = v >> 5

    def sqn_ms(self, sqn):
        return ((max(self.seq) << 5) | (int.from_bytes(sqn, "big") & 31)).to_bytes(6, "big")


def autn_star(rand, sqn, sha1=False, amf=b"\x80\x00"):
    """AUTN* = SQN ⊕ AK || AMF || MAC* with MAC* = MAC ⊕ Trunc(SHA(IK))
    (TS 33.220 5.3.2 step 2)"""
    m = milenage(K, OPC, rand, sqn, amf)
    h = (hashlib.sha1 if sha1 else hashlib.sha256)(m["ik"]).digest()[:8]
    return xor(sqn, m["ak"]) + amf + xor(m["mac_a"], h), m


def auts(rand, sqn_ms):
    m = milenage(K, OPC, rand, sqn_ms, bytes(2))
    return xor(sqn_ms, m["ak_s"]) + m["mac_s"]


steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp if isinstance(rsp, str) else rsp.hex()))


def lv(v):
    return bytes([len(v)]) + v


def auth_cmd(data):
    return bytes.fromhex("00880084") + lv(data) + b"\x00"


def bootstrap(name, seq, rand, sha1=False, mac_ok=True, sqn=None):
    sqn = sqn or seq.sqn()
    autn, m = autn_star(rand, sqn, sha1)
    if not mac_ok:
        autn = autn[:8] + xor(autn[8:], b"\x01" + bytes(7))
    cmd = auth_cmd(b"\xdd" + lv(rand) + lv(autn))
    if not mac_ok:
        step(name, cmd, "9862")
        return None
    if int.from_bytes(sqn, "big") >> 5 <= seq.seq[int.from_bytes(sqn, "big") & 31]:
        step(name, cmd, (b"\xdc" + lv(auts(rand, seq.sqn_ms(sqn)))).hex() + "9000")
        return None
    seq.accept(sqn)
    res = m["res"][:-1] + bytes([m["res"][-1] ^ 1])
    step(name, cmd, (b"\xdb" + lv(res)).hex() + "9000")
    return m["ck"] + m["ik"]


def naf(name, ks, rand, naf_id, impi=IMPI):
    ext = kdf(ks, 0x01, b"gba-me", rand, impi, naf_id)
    step(name, auth_cmd(b"\xde" + lv(naf_id) + lv(impi)), (b"\xdb" + lv(ext)).hex() + "9000")
    return ext


def gbanl(naf_id, btid):
    v = b"\x80" + lv(naf_id) + b"\x81" + lv(btid)
    return v + b"\xff" * (GBANL_LEN - len(v))


def read_record(name, no, data):
    step(name, "00b2%02x04%02x" % (no, len(data)), data.hex() + "9000")


# ----------------------------------------------------------------- USIM
useq = Seq()
step("SELECT ADF.USIM", "00a4040c10" + USIM_AID.hex())
NAF1 = b"naf1.example.org" + bytes.fromhex("0100000002")  # FQDN || Ua protocol id (TS 33.220 H.2)
NAF2 = b"naf2.example.org" + bytes.fromhex("0100000002")
NAF3 = b"naf3.example.org" + bytes.fromhex("0100000002")
step("NAF derivation before a bootstrapping", auth_cmd(b"\xde" + lv(NAF1) + lv(IMPI)), "6985")
rand1 = bytes(range(0xA0, 0xB0))
bootstrap("wrong MAC*", useq, rand1, mac_ok=False)
# a MAC* computed with SHA-1 does not verify with SHA-256: '9862'
autn1_sha1, _ = autn_star(rand1, useq.sqn(), sha1=True)
step("MAC* of SHA-1 on a card set up for SHA-256", auth_cmd(b"\xdd" + lv(rand1) + lv(autn1_sha1)), "9862")
ks = bootstrap("Bootstrapping Mode", useq, rand1)
step("SELECT EF.GBABP", "00a4000c026fd6")
step("READ BINARY EF.GBABP: RAND stored by the USIM", "00b0000013", (lv(rand1) + b"\x00\x00").hex() + "9000")
# the ME writes the B-TID and the key lifetime (TS 33.220 5.3.2 step 8)
btid1 = base64.b64encode(rand1) + b"@bsf.example.org"
life = b"2027-12-31T23:59:59Z"
gbabp = lv(rand1) + lv(btid1) + lv(life)
step("UPDATE BINARY EF.GBABP: B-TID and key lifetime", "00d60000" + lv(gbabp).hex())
naf("NAF Derivation Mode, NAF 1", ks, rand1, NAF1)
step("SELECT EF.GBANL", "00a4000c026fda")
read_record("EF.GBANL record 1: NAF 1 with the B-TID", 1, gbanl(NAF1, btid1))
naf("NAF 2", ks, rand1, NAF2)
read_record("EF.GBANL record 2: NAF 2", 2, gbanl(NAF2, btid1))
naf("NAF 1 again: its record, now the newest", ks, rand1, NAF1)
naf("NAF 3: no free record, the one of NAF 2 used least recently", ks, rand1, NAF3)
read_record("EF.GBANL record 1: NAF 1", 1, gbanl(NAF1, btid1))
read_record("EF.GBANL record 2: NAF 3", 2, gbanl(NAF3, btid1))
naf("another IMPI", ks, rand1, NAF1, b"other@ims.example.org")
# a replayed bootstrapping: synchronisation failure, the key material stays
bootstrap("Bootstrapping Mode, the SQN again: AUTS", useq, rand1, sqn=(1 << 5).to_bytes(6, "big"))
naf("NAF 2 with the key material kept", ks, rand1, NAF2)
# a new bootstrapping: new Ks and RAND, the B-TID gone until the ME writes it
rand2 = bytes(range(0xB0, 0xC0))
ks2 = bootstrap("Bootstrapping Mode again", useq, rand2)
step("SELECT EF.GBABP again", "00a4000c026fd6")
step("READ BINARY EF.GBABP: the new RAND", "00b0000013", (lv(rand2) + b"\x00\x00").hex() + "9000")
naf("NAF 1 with the new Ks, no B-TID yet", ks2, rand2, NAF1)
step("SELECT EF.GBANL again", "00a4000c026fda")
read_record("EF.GBANL record 1: NAF 1, empty B-TID", 1, gbanl(NAF1, b""))
step("Bootstrapping Mode with a RAND of 15 bytes", auth_cmd(b"\xdd" + lv(rand2[:15]) + lv(bytes(16))), "6700")
step("GBA with another tag", auth_cmd(b"\xdf\x00"), "6a80")
step("context 2 (VGCS/VBS): not supported", "008800820100", "9864")

# ----------------------------------------------------------------- ISIM
# set up for the MAC modification with SHA-1 (a023 record 2, options '01')
# the ISIM has no SQN files of its own here: those of the USIM
iseq = useq
step("VERIFY ADM", "0020000a0831323334ffffffff")
step("SELECT MF", "00a4000c023f00")
step("SELECT a023", "00a4000c02a023")
step("UPDATE RECORD 2 of a023: the ISIM with SHA-1", "00dc020428" + "ff" * 33 + "01" + "ff" * 6)
step("SELECT ADF.ISIM", "00a4040c10" + ISIM_AID.hex())
step("ISIM: NAF derivation without a bootstrapping", auth_cmd(b"\xde" + lv(NAF1) + lv(IMPI)), "6985")
rand3 = bytes(range(0xC0, 0xD0))
autn3, _ = autn_star(rand3, iseq.sqn(), sha1=False)
step("ISIM: a MAC* of SHA-256 on a card set up for SHA-1", auth_cmd(b"\xdd" + lv(rand3) + lv(autn3)), "9862")
iks = bootstrap("ISIM: Bootstrapping Mode, SHA-1", iseq, rand3, sha1=True)
naf("ISIM: NAF derivation, its own Ks", iks, rand3, NAF1)
step("SELECT EF.GBANL of the ISIM", "00a4000c026fd7")
read_record("ISIM EF.GBANL record 1", 1, gbanl(NAF1, b""))
step("ISIM: context 2 (HTTP Digest): not supported", "008800820100", "9864")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command, response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
print("};")
