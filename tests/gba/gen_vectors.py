#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/gba: GBA_U and the Local Key Establishment (TS 33.110)
of the USIM and the ISIM of the test profile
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



# ------------------------------------- Local Key Establishment (TS 33.110)
# with the Ks_int_NAF of the NAF Key Centre (USIM, after its bootstrapping
# with rand2) and the ICCID of the profile
ICCID = bytes.fromhex("00112233445566778899")  # the content of EF.ICCID
NAFKC = b"nafkc.example.org" + bytes.fromhex("0100000002")


def tlv(t, v):
    return bytes([t, len(v)]) + v


def odd(name, p2, obj, rsp_obj=None, sw="9000"):
    """ODD AUTHENTICATE: the data object in one block ('62F3'), then the
    first block of the response"""
    step(name + ": data", bytes([0x00, 0x89, 0x80, p2]) + lv(obj), "62f3")
    want = (rsp_obj.hex() if rsp_obj else "") + sw
    step(name + ": response", bytes([0x00, 0x89, 0xa0, p2, 0x00]), want)


def key_id(terminal=b"IMEI012345", t_app=b"platform", u_app=b"platform", randx=bytes(range(0xE0, 0xF0))):
    return terminal, t_app, u_app, randx


def lke_derive(name, ks_int, btid, kid, limit, p2=0x86, mac_ok=True):
    terminal, t_app, u_app, randx = kid
    ks_local = kdf(ks_int, 0x01, btid, terminal, ICCID, t_app, u_app, randx, limit)
    mac = hmac.new(ks_local, NAFKC + terminal + ICCID + t_app + u_app + randx + limit, hashlib.sha256).digest()[:16]
    if not mac_ok:
        mac = bytes([mac[0] ^ 1]) + mac[1:]
    a0 = tlv(0x83, NAFKC) + tlv(0x84, terminal) + tlv(0x85, t_app) + tlv(0x86, u_app) + tlv(0x87, randx)
    obj = tlv(0x73, tlv(0x80, b"\x01") + tlv(0x81, limit) + tlv(0x82, mac) + tlv(0xA0, a0))
    if not mac_ok:
        odd(name, p2, obj, None, "9862")
        return
    ok = hmac.new(ks_local, b"verification successful", hashlib.sha256).digest()[:16]
    odd(name, p2, obj, tlv(0x73, tlv(0x80, b"\xdb") + tlv(0x82, ok)))


def lke_check(name, kid, found=True, p2=0x86):
    terminal, t_app, u_app, randx = kid
    a0 = tlv(0x83, NAFKC) + tlv(0x84, terminal) + tlv(0x85, t_app) + tlv(0x86, u_app) + tlv(0x87, randx)
    obj = tlv(0x73, tlv(0x80, b"\x02") + tlv(0xA0, a0))
    odd(name, p2, obj, tlv(0x73, tlv(0x80, b"\xdb")) if found else None, "9000" if found else "6a88")


step("SELECT ADF.USIM for LKE", "00a4040c10" + USIM_AID.hex())
limit = bytes(range(0x10, 0x20))
step("LKE, no Ks_int_NAF of the NAF Key Centre: data", "00898086" + lv(tlv(0x73, tlv(0x80, b"\x01") + tlv(
    0x81, limit) + tlv(0x82, bytes(16)) + tlv(0xA0, tlv(0x83, NAFKC) + tlv(0x84, b"IMEI012345") + tlv(
        0x85, b"platform") + tlv(0x86, b"platform") + tlv(0x87, bytes(16))))).hex(), "62f3")
step("LKE, no Ks_int_NAF of the NAF Key Centre: response", "0089a08600", "6a88")
# the ME derives the NAF specific keys of the NAF Key Centre, then writes the
# B-TID of the bootstrapping with rand2
btid2 = base64.b64encode(rand2) + b"@bsf.example.org"
step("SELECT EF.GBABP for LKE", "00a4000c026fd6")
step("UPDATE BINARY EF.GBABP: B-TID of the second bootstrapping",
     "00d60000" + lv(lv(rand2) + lv(btid2) + lv(life)).hex())
naf("NAF Derivation Mode for the NAF Key Centre", ks2, rand2, NAFKC)
ks_int = kdf(ks2, 0x01, b"gba-u", rand2, IMPI, NAFKC)
lke_derive("LKE Key Derivation, a wrong request MAC", ks_int, btid2, key_id(), limit, mac_ok=False)
lke_check("LKE Key Availability Check before", key_id(), found=False)
lke_derive("LKE Key Derivation", ks_int, btid2, key_id(), limit)
lke_check("LKE Key Availability Check", key_id())
lke_check("LKE Key Availability Check, another RANDx", key_id(randx=bytes(16)), found=False)
# five keys on a card that keeps four: the least recently used one goes
for i in range(4):
    lke_derive("LKE Key Derivation, application %d" % i, ks_int, btid2, key_id(u_app=b"app%d" % i), limit)
lke_check("LKE: the first key replaced", key_id(), found=False)
lke_check("LKE: the second one kept", key_id(u_app=b"app0"))
step("LKE: the response before the data", "0089a08600", "6985")
step("LKE: another tag", "0089808605" + "5303800101", "6a80")
step("ODD AUTHENTICATE in the ADF with P2 '00'", "0089800005" + "7303800101", "6b00")
step("ODD AUTHENTICATE, MBMS context: not supported", "0089808505" + "5303800101", "9864")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command, response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
print("};")
