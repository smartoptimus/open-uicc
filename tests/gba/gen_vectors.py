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
import os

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
step("context 2 (VGCS/VBS) with a short command", "008800820100", "6700")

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


def lke_derive(name, ks_int, btid, kid, limit, p2=0x86, mac_ok=True, refused=None):
    """refused: the status word of a card with another Ks_int_NAF than
    ks_int"""
    terminal, t_app, u_app, randx = kid
    ks_local = kdf(ks_int, 0x01, btid, terminal, ICCID, t_app, u_app, randx, limit)
    mac = hmac.new(ks_local, NAFKC + terminal + ICCID + t_app + u_app + randx + limit, hashlib.sha256).digest()[:16]
    if not mac_ok:
        mac = bytes([mac[0] ^ 1]) + mac[1:]
    a0 = tlv(0x83, NAFKC) + tlv(0x84, terminal) + tlv(0x85, t_app) + tlv(0x86, u_app) + tlv(0x87, randx)
    obj = tlv(0x73, tlv(0x80, b"\x01") + tlv(0x81, limit) + tlv(0x82, mac) + tlv(0xA0, a0))
    if not mac_ok or refused:
        odd(name, p2, obj, None, refused or "9862")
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
# its Ks_local is the strong pre-shared key of the Ks_Local_Ref
# Terminal_ID || Terminal_appli_ID || ICCID || UICC_appli_ID of TS 102 484
# 5.1.4.1: a Master SA of the platform with GBA ('87' '81', the MSA_ID the
# card's random number)
ICCID = bytes.fromhex(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "files", "3f00",
                                        "2fe2")).read().strip())
msa = tlv(0x73, tlv(0x87, b"\x01") + tlv(0x83, b"IMEI012345") + tlv(0x84, b"platform") + tlv(0x85, ICCID)
          + tlv(0x86, b"platform"))
step("MANAGE SECURE CHANNEL: Master SA with the LKE key", "00730180" + lv(msa).hex(), "62f3")
step("MANAGE SECURE CHANNEL: its response", "007301a000", "7315870181881" + "0" + "??" * 16 + "9000")
msa = tlv(0x73, tlv(0x87, b"\x02") + tlv(0x83, b"IMEI012345") + tlv(0x84, b"platform") + tlv(0x85, ICCID)
          + tlv(0x86, b"platform"))
step("MANAGE SECURE CHANNEL: Master SA with a pre-agreed key only", "00730180" + lv(msa).hex(), "6400")
lke_check("LKE Key Availability Check, another RANDx", key_id(randx=bytes(16)), found=False)
# five keys on a card that keeps four: the least recently used one goes
for i in range(4):
    lke_derive("LKE Key Derivation, application %d" % i, ks_int, btid2, key_id(u_app=b"app%d" % i), limit)
lke_check("LKE: the first key replaced", key_id(), found=False)
lke_check("LKE: the second one kept", key_id(u_app=b"app0"))
step("LKE: the response before the data", "0089a08600", "6985")
step("LKE: another tag", "0089808605" + "5303800101", "6a80")
step("ODD AUTHENTICATE in the ADF with P2 '00'", "0089800005" + "7303800101", "6b00")

# LKE in the ISIM (TS 31.103 7.1.1.5, IST services GBA and LKE): the
# Ks_int_NAF of the NAF Key Centre from the ISIM's own bootstrapping (rand3)
# and its B-TID in the ISIM's EF.GBABP
step("SELECT ADF.ISIM for LKE", "00a4040c10" + ISIM_AID.hex())
btid3 = base64.b64encode(rand3) + b"@bsf.example.org"
step("ISIM: SELECT EF.GBABP for LKE", "00a4000c026fd5")
step("ISIM: UPDATE BINARY EF.GBABP: B-TID of its bootstrapping",
     "00d60000" + lv(lv(rand3) + lv(btid3) + lv(life)).hex())
naf("ISIM: NAF Derivation Mode for the NAF Key Centre", iks, rand3, NAFKC)
iks_int = kdf(iks, 0x01, b"gba-u", rand3, IMPI, NAFKC)
lke_check("ISIM: LKE Key Availability Check before", key_id(u_app=b"isim"), found=False)
lke_derive("ISIM: LKE Key Derivation with the Ks_int_NAF of the USIM", ks_int, btid2, key_id(u_app=b"isim"), limit,
           refused="9862")
lke_derive("ISIM: LKE Key Derivation, a wrong request MAC", iks_int, btid3, key_id(u_app=b"isim"), limit,
           mac_ok=False)
lke_derive("ISIM: LKE Key Derivation", iks_int, btid3, key_id(u_app=b"isim"), limit)
lke_check("ISIM: LKE Key Availability Check", key_id(u_app=b"isim"))



# ------------------------------------------- MBMS (TS 33.246, RFC 3830)
def mikey_prf(inkey, const, csb, rnd, n):
    """the default PRF of RFC 3830 4.1.2 for an inkey of at most 256 bits:
    P(s, label, m) of HMAC-SHA-1, label = constant || 0xFF || CSB ID || RAND
    (4.1.4)"""
    label = const.to_bytes(4, "big") + b"\xff" + csb + rnd
    a, out = label, b""
    while len(out) < n:
        a = hmac.new(inkey, a, hashlib.sha1).digest()
        out += hmac.new(inkey, a + label, hashlib.sha1).digest()
    return out[:n]


C_ENCR, C_AUTH, C_SALT = 0x150533E1, 0x2D22AC75, 0x29B88916


def aes_cm(key, salt, csb, ts, data):
    """AES-CM-128 of RFC 3830 4.2.3: IV = (S XOR (0x0000 || CSB ID || T))
    || 0x0000, T the 64-bit timestamp"""
    iv = xor(salt, bytes(2) + csb + ts.to_bytes(8, "big")) + bytes(2)
    e = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return e.update(data) + e.finalize()


def mikey_msg(key, csb, ts, ext, key_data, rnd=None, ids=None, v=False, mac_ok=True):
    """HDR, EXT (Key ID, RFC 4563), T (counter), [RAND, IDi, IDr], KEMAC
    (AES-CM-128, HMAC-SHA-1-160) of the pre-shared key method"""
    seq = [(21, b"\x03" + len(ext).to_bytes(2, "big") + ext), (5, b"\x02" + ts.to_bytes(4, "big"))]
    if rnd:
        seq.append((11, bytes([len(rnd)]) + rnd))
    if ids:
        for i in ids:
            seq.append((6, b"\x00" + len(i).to_bytes(2, "big") + i))
    r = rnd if rnd else MSK_RAND
    ek = mikey_prf(key, C_ENCR, csb, r, 16)
    salt = mikey_prf(key, C_SALT, csb, r, 14)
    encr = aes_cm(ek, salt, csb, ts, key_data)
    seq.append((1, None))
    msg = bytes([0x01, 0x00, seq[0][0], 0x80 if v else 0x00]) + csb + b"\x00\x01"
    for i, (t, body) in enumerate(seq[:-1]):
        msg += bytes([seq[i + 1][0]]) + body
    msg += b"\x00\x01" + len(encr).to_bytes(2, "big") + encr + b"\x01"
    auth = mikey_prf(key, C_AUTH, csb, r, 20)
    mac = hmac.new(auth, msg, hashlib.sha1).digest()
    if not mac_ok:
        mac = bytes([mac[0] ^ 1]) + mac[1:]
    return msg + mac, auth


def kid(t, v):
    return bytes([t, len(v)]) + v


KDID = bytes.fromhex("00f110")  # MCC || MNC
BMSC = b"bmsc.example.org"
BMSC_NAF = BMSC + bytes.fromhex("0100000001")
MSK_RAND = bytes(range(0x40, 0x50))


def msk_key_data(msk, lo, hi):
    """TEK (type 2), KV interval (2): the MTK IDs from lo to hi"""
    return b"\x00\x22" + len(msk).to_bytes(2, "big") + msk + b"\x02" + lo.to_bytes(2, "big") + b"\x02" + hi.to_bytes(
        2, "big")


def mtk_key_data(mtk, salt):
    """TEK+SALT (type 3), KV null"""
    return b"\x00\x30" + len(mtk).to_bytes(2, "big") + mtk + len(salt).to_bytes(2, "big") + salt


def ber_tlv(t, v):
    return bytes([t]) + (bytes([len(v)]) if len(v) < 0x80 else bytes([0x81, len(v)])) + v


def mbms(name, mode, data, rsp=None, sw="9000"):
    odd(name, 0x85, ber_tlv(0x53, bytes([mode]) + data), rsp, sw)


def read_record_ef(name, fid, no, data):
    step("SELECT %04X" % fid + " for " + name, "00a4000c02%04x" % fid)
    read_record(name, no, data)


def muk_rec(btid, ts, n=100):
    v = b"\xa0" + lv(b"\x80" + lv(btid) + b"\x82" + lv(BMSC)) + b"\x81\x04" + ts.to_bytes(4, "big")
    return v + b"\xff" * (n - len(v))


def msk_rec(ids):
    v = KDID + bytes([len(ids)]) + b"".join(i + t.to_bytes(4, "big") for i, t in ids)
    return v + b"\xff" * (20 - len(v))


step("SELECT ADF.USIM for MBMS", "00a4040c10" + USIM_AID.hex())
CSB = bytes.fromhex("11223344")
MSK1, MSK_ID1 = bytes(range(0x60, 0x70)), bytes.fromhex("00010001")
ext1 = kid(0, KDID) + kid(1, MSK_ID1)
msg, _ = mikey_msg(bytes(32), CSB, 1, ext1, msk_key_data(MSK1, 1, 100), MSK_RAND, [BMSC, btid2])
mbms("MSK Update before the NAF derivation of the BM-SC", 1, msg, None, "6985")
naf("NAF Derivation Mode for the BM-SC", ks2, rand2, BMSC_NAF)
muk = kdf(ks2, 0x01, b"gba-u", rand2, IMPI, BMSC_NAF)
msg, _ = mikey_msg(muk, CSB, 1, ext1, msk_key_data(MSK1, 1, 100), MSK_RAND, [BMSC, btid2], mac_ok=False)
mbms("MSK Update, a wrong MAC", 1, msg, None, "9862")
msg1, _ = mikey_msg(muk, CSB, 1, ext1, msk_key_data(MSK1, 1, 100), MSK_RAND, [BMSC, btid2])
mbms("MSK Update Mode", 1, msg1, b"\x53\x01\xdb")
read_record_ef("EF.MUK: the MUK ID and the timestamp", 0x6FD8, 1, muk_rec(btid2, 1))
read_record_ef("EF.MSK: the MSK ID", 0x6FD7, 1, msk_rec([(MSK_ID1, 0)]))
mbms("MSK Update replayed", 1, msg1, None, "9865")


def mtk_msg(msk, mtk_id, ts, mtk, salt, mac_ok=True, msk_id=MSK_ID1):
    ext = kid(0, KDID) + kid(1, msk_id) + kid(2, mtk_id.to_bytes(2, "big"))
    m, _ = mikey_msg(msk, CSB, ts, ext, mtk_key_data(mtk, salt), mac_ok=mac_ok)
    return m


MTK, MTK_SALT = bytes(range(0x80, 0x90)), bytes(range(0x90, 0x9E))
mbms("MTK Generation Mode", 2, mtk_msg(MSK1, 5, 7, MTK, MTK_SALT), b"\x53" + lv(b"\xdb" + MTK + MTK_SALT))
read_record_ef("EF.MSK: the timestamp of the MTK message", 0x6FD7, 1, msk_rec([(MSK_ID1, 7)]))
mbms("MTK ID not above SEQl", 2, mtk_msg(MSK1, 5, 8, MTK, MTK_SALT), None, "9865")
mbms("MTK ID above SEQu", 2, mtk_msg(MSK1, 101, 8, MTK, MTK_SALT), None, "9865")
mbms("MTK, a wrong MAC", 2, mtk_msg(MSK1, 6, 8, MTK, MTK_SALT, mac_ok=False), None, "9862")
mbms("MTK of an unknown MSK", 2, mtk_msg(MSK1, 6, 8, MTK, MTK_SALT, msk_id=bytes.fromhex("00010009")), None, "6a88")
MTK2 = bytes(range(0xA0, 0xB0))
mbms("MTK ID 6", 2, mtk_msg(MSK1, 6, 9, MTK2, MTK_SALT), b"\x53" + lv(b"\xdb" + MTK2 + MTK_SALT))

# a second MSK of the Key Group, the V bit: the verification message
MSK2, MSK_ID2 = bytes(range(0x70, 0x80)), bytes.fromhex("00010002")
ext2 = kid(0, KDID) + kid(1, MSK_ID2)
msg2, auth = mikey_msg(muk, CSB, 2, ext2, msk_key_data(MSK2, 1, 50), MSK_RAND, [BMSC, btid2], v=True)
ver = (bytes([0x01, 0x01, 0x05, 0x00]) + CSB + b"\x00\x01" + b"\x06\x02" + (2).to_bytes(4, "big") + b"\x09\x00"
       + len(btid2).to_bytes(2, "big") + btid2 + b"\x00\x01")
ver += hmac.new(auth, ver + BMSC + btid2 + (2).to_bytes(4, "big"), hashlib.sha1).digest()
mbms("MSK Update with the V bit: the verification message", 1, msg2, ber_tlv(0x53, b"\xdb" + ver))
read_record_ef("EF.MSK: two MSK IDs, the newer first", 0x6FD7, 1, msk_rec([(MSK_ID2, 0), (MSK_ID1, 9)]))
MTK3 = bytes(range(0xB0, 0xC0))
mbms("MTK of the second MSK", 2, mtk_msg(MSK2, 2, 10, MTK3, MTK_SALT, msk_id=MSK_ID2),
     b"\x53" + lv(b"\xdb" + MTK3 + MTK_SALT))

# a new bootstrapping and NAF derivation: the MUK of the old B-TID is no
# longer the last one generated; checked with the last MUK used
rand4 = bytes(range(0xD0, 0xE0))
ks4 = bootstrap("Bootstrapping Mode for a new MUK", useq, rand4)
btid4 = base64.b64encode(rand4) + b"@bsf.example.org"
step("SELECT EF.GBABP for MBMS", "00a4000c026fd6")
step("UPDATE BINARY EF.GBABP: the new B-TID", "00d60000" + lv(lv(rand4) + lv(btid4) + lv(life)).hex())
naf("NAF Derivation Mode for the BM-SC again", ks4, rand4, BMSC_NAF)
msg, _ = mikey_msg(muk, CSB, 3, ext1, msk_key_data(MSK1, 6, 100), MSK_RAND, [BMSC, btid2])
mbms("MSK Update under the last MUK used: key freshness failure", 1, msg, None, "9865")
msg, _ = mikey_msg(muk, CSB, 3, ext1, msk_key_data(MSK1, 6, 100), MSK_RAND, [BMSC, btid2], mac_ok=False)
mbms("the same with a wrong MAC", 1, msg, None, "9862")
msg, _ = mikey_msg(muk, CSB, 3, ext1, msk_key_data(MSK1, 6, 100), MSK_RAND, [BMSC, b"other@bsf.example.org"])
mbms("MSK Update with an unknown MUK", 1, msg, None, "6a88")
muk4 = kdf(ks4, 0x01, b"gba-u", rand4, IMPI, BMSC_NAF)
msg, _ = mikey_msg(muk4, CSB, 1, ext1, msk_key_data(MSK1, 6, 100), MSK_RAND, [BMSC, btid4])
mbms("MSK Update with the new MUK, its timestamp from 1", 1, msg, b"\x53\x01\xdb")
read_record_ef("EF.MUK: the new MUK ID", 0x6FD8, 1, muk_rec(btid4, 1))

# deletion
mbms("MSK Deletion Mode", 3, KDID + MSK_ID1[:2], b"\x53\x01\xdb")
read_record_ef("EF.MSK: free", 0x6FD7, 1, b"\xff" * 20)
mbms("MSK Deletion again", 3, KDID + MSK_ID1[:2], None, "6a88")
mbms("MTK of a deleted MSK", 2, mtk_msg(MSK2, 3, 11, MTK3, MTK_SALT, msk_id=MSK_ID2), None, "6a88")
muk_id = b"\xa0" + lv(b"\x80" + lv(btid4) + b"\x82" + lv(BMSC))
mbms("MUK Deletion Mode", 4, muk_id, b"\x53\x01\xdb")
read_record_ef("EF.MUK: free", 0x6FD8, 1, b"\xff" * 100)
step("SELECT EF.GBABP after the MUK deletion", "00a4000c026fd6")
step("READ BINARY EF.GBABP: deleted", "00b0000003", "ffffff9000")
mbms("MUK Deletion again", 4, muk_id, None, "6a88")
step("NAF derivation without Ks", auth_cmd(b"\xde" + lv(NAF1) + lv(IMPI)), "6985")
mbms("MBMS, an unknown mode", 5, b"", None, "6a80")

# ------------------------------------- VGCS/VBS (TS 31.102 7.1.1.3, 7.1.2.2)
def vservice_id(group, vgcs):
    """Octets 2 to 5 of the Descriptive group or broadcast call reference
    (TS 24.008 10.5.1.9): the call reference, SF, AF 0, priority 0"""
    return ((group << 5) | (0x10 if vgcs else 0)).to_bytes(4, "big")


def group_bcd(digits):
    """A Group ID as EF.VGCS and EF.VBS store it (TS 31.102 4.2.73)"""
    nib = [int(c) for c in digits] + [15] * (8 - len(digits))
    return bytes(nib[i] | nib[i + 1] << 4 for i in range(0, 8, 2))


# TS 31.102 annex K
for gid, content, vbs, vgcs in (("00000000", "F0FFFFFF", "00000000", "00000010"),
                                ("00000001", "F1FFFFFF", "00000020", "00000030"),
                                ("00000123", "21F3FFFF", "00000F60", "00000F70"),
                                ("00012345", "2143F5FF", "00060720", "00060730"),
                                ("12345678", "21436587", "178C29C0", "178C29D0"),
                                ("99999999", "99999999", "BEBC1FE0", "BEBC1FF0"),
                                ("13452670", "31546207", "19A8AFC0", "19A8AFD0")):
    assert group_bcd(str(int(gid))).hex().upper() == content
    assert vservice_id(int(gid), False).hex().upper() == vbs
    assert vservice_id(int(gid), True).hex().upper() == vgcs


def a8v_test(v_ki, vstk_rand):
    """TS 34.108 8.1.3.1 on bit strings: EXPAND = '1111' || VSTK_RAND (36
    bits), EXP_RAND = EXPAND x 3 || '11111111', VSTK = V_Ki XOR EXP_RAND"""
    bits = "".join(format(b, "08b") for b in vstk_rand)[:36]
    expand = "1111" + bits
    exp_rand = int(expand * 3 + "11111111", 2).to_bytes(16, "big")
    return xor(v_ki, exp_rand)


def vgcs_cmd(group, vgcs, vk_id, vstk_rand):
    data = lv(vservice_id(group, vgcs)) + lv(bytes([vk_id])) + lv(vstk_rand)
    return bytes.fromhex("00880082") + lv(data) + b"\x00"


VKI_A1 = bytes(range(0x40, 0x50))
VKI_A2 = bytes(range(0x50, 0x60))
VKI_B1 = bytes(range(0x60, 0x70))
VSTK_RAND = bytes.fromhex("1234567890")  # 36 bits '123456789', the last four zero

step("SELECT ADF.USIM for VGCS/VBS", "00a4040c10" + USIM_AID.hex())
step("VGCS before any V_Ki", vgcs_cmd(12345678, True, 1, VSTK_RAND), "6a88")
step("VERIFY ADM for the V_Ki", "0020000a0831323334ffffffff")
step("SELECT MF for the V_Ki", "00a4000c023f00")
step("SELECT a026", "00a4000c02a026")
step("UPDATE RECORD 1 of a026: VGCS group 12345678",
     "00dc010426" + (b"\x01\x01" + group_bcd("12345678") + VKI_A1 + VKI_A2).hex())
step("UPDATE RECORD 2 of a026: VBS group 13452670",
     "00dc020426" + (b"\x01\x00" + group_bcd("13452670") + VKI_B1 + bytes(16)).hex())
step("SELECT ADF.USIM with the V_Ki", "00a4040c10" + USIM_AID.hex())
for name, group, vgcs, vk, key in (("VGCS, the first V_Ki", 12345678, True, 1, VKI_A1),
                                   ("VGCS, the second V_Ki", 12345678, True, 2, VKI_A2),
                                   ("VBS, the first V_Ki", 13452670, False, 1, VKI_B1)):
    step(name, vgcs_cmd(group, vgcs, vk, VSTK_RAND),
         (b"\xdb" + lv(a8v_test(key, VSTK_RAND))).hex() + "9000")
rnd2 = bytes.fromhex("fedcba9870")
step("VGCS, another VSTK_RAND", vgcs_cmd(12345678, True, 1, rnd2),
     (b"\xdb" + lv(a8v_test(VKI_A1, rnd2))).hex() + "9000")
step("VGCS group 1: listed, no V_Ki", vgcs_cmd(1, True, 1, VSTK_RAND), "6a88")
step("VGCS group 99999999: not in EF.VGCS", vgcs_cmd(99999999, True, 1, VSTK_RAND), "6a88")
step("VBS with the VGCS group 12345678", vgcs_cmd(12345678, False, 1, VSTK_RAND), "6a88")
step("VGCS with the VBS group 13452670", vgcs_cmd(13452670, True, 1, VSTK_RAND), "6a88")
step("VK_Id 3", vgcs_cmd(12345678, True, 3, VSTK_RAND), "6a80")
step("VSTK_RAND of more than 36 bits", vgcs_cmd(12345678, True, 1, bytes.fromhex("1234567891")), "6a80")
step("VSTK_RAND of 4 bytes", vgcs_cmd(12345678, True, 1, VSTK_RAND[:4]), "6700")
step("SELECT EF.UST", "00a4000c026f38")
ust = bytes.fromhex("000a000c21000083190810000000003e00")
step("READ BINARY EF.UST", "00b0000011", ust.hex() + "9000")
step("UPDATE BINARY EF.UST: no VBS security (service 65)", "00d6000801" + bytes([ust[8] & 0xFE]).hex())
step("VBS without service 65", vgcs_cmd(13452670, False, 1, VSTK_RAND), "9864")
step("VGCS still with services 57 and 64", vgcs_cmd(12345678, True, 1, VSTK_RAND),
     (b"\xdb" + lv(a8v_test(VKI_A1, VSTK_RAND))).hex() + "9000")
step("UPDATE BINARY EF.UST: service 65 again", "00d6000801" + ust[8:9].hex())
step("VBS again", vgcs_cmd(13452670, False, 1, VSTK_RAND),
     (b"\xdb" + lv(a8v_test(VKI_B1, VSTK_RAND))).hex() + "9000")
step("SELECT ADF.ISIM for VGCS", "00a4040c10" + ISIM_AID.hex())
step("ISIM: VGCS/VBS context not supported", vgcs_cmd(12345678, True, 1, VSTK_RAND), "9864")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command, response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
print("};")
