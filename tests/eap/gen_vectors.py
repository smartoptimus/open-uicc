#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/eap: the EAP clients of the ISIM of the test profile
(ETSI TS 102 310) with EAP-SIM (RFC 4186), EAP-AKA (RFC 4187) and EAP-AKA'
(RFC 9048), as an EAP server and a terminal see them.

The server's requests and the answers of the peer are worked out here from
the RFCs: MILENAGE (3GPP TS 35.206) on the AES of the Python package
'cryptography', the GSM conversion c2/c3 of TS 33.102 6.8.1.2, the FIPS
186-2 generator, the KDF of TS 33.402 A.2 and PRF' written out by hand.
The script first checks them against the test vectors of TS 35.208 (test
set 19), RFC 4186 Appendix A and RFC 9048 Appendix D.

    python3 tests/eap/gen_vectors.py > tests/eap/vectors.h
    clang-format -i tests/eap/vectors.h

ss_utils_random() is replaced by the test: call n (from 1) gives the bytes
n0 n1 n2 ... The peer asks for one value for each NONCE_MT and each AT_IV it
sends.
"""

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# the test profile: K, OPc of 3f00/a001 for the ISIM; IMSI of the USIM
K = bytes(range(16))
OPC = bytes(range(16, 32))
IMSI = "001010000000001"
ISIM_AID = bytes.fromhex("a0000000871004ffffffff8907090000")
REALM_WLAN = b"wlan.mnc001.mcc001.3gppnetwork.org"
REALM_EPC = b"nai.epc.mnc001.mcc001.3gppnetwork.org"

EAP_SIM, EAP_AKA, EAP_AKA_P = 18, 23, 50
AT_RAND, AT_AUTN, AT_RES, AT_AUTS, AT_PADDING, AT_NONCE_MT = 1, 2, 3, 4, 6, 7
AT_PERMANENT_ID_REQ, AT_MAC, AT_NOTIFICATION, AT_ANY_ID_REQ, AT_IDENTITY = 10, 11, 12, 13, 14
AT_VERSION_LIST, AT_SELECTED_VERSION, AT_FULLAUTH_ID_REQ, AT_COUNTER = 15, 16, 17, 19
AT_COUNTER_TOO_SMALL, AT_NONCE_S, AT_CLIENT_ERROR_CODE, AT_KDF_INPUT, AT_KDF = 20, 21, 22, 23, 24
AT_IV, AT_ENCR_DATA, AT_NEXT_PSEUDONYM, AT_NEXT_REAUTH_ID, AT_CHECKCODE = 129, 130, 132, 133, 134
AT_RESULT_IND, AT_BIDDING = 135, 136
ST_CHALLENGE, ST_AUTH_REJECT, ST_SYNC_FAILURE, ST_IDENTITY = 1, 2, 4, 5
ST_SIM_START, ST_SIM_CHALLENGE, ST_NOTIFICATION, ST_REAUTH, ST_CLIENT_ERROR = 10, 11, 12, 13, 14


# ------------------------------------------------------------- crypto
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
    out5 = xor(aes(k, xor(rot(xor(temp, opc), 96), c(8))), opc)
    o2, o3, o4 = out[0], out[1], out[2]
    return {"mac_a": out1[:8], "mac_s": out1[8:], "res": o2[8:], "ak": o2[:6], "ck": o3, "ik": o4,
            "ak_s": out5[:6]}


def gsm(res, ck, ik):
    """c2 and c3 of TS 33.102 6.8.1.2 for a RES of 8 bytes"""
    sres = xor(res[:4], res[4:8])
    kc = xor(xor(ck[:8], ck[8:]), xor(ik[:8], ik[8:]))
    return sres, kc


IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)


def sha1_g(c):
    """G(t, c) of FIPS 186-2 3.3: the SHA-1 compression of c padded with
    zeros, without the message padding"""
    w = list(struct.unpack(">16I", c + bytes(44)))
    for t in range(16, 80):
        x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]
        w.append(((x << 1) | (x >> 31)) & 0xFFFFFFFF)
    a, b, c_, d, e = IV
    for t in range(80):
        if t < 20:
            f, k = (b & c_) | (~b & d), 0x5A827999
        elif t < 40:
            f, k = b ^ c_ ^ d, 0x6ED9EBA1
        elif t < 60:
            f, k = (b & c_) | (b & d) | (c_ & d), 0x8F1BBCDC
        else:
            f, k = b ^ c_ ^ d, 0xCA62C1D6
        tmp = (((a << 5) | (a >> 27)) + (f & 0xFFFFFFFF) + e + k + w[t]) & 0xFFFFFFFF
        a, b, c_, d, e = tmp, a, ((b << 30) | (b >> 2)) & 0xFFFFFFFF, c_, d
    return b"".join(((h + v) & 0xFFFFFFFF).to_bytes(4, "big") for h, v in zip(IV, (a, b, c_, d, e)))


def prf(xkey, n):
    """FIPS 186-2 change notice 1 generator, XSEED_j = 0 (RFC 4187 7)"""
    out, x = b"", int.from_bytes(xkey, "big")
    while len(out) < n:
        w = sha1_g(x.to_bytes(20, "big"))
        out += w
        x = (1 + x + int.from_bytes(w, "big")) % (1 << 160)
    return out[:n]


def prf_prime(key, s, n):
    """PRF' of RFC 9048 3.4"""
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(key, t + s + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def ck_ik_prime(ck, ik, name, sqn_ak):
    """TS 33.402 A.2 with the KDF of TS 33.220 B.2"""
    s = b"\x20" + name + len(name).to_bytes(2, "big") + sqn_ak + b"\x00\x06"
    o = hmac.new(ck + ik, s, hashlib.sha256).digest()
    return o[:16], o[16:]


def cbc(key, iv, data, enc=True):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    o = c.encryptor() if enc else c.decryptor()
    return o.update(data) + o.finalize()


# ------------------------------------------------------------- self-checks
def selfcheck():
    # TS 35.208 test set 19 (also RFC 9048 Appendix D)
    k = bytes.fromhex("5122250214c33e723a5dd523fc145fc0")
    opc = bytes.fromhex("981d464c7c52eb6e5036234984ad0bcf")
    rand = bytes.fromhex("81e92b6c0ee0e12ebceba8d92a99dfa5")
    m = milenage(k, opc, rand, bytes.fromhex("16f3b3f70fc2"), bytes.fromhex("c3ab"))
    assert m["res"].hex() == "28d7b0f2a2ec3de5"
    assert m["ck"].hex() == "5349fbe098649f948f5d2e973a81c00f"
    assert m["ik"].hex() == "9744871ad32bf9bbd1dd5ce54e3e2e5a"
    autn = xor(bytes.fromhex("16f3b3f70fc2"), m["ak"]) + bytes.fromhex("c3ab") + m["mac_a"]
    assert autn.hex() == "bb52e91c747ac3ab2a5c23d15ee351d5"
    # RFC 9048 D case 1
    ckp, ikp = ck_ik_prime(m["ck"], m["ik"], b"WLAN", autn[:6])
    assert ckp.hex() == "0093962d0dd84aa5684b045c9edffa04"
    assert ikp.hex() == "ccfc230ca74fcc96c0a5d61164f5a76c"
    keys = prf_prime(ikp + ckp, b"EAP-AKA'" + b"0555444333222111", 208)
    assert keys[:16].hex() == "766fa0a6c317174b812d52fbcd11a179"
    assert keys[48:80].hex() == "cf83aa8bc7e0aced892acc98e76a9b2095b558c7795c7094715cb3393aa7d17a"
    assert keys[144:152].hex() == "f861703cd775590e"
    # RFC 4186 Appendix A
    x = prf(bytes.fromhex("e576d5ca332e9930018bf1baee2763c795b3c712"), 160)
    assert x[:16].hex() == "536e5ebc4465582aa6a8ec9986ebb620"
    assert x[96:104].hex() == "5949eab0fff69d52"
    assert prf(bytes.fromhex("863dc12032e08343c1a2308db48377f6801f58d4"), 8).hex() == "6263f614973895e1"


selfcheck()

# ------------------------------------------------------------- card side
calls = 0


def rand(n):
    """the next value of the test's ss_utils_random()"""
    global calls
    calls += 1
    return bytes(((calls << 4) | i) & 0xFF for i in range(n))


class Seq:
    """SEQ_MS of the card (TS 33.102 C.3.2, IND of 5 bits), shared by the
    USIM and the ISIM of the profile"""

    def __init__(self):
        self.seq = [0] * 32

    def sqn(self, ind=0):
        s = max(self.seq) + 1
        return ((s << 5) | ind).to_bytes(6, "big")

    def accept(self, sqn):
        v = int.from_bytes(sqn, "big")
        self.seq[v & 31] = v >> 5

    def sqn_ms(self, sqn):
        return ((max(self.seq) << 5) | (int.from_bytes(sqn, "big") & 31)).to_bytes(6, "big")


seqs = Seq()


def vector(sqn=None, amf=b"\x80\x00", rand_=None, mac_ok=True):
    sqn = sqn or seqs.sqn()
    r = rand_ or bytes((0x40 + i) & 0xFF for i in range(16))
    m = milenage(K, OPC, r, sqn, amf)
    mac = m["mac_a"] if mac_ok else xor(m["mac_a"], b"\x01" + bytes(7))
    return r, xor(sqn, m["ak"]) + amf + mac, m, sqn


# ------------------------------------------------------------- packets
def attr(t, v):
    """an attribute; v with its reserved or length bytes"""
    n = (2 + len(v) + 3) // 4 * 4
    return bytes([t, n // 4]) + v + bytes(n - 2 - len(v))


def attr16(t, v):
    return attr(t, v.to_bytes(2, "big"))


def attr_lv(t, v):
    return attr(t, len(v).to_bytes(2, "big") + v)


def packet(code, ident, typ, sub, attrs):
    body = bytes([typ, sub, 0, 0]) + b"".join(attrs)
    return bytes([code, ident]) + (len(body) + 4).to_bytes(2, "big") + body


def parse(pkt):
    out, pos = [], 8
    while pos < len(pkt):
        n = pkt[pos + 1] * 4
        out.append((pkt[pos], pkt[pos + 2:pos + n]))
        pos += n
    return out


class Keys:
    def __init__(self, typ):
        self.typ = typ

    def mac(self, data):
        if self.typ == EAP_AKA_P:
            return hmac.new(self.k_aut, data, hashlib.sha256).digest()[:16]
        return hmac.new(self.k_aut, data, hashlib.sha1).digest()[:16]


def with_mac(code, ident, typ, sub, attrs, keys, extra=b""):
    """the packet with AT_MAC last, over the packet and the extra data"""
    p = packet(code, ident, typ, sub, attrs + [attr(AT_MAC, bytes(18))])
    return p[:-16] + keys.mac(p + extra)


def encr(keys, attrs, iv):
    plain = b"".join(attrs)
    pad = -len(plain) % 16
    if pad:
        plain += bytes([AT_PADDING, pad // 4]) + bytes(pad - 2)
    return [attr(AT_IV, bytes(2) + iv), attr(AT_ENCR_DATA, bytes(2) + cbc(keys.k_encr, iv, plain))]


def full_keys(typ, identity, m=None, kc=b"", nonce_mt=b"", vlist=b"", name=b"", sqn_ak=b""):
    k = Keys(typ)
    if typ == EAP_AKA_P:
        ckp, ikp = ck_ik_prime(m["ck"], m["ik"], name, sqn_ak)
        x = prf_prime(ikp + ckp, b"EAP-AKA'" + identity, 208)
        k.k_encr, k.k_aut, k.k_re, k.msk, k.emsk = x[:16], x[16:48], x[48:80], x[80:144], x[144:208]
        return k
    if typ == EAP_SIM:
        k.mk = hashlib.sha1(identity + kc + nonce_mt + vlist + b"\x00\x01").digest()
    else:
        k.mk = hashlib.sha1(identity + m["ik"] + m["ck"]).digest()
    x = prf(k.mk, 160)
    k.k_encr, k.k_aut, k.msk, k.emsk = x[:16], x[16:32], x[32:96], x[96:160]
    return k


def reauth_keys(k, identity, counter, nonce_s):
    if k.typ == EAP_AKA_P:
        x = prf_prime(k.k_re, b"EAP-AKA' re-auth" + identity + counter.to_bytes(2, "big") + nonce_s, 128)
    else:
        x = prf(hashlib.sha1(identity + counter.to_bytes(2, "big") + nonce_s + k.mk).digest(), 128)
    k.msk, k.emsk = x[:64], x[64:]


# ------------------------------------------------------------- steps
steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp if isinstance(rsp, str) else rsp.hex()))


def auth(name, pkt, rsp_pkt=None, sw="9000"):
    """AUTHENTICATE (EVEN) with an EAP packet, P2 '00'"""
    step(name, bytes([0, 0x88, 0, 0, len(pkt)]) + pkt + b"\x00", (rsp_pkt or b"").hex() + sw)


def select(name, fid):
    step(name, "00a4000c02%04x" % fid)


def read(name, sfi, data):
    step(name, "00b0%02x00%02x" % (0x80 | sfi, len(data)), data.hex() + "9000")


def pad(v, n):
    return v + b"\xff" * (n - len(v))


def status(name, v):
    read(name, 2, bytes([v]))


def keys_file(k):
    return pad(b"\x80\x40" + k.msk + b"\x81\x40" + k.emsk, 0x84)


def ident_req(ident):
    return bytes([1, ident, 0, 5, 1])


def ident_rsp(ident, identity):
    return bytes([2, ident]) + (5 + len(identity)).to_bytes(2, "big") + b"\x01" + identity


SUCCESS = lambda i: bytes([3, i, 0, 4])  # noqa: E731
FAILURE = lambda i: bytes([4, i, 0, 4])  # noqa: E731


def curid(kind, identity):
    return pad(bytes([kind, len(identity)]) + identity, 0x80)


def reid(identity, counter):
    return pad(b"\x80" + bytes([len(identity)]) + identity + b"\x81\x02" + counter.to_bytes(2, "big"), 0x80)


step("SELECT ADF.ISIM", "00a4040c10" + ISIM_AID.hex())
step("AUTHENTICATE with an EAP packet outside a DF_EAP", "0088000005" + ident_req(1).hex() + "00", "6b00")
# in the ADF the contexts of TS 31.103 7.1.2: P2 '00' is none
step("AUTHENTICATE ODD outside a DF_EAP", "0089800007530501010005" + "01", "6b00")

# ===================================================================== EAP-AKA
AKA_ID = b"0" + IMSI.encode() + b"@" + REALM_WLAN
select("SELECT DF_EAP of EAP-AKA (5f40)", 0x5F40)
status("EF.EAPSTATUS: no authentication started", 0)
read("EF.PUId", 3, pad(b"0" + IMSI.encode(), 0x20))
read("EF.Realm", 0x12, pad(bytes([len(REALM_WLAN)]) + REALM_WLAN, 0x40))
auth("EAP-Request/Identity: the permanent identity", ident_req(1), ident_rsp(1, AKA_ID))
read("EF.CurID: the permanent identity", 0x10, curid(0, AKA_ID))

req = packet(1, 2, EAP_AKA, ST_IDENTITY, [attr(AT_PERMANENT_ID_REQ, bytes(2))])
rsp = packet(2, 2, EAP_AKA, ST_IDENTITY, [attr_lv(AT_IDENTITY, AKA_ID)])
auth("EAP-Request/AKA-Identity (AT_PERMANENT_ID_REQ)", req, rsp)
checkcode = hashlib.sha1(req + rsp).digest()

r, autn, m, sqn = vector()
k = full_keys(EAP_AKA, AKA_ID, m)
PSEUDONYM = b"w8w49PexCazWJ&xCIARmxuMKht5S1sxR"
REAUTH_ID = b"Y24fNSrz8BP274jOJaF17WfxI8YO7QX0@" + REALM_WLAN
iv_s = bytes(range(0xA0, 0xB0))
enc = encr(k, [attr_lv(AT_NEXT_PSEUDONYM, PSEUDONYM), attr_lv(AT_NEXT_REAUTH_ID, REAUTH_ID)], iv_s)
req = with_mac(1, 3, EAP_AKA, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn),
                                             attr(AT_RESULT_IND, bytes(2)), attr(AT_CHECKCODE, bytes(2) + checkcode)]
               + enc, k)
seqs.accept(sqn)
rsp = with_mac(2, 3, EAP_AKA, ST_CHALLENGE, [attr(AT_RES, (64).to_bytes(2, "big") + m["res"]),
                                             attr(AT_CHECKCODE, bytes(2) + checkcode), attr(AT_RESULT_IND, bytes(2))],
               k)
auth("EAP-Request/AKA-Challenge with AT_CHECKCODE, AT_RESULT_IND, identities", req, rsp)
status("EF.EAPSTATUS: authenticating", 1)
note = with_mac(1, 4, EAP_AKA, ST_NOTIFICATION, [attr16(AT_NOTIFICATION, 0x8000)], k)
auth("EAP-Request/AKA-Notification success (P bit 0, protected)", note,
     with_mac(2, 4, EAP_AKA, ST_NOTIFICATION, [], k))
auth("EAP-Success", SUCCESS(4))
status("EF.EAPSTATUS: authenticated", 2)
read("EF.EAPKEYS: MSK, EMSK", 1, keys_file(k))
read("EF.Ps: the pseudonym", 4, pad(PSEUDONYM, 0x40))
read("EF.ReID: re-authentication identity, counter 0", 0x11, reid(REAUTH_ID, 0))
auth("EAP-Success again: silently ignored", SUCCESS(5), sw="6200")

# fast re-authentication
auth("EAP-Request/Identity: the re-authentication identity", ident_req(6), ident_rsp(6, REAUTH_ID))
read("EF.CurID: the re-authentication identity", 0x10, curid(2, REAUTH_ID))
nonce_s = bytes(range(0x30, 0x40))
iv_s = bytes(range(0xB0, 0xC0))
req = with_mac(1, 7, EAP_AKA, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 1), attr(AT_NONCE_S, bytes(2) + nonce_s)], iv_s), k)
iv_p = rand(16)
rsp = with_mac(2, 7, EAP_AKA, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 1)], iv_p), k, nonce_s)
auth("EAP-Request/AKA-Reauthentication, counter 1", req, rsp)
reauth_keys(k, REAUTH_ID, 1, nonce_s)
auth("EAP-Success after the re-authentication", SUCCESS(8))
read("EF.EAPKEYS: the keys of the re-authentication", 1, keys_file(k))
read("EF.ReID: counter 1", 0x11, reid(REAUTH_ID, 1))
req = with_mac(1, 9, EAP_AKA, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 1), attr(AT_NONCE_S, bytes(2) + nonce_s)], iv_s), k)
iv_p = rand(16)
rsp = with_mac(2, 9, EAP_AKA, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 1), attr(AT_COUNTER_TOO_SMALL, bytes(2))], iv_p),
               k, nonce_s)
auth("EAP-Request/AKA-Reauthentication, the same counter: AT_COUNTER_TOO_SMALL", req, rsp)
auth("EAP-Success: no keys, silently ignored", SUCCESS(10), sw="6200")
req = with_mac(1, 11, EAP_AKA, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 2), attr(AT_NONCE_S, bytes(2) + nonce_s)], iv_s), k)
bad = req[:-1] + bytes([req[-1] ^ 1])
auth("EAP-Request/AKA-Reauthentication with a wrong AT_MAC: client error", bad,
     packet(2, 11, EAP_AKA, ST_CLIENT_ERROR, [attr16(AT_CLIENT_ERROR_CODE, 0)]))

# errors of the challenge
r, autn, m, sqn = vector()
k2 = full_keys(EAP_AKA, AKA_ID, m)
auth("EAP-Response/Identity of the terminal", ident_rsp(12, AKA_ID))
req = with_mac(1, 13, EAP_AKA, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn)], k2)
bad = req[:-1] + bytes([req[-1] ^ 1])
seqs.accept(sqn)
auth("EAP-Request/AKA-Challenge with a wrong AT_MAC: client error", bad,
     packet(2, 13, EAP_AKA, ST_CLIENT_ERROR, [attr16(AT_CLIENT_ERROR_CODE, 0)]))
r, autn, m, sqn = vector(sqn=sqn)
req = with_mac(1, 14, EAP_AKA, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn)], k2)
ms = milenage(K, OPC, r, seqs.sqn_ms(sqn), bytes(2))
auts = xor(seqs.sqn_ms(sqn), ms["ak_s"]) + ms["mac_s"]
auth("EAP-Request/AKA-Challenge with an old SQN: AKA-Synchronization-Failure", req,
     packet(2, 14, EAP_AKA, ST_SYNC_FAILURE, [attr(AT_AUTS, auts)]))
r, autn, m, sqn = vector(mac_ok=False)
req = with_mac(1, 15, EAP_AKA, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn)], k2)
auth("EAP-Request/AKA-Challenge with a wrong MAC in AUTN: AKA-Authentication-Reject", req,
     packet(2, 15, EAP_AKA, ST_AUTH_REJECT, []))
r, autn, m, sqn = vector()
k2 = full_keys(EAP_AKA, AKA_ID, m)
req = with_mac(1, 16, EAP_AKA, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn),
                                              attr16(AT_BIDDING, 0x8000)], k2)
seqs.accept(sqn)
auth("EAP-Request/AKA-Challenge with AT_BIDDING (D): AKA-Authentication-Reject, the ISIM has EAP-AKA'", req,
     packet(2, 16, EAP_AKA, ST_AUTH_REJECT, []))
auth("EAP-Request/AKA-Notification failure before the challenge (P bit 1)",
     packet(1, 17, EAP_AKA, ST_NOTIFICATION, [attr16(AT_NOTIFICATION, 0x4000)]),
     packet(2, 17, EAP_AKA, ST_NOTIFICATION, []))
auth("EAP-Failure", FAILURE(18), sw="9862")
status("EF.EAPSTATUS: held", 3)
auth("EAP-Request of another method (MD5): silently ignored", bytes([1, 19, 0, 6, 4, 0]), sw="6200")
auth("EAP-Request with a wrong length", bytes([1, 20, 0, 9, 1]), sw="6a80")

# ===================================================================== EAP-AKA'
AKAP_ID = b"6" + IMSI.encode() + b"@" + REALM_EPC
step("SELECT ADF.ISIM", "00a4040c10" + ISIM_AID.hex())
select("SELECT DF_EAP of EAP-AKA' (5f41)", 0x5F41)
auth("EAP-Request/Identity: the permanent identity", ident_req(1), ident_rsp(1, AKAP_ID))
NAME = b"WLAN"
r, autn, m, sqn = vector()
kin = attr_lv(AT_KDF_INPUT, NAME)
req = with_mac(1, 2, EAP_AKA_P, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn), kin,
                                               attr16(AT_KDF, 2), attr16(AT_KDF, 1)],
               full_keys(EAP_AKA_P, AKAP_ID, m, name=NAME, sqn_ak=autn[:6]))
auth("EAP-Request/AKA'-Challenge with AT_KDF 2, 1: the peer asks for KDF 1", req,
     packet(2, 2, EAP_AKA_P, ST_CHALLENGE, [attr16(AT_KDF, 1)]))
k = full_keys(EAP_AKA_P, AKAP_ID, m, name=NAME, sqn_ak=autn[:6])
req = with_mac(1, 3, EAP_AKA_P, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn), kin,
                                               attr16(AT_KDF, 1), attr16(AT_KDF, 2), attr16(AT_KDF, 1),
                                               attr(AT_CHECKCODE, bytes(2))], k)
seqs.accept(sqn)
rsp = with_mac(2, 3, EAP_AKA_P, ST_CHALLENGE, [attr(AT_RES, (64).to_bytes(2, "big") + m["res"]),
                                               attr(AT_CHECKCODE, bytes(2))], k)
auth("EAP-Request/AKA'-Challenge with AT_KDF 1, 2, 1: AT_RES, HMAC-SHA-256", req, rsp)
auth("EAP-Success", SUCCESS(4))
read("EF.EAPKEYS: MSK, EMSK of EAP-AKA'", 1, keys_file(k))
r, autn, m, sqn = vector(amf=b"\x00\x00")
req = with_mac(1, 5, EAP_AKA_P, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn), kin,
                                               attr16(AT_KDF, 1)], k)
auth("EAP-Request/AKA'-Challenge without the AMF separation bit: Authentication-Reject", req,
     packet(2, 5, EAP_AKA_P, ST_AUTH_REJECT, []))
req = with_mac(1, 6, EAP_AKA_P, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn), kin,
                                               attr16(AT_KDF, 3)], k)
auth("EAP-Request/AKA'-Challenge without KDF 1: Authentication-Reject", req,
     packet(2, 6, EAP_AKA_P, ST_AUTH_REJECT, []))

# ODD AUTHENTICATE: the challenge in two blocks, the answer in a '53' object
r, autn, m, sqn = vector()
auth("EAP-Response/Identity of the terminal", ident_rsp(7, AKAP_ID))
k = full_keys(EAP_AKA_P, AKAP_ID, m, name=NAME, sqn_ak=autn[:6])
req = with_mac(1, 8, EAP_AKA_P, ST_CHALLENGE, [attr(AT_RAND, bytes(2) + r), attr(AT_AUTN, bytes(2) + autn), kin,
                                               attr16(AT_KDF, 1)], k)
seqs.accept(sqn)
obj = b"\x53" + bytes([len(req)]) + req
step("AUTHENTICATE ODD, first block", "00898000%02x" % 40 + obj[:40].hex(), "63f1")
step("AUTHENTICATE ODD, retransmit the first block", "00894000%02x" % 40 + obj[:40].hex(), "63f1")
step("AUTHENTICATE ODD, next (last) block", "00890000%02x" % (len(obj) - 40) + obj[40:].hex(), "62f3")
rsp = with_mac(2, 8, EAP_AKA_P, ST_CHALLENGE, [attr(AT_RES, (64).to_bytes(2, "big") + m["res"])], k)
robj = b"\x53" + bytes([len(rsp)]) + rsp
step("AUTHENTICATE ODD, first block of the answer (20 bytes)", "0089a00014", robj[:20].hex() + "62f1")
step("AUTHENTICATE ODD, retransmit it", "0089600014", robj[:20].hex() + "62f1")
step("AUTHENTICATE ODD, next block of the answer", "0089200000", robj[20:].hex() + "9000")
step("AUTHENTICATE ODD, no more answer", "0089200000", "6985")
obj = b"\x53" + bytes([4]) + SUCCESS(9)
step("AUTHENTICATE ODD with EAP-Success", "0089800006" + obj.hex(), "62f3")
step("AUTHENTICATE ODD, the answer: none", "0089a00000", "9000")
read("EF.EAPKEYS: the keys of the ODD exchange", 1, keys_file(k))

# ===================================================================== EAP-SIM
SIM_ID = b"1" + IMSI.encode() + b"@" + REALM_WLAN
step("SELECT ADF.ISIM", "00a4040c10" + ISIM_AID.hex())
select("SELECT DF_EAP of EAP-SIM (5f30)", 0x5F30)
auth("EAP-Request/Identity: the permanent identity", ident_req(1), ident_rsp(1, SIM_ID))
vlist = b"\x00\x01"
req = packet(1, 2, EAP_SIM, ST_SIM_START, [attr_lv(AT_VERSION_LIST, vlist), attr(AT_FULLAUTH_ID_REQ, bytes(2))])
nonce_mt = rand(16)
rsp = packet(2, 2, EAP_SIM, ST_SIM_START, [attr(AT_NONCE_MT, bytes(2) + nonce_mt), attr16(AT_SELECTED_VERSION, 1),
                                           attr_lv(AT_IDENTITY, SIM_ID)])
auth("EAP-Request/SIM-Start (AT_FULLAUTH_ID_REQ)", req, rsp)
rands = [bytes([0x10 * (i + 1) + j for j in range(16)]) for i in range(3)]
sres, kc = b"", b""
for rr in rands:
    mm = milenage(K, OPC, rr)
    s_, c_ = gsm(mm["res"], mm["ck"], mm["ik"])
    sres, kc = sres + s_, kc + c_
k = full_keys(EAP_SIM, SIM_ID, kc=kc, nonce_mt=nonce_mt, vlist=vlist)
REAUTH_SIM = b"sim-reauth-1@" + REALM_WLAN
enc = encr(k, [attr_lv(AT_NEXT_REAUTH_ID, REAUTH_SIM)], bytes(range(0xC0, 0xD0)))
req = with_mac(1, 3, EAP_SIM, ST_SIM_CHALLENGE, [attr(AT_RAND, bytes(2) + b"".join(rands))] + enc, k, nonce_mt)
rsp = with_mac(2, 3, EAP_SIM, ST_SIM_CHALLENGE, [], k, sres)
auth("EAP-Request/SIM-Challenge with three RANDs", req, rsp)
auth("EAP-Success", SUCCESS(4))
read("EF.EAPKEYS: MSK, EMSK of EAP-SIM", 1, keys_file(k))
read("EF.ReID of EAP-SIM", 0x11, reid(REAUTH_SIM, 0))
req = packet(1, 5, EAP_SIM, ST_SIM_START, [attr_lv(AT_VERSION_LIST, vlist), attr(AT_ANY_ID_REQ, bytes(2))])
auth("EAP-Request/SIM-Start (AT_ANY_ID_REQ): the re-authentication identity, no nonce", req,
     packet(2, 5, EAP_SIM, ST_SIM_START, [attr_lv(AT_IDENTITY, REAUTH_SIM)]))
nonce_s = bytes(range(0x50, 0x60))
req = with_mac(1, 6, EAP_SIM, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 1), attr(AT_NONCE_S, bytes(2) + nonce_s)],
                                               bytes(range(0xD0, 0xE0))), k)
iv_p = rand(16)
rsp = with_mac(2, 6, EAP_SIM, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 1)], iv_p), k, nonce_s)
auth("EAP-Request/SIM-Reauthentication", req, rsp)
reauth_keys(k, REAUTH_SIM, 1, nonce_s)
auth("EAP-Success after the re-authentication", SUCCESS(7))
read("EF.EAPKEYS: the keys of the EAP-SIM re-authentication", 1, keys_file(k))
req = packet(1, 8, EAP_SIM, ST_SIM_START, [attr_lv(AT_VERSION_LIST, b"\x00\x02")])
auth("EAP-Request/SIM-Start without version 1: client error 2", req,
     packet(2, 8, EAP_SIM, ST_CLIENT_ERROR, [attr16(AT_CLIENT_ERROR_CODE, 2)]))

# the state of the client after a reset of the card
step("card reset", "reset", "")
step("SELECT ADF.ISIM", "00a4040c10" + ISIM_AID.hex())
select("SELECT DF_EAP of EAP-SIM (5f30)", 0x5F30)
auth("EAP-Request/Identity after a reset: the re-authentication identity", ident_req(1), ident_rsp(1, REAUTH_SIM))
req = with_mac(1, 2, EAP_SIM, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 2), attr(AT_NONCE_S, bytes(2) + nonce_s)],
                                               bytes(range(0xD0, 0xE0))), k)
iv_p = rand(16)
rsp = with_mac(2, 2, EAP_SIM, ST_REAUTH, encr(k, [attr16(AT_COUNTER, 2)], iv_p), k, nonce_s)
auth("EAP-Request/SIM-Reauthentication with the keys kept in a017", req, rsp)

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset), response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
print("};")
