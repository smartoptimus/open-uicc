#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/scp11: Secure Channel Protocol '11' (GlobalPlatform Card
Specification v2.3 Amendment F v1.4) as an off-card entity sees it.

The ISD gets its keys for SCP11 in an SCP02 session (KVN 20, security level
01): PK.CA-KLOC.ECDSA (KID '10'), SK.SD.ECKA for SCP11a (KID '11') and for
SCP11b (KID '13'), all on P-256 (key parameter reference '00'), the private
keys ciphered with the DEK session key; then its certificate store, CA
identifiers and an allowlist by STORE DATA in the BER-TLV format. SCP11b
(INTERNAL AUTHENTICATE) and SCP11a (PERFORM SECURITY OPERATION, MUTUAL
AUTHENTICATE) open sessions with SCP03 secure messaging on the keys of the
key agreement (ECKA of BSI TR-03111, the key derivation of ANSI X9.63 with
SHA-256, the receipt with AES-CMAC). The owner of the ISD is its Issuer
Identification Number ('894901' in the profile), that of an application its
Application Provider Identifier ('5F20' in the 'B6' of its install
parameters).

The answers are worked out here from the specifications with the AES, DES
and CMAC of the Python package 'cryptography' and the curve arithmetic
below, not with the card's code.

    python3 -I tests/scp11/gen_vectors.py > tests/scp11/vectors.h
    clang-format -i tests/scp11/vectors.h

ss_utils_random() is replaced by the test: call n (from 1) gives the bytes
n0 n1 n2 ... The card asks for one value at each SCP02 INITIALIZE UPDATE
(card challenge) and one for each ephemeral key pair of SCP11a and SCP11b.
"""

import hashlib
import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.cmac import CMAC  # noqa: E402

ISD = bytes.fromhex("a000000151000000")
KEYS20 = bytes.fromhex("404142434445464748494a4b4c4d4e4f")
SD_ELF = bytes.fromhex("a0000001515350")
SD_MODULE = bytes.fromhex("a000000151535041")
APP = bytes.fromhex("a00000015153443111")
IIN = bytes.fromhex("894901")
ICCID = bytes.fromhex("00112233445566778899")
APID = b"APP-PROVIDER"
CA_KLOC = b"CA-KLOC-1"
CA_KLCC = b"CA-KLCC-1"
# card recognition data of the card (GP H.2; SCP11 "i" '0B', Amendment F 4.2)
CRD = bytes.fromhex("734906072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03"
                    "640b06092a864886fc6b040370640b06092a864886fc6b040235640b06092a864886fc6b04110b")

# ------------------------------------------------------------- P-256 (SEC 2 2.4.2; FIPS 186-4 D.1.2.3)
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] + A) * pow(2 * p1[1], -1, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return (x, (lam * (p1[0] - x) - p1[1]) % P)


def ec_mul(k, pt=G):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return r


def enc(pt):
    """uncompressed point (TR-03111 3.1.1)"""
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def pub(d):
    return enc(ec_mul(d))


def ecka(d, q):
    """ECKA (TR-03111 4.3.1): x of [d]Q (cofactor 1)"""
    return ec_mul(d, (int.from_bytes(q[1:33], "big"), int.from_bytes(q[33:], "big")))[0].to_bytes(32, "big")


def ecdsa(d, msg, k):
    """ECDSA with SHA-256 (TR-03111 4.2.1.1), r || s"""
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    r = ec_mul(k)[0] % N
    s = pow(k, -1, N) * (e + r * d) % N
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def x963(z, info, length):
    """the key derivation function of ANSI X9.63 (TR-03111 4.3.3) with
    SHA-256"""
    out = b""
    i = 1
    while len(out) < length:
        out += hashlib.sha256(z + i.to_bytes(4, "big") + info).digest()
        i += 1
    return out[:length]


# the keys of the test
D_CA = 0x1c9a2b7e9f3c55a0b6d4e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6
D_CA2 = 0x2d8b3c6f8e2b44b1a7c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1
D_KA = 0x3e7c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80912
D_SD_A = 0x4f6d5e4f3e2d1c0b0a99887766554433221100ffeeddccbbaa99887766554433
D_SD_B = 0x5a5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c
D_OCE = 0x6b4f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d
D_OCE2 = 0x7c3f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5e
D_OCE3 = 0x0d2e91a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6f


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
    return bytes(((calls << 4) | (i & 15)) & 0xFF for i in range(length))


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


scp02_seq = 0


def isd_session():
    """a new SCP02 session on the ISD; the sequence counter counts them"""
    global scp02_seq
    s = Scp02(scp02_seq.to_bytes(2, "big"), bytes.fromhex("0102030405060708"))
    scp02_seq += 1
    s.open()
    return s


# ------------------------------------------------------------- AES, SCP03 secure messaging
def cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def aes(key, data, icv=bytes(16)):
    c = Cipher(algorithms.AES(key), modes.CBC(icv)).encryptor()
    return c.update(data) + c.finalize()


def pad16(data):
    data += b"\x80"
    return data + b"\0" * (-len(data) % 16)


class Sm:
    """secure messaging of SCP03 (Amendment D 6.2) on the session keys of
    SCP11; the receipt the first MAC chaining value (Amendment F 5.3.2);
    level: b1 C-MAC, b2 C-DECRYPTION, b5 R-MAC, b6 R-ENCRYPTION"""

    def __init__(self, s_enc, s_mac, s_rmac, s_dek, receipt, level):
        self.s_enc, self.s_mac, self.s_rmac, self.s_dek = s_enc, s_mac, s_rmac, s_dek
        self.mcv, self.level, self.counter = receipt, level, 0

    def icv(self, response):
        block = bytes([0x80 if response else 0]) + bytes(11) + self.counter.to_bytes(4, "big")
        c = Cipher(algorithms.AES(self.s_enc), modes.ECB()).encryptor()
        return c.update(block) + c.finalize()

    def wrap(self, ins, p1, p2, data, cla=0x80):
        if self.level & 0x02:
            self.counter += 1
            if data:
                data = aes(self.s_enc, pad16(data), self.icv(False))
        hdr = bytes([cla | 0x04, ins, p1, p2, len(data) + 8])
        self.mcv = cmac(self.s_mac, self.mcv + hdr + data)
        return hdr + data + self.mcv[:8]

    def rsp(self, data, sw="9000"):
        """the response the card gives: R-ENCRYPTION of the data, the R-MAC
        over it and the status word"""
        sw = bytes.fromhex(sw)
        if sw[0] != 0x90 and sw[0] not in (0x62, 0x63):
            return sw.hex()
        if self.level & 0x20 and data:
            data = aes(self.s_enc, pad16(data), self.icv(True))
        if self.level & 0x10:
            data += cmac(self.s_rmac, self.mcv + data + sw)[:8]
        return (data + sw).hex()

    def encrypt(self, key):
        """a key ciphered with the S-DEK (AES-CBC, zero ICV)"""
        return aes(self.s_dek, key)


steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp))


# ------------------------------------------------------------- coding
def ber_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, value):
    t = tag.to_bytes(2, "big") if tag > 0xFF else bytes([tag])
    return t + ber_len(len(value)) + value


def lv(v):
    return bytes([len(v)]) + v


def install_data(elf, module, aid, priv, params=b"\xc9\x00"):
    """INSTALL [for install] data: load file, module, application,
    privileges, install parameters, no token"""
    return lv(elf) + lv(module) + lv(aid) + lv(priv) + lv(params) + b"\0"


def put_key(kvn, comps):
    """the key data field of an asymmetric key (GP 11.8.2.3.3): the
    components (key type, BER length, value), no key check value"""
    return bytes([kvn]) + b"".join(bytes([t]) + ber_len(len(v)) + v for t, v in comps) + b"\0"


def cert(csn, ca, subject, usage, q, signer, k, bf20=None, extra=b""):
    """a GP certificate (Amendment F table 6-1): the signature (ECDSA with
    SHA-256 of signer) over the TLVs before it (table 6-2)"""
    body = (tlv(0x93, csn) + tlv(0x42, ca) + tlv(0x5F20, subject) + tlv(0x95, usage)
            + tlv(0x5F25, bytes.fromhex("20260101")) + tlv(0x5F24, bytes.fromhex("20361231"))
            + (tlv(0xBF20, bf20) if bf20 is not None else b"") + extra
            + tlv(0x7F49, tlv(0xB0, q) + tlv(0xF0, b"\x00")))
    return tlv(0x7F21, body + tlv(0x5F37, ecdsa(signer, body, k)))


def crt(p, kuq=0x34, length=16, host=None, klcc=None):
    """the Control Reference Template of MUTUAL or INTERNAL AUTHENTICATE
    (tables 7-15, 7-21): SCP '11' and its parameter p"""
    return tlv(0xA6, tlv(0x90, bytes([0x11, p])) + tlv(0x95, bytes([kuq])) + tlv(0x80, b"\x88")
               + tlv(0x81, bytes([length])) + (tlv(0x84, host) if host else b"") + (tlv(0x42, klcc) if klcc else b""))


def level_of(kuq):
    """the Security Level of a Key Usage Qualifier (tables 4-3, 4-4)"""
    return {0x34: 0x11, 0x3C: 0x33}[kuq]


def authenticate(name, ins, p1, p2, pk_sd, d_eoce, a6, second, info_tail=b"", cla=0x80, via=None, fails=None):
    """MUTUAL or INTERNAL AUTHENTICATE: the card's ephemeral key pair from
    its next random value, ShSee || ShSss (SCP11a) or ShSee || ShSes
    (SCP11b), the KeyData of X9.63 (table 7-16), the receipt (table 7-17);
    the session in SCP03 secure messaging"""
    if fails:
        data = a6 + tlv(0x5F49, pub(0x1234))
        apdu = bytes([cla, ins, p1, p2, len(data)]) + data
        step(name, ("sc:" + via.hex() + ":" + apdu.hex()) if via else apdu, fails)
        return None
    kuq = a6[a6.index(b"\x95\x01") + 2]
    length = a6[a6.index(b"\x81\x01") + 2]
    epk_oce = pub(d_eoce)
    d_esd = int.from_bytes(rand(32), "big")
    epk_sd = pub(d_esd)
    z = ecka(d_eoce, epk_sd) + second(d_eoce, pk_sd)
    kd = x963(z, bytes([kuq, 0x88, length]) + info_tail, 5 * length)
    keys = [kd[i * length:(i + 1) * length] for i in range(5)]
    data = a6 + tlv(0x5F49, epk_oce)
    receipt = cmac(keys[0], data + tlv(0x5F49, epk_sd))
    apdu = bytes([cla, ins, p1, p2, len(data)]) + data
    step(name, ("sc:" + via.hex() + ":" + apdu.hex()) if via else apdu,
         (tlv(0x5F49, epk_sd) + tlv(0x86, receipt)).hex() + "9000")
    return Sm(keys[1], keys[2], keys[3], keys[4], receipt, level_of(kuq))


def store(s, data, p1=0x90, p2=0x00):
    """STORE DATA in the BER-TLV format"""
    return s.wrap(0xE2, p1, p2, data)


def a6_key(kid, kvn):
    return tlv(0xA6, tlv(0x83, bytes([kid, kvn])))


PK_CA = pub(D_CA)
PK_CA2 = pub(D_CA2)
PK_SD_A = pub(D_SD_A)
PK_SD_B = pub(D_SD_B)
CERT_SD = cert(b"\x51", CA_KLCC, b"CARD-1", b"\x00\x80", PK_SD_A, D_CA, 0x1111)
CERT_KA_KLCC = cert(b"\x52", CA_KLCC, b"KA-KLCC", b"\x82", pub(D_KA), D_CA, 0x1212)
CERT_SD_B = cert(b"\x53", b"KA-KLCC", b"CARD-1", b"\x00\x80", PK_SD_B, D_KA, 0x1313)
# the OCE of the owner of the ISD (its IIN), another OCE
CERT_OCE = cert(b"\x01\x01", CA_KLOC, IIN, b"\x00\x80", pub(D_OCE), D_CA, 0x2121)
CERT_OCE2 = cert(b"\x01\x02", CA_KLOC, b"OTHER", b"\x00\x80", pub(D_OCE2), D_CA, 0x2222)
# a chain: a Key Authority, the OCE under it
CERT_KA = cert(b"\x02\x01", CA_KLOC, b"KA-KLOC", b"\x82", pub(D_KA), D_CA, 0x2323)
CERT_OCE_KA = cert(b"\x02\x02", b"KA-KLOC", IIN, b"\x00\x80", pub(D_OCE3), D_KA, 0x2424)
# the OCE of the application's provider
CERT_OCE_APP = cert(b"\x03\x01", CA_KLOC, APID, b"\x00\x80", pub(D_OCE3), D_CA, 0x2525)
SIN_SDIN = lv(IIN) + lv(ICCID)

shsss = lambda d: lambda _e, pk: ecka(d, pk)  # noqa: E731  # SCP11a: the static key of the OCE
shses = lambda _e, pk: ecka(_e, pk)  # noqa: E731  # SCP11b: the ephemeral key of the OCE


# ------------------------------------------------------------- before the keys
step("SELECT ISD", "00a4040008" + ISD.hex(),
     tlv(0x6F, tlv(0x84, ISD) + tlv(0xA5, CRD + bytes.fromhex("9f6501ff"))).hex() + "9000")
step("GET DATA card data: SCP11 with i '0B'", "80ca006600", (bytes([0x66, len(CRD)]) + CRD).hex() + "9000")
step("GET DATA supported CA-KLOC identifiers: none", "80caff3300", "ff33009000")
step("GET DATA certificate store: no SK.SD.ECKA", (b"\x80\xca\xbf\x21" + lv(a6_key(0x11, 0x01))).hex(), "6a88")
step("INTERNAL AUTHENTICATE without SK.SD.ECKA",
     bytes([0x80, 0x88, 0x01, 0x13]) + lv(crt(0x00) + tlv(0x5F49, pub(D_OCE))), "6a88")
step("MUTUAL AUTHENTICATE without PERFORM SECURITY OPERATION",
     bytes([0x80, 0x82, 0x01, 0x11]) + lv(crt(0x01) + tlv(0x5F49, pub(D_OCE))), "6a88")

# ------------------------------------------------------------- the keys (SCP02 session)
s = isd_session()
step("PUT KEY PK.CA-KLOC.ECDSA (KID 10, KVN 01)",
     s.wrap(0xD8, 0x00, 0x10, put_key(0x01, [(0xB0, PK_CA), (0xF0, b"\x00")])), "019000")
step("PUT KEY PK.CA-KLOC.ECDSA again as a new key",
     s.wrap(0xD8, 0x00, 0x10, put_key(0x01, [(0xB0, PK_CA), (0xF0, b"\x00")])), "6a80")
step("PUT KEY a private key under KID 10",
     s.wrap(0xD8, 0x00, 0x10, put_key(0x02, [(0xB1, s.encrypt(D_SD_A.to_bytes(32, "big"))), (0xF0, b"\x00")])),
     "6a80")
step("PUT KEY a point not on the curve",
     s.wrap(0xD8, 0x00, 0x20, put_key(0x02, [(0xB0, PK_CA[:-1] + bytes([PK_CA[-1] ^ 1])), (0xF0, b"\x00")])),
     "6a80")
step("PUT KEY without the key parameter reference",
     s.wrap(0xD8, 0x00, 0x20, put_key(0x02, [(0xB0, PK_CA)])), "6a80")
step("PUT KEY on a curve the card does not have ('09')",
     s.wrap(0xD8, 0x00, 0x20, put_key(0x02, [(0xB0, PK_CA), (0xF0, b"\x09")])), "6a80")
step("PUT KEY replacing a key that is not there",
     s.wrap(0xD8, 0x05, 0x20, put_key(0x02, [(0xB0, PK_CA2), (0xF0, b"\x00")])), "6a88")
step("PUT KEY PK.CA-KLOC.ECDSA (KID 20, KVN 02)",
     s.wrap(0xD8, 0x00, 0x20, put_key(0x02, [(0xB0, PK_CA2), (0xF0, b"\x00")])), "029000")
step("PUT KEY SK.SD.ECKA for SCP11a (KID 11, KVN 01)",
     s.wrap(0xD8, 0x00, 0x11, put_key(0x01, [(0xB1, s.encrypt(D_SD_A.to_bytes(32, "big"))), (0xF0, b"\x00")])),
     "019000")
step("PUT KEY SK.SD.ECKA for SCP11b (KID 13, KVN 01)",
     s.wrap(0xD8, 0x00, 0x13, put_key(0x01, [(0xB1, s.encrypt(D_SD_B.to_bytes(32, "big"))), (0xF0, b"\x00")])),
     "019000")
# the key sets of the profile (as tests/applet has them), then the keys of
# SCP11 in the order they came: KID, KVN, key type, length (GP 11.3.3.1)
info = bytes.fromhex("c00401308810c00402308810c00403308810c00401208010c00402208010c00403208010"
                     "c00401408510c00402408810")
info += b"".join(tlv(0xC0, bytes([kid, kvn, t, n])) for kid, kvn, t, n in
                 ((0x10, 0x01, 0xB0, 65), (0x20, 0x02, 0xB0, 65), (0x11, 0x01, 0xB1, 32), (0x13, 0x01, 0xB1, 32)))
step("GET DATA key information: with the keys of SCP11", s.wrap(0xCA, 0x00, 0xE0, b""), tlv(0xE0, info).hex() + "9000")

# the certificate store of SK.SD.ECKA KID 11 (7.8), over two blocks
d = a6_key(0x11, 0x01) + tlv(0xBF21, CERT_SD)
step("STORE DATA certificate store of a key that is not there",
     store(s, a6_key(0x11, 0x05) + tlv(0xBF21, CERT_SD)), "6a88")
step("STORE DATA certificate store, block 0", store(s, d[:100], 0x10, 0x00))
step("STORE DATA certificate store, block 1 (last)", store(s, d[100:], 0x90, 0x01))
step("GET DATA certificate store of KID 11 KVN 01", s.wrap(0xCA, 0xBF, 0x21, a6_key(0x11, 0x01)),
     tlv(0xBF21, CERT_SD).hex() + "9000")
# a chain for KID 13: more than 256 bytes of response
d = a6_key(0x13, 0x01) + tlv(0xBF21, CERT_KA_KLCC + CERT_SD_B)
step("STORE DATA certificate store of KID 13 with a chain, block 0", store(s, d[:200], 0x10, 0x00))
step("STORE DATA certificate store of KID 13, block 1 (last)", store(s, d[200:], 0x90, 0x01))
step("GET DATA certificate store of KID 13 (with GET RESPONSE)", s.wrap(0xCA, 0xBF, 0x21, a6_key(0x13, 0x01)),
     tlv(0xBF21, CERT_KA_KLCC + CERT_SD_B).hex() + "9000")
# CA identifiers (7.10)
step("STORE DATA CA-KLOC identifier of KID 10 KVN 01",
     store(s, tlv(0xA6, tlv(0x42, CA_KLOC) + tlv(0x83, b"\x10\x01"))))
step("STORE DATA CA-KLCC identifier of KID 11 KVN 01",
     store(s, tlv(0xA6, tlv(0x80, b"\x01") + tlv(0x42, CA_KLCC) + tlv(0x83, b"\x11\x01"))))
step("STORE DATA CA-KLCC identifier of a PK.CA-KLOC.ECDSA",
     store(s, tlv(0xA6, tlv(0x80, b"\x01") + tlv(0x42, CA_KLCC) + tlv(0x83, b"\x10\x01"))), "6a80")
step("STORE DATA CA-KLOC identifier of a key that is not there",
     store(s, tlv(0xA6, tlv(0x42, CA_KLOC) + tlv(0x83, b"\x10\x07"))), "6a88")
step("GET DATA supported CA-KLOC identifiers",
     s.wrap(0xCA, 0xFF, 0x33, b""), tlv(0xFF33, tlv(0x42, CA_KLOC) + tlv(0x83, b"\x10\x01")).hex() + "9000")
step("GET DATA supported CA-KLCC identifiers",
     s.wrap(0xCA, 0xFF, 0x34, b""), tlv(0xFF34, tlv(0x42, CA_KLCC) + tlv(0x83, b"\x11\x01")).hex() + "9000")
step("GET DATA certificate store by the CA-KLCC identifier",
     s.wrap(0xCA, 0xBF, 0x21, tlv(0xA6, tlv(0x42, CA_KLCC))), tlv(0xBF21, CERT_SD).hex() + "9000")
step("GET DATA CA-KLOC KID and KVN (deprecated '0083')",
     s.wrap(0xCA, 0x00, 0x83, tlv(0xA6, tlv(0x42, CA_KLOC))), tlv(0x83, b"\x10\x01").hex() + "9000")
# an allowlist (7.9) of the PK.CA-KLOC.ECDSA KID 10: the OCE certificate and
# the Key Authority of the chain
step("STORE DATA allowlist with a counter outside SCP11c",
     store(s, a6_key(0x10, 0x01) + tlv(0x92, b"\x00\x01") + tlv(0x70, tlv(0x93, b"\x01\x01"))), "6a80")
step("STORE DATA allowlist of KID 10 KVN 01",
     store(s, a6_key(0x10, 0x01) + tlv(0x70, tlv(0x93, b"\x01\x01") + tlv(0x93, b"\x02\x01")
                                      + tlv(0x93, b"\x03\x01"))))

# ------------------------------------------------------------- SCP11b
step("SELECT ISD: the SCP02 session ends", "00a4040c08" + ISD.hex())
step("INTERNAL AUTHENTICATE with SCP11a in '90'",
     bytes([0x80, 0x88, 0x01, 0x13]) + lv(crt(0x01) + tlv(0x5F49, pub(D_OCE))), "6a80")
step("INTERNAL AUTHENTICATE with the key of SCP11a",
     bytes([0x80, 0x88, 0x01, 0x11]) + lv(crt(0x00) + tlv(0x5F49, pub(D_OCE))), "6a88")
step("INTERNAL AUTHENTICATE with Key Usage Qualifier '1C' (SCP11c only)",
     bytes([0x80, 0x88, 0x01, 0x13]) + lv(crt(0x00, kuq=0x1C) + tlv(0x5F49, pub(D_OCE))), "6a80")
step("INTERNAL AUTHENTICATE with HostID but no b3",
     bytes([0x80, 0x88, 0x01, 0x13]) + lv(crt(0x00, host=b"HOST") + tlv(0x5F49, pub(D_OCE))), "6a80")
step("INTERNAL AUTHENTICATE with an ePK.OCE.ECKA not on the curve",
     bytes([0x80, 0x88, 0x01, 0x13]) + lv(crt(0x00) + tlv(0x5F49, PK_CA[:-1] + bytes([PK_CA[-1] ^ 1]))), "6a80")
E1 = 0x0e1f2031425364758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd
t = authenticate("INTERNAL AUTHENTICATE (SCP11b, C-MAC and R-MAC)", 0x88, 0x01, 0x13, PK_SD_B, E1,
                 crt(0x00, kuq=0x34), shses)
step("SCP11b: GET DATA card data", t.wrap(0xCA, 0x00, 0x66, b""), t.rsp(bytes([0x66, len(CRD)]) + CRD))
step("SCP11b: GET STATUS needs AUTHENTICATED", t.wrap(0xF2, 0x80, 0x02, tlv(0x4F, b"")), t.rsp(b"", "6982"))
step("SCP11b: a command without C-MAC ends the session", "80ca006600", "6982")
step("GET DATA card data without a session", "80ca006600", (bytes([0x66, len(CRD)]) + CRD).hex() + "9000")
# with the host and card identifiers: SIN (the IIN) and SDIN (the CIN,
# the ICCID of EF 2FE2)
t = authenticate("INTERNAL AUTHENTICATE (SCP11b, HostID, encryption)", 0x88, 0x01, 0x13, PK_SD_B, E1 + 1,
                 crt(0x04, kuq=0x3C, host=b"HOST-1"), shses, lv(b"HOST-1") + SIN_SDIN)
step("SCP11b with encryption: GET DATA card data", t.wrap(0xCA, 0x00, 0x66, b""),
     t.rsp(bytes([0x66, len(CRD)]) + CRD))

# ------------------------------------------------------------- SCP11a
step("SELECT ISD: the SCP11b session ends", "00a4040c08" + ISD.hex())
step("PERFORM SECURITY OPERATION: a certificate signed by another key",
     bytes([0x80, 0x2A, 0x01, 0x10]) + lv(cert(b"\x01\x01", CA_KLOC, IIN, b"\x00\x80", pub(D_OCE), D_CA2, 0x31)),
     "6600")
step("PERFORM SECURITY OPERATION: a certificate not in the allowlist",
     bytes([0x80, 0x2A, 0x01, 0x10]) + lv(cert(b"\x01\x09", CA_KLOC, IIN, b"\x00\x80", pub(D_OCE), D_CA, 0x32)),
     "6640")
step("PERFORM SECURITY OPERATION: with 'BF20'",
     bytes([0x80, 0x2A, 0x01, 0x10])
     + lv(cert(b"\x01\x01", CA_KLOC, IIN, b"\x00\x80", pub(D_OCE), D_CA, 0x33, bf20=b"\x80\x01\x00")), "6a81")
step("PERFORM SECURITY OPERATION: a signing certificate as the last one",
     bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_KA), "6600")
step("PERFORM SECURITY OPERATION: no such PK.CA-KLOC.ECDSA", bytes([0x80, 0x2A, 0x05, 0x10]) + lv(CERT_OCE),
     "6a88")
step("PERFORM SECURITY OPERATION: not a certificate", bytes([0x80, 0x2A, 0x01, 0x10]) + lv(b"\x7f\x21\x00"),
     "6a80")
step("PERFORM SECURITY OPERATION: the owner's certificate", bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE))
step("GET DATA between it and MUTUAL AUTHENTICATE", "80ca006600",
     (bytes([0x66, len(CRD)]) + CRD).hex() + "9000")
step("MUTUAL AUTHENTICATE: PK.OCE.ECKA no longer there",
     bytes([0x80, 0x82, 0x01, 0x11]) + lv(crt(0x01) + tlv(0x5F49, pub(D_OCE))), "6985")
step("PERFORM SECURITY OPERATION: the owner's certificate, by its CA-KLOC identifier (P1 '00')",
     bytes([0x80, 0x2A, 0x00, 0x00]) + lv(CERT_OCE))
step("MUTUAL AUTHENTICATE with SCP11b in '90'",
     bytes([0x80, 0x82, 0x01, 0x11]) + lv(crt(0x00) + tlv(0x5F49, pub(D_OCE))), "6a80")
step("PERFORM SECURITY OPERATION: the owner's certificate in two commands (P1 b8)",
     bytes([0x80, 0x2A, 0x81, 0x10]) + lv(CERT_OCE[:90]), "9000")
step("PERFORM SECURITY OPERATION: the rest of it", bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE[90:]))
E2 = 0x1f2031425364758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd0e
t = authenticate("MUTUAL AUTHENTICATE (SCP11a, encryption): AUTHENTICATED", 0x82, 0x01, 0x11, PK_SD_A, E2,
                 crt(0x01, kuq=0x3C), shsss(D_OCE))
step("SCP11a: GET STATUS of the ISD", t.wrap(0xF2, 0x80, 0x02, tlv(0x4F, b"")),
     t.rsp(tlv(0xE3, tlv(0x4F, ISD) + tlv(0x9F70, b"\x0f") + tlv(0xC5, bytes.fromhex("9efe80")))))
step("SCP11a: PUT KEY SK.SD.ECKA KID 13 under the S-DEK (replacing KVN 01 with KVN 03)",
     t.wrap(0xD8, 0x01, 0x13, put_key(0x03, [(0xB1, t.encrypt(D_SD_B.to_bytes(32, "big"))), (0xF0, b"\x00")])),
     t.rsp(b"\x03"))
step("SCP11a: GET DATA certificate store of KID 13 KVN 01: gone with the key",
     t.wrap(0xCA, 0xBF, 0x21, a6_key(0x13, 0x01)), t.rsp(b"", "6a88"))
d = a6_key(0x13, 0x03) + tlv(0xBF21, CERT_KA_KLCC + CERT_SD_B)
step("SCP11a: STORE DATA certificate store of KID 13 KVN 03, block 0", t.wrap(0xE2, 0x10, 0x00, d[:180]), t.rsp(b""))
step("SCP11a: STORE DATA certificate store of KID 13 KVN 03, block 1 (last)", t.wrap(0xE2, 0x90, 0x01, d[180:]),
     t.rsp(b""))
step("SCP11a: INSTALL [for install and make selectable] an SSD with its Application Provider Identifier",
     t.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, APP, b"\x80\0\0",
                                           b"\xc9\x00" + tlv(0xB6, tlv(0x5F20, APID)))), t.rsp(b"\x00"))
step("SCP11a: STORE DATA allowlist of KID 20 KVN 02 (AUTHENTICATED)",
     t.wrap(0xE2, 0x90, 0x00, a6_key(0x20, 0x02) + tlv(0x70, tlv(0x93, b"\x07"))), t.rsp(b""))
step("SCP11a: BEGIN R-MAC SESSION is not for SCP11", t.wrap(0x7A, 0x10, 0x01, b"\x00"), t.rsp(b"", "6a88"))

step("SELECT ISD: the SCP11a session ends", "00a4040c08" + ISD.hex())
step("PERFORM SECURITY OPERATION: another OCE", bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE2), "6640")
# the allowlist of KID 10 with the other OCE too: in an AUTHENTICATED
# session; PK.OCE.ECKA from before the update no longer counts (7.6.1)
s = isd_session()
step("STORE DATA allowlist of KID 10 KVN 01 with the other OCE",
     store(s, a6_key(0x10, 0x01) + tlv(0x70, tlv(0x93, b"\x01\x01") + tlv(0x93, b"\x01\x02")
                                      + tlv(0x93, b"\x02\x01") + tlv(0x93, b"\x03\x01"))))
step("SELECT ISD: the SCP02 session ends", "00a4040c08" + ISD.hex())
step("PERFORM SECURITY OPERATION: the other OCE", bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE2))
E3 = 0x2031425364758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd0e1f
# P1 '00': the key by the CA-KLCC identifier, P2 ignored but not '00' (the
# EXTERNAL AUTHENTICATE of SCP02 and SCP03, 7.6.2)
t = authenticate("MUTUAL AUTHENTICATE (SCP11a, by the CA-KLCC identifier): ANY_AUTHENTICATED", 0x82, 0x00, 0x7F,
                 PK_SD_A, E3, crt(0x01, klcc=CA_KLCC), shsss(D_OCE2))
step("SCP11a ANY_AUTHENTICATED: GET DATA card data", t.wrap(0xCA, 0x00, 0x66, b""),
     t.rsp(bytes([0x66, len(CRD)]) + CRD))
step("SCP11a ANY_AUTHENTICATED: GET STATUS", t.wrap(0xF2, 0x80, 0x02, tlv(0x4F, b"")), t.rsp(b"", "6982"))
step("SCP11a ANY_AUTHENTICATED: STORE DATA allowlist",
     t.wrap(0xE2, 0x90, 0x00, a6_key(0x10, 0x01) + tlv(0x70, b"")), t.rsp(b"", "6982"))

# a certificate chain (P2 b8): the Key Authority, then the OCE under it
step("SELECT ISD: the session ends", "00a4040c08" + ISD.hex())
step("PERFORM SECURITY OPERATION: the Key Authority (P2 b8: more certificates)",
     bytes([0x80, 0x2A, 0x01, 0x90]) + lv(CERT_KA))
step("PERFORM SECURITY OPERATION: the OCE under the Key Authority", bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE_KA))
E4 = 0x31425364758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd0e1f20
t = authenticate("MUTUAL AUTHENTICATE (SCP11a, certificate chain, HostID)", 0x82, 0x01, 0x11, PK_SD_A, E4,
                 crt(0x05, host=b"OCE-HOST"), shsss(D_OCE3), lv(b"OCE-HOST") + SIN_SDIN)
step("SCP11a after a chain: GET STATUS", t.wrap(0xF2, 0x80, 0x02, tlv(0x4F, b"")),
     t.rsp(tlv(0xE3, tlv(0x4F, ISD) + tlv(0x9F70, b"\x0f") + tlv(0xC5, bytes.fromhex("9efe80")))))
step("SCP11a after a chain: STORE DATA an empty allowlist of KID 10 removes it",
     t.wrap(0xE2, 0x90, 0x00, a6_key(0x10, 0x01) + tlv(0x70, b"")), t.rsp(b""))
step("SELECT ISD: the session ends", "00a4040c08" + ISD.hex())
step("PERFORM SECURITY OPERATION: a certificate once not in the allowlist, now without one",
     bytes([0x80, 0x2A, 0x01, 0x10]) + lv(cert(b"\x01\x09", CA_KLOC, IIN, b"\x00\x80", pub(D_OCE), D_CA, 0x32)))
step("PERFORM SECURITY OPERATION: the OCE of the chain without its Key Authority",
     bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE_KA), "6600")

# ------------------------------------------------------------- the SecureChannel of an application
step("sc: PERFORM SECURITY OPERATION of the provider's OCE",
     "sc:" + APP.hex() + ":" + (bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE_APP)).hex())
E5 = 0x425364758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd0e1f2031
t = authenticate("sc: MUTUAL AUTHENTICATE of the application's provider", 0x82, 0x01, 0x11, PK_SD_A, E5,
                 crt(0x01), shsss(D_OCE3), via=APP)
step("sc: the Security Level AUTHENTICATED, C-MAC, R-MAC", "sc-level:" + APP.hex(), "919000")
d = tlv(0xBF21, CERT_KA_KLCC + CERT_SD_B)
step("sc: GET DATA certificate store: 256 bytes, '61xx'",
     "sc:" + APP.hex() + ":" + (b"\x80\xca\xbf\x21" + lv(a6_key(0x13, 0x03))).hex(),
     d[:256].hex() + "61%02x" % (len(d) - 256))
step("sc: GET RESPONSE: the rest", "sc:" + APP.hex() + ":80c0000000", d[256:].hex() + "9000")
step("sc: GET RESPONSE with nothing left", "sc:" + APP.hex() + ":80c0000000", "6985")
step("sc: GET DATA of another object", "sc:" + APP.hex() + ":80ca006600", "6a88")
step("sc: PERFORM SECURITY OPERATION without the C-MAC of the session ends it",
     "sc:" + APP.hex() + ":" + (bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE)).hex(), "6982")
step("sc: no session", "sc-level:" + APP.hex(), "009000")
t = authenticate("sc: MUTUAL AUTHENTICATE without PERFORM SECURITY OPERATION", 0x82, 0x01, 0x11, PK_SD_A, 0,
                 crt(0x01), None, via=APP, fails="6985")
step("sc: PERFORM SECURITY OPERATION of the provider's OCE again",
     "sc:" + APP.hex() + ":" + (bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE_APP)).hex())
t = authenticate("sc: MUTUAL AUTHENTICATE of the provider again", 0x82, 0x01, 0x11, PK_SD_A, E5 + 1,
                 crt(0x01), shsss(D_OCE3), via=APP)
step("sc: PERFORM SECURITY OPERATION of the owner of the ISD in the session (C-MAC)",
     "sc:" + APP.hex() + ":" + t.wrap(0x2A, 0x01, 0x10, CERT_OCE).hex())
E6 = 0x5364758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd0e1f203142
t = authenticate("sc: MUTUAL AUTHENTICATE of another OCE", 0x82, 0x01, 0x11, PK_SD_A, E6, crt(0x01, kuq=0x3C),
                 shsss(D_OCE), via=APP)
step("sc: the Security Level ANY_AUTHENTICATED, C-MAC, C-DECRYPTION, R-MAC, R-ENCRYPTION",
     "sc-level:" + APP.hex(), "739000")
step("sc: its end", "sc-end", None)

# ------------------------------------------------------------- DELETE [key]
s = isd_session()
step("DELETE [key] SK.SD.ECKA KID 11 KVN 01", s.wrap(0xE4, 0x00, 0x00, tlv(0xD0, b"\x11") + tlv(0xD2, b"\x01")),
     "009000")
step("GET DATA certificate store of the deleted key", s.wrap(0xCA, 0xBF, 0x21, a6_key(0x11, 0x01)), "6a88")
step("GET DATA CA-KLCC identifiers: that of the deleted key gone", s.wrap(0xCA, 0xFF, 0x34, b""), "ff34009000")
step("DELETE [key] of a key that is not there", s.wrap(0xE4, 0x00, 0x00, tlv(0xD0, b"\x11") + tlv(0xD2, b"\x01")),
     "6a88")
step("DELETE [key] PK.CA-KLOC.ECDSA KID 10 KVN 01",
     s.wrap(0xE4, 0x00, 0x00, tlv(0xD0, b"\x10") + tlv(0xD2, b"\x01")), "009000")
step("GET DATA supported CA-KLOC identifiers: none left", s.wrap(0xCA, 0xFF, 0x33, b""), "ff33009000")
step("DELETE the application: its provider identifier goes", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, APP)), "009000")

# ------------------------------------------------------------- after a reset
step("card reset", "reset", None)
step("SELECT ISD", "00a4040c08" + ISD.hex())
step("GET DATA certificate store of KID 13 KVN 03, which stays",
     (b"\x80\xca\xbf\x21" + lv(a6_key(0x13, 0x03))).hex(), tlv(0xBF21, CERT_KA_KLCC + CERT_SD_B).hex() + "9000")
step("PERFORM SECURITY OPERATION: no PK.CA-KLOC.ECDSA left", bytes([0x80, 0x2A, 0x01, 0x10]) + lv(CERT_OCE), "6a88")
E7 = 0x64758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd0e1f20314253
t = authenticate("INTERNAL AUTHENTICATE with the SK.SD.ECKA of KVN 03", 0x88, 0x03, 0x13, PK_SD_B, E7,
                 crt(0x00), shses)

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset; 'sc:<AID>:<command>': the SecureChannel")
print(" * of an application on channel 0; 'sc-level:<AID>': its Current Security Level; 'sc-end': its end),")
print(" * response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
