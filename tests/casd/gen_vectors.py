#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/casd: the Controlling Authority Security Domain and the
confidential setup of a security domain by the Push Model without
Application Provider Certificate (GlobalPlatform Card Specification v2.3
Amendment A v1.2, Scenario #2.B, which TS 102 226 10.3 requires), as an
off-card entity sees them:

- the CASD (3.1): its own AIDs, installed only before the card is SECURED
  and only once; its own SCP03 key set from the ISD (INSTALL [for
  personalization], DGI '00B9' and '8113'),
- in its own SCP03 session: SK.CASD.CT in the CRT format (DGI '00B9' with
  five CRTs of KVN '74' KID '03', DGIs '8121' to '8125' encrypted with the
  static DEK, a value split over two commands), the certificate store
  (DGI '7F21'), the Security Domain Management Data (DGI '0070'); GET DATA
  '66' with the CASD Capability Information of the key (tables 3-1 to
  3-3) and '7F21',
- an Application Provider Security Domain with temporary keys: Forwarded
  CASD Data (GET DATA 'BF30', 3.3.4) with the GlobalPlatform and the ISO
  class byte; STORE DATA of DGI '00A6' (table 3-17) and '8010' (the keys
  under PK.CASD.CT: RSAES-PKCS1-v1_5 with RSA-1024, RSAES-OAEP with SHA-256
  with RSA-2048, GP B.3) in its own SCP03 session; the new key set replaces
  the temporary one; AES-128, AES-256 and an SCP02 key set; the errors,
- the CASD deleted: no Forwarded CASD Data.

The RSA keys come from a seeded generator here; the cryptograms are made
here (RFC 8017) and checked against the decryption of the Python package
'cryptography'; DES, AES and CMAC are those of 'cryptography' too.

    python3 -I tests/casd/gen_vectors.py > tests/casd/vectors.h
    clang-format -i tests/casd/vectors.h

ss_utils_random() is replaced by the test: call n (from 1) gives the bytes
n0 n1 n2 ... The card asks for one value at each SCP02 INITIALIZE UPDATE.
"""

import hashlib
import random
import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.cmac import CMAC  # noqa: E402

ISD = bytes.fromhex("a000000151000000")
KEYS20 = bytes.fromhex("404142434445464748494a4b4c4d4e4f")
SD_ELF = bytes.fromhex("a0000001515350")
SD_MODULE = bytes.fromhex("a000000151535041")
CASD_ELF = bytes.fromhex("a000000151535043415344")
CASD_MODULE = CASD_ELF + b"\x00"
CASD = CASD_MODULE
APSD = bytes.fromhex("a00000015153443141")
# the CASD's own key set (KVN 30) and the temporary key set of the APSD
ENC_C, MAC_C, DEK_C = bytes(range(0x10, 0x20)), bytes(range(0x20, 0x30)), bytes(range(0x30, 0x40))
ENC_T, MAC_T, DEK_T = bytes(range(0x40, 0x50)), bytes(range(0x50, 0x60)), bytes(range(0x60, 0x70))
# the keys pushed to the APSD
ENC31, MAC31, DEK31 = bytes(range(0x70, 0x80)), bytes(range(0x80, 0x90)), bytes(range(0x90, 0xA0))
ENC32, MAC32, DEK32 = bytes(range(0xA0, 0xC0)), bytes(range(0xC0, 0xE0)), bytes(range(0xE0, 0x100))
ENC21, MAC21, DEK21 = bytes.fromhex("0123456789abcdeffedcba9876543210"), bytes(range(0x11, 0x21)), bytes(16)
# card recognition data of the card (GP H.2)
CRD = bytes.fromhex("734906072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03"
                    "640b06092a864886fc6b040370640b06092a864886fc6b040235640b06092a864886fc6b04110b")


# ------------------------------------------------------------- DES, SCP02
def tdes(key, data, cbc=True):
    mode = modes.CBC(bytes(8)) if cbc else modes.ECB()
    c = Cipher(TripleDES(key + key[:8]), mode).encryptor()
    return c.update(data) + c.finalize()


def pad8(data):
    data += b"\x80"
    return data + bytes(-len(data) % 8)


def retail_mac(key, icv, msg):
    """ISO 9797-1 MAC algorithm 3 with padding method 2"""
    data = pad8(msg)
    e = Cipher(TripleDES(key[:8] * 3), modes.ECB()).encryptor()
    h = icv
    for i in range(0, len(data), 8):
        h = e.update(bytes(a ^ b for a, b in zip(h, data[i:i + 8])))
    d = Cipher(TripleDES(key[8:16] * 3), modes.ECB()).decryptor()
    e2 = Cipher(TripleDES(key[:8] * 3), modes.ECB()).encryptor()
    return e2.update(d.update(h))


calls = 0


def rand(length):
    """the next value of the test's ss_utils_random()"""
    global calls
    calls += 1
    return bytes(((calls << 4) | i) & 0xFF for i in range(length))


class Scp02:
    """a session on a key set of SCP02 (implementation option '15'),
    security level 01, on logical channel ch"""

    def __init__(self, enc, mac, dek, kvn, seq, host_ch, ch=0):
        d = lambda c: bytes.fromhex(c) + seq + b"\0" * 12  # noqa: E731
        self.s_enc = tdes(enc, d("0182"))
        self.c_mac = tdes(mac, d("0101"))
        self.dek = tdes(dek, d("0181"))
        self.kvn, self.seq, self.host_ch, self.ch = kvn, seq, host_ch, ch
        self.icv = None

    def open(self, name):
        self.card_ch = rand(6)
        step(name + ": INITIALIZE UPDATE", bytes([0x80 | self.ch, 0x50, self.kvn, 0x00, 8]) + self.host_ch,
             (b"\0" * 10 + bytes([self.kvn, 0x02]) + self.seq + self.card_ch
              + tdes(self.s_enc, pad8(self.host_ch + self.seq + self.card_ch))[-8:]).hex() + "9000")
        step(name + ": EXTERNAL AUTHENTICATE (SL 01)",
             self.wrap(0x82, 0x01, 0x00, tdes(self.s_enc, pad8(self.seq + self.card_ch + self.host_ch))[-8:],
                       first=True))

    def wrap(self, ins, p1, p2, data, first=False):
        icv = b"\0" * 8 if first else tdes(self.c_mac[:8], self.icv, cbc=False)
        hdr = bytes([0x84, ins, p1, p2, len(data) + 8])
        self.icv = retail_mac(self.c_mac, icv, hdr + data)
        return bytes([0x84 | self.ch]) + hdr[1:] + data + self.icv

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

    def __init__(self, enc, mac, dek, kvn, seq, aid, host_ch, ch):
        self.kvn, self.seq, self.ch, self.dek = kvn, seq.to_bytes(3, "big"), ch, dek
        self.card_ch = kdf(enc, 0x02, self.seq + aid, 64)
        ctx = host_ch + self.card_ch
        self.s_mac = kdf(mac, 0x06, ctx, len(mac) * 8)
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

    def encrypt(self, value):
        """a secret value under the static DEK, padded to 16 bytes"""
        return aes_cbc(self.dek, value + bytes(-len(value) % 16))


steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp))


# ------------------------------------------------------------- coding
def tlv(tag, value):
    t = tag.to_bytes(2, "big") if tag > 0xFF else bytes([tag])
    n = len(value)
    ln = bytes([n]) if n < 0x80 else b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + n.to_bytes(2, "big")
    return t + ln + value


def lv(v):
    return bytes([len(v)]) + v


def dgi(tag, value):
    n = len(value)
    return tag.to_bytes(2, "big") + (bytes([n]) if n < 0xFF else b"\xff" + n.to_bytes(2, "big")) + value


def install_data(elf, module, aid, priv, params=b"\xc9\x00"):
    """INSTALL [for install] data: load file, module, application,
    privileges, install parameters, no token"""
    return lv(elf) + lv(module) + lv(aid) + lv(priv) + lv(params) + b"\0"


def fci(aid):
    return tlv(0x6F, tlv(0x84, aid) + tlv(0xA5, CRD + bytes.fromhex("9f6501ff")))


def crt_aes(kid, kvn, key):
    return tlv(0xB9, tlv(0x95, b"\x18") + tlv(0x80, b"\x88") + tlv(0x81, bytes([len(key)])) + tlv(0x82, bytes([kid]))
               + tlv(0x83, bytes([kvn])) + tlv(0x84, kcv_aes(key)))


def kat(scenario, kvn, key_type, key_len, kuq=0x10, extra=b""):
    """DGI '00A6' (table 3-17)"""
    return dgi(0x00A6, tlv(0xA6, tlv(0x90, scenario) + tlv(0x95, bytes([kuq])) + tlv(0x80, bytes([key_type]))
                         + tlv(0x81, bytes([key_len])) + tlv(0x83, bytes([kvn])) + extra))


def key_info(kvns):
    """GET DATA 'E0': three keys of each key set (KVN, type, length)"""
    return tlv(0xE0, b"".join(tlv(0xC0, bytes([kid, kvn, t, ln])) for kvn, t, ln in kvns for kid in (1, 2, 3)))


SD_PRIV = bytes.fromhex("800000")


# ------------------------------------------------------------- RSA (RFC 8017)
rng = random.Random(102226)


def is_prime(n):
    if n < 2 or n % 2 == 0:
        return n == 2
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(40):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits, e):
    while True:
        p = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if is_prime(p) and (p - 1) % e:
            return p


class RsaKey:
    def __init__(self, bits):
        self.e = 65537
        self.k = bits // 8
        while True:
            p, q = prime(bits // 2, self.e), prime(bits // 2, self.e)
            if p != q and (p * q).bit_length() == bits:
                break
        self.p, self.q, self.n = p, q, p * q
        d = pow(self.e, -1, (p - 1) * (q - 1))
        self.dp, self.dq, self.qinv = d % (p - 1), d % (q - 1), pow(q, -1, p)
        self.oracle = rsa.RSAPrivateNumbers(p, q, d, self.dp, self.dq, self.qinv,
                                            rsa.RSAPublicNumbers(self.e, self.n)).private_key()

    def raw(self, em):
        return pow(int.from_bytes(em, "big"), self.e, self.n).to_bytes(self.k, "big")

    def pkcs1(self, msg):
        """RSAES-PKCS1-v1_5 (7.2.1)"""
        ps = bytes(rng.randrange(1, 256) for _ in range(self.k - 3 - len(msg)))
        c = self.raw(b"\x00\x02" + ps + b"\x00" + msg)
        assert self.oracle.decrypt(c, padding.PKCS1v15()) == msg
        return c

    def oaep(self, msg):
        """RSAES-OAEP with SHA-256, MGF1 with SHA-256, empty label (7.1.1)"""
        h = 32
        db = hashlib.sha256(b"").digest() + bytes(self.k - len(msg) - 2 * h - 2) + b"\x01" + msg
        seed = bytes(rng.randrange(256) for _ in range(h))
        db = bytes(a ^ b for a, b in zip(db, mgf1(seed, len(db))))
        seed = bytes(a ^ b for a, b in zip(seed, mgf1(db, h)))
        c = self.raw(b"\x00" + seed + db)
        assert self.oracle.decrypt(c, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)) == msg
        return c

    def parts(self):
        """the parts in DGIs '8121' to '8125', by key type 'A4' to 'A8'"""
        b = lambda v: v.to_bytes((v.bit_length() + 7) // 8, "big")  # noqa: E731
        return {0xA4: b(self.p), 0xA5: b(self.q), 0xA6: b(self.qinv), 0xA7: b(self.dp), 0xA8: b(self.dq)}


def mgf1(seed, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(seed + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]


DGI_OF = {0xA6: 0x8121, 0xA8: 0x8122, 0xA7: 0x8123, 0xA5: 0x8124, 0xA4: 0x8125}


def key_crts(key, kid=0x03):
    """DGI '00B9' of SK.CASD.CT in the CRT format, the types in the order
    of GP table 11-98"""
    parts = key.parts()
    return dgi(0x00B9, b"".join(tlv(0xB9, tlv(0x95, b"\x48") + tlv(0x80, bytes([t])) + tlv(0x81, bytes([len(parts[t])]))
                                    + tlv(0x82, bytes([kid])) + tlv(0x83, b"\x74"))
                                for t in (0xA6, 0xA8, 0xA7, 0xA5, 0xA4)))


def key_part(session, key, t):
    return dgi(DGI_OF[t], session.encrypt(key.parts()[t]))


def certificate(key, serial):
    """CERT.CASD.CT with the structure of table 3-4; the signature with
    message recovery of the CA is stood in for by its length of bytes (the
    card keeps the certificates, it does not check them)"""
    modulus = key.n.to_bytes(key.k, "big")
    return tlv(0x7F21, tlv(0x93, serial) + tlv(0x42, b"CA-TEST") + tlv(0x5F20, b"CASD-0001") + tlv(0x95, b"\x88")
               + tlv(0x5F24, bytes.fromhex("20351231")) + tlv(0x45, bytes.fromhex("0102030405060708"))
               + tlv(0x5F37, bytes([0x6A]) + hashlib.sha256(modulus).digest() * (key.k // 32 - 1)
                     + bytes(30) + b"\xbc")
               + tlv(0x5F38, modulus[-36:]))


def casd_data(k_bytes):
    """GET DATA '66' of the CASD without DGI '0070': table 3-1 with the
    Capability Information of the key"""
    oid = bytes.fromhex("2a864886fc6b")
    cap = b"\x04\x00" if k_bytes == 128 else b"\x00\x08" if k_bytes > 128 else b"\x00\x00"
    return tlv(0x66, tlv(0x73, tlv(0x06, oid + b"\x01") + tlv(0x60, tlv(0x06, oid + b"\x02\x02\x02"))
                         + tlv(0x63, tlv(0x06, oid + b"\x03")) + tlv(0x64, tlv(0x06, oid + b"\x04\x03\x70"))
                         + tlv(0x65, tlv(0x06, oid + b"\x05" + cap))))


RSA1024 = RsaKey(1024)
RSA2048 = RsaKey(2048)
CERTS1024 = certificate(RSA1024, b"\x01")
CERTS2048 = certificate(RSA2048, b"\x02") + certificate(RSA1024, b"\x03")

# ------------------------------------------------------------- the ISD installs the CASD
s = Scp02(KEYS20, KEYS20, KEYS20, 0x20, b"\0\0", bytes.fromhex("0102030405060708"))
step("SELECT ISD", "00a4040c08" + ISD.hex())
s.open("ISD")
step("INSTALL the CASD while the card is SECURED",
     s.wrap(0xE6, 0x0C, 0x00, install_data(CASD_ELF, CASD_MODULE, CASD, SD_PRIV)), "6985")
step("the card INITIALIZED", "lc:07", None)
step("INSTALL the CASD module with another AID",
     s.wrap(0xE6, 0x0C, 0x00, install_data(CASD_ELF, CASD_MODULE, CASD[:-1] + b"\x01", SD_PRIV)), "6a80")
step("INSTALL the CASD module without the Security Domain privilege",
     s.wrap(0xE6, 0x0C, 0x00, install_data(CASD_ELF, CASD_MODULE, CASD, b"\0\0\0")), "6a80")
step("INSTALL [for install and make selectable] the CASD",
     s.wrap(0xE6, 0x0C, 0x00, install_data(CASD_ELF, CASD_MODULE, CASD, SD_PRIV)), "009000")
step("INSTALL a second CASD",
     s.wrap(0xE6, 0x0C, 0x00, install_data(CASD_ELF, CASD_MODULE, CASD, SD_PRIV)), "6a80")
step("SET STATUS the card SECURED", s.wrap(0xF0, 0x80, 0x0F, b""))
step("INSTALL [for personalization] the CASD", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(CASD) + b"\0\0\0"), "009000")
step("STORE DATA: the CASD's own key set KVN 30",
     s.wrap(0xE2, 0x88, 0x00, dgi(0x00B9, b"".join(crt_aes(i + 1, 0x30, k) for i, k in enumerate((ENC_C, MAC_C, DEK_C))))
            + b"".join(dgi(0x8113, s.encrypt(k)) for k in (ENC_C, MAC_C, DEK_C))))

# ------------------------------------------------------------- the CASD's data, RSA-1024
step("MANAGE CHANNEL open 1", "0070000001", "019000")
step("SELECT the CASD on channel 1", "01a404000c" + CASD.hex(), fci(CASD).hex() + "9000")
step("CASD: GET DATA '66' without a key", "81ca006600", casd_data(0).hex() + "9000")
step("CASD: GET DATA '7F21' without certificates", "81ca7f2100", "6a88")
t = Scp03(ENC_C, MAC_C, DEK_C, 0x30, 1, CASD, bytes.fromhex("1112131415161718"), 1)
t.open("CASD")
step("CASD: STORE DATA a part of the key before its CRT", t.wrap(0xE2, 0x88, 0x00, key_part(t, RSA1024, 0xA6)),
     "6985")
step("CASD: STORE DATA the CRTs of SK.CASD.AUT (KID 02)", t.wrap(0xE2, 0x88, 0x00, key_crts(RSA1024, 0x02)), "6a80")
step("CASD: STORE DATA the CRTs without the parts at the last block", t.wrap(0xE2, 0x88, 0x00, key_crts(RSA1024)),
     "6a80")
step("CASD: GET DATA '66': no key yet", t.wrap(0xCA, 0x00, 0x66, b""), casd_data(0).hex() + "9000")
p = {ty: key_part(t, RSA1024, ty) for ty in DGI_OF}
step("CASD: STORE DATA SK.CASD.CT (RSA-1024): the CRTs and p", t.wrap(0xE2, 0x08, 0x00, key_crts(RSA1024) + p[0xA4]))
step("CASD: STORE DATA q and dp", t.wrap(0xE2, 0x08, 0x01, p[0xA5] + p[0xA7]))
step("CASD: STORE DATA dq and the first half of q^-1 mod p", t.wrap(0xE2, 0x08, 0x02, p[0xA8] + p[0xA6][:35]))
step("CASD: STORE DATA the rest of q^-1 mod p", t.wrap(0xE2, 0x08, 0x03, p[0xA6][35:]))
step("CASD: STORE DATA a certificate store that is not one", t.wrap(0xE2, 0x88, 0x04, dgi(0x7F21, tlv(0x5F20, b"x"))),
     "6a80")
step("CASD: STORE DATA the certificate store (last block)", t.wrap(0xE2, 0x88, 0x04, dgi(0x7F21, CERTS1024)))
step("CASD: GET DATA '66': Scenario #2.B with RSA1024", t.wrap(0xCA, 0x00, 0x66, b""),
     casd_data(128).hex() + "9000")
step("CASD: GET DATA '7F21'", t.wrap(0xCA, 0x7F, 0x21, b""), CERTS1024.hex() + "9000")
step("CASD: STORE DATA DGI '00A6' to the CASD", t.wrap(0xE2, 0x88, 0x05, kat(b"\x04", 0x31, 0x88, 16)), "6a80")

# ------------------------------------------------------------- an APSD with temporary keys
step("INSTALL [for install and make selectable] the APSD",
     s.wrap(0xE6, 0x0C, 0x00, install_data(SD_ELF, SD_MODULE, APSD, SD_PRIV)), "009000")
step("INSTALL [for personalization] the APSD", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(APSD) + b"\0\0\0"), "009000")
step("STORE DATA: the temporary key set KVN 30 of the APSD",
     s.wrap(0xE2, 0x88, 0x00, dgi(0x00B9, b"".join(crt_aes(i + 1, 0x30, k) for i, k in enumerate((ENC_T, MAC_T, DEK_T))))
            + b"".join(dgi(0x8113, s.encrypt(k)) for k in (ENC_T, MAC_T, DEK_T))))
step("INSTALL [for personalization] the APSD", s.wrap(0xE6, 0x20, 0x00, b"\0\0" + lv(APSD) + b"\0\0\0"), "009000")
step("STORE DATA: DGI '00A6' by the ISD for the APSD",
     s.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x31, 0x88, 16) + dgi(0x8010, RSA1024.pkcs1(ENC31 + MAC31 + DEK31))), "6985")
step("MANAGE CHANNEL open 2", "0070000002", "029000")
step("SELECT the APSD on channel 2", "02a4040009" + APSD.hex(), fci(APSD).hex() + "9000")
step("APSD: GET DATA 'BF30' the CASD data (ISO class byte)", "02cabf30035c016600", casd_data(128).hex() + "9000")
step("APSD: GET DATA 'BF30' the certificate store", "82cabf30045c027f2100",
     tlv(0xBF30, CERTS1024).hex() + "9000")
step("APSD: GET DATA 'BF30' of another tag", "82cabf30035c014200", "6a80")
step("APSD: GET DATA 'BF30' of two tags", "82cabf30065c0166" + "5c0166" + "00", "6a80")
step("APSD: GET DATA 'BF30' without a tag", "82cabf3000", "6a80")
step("APSD: STORE DATA without a session", "82e2880014" + kat(b"\x04", 0x31, 0x88, 16).hex(), "6982")
u = Scp03(ENC_T, MAC_T, DEK_T, 0x30, 1, APSD, bytes.fromhex("2122232425262728"), 2)
u.open("APSD (temporary keys)")
step("APSD: GET DATA 'BF30' in the session", u.wrap(0xCA, 0xBF, 0x30, bytes.fromhex("5c0166")),
     tlv(0xBF30, casd_data(128)).hex() + "9000")
step("APSD: STORE DATA DGI '8010' without its '00A6'",
     u.wrap(0xE2, 0x88, 0x00, dgi(0x8010, RSA1024.pkcs1(ENC31 + MAC31 + DEK31))), "6985")
step("APSD: STORE DATA Scenario #2.A", u.wrap(0xE2, 0x88, 0x00, kat(b"\x02", 0x31, 0x88, 16)), "6a80")
step("APSD: STORE DATA one secure channel base key ('95' '5C')",
     u.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x31, 0x88, 16, kuq=0x5C)), "6a80")
step("APSD: STORE DATA a KVN of no secure channel protocol", u.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x51, 0x88, 16)),
     "6a80")
step("APSD: STORE DATA a HostID", u.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x31, 0x88, 16, extra=tlv(0x84, b"\x01"))),
     "6a80")
step("APSD: STORE DATA DGI '00A6' alone at the last block", u.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x31, 0x88, 16)),
     "6a80")
bad = RSA1024.raw(b"\x00\x01" + b"\xff" * 77 + b"\x00" + ENC31 + MAC31 + DEK31)
step("APSD: STORE DATA keys under a block of type 1",
     u.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x31, 0x88, 16) + dgi(0x8010, bad)), "6a80")
step("APSD: STORE DATA two keys for three",
     u.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x31, 0x88, 16) + dgi(0x8010, RSA1024.pkcs1(ENC31 + MAC31))), "6a80")
step("APSD: GET DATA key information: the temporary keys", u.wrap(0xCA, 0x00, 0xE0, b""),
     key_info([(0x30, 0x88, 16)]).hex() + "9000")
step("APSD: STORE DATA Scenario #2.B: KVN 31 (AES-128) under PK.CASD.CT",
     u.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x31, 0x88, 16) + dgi(0x8010, RSA1024.pkcs1(ENC31 + MAC31 + DEK31))))
step("APSD: GET DATA key information: KVN 31 for KVN 30", u.wrap(0xCA, 0x00, 0xE0, b""),
     key_info([(0x31, 0x88, 16)]).hex() + "9000")
step("APSD: INITIALIZE UPDATE of the temporary key set", "8250300008" + bytes(8).hex(), "6a88")
v = Scp03(ENC31, MAC31, DEK31, 0x31, 1, APSD, bytes.fromhex("3132333435363738"), 2)
v.open("APSD (KVN 31)")

# ------------------------------------------------------------- RSA-2048: OAEP, DGIs over commands
p = {ty: key_part(t, RSA2048, ty) for ty in DGI_OF}
step("CASD: STORE DATA SK.CASD.CT (RSA-2048): the CRTs and p", t.wrap(0xE2, 0x08, 0x06, key_crts(RSA2048) + p[0xA4]))
step("CASD: STORE DATA q and the beginning of dp", t.wrap(0xE2, 0x08, 0x07, p[0xA5] + p[0xA7][:100]))
step("CASD: STORE DATA the rest of dp and dq", t.wrap(0xE2, 0x08, 0x08, p[0xA7][100:] + p[0xA8]))
step("CASD: STORE DATA q^-1 mod p", t.wrap(0xE2, 0x08, 0x09, p[0xA6]))
store = dgi(0x7F21, CERTS2048)
step("CASD: STORE DATA the certificate store: its beginning", t.wrap(0xE2, 0x08, 0x0A, store[:230]))
step("CASD: STORE DATA the certificate store: more", t.wrap(0xE2, 0x08, 0x0B, store[230:460]))
step("CASD: STORE DATA the certificate store: its end (last block)", t.wrap(0xE2, 0x88, 0x0C, store[460:]))
step("CASD: GET DATA '66': Scenario #2.B with a longer key", t.wrap(0xCA, 0x00, 0x66, b""),
     casd_data(256).hex() + "9000")
cg = RSA2048.oaep(ENC32 + MAC32 + DEK32)
d = kat(b"\x04", 0x32, 0x88, 32, extra=tlv(0x91, b"\x00\x00\x05") + tlv(0x96, b"\x01")) + dgi(0x8010, cg)
step("APSD: STORE DATA Scenario #2.B: KVN 32 (AES-256), the cryptogram's beginning",
     v.wrap(0xE2, 0x08, 0x00, d[:200]))
step("APSD: STORE DATA the cryptogram's end", v.wrap(0xE2, 0x88, 0x01, d[200:]))
step("APSD: GET DATA key information: KVN 32 for KVN 31", v.wrap(0xCA, 0x00, 0xE0, b""),
     key_info([(0x32, 0x88, 32)]).hex() + "9000")
w = Scp03(ENC32, MAC32, DEK32, 0x32, 6, APSD, bytes.fromhex("4142434445464748"), 2)
w.open("APSD (KVN 32)")
step("APSD: STORE DATA a 1024-bit cryptogram for the 2048-bit key",
     w.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x21, 0x80, 16) + dgi(0x8010, RSA1024.pkcs1(ENC21 + MAC21 + DEK21))),
     "6a80")
step("APSD: STORE DATA a sequence counter of 3 bytes for SCP02",
     w.wrap(0xE2, 0x88, 0x00, kat(b"\x04", 0x21, 0x80, 16, extra=tlv(0x91, b"\x00\x00\x03"))), "6a80")
d = kat(b"\x04", 0x21, 0x80, 16, extra=tlv(0x91, b"\x00\x03")) + dgi(0x8010, RSA2048.oaep(ENC21 + MAC21 + DEK21))
step("APSD: STORE DATA Scenario #2.B: KVN 21 (SCP02), the beginning", w.wrap(0xE2, 0x08, 0x00, d[:120]))
step("APSD: STORE DATA the end", w.wrap(0xE2, 0x88, 0x01, d[120:]))
step("APSD: GET DATA key information: KVN 21 for KVN 32", w.wrap(0xCA, 0x00, 0xE0, b""),
     key_info([(0x21, 0x80, 16)]).hex() + "9000")
x = Scp02(ENC21, MAC21, DEK21, 0x21, b"\x00\x03", bytes.fromhex("5152535455565758"), 2)
x.open("APSD (KVN 21, SCP02)")
step("APSD: GET DATA 'BF30' in the SCP02 session", x.wrap(0xCA, 0xBF, 0x30, bytes.fromhex("5c0166")),
     tlv(0xBF30, casd_data(256)).hex() + "9000")

# ------------------------------------------------------------- the CASD's data objects
step("CASD: STORE DATA DGI '0070' with the sequence counter", t.wrap(0xE2, 0x88, 0x0C, dgi(0x0070, tlv(0xC1, b"\0\0\1"))),
     "6a80")
DATA = tlv(0x42, b"\x12\x34\x56") + tlv(0x66, tlv(0x73, tlv(0x06, bytes.fromhex("2a864886fc6b01"))))
step("CASD: STORE DATA DGI '0070'", t.wrap(0xE2, 0x88, 0x0C, dgi(0x0070, DATA)))
step("CASD: GET DATA '66' as stored", t.wrap(0xCA, 0x00, 0x66, b""), DATA[5:].hex() + "9000")
step("CASD: GET DATA '42'", t.wrap(0xCA, 0x00, 0x42, b""), DATA[:5].hex() + "9000")
step("CASD: GET DATA key information", t.wrap(0xCA, 0x00, 0xE0, b""), key_info([(0x30, 0x88, 16)]).hex() + "9000")
step("MANAGE CHANNEL close 1", "00708001")
step("MANAGE CHANNEL open 1", "0070000001", "019000")
step("SELECT the CASD on channel 1", "01a404000c" + CASD.hex(), fci(CASD).hex() + "9000")
step("CASD: GET DATA '7F21' of more than 256 bytes (extended length)", "81ca7f21000000", CERTS2048.hex() + "9000")
step("MANAGE CHANNEL close 1", "00708001")

# ------------------------------------------------------------- the CASD deleted
step("DELETE the CASD", s.wrap(0xE4, 0x00, 0x00, tlv(0x4F, CASD)), "009000")
step("APSD: GET DATA 'BF30' without a CASD", x.wrap(0xCA, 0xBF, 0x30, bytes.fromhex("5c0166")), "6a88")
step("INSTALL the CASD again in the SECURED card",
     s.wrap(0xE6, 0x0C, 0x00, install_data(CASD_ELF, CASD_MODULE, CASD, SD_PRIV)), "6985")
step("MANAGE CHANNEL close 2", "00708002")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('lc:<state>': the card life cycle state set), response (data")
print(" * and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
