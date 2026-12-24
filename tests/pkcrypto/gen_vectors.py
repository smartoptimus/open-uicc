#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/pkcrypto: the multiple precision integers, the message
digests and HMAC, SEED, elliptic curves over prime and binary fields,
EdDSA, X448 and RSA of the crypto library, computed here with other
implementations: Python's integers, hashlib and hmac, the packages
'cryptography' (SEED, Ed25519, Ed448, X448, SM3, SM4), 'pycryptodome'
(RIPEMD-160, RSA with PKCS #1), 'gmssl' (SM2 signatures and encryption) and
'ecdsa' (the prime curves), the binary curves of SEC 2
from OpenSSL ('openssl ecparam -param_enc explicit') with a plain Python
point arithmetic, which is checked against keys from OpenSSL.

    python3 tests/pkcrypto/gen_vectors.py > tests/pkcrypto/vectors.txt

Only needed when the vectors change; the test itself does not run Python.
One vector per line: an operation, its inputs and the expected outputs in
hex (- for empty), separated by spaces.
"""

import hashlib
import hmac
import math
import random
import re
import subprocess
import warnings

warnings.filterwarnings("ignore")
import ecdsa  # noqa: E402
from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5  # noqa: E402
from Crypto.Hash import MD5, RIPEMD160, SHA1, SHA224, SHA256, SHA384, SHA512, HMAC  # noqa: E402
from Crypto.PublicKey import RSA  # noqa: E402
from Crypto.Signature import pkcs1_15, pss  # noqa: E402
from Crypto.Util.number import getPrime  # noqa: E402
from cryptography.hazmat.decrepit.ciphers.algorithms import SEED  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, x448  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from gmssl import sm2  # noqa: E402

rnd = random.Random(20261224)


def rbytes(n):
    return bytes(rnd.getrandbits(8) for _ in range(n))


def h(x, n=None):
    if n is None:
        n = max(1, (x.bit_length() + 7) // 8)
    return x.to_bytes(n, "big").hex()


def hx(b):
    return b.hex() or "-"


out = []

# ---------------------------------------------------------------- integers
for _ in range(120):
    a = rnd.getrandbits(rnd.choice([8, 31, 64, 100, 512, 1024, 2048, 4096]))
    b = rnd.getrandbits(rnd.choice([8, 32, 64, 1024, 2048])) | 1
    if a.bit_length() + b.bit_length() <= 4160:
        out.append(f"mul {h(a)} {h(b)} {h(a * b)}")
    out.append(f"div {h(a)} {h(b)} {h(a // b)} {h(a % b)}")
    m = rnd.getrandbits(rnd.choice([17, 64, 256, 521, 1024, 2048, 4096])) | 1 | (1 << 10)
    e = rnd.getrandbits(rnd.choice([1, 17, 256, 1024]))
    out.append(f"exp {h(a)} {h(e)} {h(m)} {h(pow(a, e, m))}")
    mm = rnd.getrandbits(rnd.choice([16, 300, 1024, 2048])) | 2
    if rnd.random() < 0.5:
        mm &= ~1
    x = rnd.getrandbits(rnd.choice([16, 300, 1024]))
    try:
        inv = h(pow(x, -1, mm))
    except ValueError:
        inv = "none"
    out.append(f"inv {h(x)} {h(mm)} {inv}")
    out.append(f"gcd {h(a)} {h(b)} {h(math.gcd(a, b))}")

# ----------------------------------------------------------------- digests
NAMES = ["md5", "sha1", "ripemd160", "sha224", "sha256", "sha384", "sha512",
         "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_256"]


def digest(i, d):
    if i == 2:
        return RIPEMD160.new(d).digest()
    if i == 11:
        return hashlib.shake_256(d).digest(200)
    return hashlib.new(NAMES[i], d).digest()


for i in range(12):
    for n in [0, 1, 3, 55, 56, 63, 64, 65, 111, 112, 119, 127, 128, 129, 135, 136, 143, 144, 200, 1000]:
        d = rbytes(n)
        out.append(f"hash {i} {hx(d)} {digest(i, d).hex()}")
        if i != 11 and n >= 2:
            k, m = d[: n // 2], d[n // 2:]
            mac = HMAC.new(k, m, RIPEMD160).digest() if i == 2 else hmac.new(k, m, NAMES[i]).digest()
            out.append(f"hmac {i} {hx(k)} {hx(m)} {mac.hex()}")

# -------------------------------------------------------------------- SEED
for k, p in [(bytes(16), bytes(range(16))), (bytes(range(16)), bytes(16))] + [(rbytes(16), rbytes(16)) for _ in range(20)]:
    c = Cipher(SEED(k), modes.ECB()).encryptor().update(p)
    out.append(f"seed {k.hex()} {p.hex()} {c.hex()}")

# ------------------------------------------------------ prime field curves
cv = ecdsa.curves
for curve in [cv.NIST192p, cv.NIST224p, cv.NIST256p, cv.NIST384p, cv.NIST521p, cv.SECP256k1,
              cv.BRAINPOOLP160r1, cv.BRAINPOOLP256r1, cv.BRAINPOOLP320r1, cv.BRAINPOOLP512r1]:
    c = curve.curve
    p = c.p()
    ln = (p.bit_length() + 7) // 8
    g = curve.generator
    n = curve.order
    nl = (n.bit_length() + 7) // 8

    def enc(pt):
        return "04" + h(pt.x(), ln) + h(pt.y(), ln)

    def comp(pt):
        return ("03" if pt.y() & 1 else "02") + h(pt.x(), ln)

    for _ in range(3):
        k = rnd.randrange(1, n)
        q = g * rnd.randrange(1, n)
        d = g * rnd.randrange(1, n)
        r = g * k
        out.append(" ".join(["ecp", h(p, ln), h(c.a() % p, ln), h(c.b(), ln), enc(g), h(n, nl), h(k, nl), enc(q),
                             comp(d), enc(r), enc(q * k), enc(r + q), enc(d), comp(q + q)]))

# ----------------------------------------------------- binary field curves


def gf_mul(a, b, f, m):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> m & 1:
            a ^= f
    return r


def gf_inv(a, f):
    u, v, g1, g2 = a, f, 1, 0
    while u != 1:
        j = u.bit_length() - v.bit_length()
        if j < 0:
            u, v, g1, g2, j = v, u, g2, g1, -j
        u ^= v << j
        g1 ^= g2 << j
    return g1


class Binary:
    def __init__(self, f, a, b):
        self.f, self.m, self.a, self.b = f, f.bit_length() - 1, a, b

    def add(self, p, q):
        f, m = self.f, self.m
        if p is None:
            return q
        if q is None:
            return p
        (x1, y1), (x2, y2) = p, q
        if x1 == x2:
            if y1 != y2 or x1 == 0:
                return None
            lam = x1 ^ gf_mul(y1, gf_inv(x1, f), f, m)
            x3 = gf_mul(lam, lam, f, m) ^ lam ^ self.a
            return x3, gf_mul(x1, x1, f, m) ^ gf_mul(lam ^ 1, x3, f, m)
        lam = gf_mul(y1 ^ y2, gf_inv(x1 ^ x2, f), f, m)
        x3 = gf_mul(lam, lam, f, m) ^ lam ^ x1 ^ x2 ^ self.a
        return x3, gf_mul(lam, x1 ^ x3, f, m) ^ x3 ^ y1

    def mul(self, k, p):
        r = None
        for bit in bin(k)[2:]:
            r = self.add(r, r)
            if bit == "1":
                r = self.add(r, p)
        return r


def openssl_int(text, label):
    m = re.search(r"\n" + label + r":\s*(?:(\d+)(?: \(0x[0-9a-f]+\))?\n|((?:\s*[0-9a-f]{2}:?)+))", text)
    if m.group(1):
        return int(m.group(1))
    return int(re.sub(r"[\s:]", "", m.group(2)), 16)


for name in ["sect113r1", "sect131r1", "sect163k1", "sect163r2", "sect193r1", "sect233k1", "sect283r1",
             "sect409k1", "sect571r1"]:
    text = subprocess.run(["openssl", "ecparam", "-name", name, "-param_enc", "explicit", "-text", "-noout"],
                          capture_output=True, text=True, check=True).stdout
    f, a, b, n = (openssl_int(text, lbl) for lbl in ("Polynomial", "A", "B", "Order"))
    gen = re.sub(r"[\s:]", "", re.search(r"Generator \(uncompressed\):\s*((?:\s*[0-9a-f]{2}:?)+)", text).group(1))
    c = Binary(f, a, b)
    m = c.m
    ln = (m + 7) // 8
    nl = (n.bit_length() + 7) // 8
    ks = sorted((i for i in range(1, m) if f >> i & 1), reverse=True) + [0, 0]
    g = (int(gen[2: 2 + 2 * ln], 16), int(gen[2 + 2 * ln:], 16))

    def enc(pt):
        return "04" + h(pt[0], ln) + h(pt[1], ln)

    def comp(pt):
        z = gf_mul(pt[1], gf_inv(pt[0], f), f, m) if pt[0] else 0
        return "%02x" % (2 | (z & 1)) + h(pt[0], ln)

    # the arithmetic above against a key of OpenSSL
    key = subprocess.run(f"openssl ecparam -name {name} -genkey -noout | openssl ec -text -noout", shell=True,
                         capture_output=True, text=True, check=True).stdout
    priv = int(re.sub(r"[\s:]", "", re.search(r"priv:((?:\s*[0-9a-f]{2}:?)+)", key).group(1)), 16)
    pub = re.sub(r"[\s:]", "", re.search(r"pub:((?:\s*[0-9a-f]{2}:?)+)", key).group(1))
    assert enc(c.mul(priv, g)) == pub, name
    for _ in range(2):
        k = rnd.randrange(1, n)
        q = c.mul(rnd.randrange(1, n), g)
        d = c.mul(rnd.randrange(1, n), g)
        r = c.mul(k, g)
        out.append(" ".join(["ec2m", str(m), str(ks[0]), str(ks[1]), str(ks[2]), h(a, ln), h(b, ln), gen, h(n, nl),
                             h(k, nl), enc(q), comp(d), enc(r), enc(c.mul(k, q)), enc(c.add(r, q)), enc(d),
                             comp(c.add(q, q))]))

# ------------------------------------------------------------ EdDSA, X448
raw = serialization.Encoding.Raw
rawpub = serialization.PublicFormat.Raw
for i in range(4):
    for curve, cls, n in ((0, ed25519.Ed25519PrivateKey, 32), (1, ed448.Ed448PrivateKey, 57)):
        k = rbytes(n)
        msg = rbytes(i * 37)
        key = cls.from_private_bytes(k)
        out.append(f"ed {curve} {k.hex()} {hx(msg)} {key.public_key().public_bytes(raw, rawpub).hex()} "
                   f"{key.sign(msg).hex()}")
    k = x448.X448PrivateKey.from_private_bytes(rbytes(56))
    peer = x448.X448PrivateKey.from_private_bytes(rbytes(56)).public_key()
    kb = k.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    out.append(f"x448 {kb.hex()} - {k.public_key().public_bytes(raw, rawpub).hex()}")
    out.append(f"x448 {kb.hex()} {peer.public_bytes(raw, rawpub).hex()} {k.exchange(peer).hex()}")

# --------------------------------------------------------------------- RSA
HASHES = {0: MD5, 1: SHA1, 2: RIPEMD160, 3: SHA224, 4: SHA256, 5: SHA384, 6: SHA512}
for bits in (512, 1024, 2048):
    while True:
        pp, qq = (getPrime(bits // 2, randfunc=rbytes) for _ in range(2))
        if (pp * qq).bit_length() == bits and math.gcd(65537, (pp - 1) * (qq - 1)) == 1:
            break
    key = RSA.construct((pp * qq, 65537, pow(65537, -1, (pp - 1) * (qq - 1) // math.gcd(pp - 1, qq - 1)), pp, qq))
    k = bits // 8
    out.append(f"rsakey {h(key.n, k)} {h(key.e)} {h(key.d, k)} {h(key.p)} {h(key.q)}")
    for a, hm in HASHES.items():
        dg = hm.new(rbytes(40))
        if k >= hm.digest_size + 30:
            out.append(f"rsa_pkcs1 {a} {dg.hexdigest()} {pkcs1_15.new(key).sign(dg).hex()}")
        if k >= 2 * hm.digest_size + 2:
            out.append(f"rsa_pss {a} {dg.hexdigest()} {pss.new(key, rand_func=rbytes).sign(dg).hex()}")
            msg = rbytes(min(20, k - 2 * hm.digest_size - 2))
            ct = PKCS1_OAEP.new(key, hashAlgo=hm, randfunc=rbytes).encrypt(msg)
            out.append(f"rsa_oaep {a} {ct.hex()} {hx(msg)}")
    msg = rbytes(30)
    out.append(f"rsa_p1 {PKCS1_v1_5.new(key, randfunc=rbytes).encrypt(msg).hex()} {msg.hex()}")

# SM3, SM4 (package cryptography) and SM2 (gmssl, its random numbers from
# a seeded generator), with their own random numbers
srnd = random.Random(3)


def sbytes(n):
    return bytes(srnd.getrandbits(8) for _ in range(n))


for n in (0, 3, 55, 56, 64, 100, 200):
    m = b"abc" if n == 3 else sbytes(n)
    d = hashes.Hash(hashes.SM3())
    d.update(m)
    out.append(f"sm3 {hx(m)} {d.finalize().hex()}")
for _ in range(4):
    k, p = sbytes(16), sbytes(16)
    e = Cipher(algorithms.SM4(k), modes.ECB()).encryptor()
    out.append(f"sm4 {k.hex()} {p.hex()} {(e.update(p) + e.finalize()).hex()}")
gm_n = int(sm2.default_ecc_table["n"], 16)
sm2.func.random_hex = lambda n: "%0*x" % (n, srnd.getrandbits(4 * n))
for i in range(3):
    d = "%064x" % srnd.randrange(1, gm_n - 1)
    pub = sm2.CryptSM2(private_key=d, public_key="")._kg(int(d, 16), sm2.default_ecc_table["g"])
    c = sm2.CryptSM2(private_key=d, public_key=pub)
    m = sbytes(20 + 30 * i)
    sig = c.sign_with_sm3(m, sm2.func.random_hex(64))
    out.append(f"sm2sig {d} 04{pub} {m.hex()} {sig[:64]} {sig[64:]}")
    ct = c.encrypt(m)
    out.append(f"sm2enc {d} 04{ct.hex()} {m.hex()}")
print("\n".join(out))
