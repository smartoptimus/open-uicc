#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/sc: the APDU secure channels of ETSI TS 102 484 (7, 9.1,
10, 11) with MANAGE SECURE CHANNEL and TRANSACT DATA of TS 102 221
(11.1.20, 11.1.21), as a terminal sees them.

Worked out here from the specifications: HMAC-SHA-256 with hmac, Kexp of
clause 11, AES-128 CBC and CMAC, Triple DES CBC and the retail MAC (ISO/IEC
9797-1 MAC algorithm 3) of the Python package 'cryptography', CRC32 with
zlib. The card's random numbers come from the stream each step gives
(sc_test.c): MSA_ID; CSA_ID then Unonce; the nonce then the padding.

    python3 tests/sc/gen_vectors.py > tests/sc/vectors.h
    clang-format -i tests/sc/vectors.h
"""

import hashlib
import hmac
import os
import zlib

from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
USIM_AID = bytes.fromhex("a0000000871002ffffffff8907090000")


def profile_file(*path):
    return bytes.fromhex(open(os.path.join(ROOT, "files", "3f00", *path)).read().strip())


ICCID = profile_file("2fe2")
TERMINAL_ID = bytes.fromhex("35123456789012345f00")[:8] + b"\x00\x00"
PLATFORM = b"platform"

steps = []


def step(name, apdu, rsp="9000", rnd=b""):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(),
                  rsp if isinstance(rsp, str) else rsp.hex(), rnd.hex()))


def ber(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def tlv(t, v):
    return bytes([t]) + ber(len(v)) + v


def lv(v):
    return bytes([len(v)]) + v


def hm(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def kexp(k, s, n):
    """TS 102 484 11"""
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hm(k, t, s, bytes([i]))
        out += t
        i += 1
    return out[:n]


def rnd(seed, n):
    """a stream of n bytes the card takes as its random numbers"""
    return bytes((seed + i) & 0xFF for i in range(n))


def des_ecb(key8, block, dec=False):
    c = Cipher(TripleDES(key8 * 3), modes.ECB())
    x = c.decryptor() if dec else c.encryptor()
    return x.update(block) + x.finalize()


def retail_mac(key, data):
    """ISO/IEC 9797-1 MAC algorithm 3 with DES, padding method 1 (data a
    multiple of 8 bytes)"""
    h = bytes(8)
    for i in range(0, len(data), 8):
        h = des_ecb(key[:8], bytes(a ^ b for a, b in zip(h, data[i:i + 8])))
    return des_ecb(key[:8], des_ecb(key[8:16], h, True))


class Csa:
    """a Connection SA as the terminal keeps it"""

    def __init__(self, ms, msa_id, tsca=0x07, tsim=0x07):
        self.ms, self.msa_id, self.tsca, self.tsim = ms, msa_id, tsca, tsim
        self.tnonce = bytes(range(0x30, 0x40))
        self.counter = 0

    def response(self, csa_id, unonce):
        """the card's choice and the CSAMAC it sends"""
        self.uca = 0x04 if self.tsca & 4 else 0x02 if self.tsca & 2 else 0x01
        self.uim = 0x04 if self.tsim & 4 else 0x02 if self.tsim & 2 else 0x01
        self.id, self.unonce = csa_id, unonce
        km = kexp(self.ms, unonce + self.tnonce, 58)
        self.kmac = km[:16]
        kl = 24 if self.uca == 0x02 else 16
        self.kic = km[16:16 + kl]
        self.kid = km[16 + kl:16 + kl + 16]
        self.csamac = hm(self.kmac, self.msa_id, self.tnonce, bytes([self.tsca, self.tsim]), csa_id, unonce,
                         bytes([self.uca, self.uim]))[:16]
        return tlv(0x73, tlv(0x89, bytes([self.uca, self.uim])) + tlv(0x8B, csa_id) + tlv(0x8C, unonce)
                   + tlv(0x8F, self.csamac))

    def sscmac(self):
        return hm(self.kmac, self.id, self.unonce, bytes([self.uca, self.uim]), self.csamac)[:16]

    def block(self):
        return 16 if self.uca == 0x04 else 8

    def crypt(self, data, dec=False):
        if self.uca == 0x04:
            c = Cipher(algorithms.AES(self.kic), modes.CBC(bytes(16)))
        else:
            c = Cipher(TripleDES(self.kic if self.uca == 0x02 else self.kic + self.kic[:8]), modes.CBC(bytes(8)))
        x = c.decryptor() if dec else c.encryptor()
        return x.update(data) + x.finalize()

    def checksum(self, data):
        if self.uim == 0x04:
            c = cmac.CMAC(algorithms.AES(self.kid))
            c.update(data)
            return c.finalize()[:8]
        if self.uim == 0x02:
            return retail_mac(self.kid, data)
        return zlib.crc32(data).to_bytes(4, "big") + bytes(4)

    def seal(self, tag, payload, nonce, padding_seed, counter=None):
        self.counter += 1
        n = 16 + len(tlv(tag, payload))
        pad = (self.block() - (n + 8) % self.block()) % self.block()
        plain = nonce + (counter if counter is not None else self.counter).to_bytes(8, "big") + tlv(tag, payload)
        plain += rnd(padding_seed, pad)
        plain += self.checksum(plain)
        return tlv(0x81, self.crypt(plain)), pad


def msc(name, p1, data, rsp_data=None, sw="9000", split=None, rand=b"", ch=0):
    """MANAGE SECURE CHANNEL: the command data (in two blocks at split),
    then the response"""
    cla = "%02x" % ch
    d = tlv(0x73, data)
    if split:
        step(name + ": first block", bytes.fromhex(cla + "73%02x80" % p1) + lv(d[:split]), "63f1")
        d = d[split:]
        p2 = "00"
    else:
        p2 = "80"
    step(name + ": command data", bytes.fromhex(cla + "73%02x%s" % (p1, p2)) + lv(d),
         "62f3" if rsp_data is not None else sw, rand)
    if rsp_data is not None:
        step(name + ": response", bytes.fromhex(cla + "73%02xa000" % p1), rsp_data.hex() + "9000")


def master_sa(name, kam, uappli, rsp_kam=None, msa_rnd=None, sw="9000", split=None, ch=0, tid=TERMINAL_ID):
    data = tlv(0x87, bytes([kam])) + tlv(0x83, tid) + tlv(0x84, PLATFORM) + tlv(0x85, ICCID) + tlv(0x86, uappli)
    if rsp_kam is None:
        msc(name, 0x01, data, None, sw, split, ch=ch)
        return None
    msa_id = rnd(msa_rnd, 16)
    msc(name, 0x01, data, tlv(0x73, tlv(0x87, bytes([rsp_kam])) + tlv(0x88, msa_id)), split=split,
        rand=rnd(msa_rnd, 16), ch=ch)
    return msa_id


def connection_sa(name, ms, msa_id, seed, tsca=0x07, tsim=0x07, ch=0):
    c = Csa(ms, msa_id, tsca, tsim)
    stream = rnd(seed, 32)
    want = c.response(stream[:16], stream[16:])
    msc(name, 0x02, tlv(0x89, bytes([tsca, tsim])) + tlv(0x88, msa_id) + tlv(0x8A, c.tnonce), want,
        rand=stream, ch=ch)
    return c


def start(name, c, container, session, bad=False, ch=0):
    mac = c.sscmac()
    if bad:
        mac = bytes([mac[0] ^ 1]) + mac[1:]
    data = tlv(0x89, bytes([c.uca, c.uim])) + tlv(0x8B, c.id) + tlv(0x8D, mac) + tlv(0x8E, bytes([container]))
    if bad:
        msc(name, 0x03, data, None, "9862", ch=ch)
        return
    msc(name, 0x03, data, tlv(0x53, bytes([session << 6])), ch=ch)
    c.container, c.session, c.ch = container, session, ch


def containers(c, blob):
    out = []
    for i in range(0, len(blob), c.container):
        part = blob[i:i + c.container]
        out.append(part + bytes(c.container - len(part)))
    return out


def transact(name, c, capdu, rapdu, nonce_seed=0x90, pad_seed=0xA0, sw_last=None):
    """C-APDU into the channel, R-APDU back: the card's nonce and padding
    come from its stream"""
    blob, _ = c.seal(0x82, capdu, bytes(range(0x10, 0x18)), 0x50)
    parts = containers(c, blob)
    cla = "%02x" % c.ch
    s2 = c.session << 1
    # the card's response blob, its counter the command's + 1
    nonce = rnd(nonce_seed, 8)
    n = 16 + len(tlv(0x83, rapdu))
    pad = (c.block() - (n + 8) % c.block()) % c.block()
    stream = nonce + rnd(pad_seed, pad)
    rblob, _ = c.seal(0x83, rapdu, nonce, pad_seed)
    for i, p in enumerate(parts):
        last = i == len(parts) - 1
        rem = len(parts) - 1 - i
        apdu = bytes.fromhex(cla + "75") + bytes([c.session << 6 | 0x04, rem]) + lv(tlv(0x80, p))
        if last:
            step(name + ": command block %d" % (i + 1), apdu, sw_last or "92%02x" % (s2 | 1), stream)
        else:
            step(name + ": command block %d" % (i + 1), apdu, "92%02x" % s2)
    if sw_last:
        return
    rparts = containers(c, rblob)
    for i, p in enumerate(rparts):
        more = i < len(rparts) - 1
        step(name + ": response block %d" % (i + 1), bytes.fromhex(cla + "75") + bytes([c.session << 6, 0, 0]),
             (tlv(0x80, p)).hex() + "92%02x" % (s2 | (1 if more else 0)))


def bad_transact(name, c, capdu, wrong_counter=False, wrong_sum=False):
    """a blob the card refuses ('9862'): the counter or the checksum wrong;
    the terminal's counter stays"""
    keep = c.counter
    nonce = bytes(range(0x10, 0x18))
    c.counter += 1
    n = 16 + len(tlv(0x82, capdu))
    pad = (c.block() - (n + 8) % c.block()) % c.block()
    plain = nonce + (c.counter + (5 if wrong_counter else 0)).to_bytes(8, "big") + tlv(0x82, capdu) + rnd(0x50, pad)
    s = c.checksum(plain)
    if wrong_sum:
        s = bytes([s[0] ^ 0x80]) + s[1:]
    blob = tlv(0x81, c.crypt(plain + s))
    c.counter = keep
    parts = containers(c, blob)
    for i, p in enumerate(parts):
        rem = len(parts) - 1 - i
        apdu = bytes.fromhex("%02x75" % c.ch) + bytes([c.session << 6 | 0x04, rem]) + lv(tlv(0x80, p))
        step(name + ": block %d" % (i + 1), apdu, "9862" if rem == 0 else "92%02x" % (c.session << 1))


def ref_digest(tid, tappli, uid, uappli):
    return hashlib.sha256(tid + tappli + uid + uappli).digest()


def psk_record(psk, ref, masters, csas, txs, state=0x01):
    cl = bytes(2) + masters.to_bytes(2, "big") + csas.to_bytes(4, "big") + txs.to_bytes(8, "big")
    return bytes([state]) + cl + psk + ref + bytes(2) + b"\xff"


# ------------------------------------------------------------ discovery
dir_recs = profile_file("2f00")
eps = tlv(0x81, ICCID) + tlv(0x82, bytes([0x01, 0x01, 0x04, 0x03, 0xFC, 0xFF, 0xFF]))
for i in range(0, len(dir_recs), 0x32):
    r = dir_recs[i:i + 0x32]
    if r[0] == 0x61:
        aid = r[4:4 + r[3]]
        eps += tlv(0x82, bytes([0x02, 0x01, 0x04, 0x03, 0xFC, 0xFF, 0xFF]) + aid)
step("Retrieve UICC Endpoints", "007300a000", tlv(0x73, eps).hex() + "9000")
step("Retrieve UICC Endpoints: P2 '80'", "0073008000", "6b00")
step("MANAGE SECURE CHANNEL with P1 '05'", "0073058000", "6b00")
step("next block without a first one", "00730200021234", "6985")

# --------------------------------------------- Master SA: pre-agreed key
PSK = bytes(range(0xC0, 0xE0))
REF = ref_digest(TERMINAL_ID, PLATFORM, ICCID, PLATFORM)
master_sa("Master SA without a key", 0x03, PLATFORM, sw="6400")
step("VERIFY ADM", "0020000a0831323334ffffffff")
step("SELECT MF", "00a4000c023f00")
step("SELECT a027", "00a4000c02a027")
# Master SAs 2, Connection SAs 3 each, 5 transactions each
step("UPDATE RECORD 1 of a027: the platform's key", "00dc010454" + psk_record(PSK, REF, 2, 3, 5).hex())
master_sa("Master SA with GBA only offered", 0x01, PLATFORM, sw="6400")
msc("Master SA of another UICC_ID", 0x01, tlv(0x87, b"\x02") + tlv(0x83, TERMINAL_ID) + tlv(0x84, PLATFORM)
    + tlv(0x85, bytes(10)) + tlv(0x86, PLATFORM), sw="6400")
msa1 = master_sa("Master SA", 0x03, PLATFORM, rsp_kam=0x82, msa_rnd=0x40, split=20)
ms1 = hm(PSK, msa1)

# ------------------------------------------------ Connection SA, start
c1 = connection_sa("Connection SA (AES, CMAC)", ms1, msa1, 0x60)
start("Start Secure Channel with a wrong SSCMAC", c1, 64, 0, bad=True)
c1 = connection_sa("Connection SA again", ms1, msa1, 0x70)
start("Start Secure Channel", c1, 64, 0)
step("SELECT outside the secure channel", "00a4000c023f00", "6989")
step("MANAGE CHANNEL outside the secure channel", "0070000001", "6989")
step("a command on channel 1, not open", "01a4000c023f00", "6881")
step("GET RESPONSE outside it", "00c0000000", "6f00")

# ------------------------------------------------------- TRANSACT DATA
transact("SELECT EF.ICCID", c1, bytes.fromhex("00a4000c022fe2"), b"\x90\x00")
transact("READ BINARY", c1, bytes.fromhex("00b000000a"), ICCID + b"\x90\x00", 0x91, 0xA1)
transact("MANAGE CHANNEL inside", c1, bytes.fromhex("0070000001"), b"\x01\x90\x00", 0x92, 0xA2)
step("TRANSACT DATA before data", "0075000000", "6985")
bad_transact("a wrong counter", c1, bytes.fromhex("00a4000c022f00"), wrong_counter=True)
bad_transact("a wrong checksum", c1, bytes.fromhex("00a4000c022f00"), wrong_sum=True)
transact("SELECT EF.DIR on channel 1", c1, bytes.fromhex("01a4000c022f00"), b"\x90\x00", 0x93, 0xA3)
transact("READ RECORD 2 of EF.DIR on channel 1, the last transaction", c1, bytes.fromhex("01b2020432"),
         dir_recs[0x32:0x64] + b"\x90\x00", 0x94, 0xA4)
transact("one transaction too many", c1, bytes.fromhex("00a4000c023f00"), b"", sw_last="9863")
step("SELECT after the Connection SA ended", "00a4000c023f00")
step("TRANSACT DATA of the ended session", "0075000000", "6985")

# ---------------------------------- the other algorithms, the CSA limit
c2 = connection_sa("Connection SA (3DES 3 keys, retail MAC)", ms1, msa1, 0x80, tsca=0x02, tsim=0x02)
start("Start Secure Channel (3DES 3 keys)", c2, 32, 0)
transact("STATUS in 3DES", c2, bytes.fromhex("80f2000c00"), b"\x90\x00", 0x95, 0xA5)
mac = hm(c2.kmac, c2.id)[:16]
msc("Terminate the Connection SA, a wrong MAC", 0x04, tlv(0x8B, c2.id + bytes([mac[0] ^ 1]) + mac[1:]), sw="9862")
msc("Terminate the Connection SA", 0x04, tlv(0x8B, c2.id + mac))
msc("Terminate it again", 0x04, tlv(0x8B, c2.id + mac))
step("SELECT after the termination", "00a4000c023f00")
msc("Connection SA over the limit", 0x02, tlv(0x89, b"\x07\x07") + tlv(0x88, msa1) + tlv(0x8A, bytes(16)),
    sw="9863")
msc("Connection SA of the ended Master SA", 0x02, tlv(0x89, b"\x07\x07") + tlv(0x88, msa1) + tlv(0x8A, bytes(16)),
    sw="6a88")

# -------------------------------- a second Master SA, CRC32, its end
msa2 = master_sa("second Master SA", 0x02, PLATFORM, rsp_kam=0x82, msa_rnd=0xB0)
ms2 = hm(PSK, msa2)
c3 = connection_sa("Connection SA (3DES 2 keys, CRC32)", ms2, msa2, 0xC0, tsca=0x01, tsim=0x01)
start("Start Secure Channel (3DES 2 keys)", c3, 16, 0)
transact("STATUS with CRC32", c3, bytes.fromhex("80f2000c00"), b"\x90\x00", 0x96, 0xA6)
mac = hm(ms2, msa2)[:16]
msc("Terminate the Master SA, a wrong MAC", 0x04, tlv(0x88, msa2 + bytes(16)), sw="9862")
msc("Terminate the Master SA", 0x04, tlv(0x88, msa2 + mac))
step("SELECT after the Master SA ended", "00a4000c023f00")
step("TRANSACT DATA after the Master SA ended", "0075000000", "6985")
master_sa("third Master SA: the key made its two, it goes", 0x02, PLATFORM, sw="6400")
step("SELECT a027 for the key", "00a4000c02a027")
step("READ RECORD 1 of a027: deleted", "00b2010454", "ff" * 0x54 + "9000")

# --------------------------------------------- an application channel
REF_USIM = ref_digest(TERMINAL_ID, PLATFORM, ICCID, USIM_AID)
PSK_USIM = bytes(range(0x20, 0x40))
step("UPDATE RECORD 2 of a027: the USIM's key", "00dc020454" + psk_record(PSK_USIM, REF_USIM, 1, 2, 9).hex())
master_sa("Master SA of the USIM on the basic channel", 0x02, USIM_AID, sw="6400")
# channel 1, opened inside the platform's channel, is still there
step("SELECT ADF.USIM on channel 1", "01a4040c10" + USIM_AID.hex())
master_sa("Master SA of the platform on channel 1", 0x02, PLATFORM, sw="6400", ch=1)
msa3 = master_sa("Master SA of the USIM", 0x02, USIM_AID, rsp_kam=0x82, msa_rnd=0xD0, ch=1)
ms3 = hm(PSK_USIM, msa3)
msc("Connection SA of the USIM on the basic channel", 0x02,
    tlv(0x89, b"\x07\x07") + tlv(0x88, msa3) + tlv(0x8A, bytes(16)), sw="6985")
c4 = connection_sa("Connection SA of the USIM", ms3, msa3, 0xE0, ch=1)
start("Start Secure Channel on channel 1", c4, 48, 0, ch=1)
step("SELECT on channel 1 outside", "01a4000c026f07", "6989")
step("SELECT on the basic channel", "00a4000c023f00")
transact("SELECT EF.IMSI in the USIM", c4, bytes.fromhex("01a4000c026f07"), b"\x90\x00", 0x97, 0xA7)
transact("a command for the basic channel", c4, bytes.fromhex("00a4000c023f00"), b"\x68\x81", 0x98, 0xA8)
step("MANAGE CHANNEL: close 1", "0070800100")
step("TRANSACT DATA on the closed channel", "0175000000", "6881")

# ------------------------- reset: the Master SA stays, the CSAs end
step("reset", "reset")
step("MANAGE CHANNEL: open 1 after the reset", "0070000001", "019000")
step("SELECT ADF.USIM on channel 1 after the reset", "01a4040c10" + USIM_AID.hex())
step("TRANSACT DATA after the reset", "0175000000", "6985")
c5 = connection_sa("Connection SA of the USIM's Master SA after the reset", ms3, msa3, 0xF0, ch=1)
master_sa("Master SA of the USIM's key, used up", 0x02, USIM_AID, sw="6400", ch=1)

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command, response (data and SW), the card's random stream */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n"
      "\tconst char *rnd;\n} steps[] = {")
for name, apdu, rsp, r in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}",\n\t  "{r}" }},')
print("};")
