#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""The SecureChannel part of tests/jcvm/gp_api.script: the host side of
SCP03 (GlobalPlatform Card Specification v2.3 Amendment D) for the key set
KVN '30' of the test profile (EF A008: ENC 00..0F, MAC 10..1F, DEK 20..2F,
sequence counter 0), written here with the AES and CMAC of the Python
package cryptography, not with the card's code.

    python3 -I tests/jcvm/gen_gp_sc.py

prints the lines of the script between the markers '# -- SecureChannel'
and '# -- end', each command with the answer it must get in a comment.
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

ENC = bytes(range(0x00, 0x10))
MAC = bytes(range(0x10, 0x20))
DEK = bytes(range(0x20, 0x30))
ISD = bytes.fromhex("A000000151000000")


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


def aes_cbc(key, iv, data, decrypt=False):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    x = c.decryptor() if decrypt else c.encryptor()
    return x.update(data) + x.finalize()


def aes_block(key, block):
    c = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return c.update(block) + c.finalize()


def pad(d):
    d += b"\x80"
    return d + bytes(-len(d) % 16)


class Session:
    def __init__(self, seq, host_challenge, level):
        self.seq = seq.to_bytes(3, "big")
        self.card_challenge = kdf(ENC, 0x02, self.seq + ISD, 64)
        ctx = host_challenge + self.card_challenge
        self.s_enc = kdf(ENC, 0x04, ctx, 128)
        self.s_mac = kdf(MAC, 0x06, ctx, 128)
        self.s_rmac = kdf(MAC, 0x07, ctx, 128)
        self.card_cryptogram = kdf(self.s_mac, 0x00, ctx, 64)
        self.host_cryptogram = kdf(self.s_mac, 0x01, ctx, 64)
        self.host_challenge = host_challenge
        self.level = level
        self.mcv = bytes(16)
        self.counter = 0

    def init_update(self):
        cmd = bytes.fromhex("80503000") + bytes([8]) + self.host_challenge
        rsp = bytes(10) + bytes([0x30, 0x03, 0x70]) + self.card_challenge + self.card_cryptogram + self.seq
        return cmd, rsp

    def command(self, cla, ins, p1, p2, data, encrypt=True):
        """a command with C-MAC (and C-DECRYPTION) of the level"""
        if self.level & 0x02 and encrypt:
            self.counter += 1
            if data:
                iv = aes_block(self.s_enc, self.counter.to_bytes(16, "big"))
                data = aes_cbc(self.s_enc, iv, pad(data))
        hdr = bytes([cla | 0x04, ins, p1, p2, len(data) + 8])
        full = cmac(self.s_mac, self.mcv + hdr + data)
        self.mcv = full
        return hdr + data + full[:8]

    def ext_auth(self):
        return self.command(0x80, 0x82, self.level, 0x00, self.host_cryptogram, False)

    def response(self, data, sw=b"\x90\x00"):
        """a response with R-ENCRYPTION and R-MAC of the level"""
        if self.level & 0x20 and data:
            iv = aes_block(self.s_enc, b"\x80" + self.counter.to_bytes(15, "big"))
            data = aes_cbc(self.s_enc, iv, pad(data))
        if self.level & 0x10:
            data += cmac(self.s_rmac, self.mcv + data + sw)[:8]
        return data + sw


def line(name, cmd, want):
    print("# %s" % want.hex())
    print("%s %s" % (name, cmd.hex().upper()))


print("# -- SecureChannel")
print("# no session: unwrap() leaves a command without secure messaging as it")
print("# is, wrap() takes the status word away; no sensitive data")
line("sc-level", bytes.fromhex("803B000000"), bytes.fromhex("009000"))
line("sc-plain", bytes.fromhex("803A000002AABB"), bytes.fromhex("803A000002AABB9000"))
line("sc-decrypt", bytes.fromhex("803C000010") + bytes(16), bytes.fromhex("6985"))

print("# a session at level '33' (C-MAC, C-DECRYPTION, R-MAC, R-ENCRYPTION)")
s = Session(1, bytes.fromhex("1122334455667788"), 0x33)
cmd, rsp = s.init_update()
line("sc-initialize-update", cmd, rsp + b"\x90\x00")
line("sc-external-authenticate", s.ext_auth(), bytes.fromhex("9000"))
line("sc-level", bytes.fromhex("803B000000"), bytes.fromhex("B39000"))
plain = bytes.fromhex("CAFEBABE0102")
cmd = s.command(0x80, 0x3A, 0x00, 0x00, plain)
unwrapped = bytes.fromhex("803A0000") + bytes([len(plain)]) + plain
line("sc-protected", cmd, s.response(unwrapped))
cmd = s.command(0x80, 0x3A, 0x01, 0x02, b"")
line("sc-protected-no-data", cmd, s.response(bytes.fromhex("803A010200")))
print("# a command without C-MAC: an error, the session ends but its")
print("# compulsory level stays until resetSecurity()")
line("sc-unprotected", bytes.fromhex("803A000002AABB"), bytes.fromhex("6982"))
line("sc-level", bytes.fromhex("803B000000"), bytes.fromhex("009000"))
line("sc-after-abort", bytes.fromhex("803A000002AABB"), bytes.fromhex("6985"))
line("sc-reset", bytes.fromhex("803E000000"), bytes.fromhex("9000"))
line("sc-plain", bytes.fromhex("803A000002AABB"), bytes.fromhex("803A000002AABB9000"))

print("# a session at level '01' (C-MAC): sensitive data with the DEK, then")
print("# R-MAC added with setSecurityLevel(), not below the compulsory level")
s = Session(2, bytes.fromhex("8877665544332211"), 0x01)
cmd, rsp = s.init_update()
line("sc-initialize-update", cmd, rsp + b"\x90\x00")
line("sc-external-authenticate", s.ext_auth(), bytes.fromhex("9000"))
secret = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
enc = aes_cbc(DEK, bytes(16), secret)
line("sc-decrypt", bytes.fromhex("803C000010") + enc, secret + b"\x90\x00")
line("sc-encrypt", bytes.fromhex("803D000010") + secret, enc + b"\x90\x00")
line("sc-encrypt-length", bytes.fromhex("803D00000F") + secret[:15], bytes.fromhex("6700"))
line("sc-set-rmac", bytes.fromhex("803F110000"), bytes.fromhex("9000"))
s.level = 0x11
cmd = s.command(0x80, 0x3A, 0x00, 0x00, bytes.fromhex("0102"))
line("sc-protected-rmac", cmd, s.response(bytes.fromhex("803A0000020102")))
line("sc-set-below", bytes.fromhex("803F000000"), bytes.fromhex("6985"))
line("sc-reset", bytes.fromhex("803E000000"), bytes.fromhex("9000"))
print("# -- end")
