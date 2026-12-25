#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/ota_expanded: remote APDU scripts of ETSI TS 102 226 in
command packets (TS 102 225), in ENVELOPEs (SMS-PP DOWNLOAD), and what the
card must answer, for the test profile (profile/perso.apdu):

- the expanded format, definite and indefinite length coding, for remote
  file management (TAR B00011, two-key Triple DES of key version 2): the
  R-APDUs kept, Le '00', an error that ends the script, Bad format TLVs,
  Immediate Action (early response, proactive session indication, a
  DISPLAY TEXT, a record of EF.RMA), Error Action, Script Chaining;
- remote application management on the ISD (TAR 000000, key version 6):
  GET STATUS in both formats, SELECT refused, PUT KEY with the static DEK
  of the key set, a packet without ciphering below the MSL.

The packets are built and secured here with an independent Triple DES (the
Python package 'cryptography'); the expected responses follow from the
specifications and the profile's file contents, which are read from
files/. Proactive commands are checked with FETCH and answered with
TERMINAL RESPONSE.

    python3 tests/ota_expanded/gen_vectors.py > tests/ota_expanded/vectors.h
    clang-format -i tests/ota_expanded/vectors.h

Only needed when the vectors change; the test itself does not run Python.
"""

import os
import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives import cmac  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(HERE, "..", "..", "files", "3f00")

RFM = ("b00011", 0x25, "61626364656667687172737475767778", "81828384858687889192939495969798")
RAM = ("000000", 0x65, "d1d2d3d4d5d6d7d8e1e2e3e4e5e6e7e8", "c1c2c3c4c5c6c7c8d8d7d6d5d4d3d2d1")


def hx(s):
    return bytes.fromhex(s.replace(" ", ""))


def tdes(key, data, decrypt=False, ecb=False):
    k = hx(key) if isinstance(key, str) else key
    c = Cipher(TripleDES(k), modes.ECB() if ecb else modes.CBC(b"\0" * 8))
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def mac(key, data):
    """CBC MAC, last block padded with '00' (TS 102 225 5.1.3.1)"""
    if len(data) % 8:
        data += b"\0" * (8 - len(data) % 8)
    return tdes(key, data)[-8:]


def is_aes(app):
    return len(app) > 4 and app[4]


def blk(app):
    return 16 if is_aes(app) else 8


def enc(app, key, data, decrypt=False):
    if not is_aes(app):
        return tdes(key, data, decrypt)
    c = Cipher(algorithms.AES(hx(key)), modes.CBC(b"\0" * 16))
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def cc(app, key, data):
    if not is_aes(app):
        return mac(key, data)
    c = cmac.CMAC(algorithms.AES(hx(key)))
    c.update(data)
    return c.finalize()[:8]


def ber(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, value):
    return bytes([tag]) + ber(len(value)) + value


def envelope(app, cntr, data, spi1=0x16, spi2=0x19):
    tar, kx, kic, kid = app[:4]
    use_cc = (spi1 & 3) == 2
    ilen = 8 if use_cc else 0
    cipher = spi1 & 0x04
    b = blk(app)
    pad = (b - (6 + ilen + len(data)) % b) % b if cipher else 0
    sec_len = 6 + ilen + len(data) + pad
    hdr = bytes([0, 8 + sec_len, 13 + ilen, spi1, spi2, kx, kx]) + hx(tar) + cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    chk = cc(app, kid, hdr + body) if use_cc else b""
    sec = hdr[10:] + chk + body
    if cipher:
        sec = enc(app, kic, sec)
    ud = bytes([0x02, 0x70, 0x00]) + hdr[:10] + sec
    assert len(ud) <= 140
    tpdu = hx("6003912143" "7ff6" "62408011934280") + bytes([len(ud)]) + ud
    inner = hx("82028381" "860510426587f9") + tlv(0x8B, tpdu)
    env = tlv(0xD1, inner)
    assert len(env) <= 255
    return hx("80c20000") + bytes([len(env)]) + env


def response(app, cntr, rsc, data, spi2=0x19):
    """the response packet the card builds (padding '00')"""
    tar, kx, kic, kid = app[:4]
    use_cc = ((spi2 >> 2) & 3) == 2
    ilen = 8 if use_cc else 0
    cipher = spi2 & 0x10
    b = blk(app)
    pad = (b - (5 + 2 + ilen + len(data)) % b) % b if cipher else 0
    padding = b"\0" * pad
    total = 16 + ilen + len(data) + pad
    hdr = hx("027100") + (total - 5).to_bytes(2, "big") + bytes([10 + ilen]) + hx(tar) + cntr.to_bytes(5, "big") + bytes([pad, rsc])
    chk = cc(app, kid, hdr + data + padding) if use_cc else b""
    pkt = hdr + chk + data + padding
    if cipher:
        pkt = pkt[:9] + enc(app, kic, pkt[9:])
    return pkt


def definite(*tlvs):
    return tlv(0xAA, b"".join(tlvs))


def indefinite(*tlvs):
    return b"\xae\x80" + b"".join(tlvs) + b"\0\0"


def rsp_def(count, *tlvs):
    return tlv(0xAB, tlv(0x80, bytes([count])) + b"".join(tlvs))


def rsp_indef(*tlvs):
    return b"\xaf\x80" + b"".join(tlvs) + b"\0\0"


def capdu(s):
    return tlv(0x22, hx(s))


def rapdu(data, sw="9000"):
    return tlv(0x23, data + hx(sw))


def badformat(t):
    return bytes([0x90, 1, t])


steps = []


def step(name, apdu, sw, rsp=b""):
    steps.append((name, apdu.hex(), sw, rsp.hex()))


counters = {RFM[0]: 0x100, RAM[0]: 0}


def ota(name, app, script, rsp_data, sw=None, spi1=0x16, rsc=0x00):
    counters[app[0]] += 1
    c = counters[app[0]]
    # a response packet with an error status: '6200' with it (RP-ERROR)
    if sw is None:
        sw = 0x9000 if rsc == 0x00 else 0x6200
    step(name, envelope(app, c, script, spi1), sw, response(app, c, rsc, rsp_data))


def reset(name):
    steps.append((name, "reset", 0x9000, ""))


def fetch_and_answer(name, cmd_tlvs):
    """the proactive command (template 'D0') and a TERMINAL RESPONSE with
    'command performed successfully' for it"""
    cmd = tlv(0xD0, cmd_tlvs)
    step(name + ": FETCH", hx("80120000") + bytes([len(cmd)]), 0x9000, cmd)
    details = cmd_tlvs[:5]
    tr = details + hx("82028281") + hx("830100")
    step(name + ": TERMINAL RESPONSE", hx("80140000") + bytes([len(tr)]) + tr, 0x9000)


# EF.IMSI of the USIM: TAR B00011 is an ADF RFM application of the USIM,
# whose ADF is selected at the start (TS 102 226 7.3)
imsi = hx(open(os.path.join(FILES, "7ff0", "6f07")).read().strip())
assert len(imsi) == 9
lifecycle = hx(open(os.path.join(FILES, "a006")).read().strip())[0]

SEL_IMSI = "00a4000c026f07"
READ_IMSI = "00b0000009"
REFRESH_RMA = hx("810301010182028182" "9207013f007f106f53")
DISPLAY = hx("810301218082028102" "8d0404486921")

# expanded format, remote file management
ota("RFM definite: SELECT (no R-APDU), READ BINARY", RFM,
    definite(capdu(SEL_IMSI), capdu(READ_IMSI)), rsp_def(2, rapdu(imsi)))
ota("RFM indefinite: every R-APDU", RFM,
    indefinite(capdu(SEL_IMSI), capdu(READ_IMSI)), rsp_indef(rapdu(b""), rapdu(imsi)))
ota("RFM definite: Le '00' returns all data", RFM,
    definite(capdu(SEL_IMSI), capdu("00b0000000")), rsp_def(2, rapdu(imsi)))
ota("RFM definite: Le shorter than the data", RFM,
    definite(capdu(SEL_IMSI), capdu("00b0000004")), rsp_def(2, rapdu(imsi[:4])))
ota("RFM definite: the last command's R-APDU without Le", RFM,
    definite(capdu(SEL_IMSI)), rsp_def(1, rapdu(b"")))
ota("RFM definite: an error ends the script", RFM,
    definite(capdu("00a4000c026f99"), capdu(READ_IMSI)), rsp_def(1, rapdu(b"", "6a82")))
ota("RFM: bad format, unknown tag", RFM,
    definite(capdu(SEL_IMSI), hx("990100"), capdu(READ_IMSI)), rsp_def(2, badformat(1)))
ota("RFM: bad format, C-APDU shorter than 4", RFM,
    definite(capdu("00a400")), rsp_def(1, badformat(2)))
ota("RFM: bad format, C-APDU with a wrong Lc", RFM,
    definite(capdu("00a4000c032fe2")), rsp_def(1, badformat(2)))
ota("RFM: bad format, length beyond the template", RFM,
    hx("aa04" "220700a4"), rsp_def(1, badformat(2)))
ota("RFM: bad format, no length", RFM,
    hx("aa01" "22"), rsp_def(1, badformat(3)))
ota("RFM indefinite: bad format", RFM,
    indefinite(capdu(SEL_IMSI), hx("990100")), rsp_indef(rapdu(b""), badformat(1)))
ota("RFM: early response", RFM,
    definite(capdu(SEL_IMSI), hx("810182"), capdu(READ_IMSI)), rsp_def(2, rapdu(b"")))
ota("RFM: proactive session indication, no session", RFM,
    definite(hx("810181"), capdu(SEL_IMSI), capdu(READ_IMSI)), rsp_def(3, rapdu(imsi)))
ota("RFM: Immediate Action DISPLAY TEXT", RFM,
    definite(tlv(0x81, DISPLAY), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")), sw=0x9100 | (len(DISPLAY) + 2))
ota("RFM: proactive session indication while a session is ongoing", RFM,
    definite(hx("810181"), capdu(SEL_IMSI)), rsp_def(1, hx("810101")), sw=0x9100 | (len(DISPLAY) + 2))
ota("RFM: no indication, the ongoing session leaves the action out", RFM,
    definite(tlv(0x81, hx("810301210082028102" "8d0404486922")), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")),
    sw=0x9100 | (len(DISPLAY) + 2))
fetch_and_answer("DISPLAY TEXT of the Immediate Action", DISPLAY)
ota("RFM: Error Action on an error", RFM,
    definite(tlv(0x82, DISPLAY), capdu(SEL_IMSI), capdu("00a4000c026f99")),
    rsp_def(3, rapdu(b"", "6a82")), sw=0x9100 | (len(DISPLAY) + 2))
fetch_and_answer("DISPLAY TEXT of the Error Action", DISPLAY)
ota("RFM: Error Action without error", RFM,
    definite(tlv(0x82, DISPLAY), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")))
ota("RFM: Error Action of zero length cancels", RFM,
    definite(tlv(0x82, DISPLAY), hx("8200"), capdu("00a4000c026f99")), rsp_def(3, rapdu(b"", "6a82")))
ota("RFM: not an allowed proactive command (SEND SHORT MESSAGE)", RFM,
    definite(tlv(0x81, hx("810301130082028183" "8b0101")), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")))

# EF.RMA: a record written by RFM, then an action referencing it
rma_rec = ber(len(DISPLAY)) + DISPLAY
rma_rec += b"\xff" * (20 - len(rma_rec))
ota("RFM: a record of EF.RMA (DF.TELECOM)", RFM,
    definite(capdu("00a4000c023f00"), capdu("00a4000c027f10"), capdu("00a4000c026f53"),
             capdu("00dc0104" + "14" + rma_rec.hex())),
    rsp_def(4, rapdu(b"")), sw=0x9100 | (len(REFRESH_RMA) + 2))
# the terminal learns of the changed file (TS 102 223 6.4.7, file change
# notification)
fetch_and_answer("REFRESH of EF.RMA", REFRESH_RMA)
ota("RFM: Immediate Action, record 1 of EF.RMA", RFM,
    definite(hx("810101"), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")), sw=0x9100 | (len(DISPLAY) + 2))
fetch_and_answer("DISPLAY TEXT of EF.RMA", DISPLAY)

# script chaining
ota("RFM chaining: first script selects", RFM,
    definite(hx("830101"), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")))
ota("RFM chaining: subsequent script, more follow", RFM,
    definite(hx("830102"), capdu("00b0000002")), rsp_def(2, rapdu(imsi[:2])))
ota("RFM chaining: last script reads the file selected before", RFM,
    definite(hx("830103"), capdu(READ_IMSI)), rsp_def(2, rapdu(imsi)))
ota("RFM chaining: no previous script", RFM,
    definite(hx("830103"), capdu(READ_IMSI)), rsp_def(1, hx("830101")))
ota("RAM chaining: keep over reset is for RFM only", RAM,
    definite(hx("830111"), capdu("80f28002024f0000")), rsp_def(1, hx("830102")))
ota("RFM chaining: first script again", RFM,
    definite(hx("830101"), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")))
ota("RFM: a script without chaining ends the chain", RFM,
    definite(capdu("00a40004023f00")), rsp_def(1, rapdu(b"")))
ota("RFM chaining: so no previous script", RFM,
    definite(hx("830103"), capdu(READ_IMSI)), rsp_def(1, hx("830101")))
# Script Chaining '11': the file context and the PIN status survive card
# resets until the last script (TS 102 226 5.2.1.4, 7.1). PIN1 of the test
# profile is 1234 and disabled; with PIN1 enabled, READ of EF.IMSI needs
# it verified (EF.ARR of the USIM, record 5)
ENABLE_PIN1 = "0028000108" "31323334ffffffff"
VERIFY_PIN1 = "0020000108" "31323334ffffffff"
DISABLE_PIN1 = "0026000108" "31323334ffffffff"
ota("RFM chaining '11': first script selects EF.IMSI, enables and verifies PIN1", RFM,
    definite(hx("830111"), capdu(SEL_IMSI), capdu(ENABLE_PIN1), capdu(VERIFY_PIN1)), rsp_def(4, rapdu(b"")))
reset("card reset")
ota("RFM chaining after a reset: the file selected before, PIN1 verified", RFM,
    definite(hx("830102"), capdu("00b0000002")), rsp_def(2, rapdu(imsi[:2])))
reset("card reset")
ota("RFM chaining after a second reset: last script", RFM,
    definite(hx("830103"), capdu(READ_IMSI)), rsp_def(2, rapdu(imsi)))
reset("card reset")
ota("RFM chaining: the chain ended with the last script", RFM,
    definite(hx("830103"), capdu(READ_IMSI)), rsp_def(1, hx("830101")))
ota("RFM: PIN1 not verified in a new command session", RFM,
    definite(capdu(SEL_IMSI), capdu(READ_IMSI)), rsp_def(2, rapdu(b"", "6982")))
ota("RFM: PIN1 disabled again", RFM, definite(capdu(DISABLE_PIN1)), rsp_def(1, rapdu(b"")))
ota("RFM chaining '01': first script selects", RFM,
    definite(hx("830101"), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")))
reset("card reset")
ota("RFM chaining '01': not kept across a reset", RFM,
    definite(hx("830102"), capdu("00b0000002")), rsp_def(1, hx("830101")))
ota("RFM chaining '11' again", RFM,
    definite(hx("830111"), capdu(SEL_IMSI)), rsp_def(2, rapdu(b"")))
ota("RFM: a script without chaining ends the chain kept across resets", RFM,
    definite(capdu("00a40004023f00")), rsp_def(1, rapdu(b"")))
reset("card reset")
ota("RFM chaining: so no previous script after the reset", RFM,
    definite(hx("830103"), capdu(READ_IMSI)), rsp_def(1, hx("830101")))
ota("RFM: chaining TLV not first", RFM,
    definite(capdu(SEL_IMSI), hx("830101")), rsp_def(2, badformat(1)))

# remote application management on the ISD
isd_aid = hx("a000000151000000")
isd_status = tlv(0xE3, tlv(0x4F, isd_aid) + hx("9f7001") + bytes([lifecycle]) + hx("c5039efe80"))
ota("RAM definite: GET STATUS of the ISD", RAM,
    definite(capdu("80f28002024f0000")), rsp_def(1, rapdu(isd_status)))
ota("RAM indefinite: GET STATUS of the ISD", RAM,
    indefinite(capdu("80f28002024f0000")), rsp_indef(rapdu(isd_status)))
ota("RAM compact: GET STATUS, GET RESPONSE", RAM,
    hx("80f28002024f00" "00c00000") + bytes([len(isd_status)]), bytes([2]) + hx("9000") + isd_status)
ota("RAM: SELECT refused", RAM,
    definite(capdu("00a4040008" + isd_aid.hex())), rsp_def(1, rapdu(b"", "6d00")))
ota("RAM: no ciphering, below the MSL", RAM, definite(capdu("80f28002024f0000")), b"", spi1=0x12, rsc=0x0A)
# PUT KEY: key set 20 (SCP02, DEK 40..4F) replaced by key set 21, the keys
# ciphered with the static DEK of key set 20 in ECB mode (TS 102 226
# 8.2.1.5.2)
dek = hx("404142434445464748494a4b4c4d4e4f")
new = [hx("5051525354555657" "58595a5b5c5d5e5f"), hx("6061626364656667" "68696a6b6c6d6e6f"),
       hx("7071727374757677" "78797a7b7c7d7e7f")]
kcv = [tdes(k, b"\0" * 8, ecb=True)[:3] for k in new]
put = b"\x21" + b"".join(hx("8010") + tdes(dek, k, ecb=True) + b"\x03" + v for k, v in zip(new, kcv))
ota("RAM: PUT KEY, key set 20 to 21", RAM,
    definite(capdu("80d82081" + bytes([len(put)]).hex() + put.hex() + "00")),
    rsp_def(1, rapdu(b"\x21" + b"".join(kcv))))
ota("RAM: PUT KEY of a new key set refused", RAM,
    definite(capdu("80d80081" + bytes([len(put)]).hex() + put.hex() + "00")),
    rsp_def(1, rapdu(b"", "6985")))

# a load file over three compact scripts: the context of INSTALL [for load]
# is kept until the last LOAD (TS 102 226 8.2.1.4); the test's loader
# takes the blocks as the module AID
elf = hx("a00000099901")
module = hx("a0000009990101")
app_aid = hx("a000000999010101")
ota("RAM compact: INSTALL [for load]", RAM,
    hx("80e60200") + bytes([len(elf) + 5]) + bytes([len(elf)]) + elf + hx("00000000"), hx("016101"))
ota("RAM compact: LOAD block 0", RAM, hx("80e8000004") + module[:4], hx("019000"))
ota("RAM compact: last LOAD block 1, GET RESPONSE", RAM,
    hx("80e8800103") + module[4:] + hx("00c0000001"), hx("02900000"))
inst = (bytes([len(elf)]) + elf + bytes([len(module)]) + module + bytes([len(app_aid)]) + app_aid
        + hx("0100") + hx("02c900") + hx("00"))
ota("RAM: INSTALL [for install and make selectable]", RAM,
    definite(capdu("80e60c00" + bytes([len(inst)]).hex() + inst.hex() + "00")), rsp_def(1, rapdu(b"\0")))
app_status = tlv(0xE3, tlv(0x4F, app_aid) + hx("9f700107") + hx("c503000000") + tlv(0xC4, elf) + tlv(0xCC, isd_aid))
# the ARA-M of the profile comes first
ara_status = tlv(0xE3, tlv(0x4F, hx("a00000015141434c00")) + hx("9f700107") + hx("c503000000")
                 + tlv(0xC4, hx("a00000015141434c")) + tlv(0xCC, isd_aid))
ota("RAM: GET STATUS of the application", RAM,
    definite(capdu("80f24002024f0000")), rsp_def(1, rapdu(ara_status + app_status)))
ota("RAM: DELETE of the application", RAM,
    definite(capdu("80e40000" + bytes([len(app_aid) + 2]).hex() + "4f" + bytes([len(app_aid)]).hex() + app_aid.hex() + "00")),
    rsp_def(1, rapdu(b"\0")))
ota("RAM: GET STATUS, no application left but the ARA-M", RAM,
    definite(capdu("80f24002024f0000")), rsp_def(1, rapdu(ara_status)))

# PUT KEY of OTA key sets (TS 102 226 8.2.1.5): key set 6 (Triple DES, DEK
# 9A..A9) replaced, key set 9 made under the AES DEK of key set 8
DEK6 = "9a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9"
DEK8 = "808182838485868788898a8b8c8d8e8f"


def kcv_des(k):
    return tdes(k, b"\0" * 8, ecb=True)[:3]


def kcv_aes(k):
    c = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
    return (c.update(b"\1" * 16) + c.finalize())[:3]


def put_key(p1, new_kvn, keys):
    """keys: (type, clear key, ciphered field) per key from key id 1"""
    d = bytes([new_kvn])
    for t, k, f in keys:
        d += bytes([t, len(f)]) + f + b"\x03" + (kcv_aes(k) if t == 0x88 else kcv_des(k))
    return capdu("80d8%02x81%02x" % (p1, len(d)) + d.hex() + "00"), d


new_kic6 = hx("2122232425262728292a2b2c2d2e2f20")
new_kid6 = hx("3132333435363738393a3b3c3d3e3f30")
c, d = put_key(6, 6, [(0x80, new_kic6, tdes(DEK6, new_kic6, ecb=True)),
                      (0x80, new_kid6, tdes(DEK6, new_kid6, ecb=True))])
ota("RAM: PUT KEY of OTA key set 6, KIc and KID", RAM, definite(c),
    rsp_def(1, rapdu(bytes([6]) + kcv_des(new_kic6) + kcv_des(new_kid6))))
RAM6 = ("000000", 0x65, new_kic6.hex(), new_kid6.hex())
ota("RAM with the new keys of key set 6", RAM6, definite(capdu("80f28002024f0000")),
    rsp_def(1, rapdu(isd_status)))
counters[RAM6[0]] = counters[RAM[0]]
c, _ = put_key(6, 6, [(0x80, new_kic6, tdes(DEK6, new_kic6, ecb=True))])
c = c[:-4] + b"\x00\x00\x00" + c[-1:]
ota("RAM: PUT KEY with a wrong KCV", RAM6, definite(c), rsp_def(1, rapdu(b"", "9485")))
k = hx("000102030405060708090a0b0c0d0e0f")
c, _ = put_key(0, 9, [(0x88, k, bytes([16]) + tdes(DEK6, k, ecb=True))])
ota("RAM: PUT KEY of an AES key under a Triple DES DEK", RAM6, definite(c), rsp_def(1, rapdu(b"", "6a80")))
c, _ = put_key(0, 8, [(0x80, new_kic6, tdes(DEK6, new_kic6, ecb=True))])
ota("RAM: PUT KEY of a new key set with a KVN in use", RAM6, definite(c), rsp_def(1, rapdu(b"", "6a80")))

RAM8 = ("000000", 0x82, "606162636465666768696a6b6c6d6e6f", "707172737475767778797a7b7c7d7e7f", True)
kic9 = hx("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
kid9 = hx("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
dek9 = hx("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf")
c, _ = put_key(0, 9, [(0x88, kic9, bytes([16]) + enc(RAM8, DEK8, kic9)),
                      (0x88, kid9, bytes([16]) + enc(RAM8, DEK8, kid9) + bytes([8])),
                      (0x88, dek9, bytes([16]) + enc(RAM8, DEK8, dek9))])
ota("RAM with AES key set 8: PUT KEY of a new key set 9", RAM8, definite(c),
    rsp_def(1, rapdu(bytes([9]) + kcv_aes(kic9) + kcv_aes(kid9) + kcv_aes(dek9))))
counters[RAM8[0]] = counters[RAM[0]]
RAM9 = ("000000", 0x92, kic9.hex(), kid9.hex(), True)
ota("RAM with key set 9 (AES)", RAM9, definite(capdu("80f28002024f0000")), rsp_def(1, rapdu(isd_status)))

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* generated by gen_vectors.py */")
print("struct vector {\n\tconst char *name;\n\tconst char *apdu;\n\tuint16_t sw;\n\tconst char *rsp;\n};\n")
print("static const struct vector vectors[] = {")
for name, apdu, sw, rsp in steps:
    print(f'\t{{ "{name}", "{apdu}", 0x{sw:04x}, "{rsp}" }},')
print("};")
