#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/usat_events: the (U)SAT events of 3GPP TS 31.130 6.2 for
two toolkit applications of the test, A with TAR 'C00001' and B without a
TAR, on the test profile (profile/perso.apdu):

- a short message point to point secured by TS 31.115 for TAR 'C00001'
  (EVENT_FORMATTED_SMS_PP_ENV): application A gets the data deciphered and
  posts the additional response data of the response packet; the same
  below the MSL of A, and for a TAR that no application has;
- unformatted short messages (EVENT_UNFORMATTED_SMS_PP_ENV), single and in
  two parts, for A and B; A answers;
- Cell Broadcast download (TS 31.111 7.1.2): an unformatted message of one
  and of two pages (EVENT_UNFORMATTED_SMS_CB), a secured one with message
  identifier '1080' for TAR 'C00001' (EVENT_FORMATTED_SMS_CB, TS 31.115 5);
- MO short message control (EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA);
- USSD download (TS 31.111 7.6): a USSD string of TS 31.115 6 (DCS '96',
  PFI, the CPI '03' before the command packet) for TAR 'C00001', single and
  in two strings with a CCF (EVENT_FORMATTED_USSD), with the response packet
  (RPI '04') after the PFI in the answer; an unformatted one
  (EVENT_UNFORMATTED_USSD); one for a TAR nobody has;
- the event downloads of 3GPP TS 31.111 8.25 for application B: network
  rejection, CSG cell selection, IMS registration, incoming IMS data, data
  connection status change, CAG cell selection;
- short messages stored by UPDATE RECORD of EF.SMS of the USIM: a secured one for TAR 'C00001' (EVENT_FORMATTED_SMS_PP_UPD) and an
  unformatted one (EVENT_UNFORMATTED_SMS_PP_UPD), only with the record
  status '03' (to be read).

The key set of key version 6 (EF a00f, Triple DES with two keys) secures
the packets; the counter record 'C00000'/'F00000' of EF a005 counts them.
The packets are built and secured here with an independent Triple DES (the
Python package 'cryptography').

    python3 tests/usat_events/gen_vectors.py > tests/usat_events/vectors.h
    clang-format -i tests/usat_events/vectors.h
"""

import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, modes  # noqa: E402

KIC = "d1d2d3d4d5d6d7d8e1e2e3e4e5e6e7e8"
KID = "c1c2c3c4c5c6c7c8d8d7d6d5d4d3d2d1"
# key version 6, two-key Triple DES in outer CBC mode, for KIc and KID
KX = 0x65
TAR_A = "c00001"


def hx(s):
    return bytes.fromhex(s.replace(" ", ""))


def tdes(key, data, decrypt=False):
    c = Cipher(TripleDES(hx(key)), modes.CBC(b"\0" * 8))
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def mac(key, data):
    """CBC MAC, last block padded with '00' (TS 102 225 5.1.3.1)"""
    if len(data) % 8:
        data += b"\0" * (8 - len(data) % 8)
    return tdes(key, data)[-8:]


def ber(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n])


def tlv(tag, value):
    return bytes([tag]) + ber(len(value)) + value


def packet(tar, cntr, data, spi1=0x16, spi2=0x19, cpi=b""):
    """the command packet from CPL on (TS 102 225 5.1.1): checksum, then
    ciphering of the part after TAR; the checksum covers a CPI before CPL
    (USSD, TS 31.115 6.1)"""
    use_cc = (spi1 & 3) == 2
    ilen = 8 if use_cc else 0
    cipher = spi1 & 0x04
    pad = (8 - (6 + ilen + len(data)) % 8) % 8 if cipher else 0
    sec_len = 6 + ilen + len(data) + pad
    hdr = bytes([0, 8 + sec_len, 13 + ilen, spi1, spi2, KX, KX]) + hx(tar) + cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    chk = mac(KID, cpi + hdr + body) if use_cc else b""
    sec = hdr[10:] + chk + body
    if cipher:
        sec = tdes(KIC, sec)
    return hdr[:10] + sec


def response(tar, cntr, rsc, data, spi2=0x19, ussd=False):
    """the response packet (TS 102 225 5.2, padding '80' then '00'): after
    the UDH '027100' of a short message, or after the RPI '04' of a USSD
    string (TS 31.115 6.3)"""
    use_cc = ((spi2 >> 2) & 3) == 2
    ilen = 8 if use_cc else 0
    cipher = spi2 & 0x10
    pad = (8 - (5 + 2 + ilen + len(data)) % 8) % 8 if cipher else 0
    padding = b"\0" * pad
    rpi = hx("04") if ussd else hx("027100")
    total = len(rpi) + 13 + ilen + len(data) + pad
    hdr = (rpi + (total - len(rpi) - 2).to_bytes(2, "big") + bytes([10 + ilen]) + hx(tar) +
           cntr.to_bytes(5, "big") + bytes([pad, rsc]))
    chk = mac(KID, hdr + data + padding) if use_cc else b""
    pkt = hdr + chk + data + padding
    if cipher:
        n = len(rpi) + 6
        pkt = pkt[:n] + tdes(KIC, pkt[n:])
    return pkt


DEV_NET = hx("82028381")
ADDR = hx("860510426587f9")
SCTS = hx("62408011934280")


def apdu(env):
    assert len(env) <= 255
    return hx("80c20000") + bytes([len(env)]) + env


def sms_pp(tpdu):
    return apdu(tlv(0xD1, DEV_NET + ADDR + tlv(0x8B, tpdu)))


def formatted(tar, cntr, data, spi1=0x16):
    ud = hx("027000") + packet(tar, cntr, data, spi1)
    assert len(ud) <= 140
    return sms_pp(hx("6003912143" "7ff6") + SCTS + bytes([len(ud)]) + ud)


def deliver(ud, udh=b""):
    """SMS-DELIVER, PID '00', 8-bit data (DCS '04')"""
    first = 0x44 if udh else 0x04
    body = (bytes([len(udh)]) + udh if udh else b"") + ud
    return bytes([first]) + hx("03912143" "0004") + SCTS + bytes([len(body)]) + body


def cb_page(mid, pp, content):
    """a CBS page (TS 23.041 9.4.1.2): serial number, message identifier,
    DCS '04', page parameter, 82 bytes of content padded with '2B'"""
    assert len(content) <= 82
    return hx("4010") + mid.to_bytes(2, "big") + bytes([0x04, pp]) + content + b"\x2b" * (82 - len(content))


def cb(page):
    return apdu(tlv(0xD2, DEV_NET + tlv(0x8C, page)))


steps = []


def step(name, cmd, sw, rsp=b""):
    steps.append((name, cmd.hex(), sw, rsp.hex()))


# EVENT_FORMATTED_SMS_PP_ENV: A posts 'CAFE', the additional response data
step("formatted SMS-PP for TAR C00001", formatted(TAR_A, 1, b"hello, A"), 0x9000,
     response(TAR_A, 1, 0x00, hx("cafe")))
# MSL '06' of A: a cryptographic checksum and ciphering; the counter is
# not checked; without ciphering the response status is '0A' (insufficient
# security level, with '6200'), the application is not triggered
step("formatted SMS-PP below the MSL of A", formatted(TAR_A, 2, b"no cipher", spi1=0x12), 0x6200,
     response(TAR_A, 2, 0x0A, b""))
# no application and no keys record for 'C00002': no response packet, the
# packet is discarded (TS 102 225 4.1)
step("formatted SMS-PP for a TAR nobody has", formatted("c00002", 3, b"nobody"), 0x9000)

# EVENT_UNFORMATTED_SMS_PP_ENV: A (priority 1) first, it posts '0102'; B
# gets no EnvelopeResponseHandler
step("unformatted SMS-PP", sms_pp(deliver(b"hi there")), 0x9000, hx("0102"))
step("unformatted SMS-PP, part 1 of 2", sms_pp(deliver(b"first part, ", hx("00032a0201"))), 0x9000)
step("unformatted SMS-PP, part 2 of 2", sms_pp(deliver(b"second part", hx("00032a0202"))), 0x9000, hx("0102"))

# EVENT_UNFORMATTED_SMS_CB for A
step("unformatted Cell Broadcast, one page", cb(cb_page(0x1234, 0x11, b"one page")), 0x9000)
step("unformatted Cell Broadcast, page 2 of 2", cb(cb_page(0x1235, 0x22, b"page two")), 0x9000)
step("unformatted Cell Broadcast, page 1 of 2", cb(cb_page(0x1235, 0x12, b"page one")), 0x9000)
# EVENT_FORMATTED_SMS_CB: message identifier '1080', no response packet
step("formatted Cell Broadcast for TAR C00001", cb(cb_page(0x1080, 0x11, packet(TAR_A, 4, b"CB for A"))), 0x9000)

# EVENT_MO_SHORT_MESSAGE_CONTROL_BY_NAA: A answers 'allowed, no
# modification' ('00', TS 31.111 7.3.2.2)
step("MO SHORT MESSAGE CONTROL", apdu(tlv(0xD5, hx("82028281") + hx("0603911032") + hx("0603912143"))),
     0x9000, hx("00"))

# EF.SMS of the USIM (TS 31.102 4.2.25): records of 176 bytes, status,
# TS-Service-Centre-Address, SMS TPDU, padding 'FF'
USIM = "a0000000871002ffffffff8907090000"
SC = hx("04911032f5")


def sms_record(status, tpdu):
    r = bytes([status]) + SC + tpdu
    assert len(r) <= 176
    return r + b"\xff" * (176 - len(r))


step("SELECT ADF.USIM", hx("00a4040c10") + hx(USIM), 0x9000)
step("SELECT EF.SMS", hx("00a4000c026f3c"), 0x9000)
ud = hx("027000") + packet(TAR_A, 5, b"stored for A")
step("UPDATE RECORD EF.SMS: formatted, to be read",
     hx("00dc0104b0") + sms_record(0x03, hx("4003912143" "7ff6") + SCTS + bytes([len(ud)]) + ud), 0x9000)
step("UPDATE RECORD EF.SMS: unformatted, to be read", hx("00dc0204b0") + sms_record(0x03, deliver(b"stored text")),
     0x9000)
step("UPDATE RECORD EF.SMS: read already", hx("00dc0104b0") + sms_record(0x01, deliver(b"old")), 0x9000)

# USSD download (TS 31.111 7.6, 9.1 'D9'): device identities (network to
# UICC), the USSD string (DCS, then the string)
def ussd(dcs, string):
    return apdu(tlv(0xD9, hx("82028381") + tlv(0x8A, bytes([dcs]) + string)))


# EVENT_FORMATTED_USSD: PFI '01' (TS 31.115 annex A), CPI '03', the packet;
# A posts 'CAFE', the answer is the PFI and the response packet
um = hx("03") + packet(TAR_A, 6, b"USSD for A", cpi=hx("03"))
step("formatted USSD for TAR C00001", ussd(0x96, hx("01") + um), 0x9000,
     hx("01") + response(TAR_A, 6, 0x00, hx("cafe"), ussd=True))
# in two strings: PFI '05' with a CCF (reference, number, sequence number)
um = hx("03") + packet(TAR_A, 7, b"a longer USSD message for A in two strings", cpi=hx("03"))
step("formatted USSD, string 1 of 2", ussd(0x96, hx("05" "4402" "01") + um[:30]), 0x9000)
step("formatted USSD, string 2 of 2", ussd(0x96, hx("05" "4402" "02") + um[30:]), 0x9000,
     hx("01") + response(TAR_A, 7, 0x00, hx("cafe"), ussd=True))
# an answer of 170 bytes: the response packet does not fit in the USSD
# string (159 bytes, TS 31.115 6.4); the answer is the notice with RSC
# '0C', then the packet goes by SEND USSD in two strings (DCS '96', PFI
# '05', CCF: reference 1, 2 strings; 156 bytes of the packet in the first)
long_rsp = response(TAR_A, 9, 0x00, bytes(range(170)), ussd=True)
notice = hx("01") + response(TAR_A, 9, 0x0C, b"", ussd=True)
def send_ussd(part):
    s = tlv(0x8A, bytes([0x96, 0x05, 0x01, 0x02, part + 1]) + long_rsp[156 * part:156 * (part + 1)])
    return tlv(0xD0, hx("8103011200" "82028183") + s)


cmd1 = send_ussd(0)
cmd2 = send_ussd(1)
step("formatted USSD with a long answer", ussd(0x96, hx("0103") + packet(TAR_A, 9, b"long answer", cpi=hx("03"))),
     0x9100 | len(cmd1), notice)
step("FETCH SEND USSD 1/2", hx("80120000") + bytes([len(cmd1)]), 0x9000, cmd1)
step("TERMINAL RESPONSE SEND USSD 1/2", hx("801400000c" "8103011200" "82028281" "830100"), 0x9100 | len(cmd2))
step("FETCH SEND USSD 2/2", hx("80120000") + bytes([len(cmd2)]), 0x9000, cmd2)
step("TERMINAL RESPONSE SEND USSD 2/2", hx("801400000c" "8103011200" "82028281" "830100"), 0x9000)
step("formatted USSD for a TAR nobody has", ussd(0x96, hx("0103") + packet("c00002", 8, b"nobody", cpi=hx("03"))),
     0x6200)
# EVENT_UNFORMATTED_USSD: A first, it posts '0102'
step("unformatted USSD", ussd(0x0f, b"*100#"), 0x9000, hx("0102"))


# event downloads (TS 31.111 7.5) of the 3GPP events for B
def event(value, objects):
    return apdu(tlv(0xD6, tlv(0x99, bytes([value])) + hx("82028281") + objects))


step("EVENT DOWNLOAD network rejection", event(0x12, hx("3f0108" "f50103")), 0x9000)
step("EVENT DOWNLOAD CSG cell selection", event(0x15, hx("d50101")), 0x9000)
step("EVENT DOWNLOAD IMS registration", event(0x17, hx("f80100")), 0x9000)
step("EVENT DOWNLOAD incoming IMS data", event(0x18, hx("f603616263")), 0x9000)
step("EVENT DOWNLOAD data connection status change", event(0x1D, hx("9d0100")), 0x9000)
step("EVENT DOWNLOAD CAG cell selection", event(0x1E, hx("aa0100")), 0x9000)

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* generated by gen_vectors.py */")
print("struct vector {\n\tconst char *name;\n\tconst char *apdu;\n\tuint16_t sw;\n\tconst char *rsp;\n};\n")
print("static const struct vector vectors[] = {")
for name, cmd, sw, rsp in steps:
    print(f'\t{{ "{name}", "{cmd}", 0x{sw:04x}, "{rsp}" }},')
print("};")
