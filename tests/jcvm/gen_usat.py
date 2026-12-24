#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""usat_toolkit.script of jcvm: the uicc.usim.toolkit and uicc.usim.suci API
of 3GPP TS 31.130 with the usat applet of tests/javacard (TAR 'C00021', MSL
'06'): the (U)SAT events with the USATEnvelopeHandler, the SUCI calculator, the secured packets of TS 31.115 built
here with an independent Triple DES (the Python package 'cryptography'),
the key set of key version 6 of the test profile (EF a00f) and the counter
record 'C00000'/'F00000' of EF a005.

    python3 tests/jcvm/gen_usat.py > tests/jcvm/usat_toolkit.script
"""

import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, modes  # noqa: E402

KIC = "d1d2d3d4d5d6d7d8e1e2e3e4e5e6e7e8"
KID = "c1c2c3c4c5c6c7c8d8d7d6d5d4d3d2d1"
KX = 0x65
TAR = "c00021"


def hx(s):
    return bytes.fromhex(s.replace(" ", ""))


def tdes(key, data):
    c = Cipher(TripleDES(hx(key)), modes.CBC(b"\0" * 8)).encryptor()
    return c.update(data) + c.finalize()


def mac(key, data):
    if len(data) % 8:
        data += b"\0" * (8 - len(data) % 8)
    return tdes(key, data)[-8:]


def ber(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n])


def tlv(tag, value):
    return bytes([tag]) + ber(len(value)) + value


def packet(cntr, data, cpi=b""):
    """command packet from CPL, SPI '1619': checksum and ciphering"""
    pad = (8 - (6 + 8 + len(data)) % 8) % 8
    hdr = bytes([0, 8 + 6 + 8 + len(data) + pad, 21, 0x16, 0x19, KX, KX]) + hx(TAR) + cntr.to_bytes(5, "big")
    hdr += bytes([pad])
    body = data + b"\0" * pad
    sec = hdr[10:] + mac(KID, cpi + hdr + body) + body
    return hdr[:10] + tdes(KIC, sec)


def response(cntr, data, ussd=False):
    """response packet, PoR with checksum and ciphering"""
    pad = (8 - (7 + 8 + len(data)) % 8) % 8
    padding = (b"\x80" + b"\0" * (pad - 1)) if pad else b""
    rpi = hx("04") if ussd else hx("027100")
    total = len(rpi) + 13 + 8 + len(data) + pad
    h = rpi + (total - len(rpi) - 2).to_bytes(2, "big") + bytes([18]) + hx(TAR) + cntr.to_bytes(5, "big")
    h += bytes([pad, 0])
    pkt = h + mac(KID, h + data + padding) + data + padding
    n = len(rpi) + 6
    return pkt[:n] + tdes(KIC, pkt[n:])


SCTS = hx("62408011934280")


def env(e):
    return "80c20000%02x" % len(e) + e.hex()


def sms_pp(tpdu):
    return env(tlv(0xD1, hx("82028381") + tlv(0x8B, tpdu)))


def cb(mid, content):
    page = hx("4010") + mid.to_bytes(2, "big") + hx("0411") + content + b"\x2b" * (82 - len(content))
    return env(tlv(0xD2, hx("82028381") + tlv(0x8C, page)))


def ussd(dcs, s):
    return env(tlv(0xD9, hx("82028381") + tlv(0x8A, bytes([dcs]) + s)))


lines = []


def say(*text):
    for t in text:
        lines.append("# " + t)


def cmd(name, apdu, expect=None):
    if expect is not None:
        lines.append("# " + expect)
    lines.append(f"{name} {apdu}")


lines += __doc__.strip().split("\n")[0:0]
say("SPDX-License-Identifier: CC-BY-SA-4.0")
say("uicc.usim.toolkit of 3GPP TS 31.130 (tests/javacard usat applet), made by",
    "gen_usat.py: the (U)SAT events (TS 31.130 6.2) and the USATEnvelopeHandler.",
    "The log of an event ('30'): event, BER tag, getTPUDLOffset,",
    "getUserDataLength, getShortMessageOffset, getShortMessageLength,",
    "getSecuredDataOffset, getSecuredDataLength ('80xx': ToolkitException xx),",
    "then 8 bytes of the secured data or of the short message. The toolkit",
    "parameters give priority 1, menu texts of 16 bytes, MSL '06' and TAR",
    "'C00021'")
lines.append("load usat")
lines.append("install F05549434390 F0554943439001 F0554943439001 - 800C0100100000010603C0002100")
lines.append("select 00A4040007F055494343900100")
say("outside processToolkit(): HANDLER_NOT_AVAILABLE")
cmd("no-handler", "8031000000")
say("the CAT session: SET UP EVENT LIST with the 3GPP events")
cmd("tp", "8010000014ffffffffffffffffffffffffffffffffffffffff")
cmd("setup-events", "8012000013")
cmd("tr-events", "801400000C810301050082028281830100")

say("EVENT_FORMATTED_SMS_PP_ENV: the data deciphered; 'BEEF' in the",
    "response packet")
ud = hx("027000") + packet(1, b"Hello, USAT!")
tpdu = hx("4003912143" "7ff6") + SCTS + bytes([len(ud)]) + ud
cmd("formatted-sms", sms_pp(tpdu), response(1, hx("beef")).hex() + "9000")
cmd("log", "8030000000")
say("EVENT_UNFORMATTED_SMS_PP_ENV: 8-bit data, then 7-bit data with a user",
    "data header (7 septets for it)")
cmd("unformatted-sms", sms_pp(hx("0403912143" "0004") + SCTS + bytes([10]) + b"plain text"), "beef9000")
cmd("log", "8030000000")
udh = hx("050a03000000")
cmd("unformatted-sms-7bit", sms_pp(hx("4403912143" "0000") + SCTS + bytes([7 + 5]) + udh + hx("d0329bfd06")),
    "beef9000")
cmd("log", "8030000000")
say("EVENT_FORMATTED_SMS_CB (message identifier '1080'): no response")
cmd("formatted-cb", cb(0x1080, packet(2, b"CB for USAT")))
cmd("log", "8030000000")
say("EVENT_UNFORMATTED_SMS_CB")
cmd("unformatted-cb", cb(0x1234, b"news"))
cmd("log", "8030000000")
say("EVENT_FORMATTED_USSD: DCS '96', PFI '01', CPI '03'; the answer is the",
    "PFI and the response packet with 'BEEF'")
cmd("formatted-ussd", ussd(0x96, hx("0103") + packet(3, b"USSD", cpi=hx("03"))),
    "01" + response(3, hx("beef"), ussd=True).hex() + "9000")
cmd("log", "8030000000")
say("EVENT_UNFORMATTED_USSD")
cmd("unformatted-ussd", ussd(0x0f, b"*100#"), "beef9000")
cmd("log", "8030000000")
say("EVENT_EVENT_DOWNLOAD_NETWORK_REJECTION: no short message")
cmd("network-rejection", env(tlv(0xD6, hx("990112" "82028281" "3f0108" "f50103"))))
cmd("log", "8030000000")
USIM = "a0000000871002ffffffff8907090000"
say("uicc.usim.suci: the applet as the SUCI calculator of the USIM; GET",
    "IDENTITY (SUCI context) on channel 1 in the USIM. First the SUCI of the",
    "USIM itself (profile A, a random ephemeral key: the length)")
lines.append("open ch1")
cmd("select-usim", "01a4040c10" + USIM)
cmd("suci-usim~", "8178000100")
say("registered, again ('6902' ALREADY_REGISTERED), with the AID of the USIM,",
    "with the AID of the ISIM (SystemException ILLEGAL_VALUE)")
cmd("register", "8032000000")
cmd("register-again", "8032000000")
cmd("register-usim", "8032000007a0000000871002")
cmd("register-isim", "8032000007a0000000871004")
say("the SUCI of the applet; an exception in getSUCI(), a length past the",
    "buffer: '6F00'")
cmd("suci-applet", "8178000100")
cmd("mode-exception", "8034010000")
cmd("suci-exception", "8178000100")
cmd("mode-length", "8034020000")
cmd("suci-length", "8178000100")
cmd("mode-suci", "8034000000")
say("the registration stays over a restart")
lines.append("restart")
lines.append("select 00A4040007F055494343900100")
lines.append("open ch1")
cmd("select-usim", "01a4040c10" + USIM)
cmd("suci-restart", "8178000100")
say("deregistered: with the AID of the ISIM, then with that of the USIM, then",
    "again ('6903' NOT_REGISTERED); the USIM calculates again")
cmd("deregister-isim", "8033000007a0000000871004")
cmd("deregister-usim", "8033000010" + USIM)
cmd("deregister-again", "8033000000")
cmd("suci-usim-again~", "8178000100")
# -------- uicc.usim.geolocation


def dms(neg, seconds):
    return ((0x80000000 if neg else 0) | (seconds // 3600) << 16 | (seconds // 60 % 60) << 8 | seconds % 60)


def gad_point(lat, lon):
    """TS 23.032 6.1: latitude sign and 23 bits, longitude 24 bits two's
    complement, from degrees"""
    n = int(abs(lat) / 90 * (1 << 23))
    m = int(lon / 360 * (1 << 24)) & 0xFFFFFF
    return bytes([(0x80 if lat < 0 else 0) | n >> 16, (n >> 8) & 0xFF, n & 0xFF]) + m.to_bytes(3, "big")


def point_value(p):
    la = ((p[0] & 0x7F) << 16 | p[1] << 8 | p[2]) * (-1 if p[0] & 0x80 else 1)
    lo = int.from_bytes(p[3:6], "big")
    if lo & 0x800000:
        lo -= 1 << 24
    return la, lo


def angles(points):
    """getLatitude(), getLongitude() of one point or the centroid"""
    n = len(points)
    sla = sum(point_value(p)[0] for p in points)
    slo = sum(point_value(p)[1] for p in points)
    return (dms(sla < 0, abs(sla) * 324000 // (n << 23)), dms(slo < 0, abs(slo) * 1296000 // (n << 24)))


def gad_env(shape, velocity=b""):
    return env(tlv(0xDD, hx("82028281") + tlv(0x77, bytes([len(shape)]) + shape + bytes([len(velocity)]) + velocity)))


def nmea_env(sentence):
    return env(tlv(0xDD, hx("82028281") + tlv(0x78, sentence)))


def unable(r=3):
    return 0xEEEE0000 | r


def geo_log(values, buf):
    out = b"\0\0" + b"".join((v & 0xFFFFFFFF).to_bytes(4, "big") for v in values)
    # the applet's buffer has 64 bytes
    return (out + min(len(buf), 64).to_bytes(2, "big") + buf[:4]).hex() + "9000"


USER_ACTIVITY = env(tlv(0xD6, hx("990104" "82028281")))
GEO_CMD = "d01c" + "8103011600" + "82028182" + "8505" + b"Where".hex() + "9e020101" + "f606" + "108101030104"


def tr(result):
    return "801400000c" + "8103011600" + "82028281" + "8301" + result


say("uicc.usim.geolocation: GEOGRAPHICAL LOCATION REQUEST from processToolkit()",
    "(EVENT_DOWNLOAD_USER_ACTIVITY). The terminal profile of 20 bytes has no",
    "class 'n': UNABLE_TO_PROCESS_COMMAND ('6A03')")
lines.append("select 00A4040007F055494343900100")
cmd("geo-no-class-n", USER_ACTIVITY)
cmd("log", "8030000000", "0010" + "6a03" + "9000")
say("a terminal with class 'n' (byte 30, b6): a new CAT session")
cmd("tp-geo", "8010000020" + "ff" * 32)
cmd("setup-events", "8012000014")
cmd("tr-events", "801400000C810301050082028281830100")
say("the parameters, and those out of range ('6A01' INCORRECT_PARAMETERS)")
cmd("geo-hacc", "8035001000")
cmd("geo-vert", "8035018100")
cmd("geo-vel", "8035020100")
cmd("geo-gad", "8035030300")
cmd("geo-nmea", "8035040100")
cmd("geo-time", "8035050400")
cmd("geo-icon", "80350600020101")
cmd("geo-alpha", "80350700078505" + b"Where".hex())
cmd("geo-hacc-bad", "8035008000", "6a01")
cmd("geo-time-bad", "8035050800", "6a01")
cmd("geo-icon-bad", "80350600020201", "6a01")
cmd("geo-vel-bad", "8035020200", "6a01")
say("the request: the command, its TERMINAL RESPONSE; another request while",
    "the location is awaited ('6A06' LOCATION_REQUEST_PROCESSING)")
cmd("geo-request", USER_ACTIVITY, "911e")
cmd("fetch-geo", "801200001E", GEO_CMD + "9000")
cmd("tr-geo", tr("00"))
cmd("log", "8030000000", "00100000" + "9000")
cmd("geo-again", USER_ACTIVITY)
cmd("log", "8030000000", "00106a06" + "9000")
say("Geographical Location Reporting: ellipsoid point with altitude (500 m)",
    "and horizontal with vertical velocity (bearing 300, 50 km/h, up 10 km/h)")
pt = gad_point(48.8566, 2.3522)
shape = bytes([0x80]) + pt + (500).to_bytes(2, "big")
vel = bytes([0x10 | 0x00 | (300 >> 8)]) + bytes([300 & 0xFF]) + (50).to_bytes(2, "big") + bytes([10])
la, lo = angles([pt])
vals = [la, lo, 500, 0x10000000 | 0 << 26 | 1 << 24 | (300 & 0xFF) << 16 | 50, 0x10000000 | 1 << 26 | 10, unable(),
        unable()]
data = bytes([len(shape)]) + shape + bytes([len(vel)]) + vel
cmd("geo-report-gad", gad_env(shape, vel))
cmd("log", "8030000000", geo_log(vals, data))
say("ME currently unable ('20'): FUNCTION_DISABLED ('6A02'); a reporting",
    "without a request is an unrecognized envelope")
cmd("geo-request", USER_ACTIVITY, "911e")
cmd("fetch-geo", "801200001E", GEO_CMD + "9000")
cmd("tr-geo-unable", "801400000d8103011600820282818302" + "2000")
cmd("log", "8030000000", "00106a02" + "9000")
cmd("geo-report-none", gad_env(shape))
say("$GPGGA: latitude, longitude, altitude (545.4 + 46.9 m), no velocity")
gga = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47"
cmd("geo-request", USER_ACTIVITY, "911e")
cmd("fetch-geo", "801200001E", GEO_CMD + "9000")
cmd("tr-geo", tr("00"))
cmd("geo-report-gga", nmea_env(gga + b"\r\n"))
cmd("log", "8030000000", geo_log([dms(False, 48 * 3600 + 7 * 60 + 2), dms(False, 11 * 3600 + 31 * 60), 592,
                                  unable(), unable(), unable(), unable()], gga))
say("$GPRMC after another sentence: speed (22.4 knots: 41 km/h) and course",
    "(84.4), western longitude, no altitude")
rmc = b"$GPRMC,123519,A,4807.038,N,01131.000,W,022.4,084.4,230394,003.1,W*6A"
cmd("geo-request", USER_ACTIVITY, "911e")
cmd("fetch-geo", "801200001E", GEO_CMD + "9000")
cmd("tr-geo", tr("00"))
cmd("geo-report-rmc", nmea_env(b"$GPZDA,201530.00,04,07,2002,00,00*60\r\n" + rmc + b"\r\n"))
cmd("log", "8030000000", geo_log([dms(False, 48 * 3600 + 7 * 60 + 2), dms(True, 11 * 3600 + 31 * 60), unable(),
                                  0x80000000 | 84 << 16 | 41, unable(), unable(), unable()], rmc))
say("a polygon of three points (the centroid), velocity with uncertainty")
pts = [gad_point(-33.9, 151.2), gad_point(-33.8, 151.3), gad_point(-34.0, 151.1)]
shape = bytes([0x53]) + b"".join(pts)
vel = bytes([0x30 | 0x02 | 0]) + bytes([90]) + (120).to_bytes(2, "big") + bytes([5, 7, 3])
la, lo = angles(pts)
vals = [la, lo, unable(), 0x30000000 | 90 << 16 | 120, 0x30000000 | 1 << 26 | 1 << 25 | 5, 0x30000000 | 2 << 26 | 7,
        0x30000000 | 3 << 26 | 3]
data = bytes([len(shape)]) + shape + bytes([len(vel)]) + vel
cmd("geo-request", USER_ACTIVITY, "911e")
cmd("fetch-geo", "801200001E", GEO_CMD + "9000")
cmd("tr-geo", tr("00"))
cmd("geo-report-polygon", gad_env(shape, vel))
cmd("log", "8030000000", geo_log(vals, data))
say("a reporting without location: INCORRECT_INFORMATION ('EEEE0005'), an",
    "empty buffer")
cmd("geo-request", USER_ACTIVITY, "911e")
cmd("fetch-geo", "801200001E", GEO_CMD + "9000")
cmd("tr-geo", tr("00"))
cmd("geo-report-empty", env(tlv(0xDD, hx("82028281"))))
cmd("log", "8030000000", geo_log([unable(5)] * 7, b""))
say("a card reset drops the request")
cmd("geo-request", USER_ACTIVITY, "911e")
cmd("fetch-geo", "801200001E", GEO_CMD + "9000")
cmd("tr-geo", tr("00"))
lines.append("reset")
cmd("geo-report-after-reset", gad_env(bytes([0x00]) + pt))
print("\n".join(lines))
