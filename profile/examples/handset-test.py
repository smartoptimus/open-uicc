#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Makes handset-test.apdu: the personalization of a test card for handset
validation, after profile/perso.apdu and before profile/lock.apdu, in the
layout of the sample cards handset makers validate their devices with (the
Gemalto sample card datasheet), on Release 17 files.

    python3 profile/examples/handset-test.py > profile/examples/handset-test.apdu

Values come from the standards, not from the datasheet's card where they are
the operator's: the ISIM identities are those of TS 23.003 13 made from the
IMSI, the SPN is "OPEN-UICC". The file set is that of the datasheet as far as
3GPP TS 31.102/31.103 Release 17 define it, with their FIDs, SFIs (annex H),
structures and record lengths, and the services of EF.UST that go with it.
"""

import sys

# --------------------------------------------------------------- identities
IMSI = "001010123456789"
MCC, MNC = IMSI[:3], IMSI[3:5]
ICCID_BODY = "898001010000000001"


def luhn(s):
    t = 0
    for i, c in enumerate(reversed(s)):
        d = int(c)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        t += d
    return str((10 - t % 10) % 10)


ICCID = ICCID_BODY + luhn(ICCID_BODY)


def swap(digits):
    if len(digits) % 2:
        digits += "F"
    return "".join(digits[i + 1] + digits[i] for i in range(0, len(digits), 2))


# TS 23.003 13.2 (home network domain), 13.3 (private user identity), 13.4B
# (the public user identity made from the IMSI): MNC of three digits
REALM = f"ims.mnc{MNC.zfill(3)}.mcc{MCC}.3gppnetwork.org"
IMPI = f"{IMSI}@{REALM}"
IMPU = f"sip:{IMSI}@{REALM}"

USIM_DIR = "7FF0"
ISIM_DIR = "7FF1"
PKCS15_AID = "A000000063504B43532D3135"
ARA_C_AID = "A00000015141435C00"
ARA_MODULE = "A00000015141434C00"

out = []


def emit(line=""):
    out.append(line)


def comment(text):
    for line in text.split("\n"):
        emit(("# " + line).rstrip())


def apdu(hexstr, sw="9000"):
    emit("> " + hexstr)
    emit("< " + sw)


def h(n, width=2):
    return "%0*X" % (width, n)


def tlv(tag, value_hex):
    n = len(value_hex) // 2
    return tag + (h(n) if n < 0x80 else "81" + h(n)) + value_hex


def select(*fids):
    apdu("00A4 000C 02 3F00")
    for f in fids:
        apdu("00A4 000C 02 " + f)


def create(fcp_body):
    fcp = tlv("62", fcp_body)
    apdu("00E0 0000 %s %s" % (h(len(fcp) // 2), fcp))


# FCPs as perso.apdu writes them (TS 102 222 6.3): life cycle '05'
# (activated), the EF.ARR reference, the size and the SFI ('8800': none)
def ef_body(fid, structure, size_or_rec, records=0, arr=("6F06", 5), sfi=None, tagged=False):
    if structure == "T":
        desc = "4121"
        size = size_or_rec
    elif structure == "B":
        # BER-TLV EF (TS 102 221 11.1.1.4.3), '80' the space for its objects
        desc = "3921"
        size = size_or_rec
    else:
        desc = ("42" if structure == "L" else "46") + "21" + h(size_or_rec, 4) + h(records)
        size = size_or_rec * records
    body = "82" + h(len(desc) // 2) + desc + "8302" + fid + "8A0105" + "8B03" + arr[0] + h(arr[1])
    body += "8002" + h(size, 4)
    body += "8801" + h(sfi << 3) if sfi is not None else "8800"
    return body


def df_body(fid, name=None, arr=("2F06", 0x0F)):
    body = "82027821" + "8302" + fid
    if name:
        body += "84" + h(len(name) // 2) + name
    return body + "8A0105" + "8B03" + arr[0] + h(arr[1])


def write_binary(data_hex):
    off = 0
    while off < len(data_hex) // 2:
        chunk = data_hex[off * 2:off * 2 + 0x80 * 2]
        apdu("00D6 %s %s %s" % (h(off, 4), h(len(chunk) // 2), chunk))
        off += len(chunk) // 2


def write_record(no, data_hex, cyclic=False):
    # a cyclic EF is written in PREVIOUS mode: each UPDATE RECORD the next
    # record (TS 102 221 11.1.6)
    apdu("00DC %s %s %s" % ("0003" if cyclic else h(no) + "04", h(len(data_hex) // 2), data_hex))


def ff(n):
    return "FF" * n


def pad(data_hex, n):
    assert len(data_hex) // 2 <= n, data_hex
    return data_hex + ff(n - len(data_hex) // 2)


def ef(path_comment, fid, structure, size, records=0, arr=("6F06", 5), sfi=None, content=None, recs=None):
    """an EF in the current DF: its FCP, then its content (transparent:
    content, else FF; records: recs {number: data}, the others FF)"""
    comment(path_comment)
    create(ef_body(fid, structure, size, records, arr, sfi))
    if structure == "T" and content is not None:
        write_binary(pad(content, size))
    for no, data in sorted((recs or {}).items()):
        write_record(no, pad(data, size), structure == "C")


# ---------------------------------------------------------------- header
comment("""SPDX-License-Identifier: CC-BY-SA-4.0

Made by profile/examples/handset-test.py; change that and run it again.

Example personalization of a test card for handset validation, after
profile/perso.apdu and before profile/lock.apdu, in the layout of the sample
cards that handset makers validate their devices with (the Gemalto sample
card datasheet), on the files of 3GPP Release 17:
- ATR with TA1 '96' (Fi 512, Di 32), protocol T=0 (and T=15);
- codes: PIN1 '1234' (PUK '11111111'), PIN2 '5678' (PUK2 '22222222'),
  ADM1 'ADM11111';
- IMSI 001010123456789 (MCC 001, MNC 01), EF.AD in type approval mode with
  specific facilities, MNC of 2 digits; SPN "OPEN-UICC";
- ISIM: IMPI, home network domain and IMPU made from the IMSI (TS 23.003
  13.2, 13.3, 13.4B); no P-CSCF address (the network gives it, TS 24.229),
  so ISIM service 1 is off;
- the files of ADF.USIM that the datasheet lists, as TS 31.102 Release 17
  defines them, with DF.GSM-ACCESS, DF.WLAN, DF.HNB and the services of
  EF.UST that go with them; in DF.TELECOM the global phone book (DF.PHONEBOOK,
  TS 31.102 4.4.2), DF.GRAPHICS, DF.MULTIMEDIA, EF.ICE_DN, EF.ICE_FF,
  EF.PSISMSC;
- Secure Element Access Control (GP SEAC v1.1): an ARA-C with the AID
  A00000015141435C00 registered to the ARA-M of perso.apdu, holding the rules
  of the datasheet (section 7.2), and the same rules as Access Rule Files in
  a PKCS#15 DF (7F50, DF name = the PKCS#15 AID, chapter 7, the layout of
  annex C); the ARA-M answers with the rules of the ARA-C and of the ARF
  combined (2.3, 3.4.1).

Not taken from the datasheet: the AIDs of USIM and ISIM (those of
perso.apdu), the keys (those of perso.apdu, the datasheet gives none), the
SIM (CLA 'A0') files of DF.GSM and DF.TELECOM linked to ADF.USIM, ADM4, the
SATSA and Gemalto access control files, the test applets.

  profile/build.sh <build dir> <out dir> profile/perso.apdu \\
      profile/examples/handset-test.apdu profile/lock.apdu
  uicc-test --card sim:<out dir> --conf profile/examples/handset-test.conf""")
emit()

# ----------------------------------------------------------------- codes
comment("=" * 74)
comment("Codes (3F00/A003, docs/configuration.md section 1.3)")
comment("=" * 74)
emit()
comment("PIN1 '1234' disabled, PUK1 '11111111'; PIN2 '5678' enabled, PUK2\n"
        "'22222222'; 3 tries, PUKs 10 tries; ADM1 'ADM11111', 3 tries, no PUK")
select("A003")
write_record(1, "0003000A0001" + "31323334FFFFFFFF" + "3131313131313131")
write_record(2, "0103000A0081" + "35363738FFFFFFFF" + "3232323232323232")
write_record(3, "01030000000A" + "41444D3131313131" + "FFFFFFFFFFFFFFFF")
emit()

# ------------------------------------------------------------------- ATR
comment("=" * 74)
comment("ATR (3F00/A016, docs/configuration.md): TA1 '96' (Fi 512, Di 32), T=0,\n"
        "T=15 with TA3 '87' (clock stop, classes A, B, C), as the sample cards")
comment("=" * 74)
emit()
select()
create(ef_body("A016", "T", 8, 0, ("2F06", 6), None))
write_binary(pad("9096801F87", 8))
emit()

# ----------------------------------------------------------- identities
comment("=" * 74)
comment("Identities")
comment("=" * 74)
emit()
comment("EF.ICCID: %s (with Luhn digit)" % ICCID)
select("2FE2")
write_binary(swap(ICCID))
comment("ADF.USIM: EF.IMSI %s; EF.ACC class 9 (the last digit of the IMSI);\n"
        "EF.AD: type approval with specific facilities ('81'), MNC of 2 digits;\n"
        "the EFs of DF_GSM linked to these (perso.apdu) show the same" % IMSI)
select(USIM_DIR, "6F07")
write_binary("08" + swap("9" + IMSI))
apdu("00A4 000C 02 6F78")
write_binary(h(1 << int(IMSI[-1]), 4))
apdu("00A4 000C 02 6FAD")
write_binary("81000002")


def tlv80(s, size):
    v = "80" + h(len(s)) + s.encode().hex().upper()
    return pad(v, size)


comment("ADF.ISIM: IMPI %s, domain %s, IMPU %s;\n"
        "EF.IST without service 1 (P-CSCF address), EF.P-CSCF empty" % (IMPI, REALM, IMPU))
select(ISIM_DIR, "6F02")
write_binary(tlv80(IMPI, 0x40))
apdu("00A4 000C 02 6F03")
write_binary(tlv80(REALM, 0x40))
apdu("00A4 000C 02 6F04")
write_record(1, tlv80(IMPU, 0x40))
apdu("00A4 000C 02 6F07")
write_binary("00")
apdu("00A4 000C 02 6F09")
write_record(1, ff(0x40))
emit()

# the EAP clients of the ISIM (perso.apdu): the permanent user names of
# this IMSI with the leading digit of the method (TS 23.003 14.2, 19.3.2);
# the realms stay those of MCC 001, MNC 01
comment("DF_EAPs of the ISIM (TS 102 310): EF.PUId of EAP-SIM, EAP-AKA, EAP-AKA'")
for df, digit in (("5F30", "1"), ("5F40", "0"), ("5F41", "6")):
    select(ISIM_DIR, df, "4F03")
    write_binary(pad((digit + IMSI).encode().hex().upper(), 0x20))
emit()

# the CSIM (3GPP2 C.S0065): IMSI_M and IMSI_T of this IMSI (C.S0005 2.3.1)
def imsi_cdma(imsi):
    def d3(x):
        d = [10 if c == "0" else int(c) for c in x]
        return 100 * d[0] + 10 * d[1] + d[2] - 111
    s_, d11, d12 = imsi[-10:], imsi[-11], imsi[-12]
    s2 = d3(s_[:3])
    s1 = d3(s_[3:6]) << 14 | (10 if s_[6] == "0" else int(s_[6])) << 10 | d3(s_[7:])
    e = (10 * (10 if d12 == "0" else int(d12)) + (10 if d11 == "0" else int(d11)) - 11) & 0x7F
    m = d3(imsi[:3])
    return bytes([0, s2 & 0xFF, s2 >> 8, s1 & 0xFF, (s1 >> 8) & 0xFF, s1 >> 16, e, 0x80, m & 0xFF, m >> 8]).hex().upper()


comment("ADF.CSIM: EF.IMSI_M and EF.IMSI_T of IMSI %s, programmed (C.S0065 5.2.2)" % IMSI)
select("7FF2", "6F22")
write_binary(imsi_cdma(IMSI))
apdu("00A4 000C 02 6F23")
write_binary(imsi_cdma(IMSI))
emit()

# ------------------------------------------------------------ EF.ARR
comment("=" * 74)
comment("Access rules: record 8 of EF.ARR of the MF, 7 of ADF.USIM: READ with\n"
        "PIN1, UPDATE with PIN2 (EF.FDN, EF.BDN, EF.EXT2, EF.EXT4, EF.ACMmax, EF.PUCT,\n"
        "EF.EST, EF.ACL: TS 31.102 4.2)")
comment("=" * 74)
emit()
ARR7 = pad("800101A406830101950108" + "800102A406830181950108" + "800118A40683010A950108", 40)
# the MF's record 7 is that of the secret files; the MF gets record 8
select("2F06")
write_record(8, ARR7)
select(USIM_DIR, "6F06")
write_record(7, ARR7)
emit()

# Records of EF.ARR used below (perso.apdu): 1 READ ALW / UPDATE PIN1,
# 2 READ ALW / UPDATE ADM, 4 READ PIN1 / UPDATE PIN1, 5 READ PIN1 / UPDATE
# ADM, 7 READ PIN1 / UPDATE PIN2 (8 in the MF)
U = lambda rec: ("6F06", rec)  # noqa: E731
M = lambda rec: ("2F06", rec)  # noqa: E731

# ------------------------------------------------------------ ADF.USIM
comment("=" * 74)
comment("ADF.USIM (3GPP TS 31.102 Release 17): the datasheet's files; record\n"
        "lengths and counts from it where the standard leaves them open")
comment("=" * 74)
emit()
# (FID, name, structure, size or record length, records, ARR, SFI, content,
#  service numbers of EF.UST)
USIM_EFS = [
    ("6F3B", "EF.FDN", "L", 38, 10, U(7), None, None, [2]),
    ("6F40", "EF.MSISDN", "L", 38, 3, U(4), None, None, [21]),
    ("6F43", "EF.SMSS", "T", 2, 0, U(4), None, "FFFF", [10]),
    ("6F47", "EF.SMSR", "L", 30, 10, U(4), None, None, [11]),
    ("6F49", "EF.SDN", "L", 38, 10, U(5), None, None, [4]),
    ("6F4B", "EF.EXT2", "L", 13, 5, U(7), None, None, [3]),
    ("6F4C", "EF.EXT3", "L", 13, 5, U(5), None, None, [5]),
    ("6F4D", "EF.BDN", "L", 39, 10, U(7), None, None, [6]),
    ("6F55", "EF.EXT4", "L", 13, 10, U(7), None, None, [7]),
    ("6F80", "EF.ICI", "C", 52, 10, U(4), 0x14, None, [9]),
    ("6F81", "EF.OCI", "C", 51, 10, U(4), 0x15, None, [8]),
    ("6F82", "EF.ICT", "C", 3, 1, U(4), None, None, [9]),
    ("6F83", "EF.OCT", "C", 3, 1, U(4), None, None, [8]),
    ("6F4E", "EF.EXT5", "L", 13, 5, U(4), None, None, [44]),
    ("6F4F", "EF.CCP2", "L", 15, 5, U(4), 0x16, None, [14]),
    ("6F37", "EF.ACMmax", "T", 3, 0, U(7), None, "000000", [13]),
    ("6F39", "EF.ACM", "C", 3, 5, U(4), 0x1C, None, [13]),
    ("6F41", "EF.PUCT", "T", 5, 0, U(7), None, "FFFFFF0000", [13]),
    ("6F45", "EF.CBMI", "T", 20, 0, U(4), None, None, [15]),
    ("6F48", "EF.CBMID", "T", 8, 0, U(5), 0x0E, None, [29]),
    ("6F50", "EF.CBMIR", "T", 8, 0, U(4), None, None, [16]),
    ("6F3E", "EF.GID1", "T", 8, 0, U(5), None, None, [17]),
    ("6F3F", "EF.GID2", "T", 8, 0, U(5), None, None, [18]),
    ("6F46", "EF.SPN", "T", 17, 0, U(2), None, "00" + b"OPEN-UICC".hex().upper(), [19]),
    ("6F60", "EF.PLMNwAcT", "T", 80, 0, U(4), 0x0A, None, [20]),
    ("6F61", "EF.OPLMNwACT", "T", 80, 0, U(5), 0x11, None, [42]),
    ("6F62", "EF.HPLMNwAcT", "T", 10, 0, U(5), 0x13, None, [43]),
    ("6FB5", "EF.eMLPP", "T", 2, 0, U(5), None, "0000", [24]),
    ("6FB6", "EF.AaeM", "T", 1, 0, U(4), None, "00", [25]),
    ("6FC3", "EF.Hiddenkey", "T", 4, 0, U(4), None, None, []),
    ("6F56", "EF.EST", "T", 1, 0, U(7), 0x05, "00", [34]),
    ("6F57", "EF.ACL", "T", 200, 0, U(7), None, "00", [35]),
    ("6F2C", "EF.DCK", "T", 16, 0, U(4), None, None, [36]),
    ("6F32", "EF.CNL", "T", 30, 0, U(5), None, None, [37]),
    ("6FD3", "EF.NIA", "L", 25, 1, U(5), None, None, [56]),
    ("6F58", "EF.CMI", "L", 38, 10, U(5), None, None, []),
    ("6FC5", "EF.PNN", "L", 34, 2, U(2), 0x19, None, [45]),
    ("6FC6", "EF.OPL", "L", 8, 20, U(2), 0x1A, None, [46]),
    ("6FC7", "EF.MBDN", "L", 38, 4, U(4), None, None, [47]),
    ("6FC8", "EF.EXT6", "L", 13, 4, U(4), None, None, [47]),
    ("6FC9", "EF.MBI", "L", 4, 1, U(4), None, None, [47]),
    ("6FCA", "EF.MWIS", "L", 5, 1, U(4), None, None, [48]),
    ("6FCB", "EF.CFIS", "L", 16, 1, U(4), None, None, [49]),
    ("6FCC", "EF.EXT7", "L", 13, 1, U(4), None, None, [49]),
    ("6FCD", "EF.SPDI", "T", 64, 0, U(5), 0x1B, None, [51]),
    ("6FCE", "EF.MMSN", "L", 240, 5, U(4), None, None, [52]),
    ("6FCF", "EF.EXT8", "L", 50, 5, U(4), None, None, [53]),
    ("6FD0", "EF.MMSICP", "T", 400, 0, U(5), None, None, [52]),
    ("6FD1", "EF.MMSUP", "L", 70, 2, U(4), None, None, [52]),
    ("6FD2", "EF.MMSUCP", "T", 400, 0, U(4), None, None, [55]),
]
# record contents that are not all 'FF' (TS 31.102 4.2)
RECS = {
    # status byte '00': free (4.2.32, 4.2.33, 4.2.34)
    "6F47": {i: "00" for i in range(1, 11)},
    # alpha (24), number, CCI, EXT5, date and time (21 bytes 'FF'), call
    # duration 0, status (ICI: answered), no link to the phone book
    "6F80": {i: ff(45) + "000000" + "01" + "00FFFF" for i in range(1, 11)},
    "6F81": {i: ff(45) + "000000" + "00FFFF" for i in range(1, 11)},
    "6F82": {1: "000000"},
    "6F83": {1: "000000"},
    "6F39": {i: "000000" for i in range(1, 6)},
    "6FC9": {1: "00000000"},
    "6FCA": {1: "0000000000"},
    "6FCB": {1: "01" + "00" + ff(14)},
}
# EFs that perso.apdu makes already, with the same coding: only their content
IN_PERSO = {"6F39", "6F43"}
UST = set()
for fid, name, st, size, n, arr, sfi, content, services in USIM_EFS:
    if fid in IN_PERSO:
        comment("/3f00/%s/%s  %s (made by perso.apdu)" % (USIM_DIR.lower(), fid.lower(), name))
        select(USIM_DIR, fid)
        for no, data in sorted((RECS.get(fid) or {}).items()):
            write_record(no, pad(data, size), st == "C")
    else:
        ef("/3f00/%s/%s  %s" % (USIM_DIR.lower(), fid.lower(), name), fid, st, size, n, arr, sfi, content,
           RECS.get(fid))
    UST.update(services)
    select(USIM_DIR)
emit()

# sub-DFs of ADF.USIM
SUB = [
    ("5F3B", "DF.GSM-ACCESS (4.4.3)", [27, 38, 39, 40], [
        ("4F20", "EF.Kc", "T", 9, 0, U(4), 0x01, "FF" * 8 + "07"),
        ("4F52", "EF.KcGPRS", "T", 9, 0, U(4), 0x02, "FF" * 8 + "07"),
        ("4F63", "EF.CPBCCH", "T", 16, 0, U(4), None, None),
        ("4F64", "EF.InvScan", "T", 1, 0, U(5), None, "00"),
    ]),
    ("5F40", "DF.WLAN (4.4.5)", [59, 60, 61, 62, 63, 66, 81, 82, 83, 84], [
        ("4F41", "EF.Pseudo", "T", 128, 0, U(4), 0x01, "0000"),
        ("4F42", "EF.UPLMNWLAN", "T", 120, 0, U(4), 0x02, None),
        ("4F43", "EF.OPLMNWLAN", "T", 120, 0, U(5), 0x03, None),
        ("4F44", "EF.UWSIDL", "L", 41, 20, U(4), 0x04, None),
        ("4F45", "EF.OWSIDL", "L", 41, 20, U(5), 0x05, None),
        ("4F46", "EF.WRI", "T", 128, 0, U(4), 0x06, None),
        ("4F47", "EF.HWSIDL", "L", 41, 10, U(5), 0x07, None),
        ("4F48", "EF.WEHPLMNPI", "T", 1, 0, U(5), 0x08, "02"),
        ("4F49", "EF.WHPI", "T", 1, 0, U(5), 0x09, "01"),
        ("4F4A", "EF.WLRPLMN", "T", 3, 0, U(4), 0x0A, None),
        ("4F4B", "EF.HPLMNDAI", "T", 1, 0, U(5), 0x0B, "01"),
    ]),
    ("5F50", "DF.HNB (4.4.6)", [86, 90], [
        ("4F81", "EF.ACSGL", "L", 100, 1, U(4), 0x01, None),
        ("4F82", "EF.CSGT", "L", 30, 10, U(4), 0x02, None),
        ("4F83", "EF.HNBN", "L", 30, 10, U(4), 0x03, None),
        ("4F84", "EF.OCSGL", "L", 50, 5, U(5), 0x04, None),
        ("4F85", "EF.OCSGT", "L", 30, 10, U(5), 0x05, None),
        ("4F86", "EF.OHNBN", "L", 30, 10, U(5), 0x06, None),
    ]),
]
# DFs and their EFs that perso.apdu makes already, with the same coding
IN_PERSO_DF = {"5F3B": {"4F20", "4F52"}}
for dfid, dname, services, efs in SUB:
    select(USIM_DIR)
    if dfid in IN_PERSO_DF:
        comment("/3f00/%s/%s  %s (made by perso.apdu with %s)" % (
            USIM_DIR.lower(), dfid.lower(), dname, ", ".join("EF " + f for f in sorted(IN_PERSO_DF[dfid]))))
        select(USIM_DIR, dfid)
    else:
        comment("/3f00/%s/%s  %s" % (USIM_DIR.lower(), dfid.lower(), dname))
        create(df_body(dfid, arr=("6F06", 0x0F)))
    for fid, name, st, size, n, arr, sfi, content in efs:
        if fid in IN_PERSO_DF.get(dfid, ()):
            continue
        ef("/3f00/%s/%s/%s  %s" % (USIM_DIR.lower(), dfid.lower(), fid.lower(), name), fid, st, size, n,
           arr, sfi, content)
        select(USIM_DIR, dfid)
    UST.update(services)
    emit()

# EF.UST: the services of perso.apdu and of these files
comment("EF.UST: the services of perso.apdu and those of the files above")
select(USIM_DIR, "6F38")
BASE_UST = bytes.fromhex("000A000C21000000000010000000003E00")
ust = bytearray(BASE_UST)
for s in sorted(UST):
    ust[(s - 1) // 8] |= 1 << ((s - 1) % 8)
# service 22 (IMG) for DF.GRAPHICS below
ust[(22 - 1) // 8] |= 1 << ((22 - 1) % 8)
# service 67 (MMS storage: EF.MML, EF.MMDF in DF.MULTIMEDIA below)
ust[(67 - 1) // 8] |= 1 << ((67 - 1) % 8)
write_binary(ust.hex().upper())
emit()

# ----------------------------------------------------------- DF.TELECOM
comment("=" * 74)
comment("DF.TELECOM (TS 31.102 4.4, 4.5): global phone book, graphics, multimedia")
comment("=" * 74)
emit()
select("7F10")
ef("/3f00/7f10/6fe0  EF.ICE_DN (4.5.10)", "6FE0", "L", 39, 10, M(4))
select("7F10")
ef("/3f00/7f10/6fe1  EF.ICE_FF (4.5.11)", "6FE1", "L", 250, 10, M(4))
select("7F10")
ef("/3f00/7f10/6fe5  EF.PSISMSC (4.5.9)", "6FE5", "L", 40, 5, M(5), recs={i: "8000" for i in range(1, 6)})
emit()

# DF.PHONEBOOK: ADN the master EF; type 1 IAP, PBC, GRP, ANR; type 2 SNE and
# EMAIL through EF.IAP; type 3 EXT1, AAS, GAS, CCP1 (4.4.2.1)
PB = [
    ("4F3A", "EF.ADN", "L", 38, 100, 0x02, "C0", "A8"),
    ("4F25", "EF.IAP", "L", 2, 100, 0x01, "C1", "A8"),
    ("4F09", "EF.PBC", "L", 2, 100, 0x04, "C5", "A8"),
    ("4F26", "EF.GRP", "L", 4, 100, 0x05, "C6", "A8"),
    ("4F11", "EF.ANR", "L", 15, 100, 0x08, "C4", "A8"),
    ("4F19", "EF.SNE", "L", 24, 50, 0x09, "C3", "A9"),
    ("4F50", "EF.EMAIL", "L", 40, 50, 0x0B, "CA", "A9"),
    ("4F4A", "EF.EXT1", "L", 13, 20, 0x03, "C2", "AA"),
    ("4F4B", "EF.AAS", "L", 24, 5, 0x06, "C7", "AA"),
    ("4F4C", "EF.GAS", "L", 24, 4, 0x07, "C8", "AA"),
    ("4F3D", "EF.CCP1", "L", 15, 20, 0x0A, "CB", "AA"),
]
pbr = ""
for kind in ("A8", "A9", "AA"):
    v = "".join(tlv(tag, fid + h(sfi)) for fid, _, _, _, _, sfi, tag, k in PB if k == kind)
    pbr += tlv(kind, v)
comment("/3f00/7f10/5f3a  DF.PHONEBOOK (4.4.2)")
select("7F10")
create(df_body("5F3A"))
ef("/3f00/7f10/5f3a/4f30  EF.PBR: %s" % pbr, "4F30", "L", 76, 1, M(5), None, recs={1: pbr})
for fid, name, st, size, n, sfi, tag, kind in PB:
    select("7F10", "5F3A")
    recs = None
    if fid in ("4F09", "4F26"):
        recs = {i: "00" * size for i in range(1, n + 1)}
    ef("/3f00/7f10/5f3a/%s  %s" % (fid.lower(), name), fid, st, size, n, M(4), sfi, recs=recs)
emit()
comment("/3f00/7f10/5f50  DF.GRAPHICS (4.6.1): EF.IMG, no image yet")
select("7F10")
create(df_body("5F50"))
ef("/3f00/7f10/5f50/4f20  EF.IMG", "4F20", "L", 20, 2, M(5), None)
emit()
comment("/3f00/7f10/5f3b  DF.MULTIMEDIA (4.6.2): BER-TLV EFs of the multimedia\n"
        "messages, empty")
select("7F10")
create(df_body("5F3B"))
ef("/3f00/7f10/5f3b/4f47  EF.MML", "4F47", "B", 300, 0, M(4), None)
select("7F10", "5F3B")
ef("/3f00/7f10/5f3b/4f48  EF.MMDF", "4F48", "B", 1000, 0, M(4), None)
emit()

# ----------------------------------------------------- PKCS#15 and ARF
comment("=" * 74)
comment("Access Rule Files (GP SEAC v1.1 chapter 7, the layout of annex C) in a\n"
        "PKCS#15 DF that is also the PKCS#15 application (its DF name is the\n"
        "PKCS#15 AID, 7.1.3), and its record in EF.DIR")
comment("=" * 74)
emit()
H1 = "ABFF7159B0530044CD71C6561B0F9D55CBAE8984"
H2 = "C679277954093484CA2D8C13EDAC6B2336919AB3"
AID_0 = "A000000018308005006563686F00"
AID_1 = "A000000018308005016563686F01"
AID_X = "A000000018308005586563686F58"
AID_Y = "A000000018308005596563686F59"
AID_Z = "A0000000183080055A6563686F5A"


def path(fid):
    return tlv("30", tlv("04", fid))


# EF.DIR gets a fourth record: a new file with four records
dir_pkcs15 = tlv("61", tlv("4F", PKCS15_AID) + tlv("50", b"PROVISIONING".hex().upper()) + tlv("51", "3F007F50"))
# the ISIM's record keeps its EAP clients (TS 102 310 5.2)
dir_isim = tlv("61", "4F10A0000000871004FFFFFFFF8907090000" + "5005" + b"ISim1".hex().upper()
               + tlv("73", tlv("A0", "8003121732" + "81065F305F405F41" + tlv("82", b"EAP".hex().upper()))))
comment("EF.DIR again with a fourth record, PKCS#15 (path 3F00/7F50)")
select()
apdu("00E4 0000 02 2F00")
create(ef_body("2F00", "L", 50, 4, ("2F06", 2), 0x1E))
write_record(1, pad("61194F10A0000000871002FFFFFFFF890709000050055553696D31", 50))
write_record(2, pad(dir_isim, 50))
write_record(3, pad("61194F10A0000003431002FFFFFFFF890709000050054353696D31", 50))
write_record(4, pad(dir_pkcs15, 50))
emit()
odf = tlv("A7", path("5207"))
GP_OID = "2A864886FC6B81480101"
dodf = tlv("A1", tlv("30", "") + tlv("30", tlv("0C", b"GP SE Acc Ctl".hex().upper()))
           + tlv("A1", tlv("30", tlv("06", GP_OID) + path("4200"))))
acmain = tlv("30", tlv("04", "0000000000000001") + path("4300"))
# section 7.1 of the datasheet: AID_0 no access, AID_Y and AID_Z h1 only,
# AID_X and all others any device application
rules = [(AID_0, "4310"), (AID_Y, "4311"), (AID_Z, "4311"), (AID_X, "4312")]
acrules = "".join(tlv("30", tlv("A0", tlv("04", a)) + path(c)) for a, c in rules)
acrules += tlv("30", "8200" + path("4312"))
acc = {
    "4310": "",
    "4311": tlv("30", tlv("04", H1)),
    "4312": tlv("30", ""),
}
comment("/3f00/7f50  DF PKCS#15, DF name %s" % PKCS15_AID)
select()
create(df_body("7F50", PKCS15_AID))
for fid, name, data, size in [("5031", "ODF", odf, 16), ("5207", "DODF", dodf, 64),
                              ("4200", "EF ACMain (refresh tag 0000000000000001)", acmain, 32),
                              ("4300", "EF ACRules", acrules, 128),
                              ("4310", "EF ACConditions1: no device application", acc["4310"], 16),
                              ("4311", "EF ACConditions2: h1", acc["4311"], 32),
                              ("4312", "EF ACConditions3: any device application", acc["4312"], 16)]:
    select("7F50")
    ef("/3f00/7f50/%s  %s: %s" % (fid.lower(), name, data or "(empty)"), fid, "T", size, 0, M(2), None,
       data if data else None)
emit()

# ------------------------------------------------------------- ARA-C
comment("=" * 74)
comment("ARA-C %s (GP SEAC 2.2) with the rules of section 7.2 of the\n"
        "datasheet, registered to the ARA-M: record 2 of the application\n"
        "registry (instance of the ARA module, selectable) and the rules in\n"
        "3F00/A015 (docs/configuration.md)" % ARA_C_AID)
comment("=" * 74)
emit()


def ref_ar(aid, h_, apdu_rule=None, nfc=None):
    ref = (tlv("4F", aid) if aid is not None else "") + tlv("C1", h_)
    ar = ""
    if apdu_rule is not None:
        ar += tlv("D0", apdu_rule)
    if nfc is not None:
        ar += tlv("D1", nfc)
    return tlv("E2", tlv("E1", ref) + tlv("E3", ar))


ARA_RULES = [
    ("AID_0: APDU access denied to all device applications", ref_ar(AID_0, "", "00")),
    ("AID_Y: APDU access allowed to h1", ref_ar(AID_Y, H1, "01")),
    ("AID_Z: APDU access allowed to h1", ref_ar(AID_Z, H1, "01")),
    ("AID_X: APDUs of the filter 00300000/FCFF0000 for all", ref_ar(AID_X, "", "00300000FCFF0000")),
    ("AID_1: two APDU filters and NFC events for all",
     ref_ar(AID_1, "", "00010000F0FFFF00" "A0010000F0FF00FF", "01")),
    ("AID_1: no APDU, NFC events for h1", ref_ar(AID_1, H1, "00", "01")),
    ("AID_1: any APDU, no NFC event for h2", ref_ar(AID_1, H2, "01", "00")),
    ("all other applications: any APDU for all", ref_ar("", "", "01")),
]
rules_hex = "".join(r for _, r in ARA_RULES)
entries = ("02" + h(len(ARA_C_AID) // 2) + ARA_C_AID + "0000"
           + "01" + h(len(ARA_C_AID) // 2) + ARA_C_AID + h(len(rules_hex) // 2, 4) + rules_hex)
a015 = "0000000000000001" + h(len(entries) // 2, 4) + entries
reg = (h(9) + ARA_C_AID + "00" * 7 + h(9) + ARA_MODULE + "00" * 7 + "07" + "000000" + "0000")
assert len(reg) == 80
comment("record 2 of 3F00/A007: %s, module %s, SELECTABLE" % (ARA_C_AID, ARA_MODULE))
select("A007")
write_record(2, reg)
comment("3F00/A015: refresh tag 0000000000000001, ARA-C registered, its rules:")
for text, r in ARA_RULES:
    comment("  " + text + ": " + r)
select("A015")
write_binary(a015)
emit()

sys.stdout.write("\n".join(out) + "\n")
