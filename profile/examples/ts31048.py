#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Makes ts31048.apdu: the personalisation of a card for the test suite of
3GPP TS 31.048 (security mechanisms and remote management of the (U)SIM
application toolkit, Release 5), after profile/perso.apdu and before
profile/lock.apdu.

    python3 profile/examples/ts31048.py > profile/examples/ts31048.apdu

From TS 31.048 V5.1.0:
- 4.4.1: the key sets 1 to 7 (DES), 9 (Triple DES, 2 keys), 10 (Triple DES,
  3 keys) and 15 (DES-ECB ciphering), counters 0;
- 5.4, 5.5: the TAR of remote file management '012345' (SIM) and '012347'
  (USIM), without a minimum security level (the test cases send packets of
  every security level); TAR '000000' (remote applet management) with key
  set 1 and a cryptographic checksum as its MSL;
- Annex C.1: CHV1 '1111' (PIN1) enabled with 3 tries, UNBLOCK CHV1
  '33333333';
- Annex C.2: DF_SIMTEST '0319' under the MF with its EFs '6F01' to '6F12',
  their access conditions (by the records of an EF.ARR '6F2F' of the DF:
  '6F06' is a test EF there) and contents; EF_CNRI invalidated.

The card description for uicc-test is ts31048.conf.
"""

import sys


def h(n, width=2):
    return "%0*X" % (width, n)


def tlv(tag, value_hex):
    return tag + h(len(value_hex) // 2) + value_hex


def out(line=""):
    sys.stdout.write(line + "\n")


def comment(text):
    for line in text.split("\n"):
        out(("# " + line).rstrip())


def apdu(hexstr, sw="9000"):
    out("> " + hexstr)
    out("< " + sw)


def pad(data, n, fill="FF"):
    assert len(data) // 2 <= n, data
    return data + fill * (n - len(data) // 2)


def select(*fids):
    apdu("00A4 000C 02 3F00")
    for f in fids:
        apdu("00A4 000C 02 " + f)


def create(body):
    fcp = tlv("62", body)
    apdu("00E0 0000 %s %s" % (h(len(fcp) // 2), fcp))


def write_record(no, data, mode="04"):
    apdu("00DC %s%s %s %s" % (h(no), mode, h(len(data) // 2), data))


# ------------------------------------------------------------ the codes
CHV1 = "31313131FFFFFFFF"
UNBLOCK_CHV1 = "3333333333333333"

# ------------------------------------------------------------ key sets
DES = "0123456789ABCDEF"
KEYSETS = {
    # version: (KIc algorithm, KIc, KID algorithm, KID)
    1: ("01", DES, "01", DES),
    2: ("01", DES, "01", DES),
    3: ("01", DES, "01", DES),
    4: ("01", DES, "01", DES),
    5: ("01", DES, "01", DES),
    6: ("01", DES, "01", DES),
    7: ("01", DES, "01", DES),
    9: ("05", "0123012301230123" "3210321032103210", "05", "3210321032103210" "0123012301230123"),
    10: ("09", "1111111111111111" "2222222222222222" "3333333333333333", "09",
         "0101010101010101" "0202020202020202" "0303030303030303"),
    15: ("0D", "AAAAAAAAAAAAAAAA", "01", "EEEEEEEEEEEEEEEE"),
}
# TAR: (MSL, key versions)
TARS = [
    ("012345", "00", [1, 2, 4, 6, 9, 10, 15]),
    ("012347", "00", [1, 3, 5, 7, 9, 10, 15]),
    ("000000", "02", [1]),
]


def key_record(tar, msl, ver):
    kic_alg, kic, kid_alg, kid = KEYSETS[ver]
    rec = tar + msl + h(ver) + h(ver)
    rec += kic_alg + h(len(kic) // 2) + pad(kic, 32)
    rec += kid_alg + h(len(kid) // 2) + pad(kid, 32)
    assert len(rec) == 74 * 2
    return rec


# ------------------------------------------------------------ DF_SIMTEST
# access conditions: READ, UPDATE, INCREASE, INVALIDATE, REHABILITATE
ALW, NEV, CHV1_, CHV2_, ADM = "ALW", "NEV", "CHV1", "CHV2", "ADM"
SC = {
    ALW: "9000",
    NEV: "9700",
    CHV1_: "A406830101950108",
    CHV2_: "A406830181950108",
    ADM: "A40683010A950108",
}
# the access mode bits of TS 102 221 9.2.4: READ, UPDATE, DEACTIVATE
# (INVALIDATE), ACTIVATE (REHABILITATE); INCREASE by its command header
AM = {"READ": 0x01, "UPDATE": 0x02, "INVALIDATE": 0x08, "REHABILITATE": 0x10}

# (FID, name, structure, size or record length, records, access, content)
FILES = [
    ("6F01", "EF_TNR", "T", 3, 0, (NEV, ALW, ALW, ALW, ALW), ["AAAAAA"]),
    ("6F02", "EF_TNU", "T", 3, 0, (ALW, NEV, ALW, ALW, ALW), ["555555"]),
    ("6F03", "EF_TARU", "T", 260, 0, (ALW, ALW, ALW, ALW, ALW), ["FF" * 260]),
    ("6F04", "EF_CNR", "C", 3, 2, (NEV, ALW, ALW, ALW, ALW), ["000000", "000000"]),
    ("6F05", "EF_CNU", "C", 3, 2, (ALW, NEV, NEV, ALW, ALW), ["000000", "000000"]),
    ("6F06", "EF_CNIC", "C", 3, 2, (ALW, ALW, NEV, ALW, ALW), ["000000", "000000"]),
    ("6F07", "EF_CNIV", "C", 3, 2, (ALW, ALW, ALW, NEV, ALW), ["000000", "000000"]),
    ("6F08", "EF_CNRH", "C", 3, 2, (ALW, ALW, ALW, ALW, NEV), ["000000", "000000"]),
    ("6F09", "EF_CARU", "C", 3, 2, (ALW, ALW, ALW, ALW, ALW), ["555555", "AAAAAA"]),
    ("6F0A", "EF_LNR", "L", 4, 2, (NEV, ALW, ALW, ALW, ALW), ["FFFFFFFF", "FFFFFFFF"]),
    ("6F0B", "EF_LNU", "L", 4, 2, (ALW, NEV, ALW, ALW, ALW), ["FFFFFFFF", "FFFFFFFF"]),
    ("6F0C", "EF_LARU", "L", 4, 2, (ALW, ALW, ALW, ALW, ALW), ["55555555", "AAAAAAAA"]),
    ("6F0D", "EF_CINA", "C", 3, 2, (ALW, ALW, ALW, ALW, ALW), ["000000", "000000"]),
    ("6F0E", "EF_TRAC", "T", 3, 0, (CHV2_, ALW, ALW, ALW, ALW), ["000000"]),
    ("6F0F", "EF_TIAC", "T", 3, 0, (ALW, ALW, ALW, CHV1_, ALW), ["000000"]),
    ("6F10", "EF_CIAC", "C", 3, 2, (ALW, ALW, CHV2_, ALW, ALW), ["000000", "000000"]),
    ("6F11", "EF_CIAA", "C", 3, 2, (ALW, ALW, ADM, ALW, ALW), ["000000", "000000"]),
    ("6F12", "EF_CNRI", "C", 3, 2, (ALW, ALW, ALW, ALW, NEV), ["000000", "000000"]),
]
ARR_FID = "6F2F"
ARR_LEN = 64


def rule(access):
    """the EF.ARR record of the access conditions: one AM_DO for the modes
    of each condition, then the INCREASE header"""
    read, update, increase, invalidate, rehab = access
    by = {}
    for mode, cond in (("READ", read), ("UPDATE", update), ("INVALIDATE", invalidate), ("REHABILITATE", rehab)):
        by[cond] = by.get(cond, 0) | AM[mode]
    rec = ""
    for cond in (ALW, CHV1_, CHV2_, ADM, NEV):
        if cond in by:
            rec += "80" + "01" + h(by[cond]) + SC[cond]
    rec += "840132" + SC[increase]
    return pad(rec, ARR_LEN)


def main():
    comment("""SPDX-License-Identifier: CC-BY-SA-4.0

Made by profile/examples/ts31048.py; change that and run it again.

Personalisation for the test suite of 3GPP TS 31.048 V5.1.0 (key sets of
4.4.1, the TARs of remote file management, Annex C: CHV1, DF_SIMTEST), after
profile/perso.apdu and before profile/lock.apdu. The test area files of its
Annex E run on the card with utils/ts31048.py and ts31048.conf.""")
    out()

    comment("=" * 74)
    comment("CHV1 (PIN1) '1111' enabled, 3 tries; UNBLOCK CHV1 '33333333', 10 tries\n(Annex C.1)")
    comment("=" * 74)
    select("A003")
    write_record(1, "0103000A0001" + CHV1 + UNBLOCK_CHV1)
    out()

    comment("=" * 74)
    comment("OTA: the key sets of 4.4.1 for the TARs '012345' (RFM, SIM), '012347'\n"
            "(RFM, USIM), MSL '00'; '000000' (RAM) with key set 1, MSL '02' (a\n"
            "cryptographic checksum). a004 and a005 made again with these TARs only.")
    comment("=" * 74)
    recs = [key_record(t, msl, v) for t, msl, vs in TARS for v in vs]
    select()
    apdu("00E4 0000 02 A004")
    create("820542210 04A".replace(" ", "") + h(len(recs)) + "8302A004" + "8A01058B032F0607" + "8002" +
           h(74 * len(recs), 4) + "8800")
    for i, r in enumerate(recs, 1):
        write_record(i, r)
    select()
    apdu("00E4 0000 02 A005")
    create("820542210 00B".replace(" ", "") + h(len(TARS)) + "8302A005" + "8A01058B032F0606" + "8002" +
           h(11 * len(TARS), 4) + "8800")
    for i, (t, _, _) in enumerate(TARS, 1):
        write_record(i, t + "FFFFFF" + "0000000000")
    out()

    comment("=" * 74)
    comment("EF.SUME: the title of SET UP MENU that the scripts of Annex E expect,\n\"TOOLKIT TEST\"")
    comment("=" * 74)
    select("7F10", "6F54")
    title = "TOOLKIT TEST".encode().hex().upper()
    apdu("00D6 0000 10 " + pad("85" + h(len(title) // 2) + title, 16))
    out()

    comment("=" * 74)
    comment("DF_SIMTEST '0319' (Annex C.2) and its EFs; access rules in its EF.ARR\n'%s'" % ARR_FID)
    comment("=" * 74)
    select()
    create("82027821" + "83020319" + "8A0105" + "8B032F060F")
    rules = []
    for f in FILES:
        r = rule(f[5])
        if r not in rules:
            rules.append(r)
    create("82054221" + h(ARR_LEN, 4) + h(len(rules)) + "8302" + ARR_FID + "8A0105" +
           "8B032F0602" + "8002" + h(ARR_LEN * len(rules), 4) + "8800")
    for i, r in enumerate(rules, 1):
        write_record(i, r)
    for fid, name, st, size, n, access, content in FILES:
        comment("/3f00/0319/%s  %s: %s" % (fid.lower(), name, " ".join(access)))
        select("0319")
        arr = "8B03" + ARR_FID + h(rules.index(rule(access)) + 1)
        if st == "T":
            desc, total = "4121", size
        else:
            desc = ("42" if st == "L" else "46") + "21" + h(size, 4) + h(n)
            total = size * n
        create("82" + h(len(desc) // 2) + desc + "8302" + fid + "8A0105" + arr + "8002" + h(total, 4) + "8800")
        if st == "T":
            data = content[0]
            off = 0
            while off < len(data) // 2:
                chunk = data[off * 2:off * 2 + 0x80 * 2]
                apdu("00D6 %s %s %s" % (h(off, 4), h(len(chunk) // 2), chunk))
                off += len(chunk) // 2
        elif st == "L":
            for i, rec in enumerate(content, 1):
                write_record(i, rec)
        else:
            # PREVIOUS mode: the last record written is record 1
            for rec in reversed(content):
                write_record(0, rec, "03")
        if name == "EF_CNRI":
            comment("invalidated (C.2.19)")
            apdu("0004 0000")
    out()


if __name__ == "__main__":
    main()
