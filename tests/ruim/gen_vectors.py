#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/ruim: the R-UIM of the test profile (3GPP2 C.S0023-D)
on the GSM interface of the card (class 'A0', TS 51.011 9).

The responses of SELECT follow TS 51.011 9.2.1 and C.S0023 2.6.3, the
status words TS 51.011 9.4 and C.S0023 2.6.4; the number of DFs and EFs
and the contents of the EFs come from the profile (files/); the values of
CAVE come from tests/csim/gen_vectors.py (written from S.S0053 and checked
with its vectors), whose functions this script loads.

    python3 tests/ruim/gen_vectors.py > tests/ruim/vectors.h
    clang-format -i tests/ruim/vectors.h

ss_utils_random() is replaced by the test as in tests/csim: call n (from 1)
gives the bytes n0 n1 n2 ...; the card asks for one value at each BASE
STATION CHALLENGE.
"""

import contextlib
import importlib.util
import io
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(HERE, "..", "..", "files", "3f00")

spec = importlib.util.spec_from_file_location("csim_vectors", os.path.join(HERE, "..", "csim", "gen_vectors.py"))
cs = importlib.util.module_from_spec(spec)
with contextlib.redirect_stdout(io.StringIO()):
    spec.loader.exec_module(cs)
cs.calls = 0

steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(), rsp if isinstance(rsp, str) else rsp.hex()))


def ef(path):
    return bytes.fromhex(open(os.path.join(FILES, path)).read().strip())


def count(path, adfs=False):
    """DFs and EFs of a DF of the profile: the names of four hex digits,
    a directory is a DF, the ADFs ('7FFX') not counted"""
    dfs = efs = 0
    d = os.path.join(FILES, path)
    for n in os.listdir(d):
        if not re.fullmatch(r"[0-9a-f]{4}", n):
            continue
        if os.path.isdir(os.path.join(d, n)):
            if adfs or not n.startswith("7ff"):
                dfs += 1
        else:
            efs += 1
    return dfs, efs


# CHV1 '83' (initialised, 3 tries), UNBLOCK CHV1 '8A' (10 tries), the same
# for CHV2
def df_rsp(fid, kind, dfs, efs, chv1_disabled=True, chv=(3, 10, 3, 10)):
    return (bytes(4) + fid.to_bytes(2, "big") + bytes([kind]) + bytes(5) +
            bytes([9, 0x31 | (0x80 if chv1_disabled else 0), dfs, efs, 4, 0]) + bytes(0x80 | c for c in chv))


def ef_rsp(size, fid, acc, structure=0, rec_len=0, inc=15, valid=True):
    """acc: READ, UPDATE, REHABILITATE, INVALIDATE as the nibbles of TS 51.011
    9.3 (0 ALW, 1 CHV1, 4 ADM, F NEV), inc that of INCREASE (an AM_DO with
    its header); byte 8 b7: INCREASE allowed on a cyclic EF"""
    r, u, rh, inv = acc
    return (bytes(2) + size.to_bytes(2, "big") + fid.to_bytes(2, "big") +
            bytes([4, 0x40 if structure == 3 and inc != 15 else 0, r << 4 | u, inc << 4, rh << 4 | inv,
                   1 if valid else 0, 2, structure, rec_len]))


def sel(fid, rsp_len):
    return "a0a4000002%04x" % fid, "9f%02x" % rsp_len


def get(rsp):
    return "a0c00000%02x" % len(rsp), rsp.hex() + "9000"


CSIM = "7ff2"
mf = df_rsp(0x3F00, 1, count("")[0] + 1, count("")[1])
cdma = df_rsp(0x7F25, 2, *count(CSIM))
telecom = df_rsp(0x7F10, 2, *count("7f10"))
imsi_m = ef(CSIM + "/6f22")
iccid = ef("2fe2")
# EF.ARR of ADF.CSIM record 5: READ CHV1, UPDATE ADM; record 4: READ and
# UPDATE CHV1; no rule for the activation (NEV)
IMSI_M_RSP = ef_rsp(len(imsi_m), 0x6F22, (1, 4, 4, 4))

step("SELECT MF", *sel(0x3F00, len(mf)))
step("GET RESPONSE: MF, its DFs with DF_CDMA", *get(mf))
step("SELECT MF", *sel(0x3F00, len(mf)))
step("GET RESPONSE, P3 too long: the response stays", "a0c0000020", "6716")
step("GET RESPONSE", *get(mf))
step("SELECT EF.ICCID", *sel(0x2FE2, 15))
step("GET RESPONSE: EF.ICCID, READ ALW, UPDATE NEV",
     *get(ef_rsp(len(iccid), 0x2FE2, (0, 15, 4, 4))))
step("READ BINARY EF.ICCID", "a0b000000a", iccid.hex() + "9000")
step("READ BINARY EF.ICCID, offset 10 (past the end: P1 P2 wrong, TS 51.017 6.6.2.3)", "a0b0000a01", "6b00")
step("READ BINARY EF.ICCID, P1 b8 (no SFI on this interface)", "a0b0820001", "6b00")
step("UPDATE BINARY EF.ICCID: NEV", "a0d6000001" + "00", "9804")
step("SELECT ADF.CSIM by FID: not seen here", "a0a40000027ff2", "9404")
step("SELECT DF_CDMA", *sel(0x7F25, len(cdma)))
step("GET RESPONSE: DF_CDMA, the CSIM's files", *get(cdma))
step("READ BINARY with a DF current", "a0b0000001", "9400")
step("STATUS", "a0f20000%02x" % len(cdma), cdma.hex() + "9000")
step("STATUS, P3 too long", "a0f2000020", "6716")
step("SELECT EF.IMSI_M", *sel(0x6F22, 15))
step("GET RESPONSE: EF.IMSI_M", *get(IMSI_M_RSP))
step("READ BINARY EF.IMSI_M: CHV1 disabled", "a0b000000a", imsi_m.hex() + "9000")
step("STATUS with an EF current: DF_CDMA", "a0f20000%02x" % len(cdma), cdma.hex() + "9000")
step("UPDATE BINARY EF.IMSI_M: ADM", "a0d6000001" + "00", "9804")
step("INVALIDATE EF.IMSI_M: NEV", "a0040000", "9804")
step("SELECT EF.ICCID from DF_CDMA: not a child", "a0a40000022fe2", "9404")
step("SELECT DF_TELECOM from DF_CDMA: a DF next to it", *sel(0x7F10, len(telecom)))
step("GET RESPONSE: DF_TELECOM", *get(telecom))
step("SELECT DF_CDMA from DF_TELECOM", *sel(0x7F25, len(cdma)))
step("SELECT, P1 '04' (no AID on this interface)", "a0a40400027f25", "6b00")
step("SELECT, Lc 3", "a0a4000003000000", "6700")

# record EFs of DF_CDMA
home = ef(CSIM + "/6f28")
step("SELECT EF.CDMAHOME", *sel(0x6F28, 15))
step("GET RESPONSE: EF.CDMAHOME, linear fixed, 5 bytes",
     *get(ef_rsp(len(home), 0x6F28, (1, 1, 4, 4), 1, 5)))
step("READ RECORD 1, absolute", "a0b2010405", home[:5].hex() + "9000")
step("READ RECORD, mode '05'", "a0b2010505", "6b00")
step("SEEK type 2 from the beginning: record 1", "a0a2001002" + home[:2].hex(), "9f01")
step("GET RESPONSE: the record number", "a0c0000001", "019000")
step("READ RECORD, current", "a0b2000405", home[:5].hex() + "9000")
step("SEEK type 1, a pattern no record has", "a0a2000002" + "eeee", "9404")
step("UPDATE RECORD 1 with CHV1 disabled", "a0dc010405" + "0200ffff01")
step("SEEK type 1 for the new record", "a0a2000002" + "0200")
step("READ RECORD, current: the new record", "a0b2000405", "0200ffff019000")
step("UPDATE RECORD 1 back", "a0dc010405" + home[:5].hex())
count_ = ef(CSIM + "/6f21")
step("SELECT EF.COUNT", *sel(0x6F21, 15))
step("GET RESPONSE: EF.COUNT, cyclic, no rule for INCREASE",
     *get(ef_rsp(len(count_), 0x6F21, (1, 1, 4, 4), 3, 2)))
step("SEEK on a cyclic EF", "a0a2000001" + "00", "9408")
step("INCREASE EF.COUNT: NEV", "a0320000030000" + "01", "9804")
step("SELECT EF.IMSI_M", *sel(0x6F22, 15))
step("INCREASE on a transparent EF", "a0320000030000" + "01", "9408")

# CHV
step("DISABLE CHV1: already disabled", "a026000108" + "31323334ffffffff", "9808")
step("VERIFY CHV1 while disabled: in contradiction", "a020000108" + "31323334ffffffff", "9808")
step("ENABLE CHV1, a wrong CHV", "a028000108" + "31313131ffffffff", "9804")
step("ENABLE CHV1", "a028000108" + "31323334ffffffff")
step("ENABLE CHV1 again", "a028000108" + "31323334ffffffff", "9808")
step("SELECT MF", *sel(0x3F00, len(mf)))
step("STATUS: CHV1 enabled, its tries back to 3", "a0f20000%02x" % len(mf),
     df_rsp(0x3F00, 1, mf[14], mf[15], chv1_disabled=False).hex() + "9000")
step("VERIFY CHV1, a wrong CHV", "a020000108" + "31313131ffffffff", "9804")
step("STATUS: two tries of CHV1 left", "a0f20000%02x" % len(mf),
     df_rsp(0x3F00, 1, mf[14], mf[15], chv1_disabled=False, chv=(2, 10, 3, 10)).hex() + "9000")
step("VERIFY CHV1", "a020000108" + "31323334ffffffff")
step("VERIFY CHV2: disabled in the profile (PIN2 of TS 102 221)", "a020000208" + "31323334ffffffff", "9808")
step("VERIFY CHV1, wrong", "a020000108" + "31313131ffffffff", "9804")
step("VERIFY CHV1, wrong", "a020000108" + "31313131ffffffff", "9804")
step("STATUS: one try of CHV1 left", "a0f20000%02x" % len(mf),
     df_rsp(0x3F00, 1, mf[14], mf[15], chv1_disabled=False, chv=(1, 10, 3, 10)).hex() + "9000")
step("VERIFY CHV1, wrong a third time: blocked", "a020000108" + "31313131ffffffff", "9840")
step("VERIFY CHV1, blocked", "a020000108" + "31323334ffffffff", "9840")
step("DISABLE CHV1, blocked", "a026000108" + "31323334ffffffff", "9840")
step("UNBLOCK CHV1, a wrong UNBLOCK CHV1", "a02c000010" + "3131313131313131" + "35353535ffffffff", "9804")
step("STATUS: nine tries of UNBLOCK CHV1 left", "a0f20000%02x" % len(mf),
     df_rsp(0x3F00, 1, mf[14], mf[15], chv1_disabled=False, chv=(0, 9, 3, 10)).hex() + "9000")
step("UNBLOCK CHV1 with a new CHV1 '5555'", "a02c000010" + "3132333435363738" + "35353535ffffffff")
step("CHANGE CHV1, a wrong old CHV1", "a024000110" + "31323334ffffffff" + "31323334ffffffff", "9804")
step("CHANGE CHV1 back to '1234'", "a024000110" + "35353535ffffffff" + "31323334ffffffff")
step("STATUS: the tries back", "a0f20000%02x" % len(mf),
     df_rsp(0x3F00, 1, mf[14], mf[15], chv1_disabled=False).hex() + "9000")
step("VERIFY CHV, P2 '0A' (no ADM here)", "a020000a08" + "31323334ffffffff", "6b00")
step("VERIFY CHV1, Lc 4", "a02000010431323334", "6700")
step("SLEEP", "a0fa000000")
step("an unknown instruction", "a070000000", "6d00")

# the cdma2000 commands after a reset with CHV1 enabled
step("reset", "reset", "")
step("SELECT DF_CDMA", *sel(0x7F25, len(cdma)))
R1, D1 = bytes.fromhex("34A2B05F"), 0x792971
step("RUN CAVE before CHV1", "a088000011" + cs.run_cave(0, R1, 24, D1, 0x10, cs.ESN)[5:-1].hex(), "9804")
step("SELECT EF.IMSI_M", *sel(0x6F22, 15))
step("READ BINARY EF.IMSI_M before CHV1", "a0b000000a", "9804")
step("VERIFY CHV1", "a020000108" + "31323334ffffffff")
step("READ BINARY EF.IMSI_M", "a0b000000a", imsi_m.hex() + "9000")
s1, saved1 = cs.expect_cave(0, R1, 24, D1, cs.SSD_A, cs.ESN)
assert s1 == 0x366F6
step("RUN CAVE (RAND, 6 digits, save): S.S0053 vector 1",
     "a088000011" + cs.run_cave(0, R1, 24, D1, 0x10, cs.ESN)[5:-1].hex(), "9f03")
step("GET RESPONSE: AUTHR", "a0c0000003", cs.b3(s1).hex() + "9000")
step("RUN CAVE, P1 '03'", "a088030011" + cs.run_cave(0, R1, 24, D1, 0, cs.ESN)[5:-1].hex(), "6b00")
step("RUN CAVE, RANDTYPE 2", "a088000011" + cs.run_cave(2, bytes(4), 0, 0, 0, cs.ESN)[5:-1].hex(), "6a80")
key, vpm = cs.key_vpm(saved1, cs.SSD_B, cs.ESN)
step("GENERATE KEY/VPM, the whole VPM", "a08e000002" + "0040", "9f%02x" % (len(key) + len(vpm)))
step("GET RESPONSE: the key and the VPM", "a0c00000%02x" % (len(key) + len(vpm)), (key + vpm).hex() + "9000")
RANDSSD = bytes.fromhex("0123456789ABCD")
NEW_A, NEW_B = cs.ssd_gen(cs.AKEY, RANDSSD, cs.ESN)
seed = bytes.fromhex("A1A2A3A4")
randbs = cs.xor(cs.rand(4), seed)
step("BASE STATION CHALLENGE", "a08a000004" + seed.hex(), "9f04")
step("GET RESPONSE: RANDBS", "a0c0000004", randbs.hex() + "9000")
step("UPDATE SSD", "a08400000f" + RANDSSD.hex() + "00" + cs.esn_me(cs.ESN).hex())
authbs, _ = cs.auth_sig(randbs, cs.ESN, cs.b3(cs.IMSI_S1), NEW_A)
step("CONFIRM SSD, a wrong AUTHBS: '9804' (the CSIM's '9862')", "a082000003" + cs.b3(authbs ^ 1).hex(), "9804")
randbs = cs.xor(cs.rand(4), seed)
step("BASE STATION CHALLENGE", "a08a000004" + seed.hex(), "9f04")
step("GET RESPONSE: RANDBS", "a0c0000004", randbs.hex() + "9000")
step("UPDATE SSD", "a08400000f" + RANDSSD.hex() + "00" + cs.esn_me(cs.ESN).hex())
authbs, _ = cs.auth_sig(randbs, cs.ESN, cs.b3(cs.IMSI_S1), NEW_A)
step("CONFIRM SSD with the right AUTHBS", "a082000003" + cs.b3(authbs).hex())
s, _ = cs.expect_cave(0, R1, 24, D1, NEW_A, cs.ESN)
step("RUN CAVE with the new SSD_A", "a088000011" + cs.run_cave(0, R1, 24, D1, 0, cs.ESN)[5:-1].hex(), "9f03")
step("GET RESPONSE: AUTHR", "a0c0000003", cs.b3(s).hex() + "9000")
step("MMD CONFIGURATION REQUEST", "a0c4000001" + "00", "9f03")
step("GET RESPONSE: BLOCK_ID not supported", "a0c0000003", "0000079000")
step("MMD DOWNLOAD REQUEST", "a0c6000003" + "000100", "9f02")
step("GET RESPONSE: BLOCK_ID not supported", "a0c0000002", "00079000")
step("SELECT MF", *sel(0x3F00, len(mf)))
# INS '88' outside DF_CDMA and DF_GSM: the current DF does not go with the
# command (TS 51.011 9.4.4)
step("RUN CAVE outside DF_CDMA", "a088000011" + cs.run_cave(0, R1, 24, D1, 0, cs.ESN)[5:-1].hex(), "9408")
step("MMD CONFIGURATION REQUEST outside DF_CDMA", "a0c4000001" + "00", "9804")

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset), response (data and SW) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  "{rsp}" }},')
print("};")
