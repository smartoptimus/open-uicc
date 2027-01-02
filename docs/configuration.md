<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Configuration and card data

Where each setting of the card lives, what it contains and who changes it. A setting
lives in one of four places:

| Place | What | Who changes it |
|---|---|---|
| [Profile files](#1-the-profile-file-system) (`files/`) | Identity, keys, PINs, counters, access rules, application registry. One tree is one card. | Personalization (`files/`, the provisioning API), the card itself at run time, OTA/RFM, SCP03 |
| [Constants in the code](#3-constants-in-the-code) | ATR, AIDs, GlobalPlatform card data, protocol limits | A code change and a rebuild |
| [Build options](#4-build-options) (CMake) | Features in or out, storage path, number of logical channels | The integrator, at build time |
| [Port hooks](#5-port-hooks) | Random numbers, crypto, key load, storage, heap, logs | The integrator, with own functions |

> **Production warning.** The `files/` tree in this repository is a test profile. All of
> its keys and PINs are public: K, OPc, the OTA keys, the SCP03 keys (the pySim test
> keys) and the ADM code `1234`. With ADM, the keys can be read. Replace all of them
> and set the secret files to READ: NEVER before a card goes to a user.
> See [section 1.4](#14-access-to-the-secret-files) and [section 6](#6-checklist-for-a-production-profile).

## 1. The profile file system

### 1.1 Storage format

Each file is two entries under the storage path (default `./files`,
`ss_storage_set_path()` changes it at run time):

* `<fid>.def`: the FCP template (TS 102 221 §11.1.1.3), as hex text. It gives the file
  type, the record size and count, the FID, the life cycle status (tag `8A`), the
  access rule (tag `8B`: a record of EF.ARR, or pairs of SE ID and record, TS 102 221
  table 9.0c) and the SFI (tag `88`).
* `<fid>`: the content, as hex text. Records follow each other without a separator.

A DF is a directory. The path is `%04x` per level (`%08x` for the 32-bit FIDs).
`CONFIG_COMPACT_STORAGE` writes binary instead of hex text.
`CONFIG_ALT_FILE_SEPARATOR` uses `_` instead of `/`. All files with FID `a1xx` use the
one FCP `a100.def`.

#### File body sharing (link EFs of the SIM and the USIM)

As on the COS of commercial cards, an EF can be a link EF that uses the content (the
body) of a data EF, so that what the SIM writes the USIM reads and the other way. The
file mirroring object of the card vendors' CREATE FILE names the data EF: in the
proprietary template `A5`, `91` with `9A` the AID of an ADF (optional; without it the
path starts at the MF) and `9B` the path of the data EF from there (2 bytes per FID,
never the MF first). Example, EF.IMSI of DF_GSM linked to the USIM's:

```
62 30 82 02 41 21  83 02 6F 07
      A5 18 91 16 9A 10 A0000000871002FFFFFFFF8907090000 9B 02 6F 07
      8A 01 05  8B 03 2F 06 05  80 02 00 00  88 00
```

* The link EF takes the structure, record length and size of the data EF: its own
  record length and `80` are not used, `0000` is fine. The data EF must be an EF of the
  same type and structure, not a link EF, not EF.DIR or an EF.ARR, not a BER-TLV EF; a
  link EF is no EF.ARR. Else `6A80`.
* The card stores two objects of its own in `A5` (removed from what CREATE FILE gets,
  not shown in the SELECT response): `93` in the link EF, the path of the data EF from
  the MF, and `92` in the data EF, the number of its link EFs and its flags. A link EF
  has no content of its own (only `<fid>.def`).
* Each EF keeps its own FCP: FID, access rules, life cycle status, SFI. The access
  rule of the selected EF applies.
* RESIZE FILE of a link EF, or of a data EF that has link EFs, answers `6985`.
* DELETE FILE of a link EF deletes it and counts one link EF less. DELETE FILE of a
  data EF that has link EFs deletes it logically: it is selected by no FID or path and
  counted in no DF, its FID stays taken (CREATE FILE with it answers `6A89`), its
  content stays for the link EFs; when the last of them is deleted it goes too.
  DELETE FILE of a DF that holds such a data EF answers `6985`.
* Not taken over from the vendor cards: a data EF need not be in the initialization
  state to be linked; a DF that holds a data EF with link EFs cannot be deleted
  (the vendors delete the data EF logically).
* `utils/tree.py` lists and checks link EFs and the counts, `perso` writes the link EFs
  after the DFs they link to.

The test profile makes EF.IMSI, EF.HPPLMN, EF.ACC, EF.FPLMN, EF.LOCI and EF.AD of
DF_GSM link EFs of the USIM's data EFs of the same FID, and EF.LOCIGPRS of EF.PSLOCI.

### 1.2 Standard files that act as settings

These files are defined by the specifications. The table gives only the files whose
values change the behaviour of the card.

| Path | File | Effect | Specification |
|---|---|---|---|
| `3f00/2fe2` | EF.ICCID | Card number | TS 102 221 §13.2 |
| `3f00/2f00` | EF.DIR | Applications on the card (USIM `A0000000871002…`, ISIM `A0000000871004…`, CSIM `A0000003431002…`), their labels | TS 102 221 §13.1 |
| `3f00/2f06` | EF.ARR (MF) | Access rules. FCP tag `8B` of each file points to a record of this file. Record 6: proprietary files, record 7: secret files ([section 1.4](#14-access-to-the-secret-files)) | TS 102 221 §9.2.3 |
| `3f00/2f08` | EF.UMPC | Power class and options. Default `3C 05 02 00 00`: 60 mA, T_OP 5, additional info bit 2 = SUSPEND UICC supported | TS 102 221 §13.6 |
| `3f00/7f10/6f3a` | EF.ADN | Abbreviated dialling numbers of the GSM interface: 10 records of 30 bytes, empty; READ and UPDATE CHV1, INVALIDATE and REHABILITATE CHV2 (record 10 of the MF's EF.ARR) | TS 51.011 §10.5.1 |
| `3f00/7f10/6f54` | EF.SUME | Title of SET UP MENU: alpha identifier, icon, text attribute TLVs. Default "open-uicc" | TS 102 222 §7.1 |
| `3f00/7f10/6f53` | EF.RMA | Proactive commands that remote scripts reference ([below](#3f007f106f53-efrma)) | TS 102 222 §7.2 |
| `3f00/7f20` | DF_GSM | The SIM on the GSM interface (class `A0`), from a reset until the USIM is selected (then `6E00`, TS 31.101 4.1): RUN GSM ALGORITHM works with DF_GSM or one of its EFs current and CHV1 (`9408` elsewhere, `6710` for a length not 16), with the keys of `a01f`, else `a001` ([below](#3f00a01f-keys-of-the-sim-optional)). EFs coded alike in the SIM and the USIM are link EFs of the USIM's ([file body sharing](#file-body-sharing-link-efs-of-the-sim-and-the-usim)) | TS 51.011 §9.2.16, §9.4 |
| `3f00/7f20/6f07`, `6f38`, `6fae` | EF.IMSI, EF.SST, EF.Phase | The SIM's IMSI (test profile: the USIM's, 001010000000001), services (1 CHV1 disable, 7 PLMN selector, 17 SPN, 25–27 data download and menu selection, 29 proactive SIM, 38 GPRS), phase `03` (phase 2, PROFILE DOWNLOAD required). EF.LP, EF.Kc, EF.PLMNsel, EF.HPPLMN, EF.SPN, EF.BCCH, EF.ACC, EF.FPLMN, EF.LOCI, EF.AD, EF.KcGPRS, EF.LOCIGPRS hold the values of TS 51.011 for a new card; the access conditions are those of TS 51.011 by records 2, 4 and 5 of the MF's EF.ARR | TS 51.011 §10.3 |
| `3f00/7ff0/6f07` | EF.IMSI | Subscriber identity | TS 31.102 §4.2.2 |
| `3f00/7ff0/6f38` | EF.UST | Services of the USIM. Service 27 (GSM access): AUTHENTICATE in the GSM context is refused (`9864`, security context not supported) without it, and the 3G context returns Kc only with it | TS 31.102 §4.2.8, §7.1.2 |
| `3f00/7ff0/6fb1` to `6fb4`, `6fd4`, `6fd5` | EF.VGCS, EF.VGCSS, EF.VBS, EF.VBSS, EF.VGCSCA, EF.VBSCA | VGCS/VBS (UST services 57, 58, 64, 65): the VGCS groups 12345678 and 1, the VBS group 13452670, all active, A5/3 for each V_Ki. The V_Ki are in [`a026`](#3f00a026-v_ki-of-vgcsvbs) | TS 31.102 §4.2.73 to §4.2.78 |
| `3f00/7ff0/6fd7`, `6fd8` | EF.MSK, EF.MUK | MBMS (UST service 69): Key Domain ID and two MSK IDs with their timestamps (2 records of 20 bytes); MUK ID and the timestamp of MSK messages (2 records of 100 bytes) | TS 31.102 §4.2.80, §4.2.81 |
| `3f00/7ff0/6fdd`, `3f00/7ff1/6fdd` | EF.NAFKCA | The NAF Key Centre of the Local Key Establishment (UST services 68 and 76, IST services 2 and 4): `nafkc.example.org` | TS 31.102 §4.2.87, TS 31.103 §4.2.11 |
| `3f00/7ff0/6fd6`, `6fda` | EF.GBABP, EF.GBANL | GBA_U of the USIM (UST service 68): RAND of the last bootstrapping (B-TID and key lifetime written by the ME), the NAF_IDs with their B-TID (2 records of 100 bytes) | TS 31.102 §4.2.79, §4.2.83 |
| `3f00/7ff0/6f38` (services 122–126) | EF.UST | 122 5GS mobility management information, 123 5G security parameters, 124 subscription identifier privacy, 125 SUCI calculated by the USIM (GET IDENTITY answers `6985` without 124 and 125), 126 UAC access identities, 142 5G NSWO support (GET IDENTITY in the SUCI 5G NSWO context, with 124 and 125). The file has 18 bytes (services up to 144) | TS 31.102 §4.2.8, §7.5 |
| `3f00/7ff0/5fc0/4f11` | EF.5GNSWO_CONF | 5G NSWO usage indicator (UST service 142, SFI `11`): `01` enabled | TS 31.102 §4.4.11.19 |
| `3f00/7ff0/5fc0/4f0a` | EF.Routing_Indicator | Routing indicator in the SUCI, bytes 1–2 coded as in TS 24.501. Default `F0FF FFFF` = `0` | TS 31.102 §4.4.11.11 |
| `3f00/7ff0/5fc0/4f01`–`4f06` | DF.5GS | 5GS location information (3GPP, non-3GPP), NAS security contexts, 5G authentication keys, UAC access identities. Written by the terminal; the card does not interpret them | TS 31.102 §4.4.11 |
| `3f00/7ff0/6f06` | EF.ARR (USIM) | Access rules of the files in the USIM | TS 31.102 §4.2.55 |
| `3f00/7ff0/6f43` | EF.SMSS | SMS status: last used TP-MR `FF`, memory capacity available (`FF`); with EF.SMS for service n°10 | TS 31.102 §4.2.28 |
| `3f00/7ff0/5f3b/4f20`, `4f52` | DF_GSM-ACCESS: EF.Kc, EF.KcGPRS | The GSM ciphering keys Kc and Kc GPRS with their CKSN, written by the terminal (default no key, CKSN `07`); SFI `01` and `02`, READ and UPDATE PIN1; the DF for service n°27 (GSM access) | TS 31.102 §4.4.3.1, §4.4.3.2 |
| `3f00/7ff0/6f3c` | EF.SMS | Short messages, 4 records of 176 bytes (service n°10). A record written with status `03` goes to the toolkit applications (TS 31.130 FORMATTED_SMS_PP_UPD / UNFORMATTED_SMS_PP_UPD) | TS 31.102 §4.2.25 |
| `3f00/7ff0/6f39` | EF.ACM | Accumulated call meter: cyclic, 5 records of 3 bytes, SFI `1C`; READ, UPDATE and INCREASE with PIN1 (record 8 of the USIM's EF.ARR: INCREASE by a rule on the command header `32`). DF_GSM `6f39` is its link EF (record 9 of the MF's EF.ARR) | TS 31.102 §4.2.9; TS 51.011 §10.3.17 |
| `3f00/7ff0/6f42` | EF.SMSP | SMS parameters, service centre address; READ and UPDATE with PIN1 | TS 31.102 §4.2.27 |
| `3f00/7ff1/6f02`, `6f04`, `6f03` | EF.IMPI, EF.IMPU, EF.DOMAIN | IMS identities | TS 31.103 §4.2 |
| `3f00/7ff1/6fd5`, `6fd7` | EF.GBABP, EF.GBANL | GBA_U of the ISIM (IST service 2): RAND of the last bootstrapping (B-TID and key lifetime written by the ME), the NAF_IDs with their B-TID (2 records of 100 bytes) | TS 31.103 §4.2.9, §4.2.10 |
| `3f00/2f00` (template `73`) | EF.DIR | The EAP clients of an application: EAP types `80`, their DF_EAPs `81` (2 bytes each, in the same order), a label `82`. AUTHENTICATE takes EAP packets only with one of these DFs current. The test profile: the ISIM with EAP-SIM (18) in `5F30`, EAP-AKA (23) in `5F40`, EAP-AKA' (50) in `5F41`; records of 50 bytes | TS 102 310 §5.2 |
| `3f00/7ff1/5f30`, `5f40`, `5f41` | DF_EAP | EF.EAPKEYS `4F01` (MSK `80`, EMSK `81` of the last authentication, written by the card), EF.EAPSTATUS `4F02`, EF.PUId `4F03` (permanent user name: `1`, `0` or `6` and the IMSI, TS 23.003 §14.2, §19.3.2), EF.Ps `4F04`, EF.CurID `4F20`, EF.ReID `4F21`, EF.Realm `4F22` (`wlan.mnc001.mcc001.3gppnetwork.org`; for EAP-AKA' `nai.epc.…`). The identity is user name, `@` and realm. The keys of the ISIM (`a001` or `a012`); EAP-SIM uses its GSM context (TS 33.102 §6.8.1.2) | TS 102 310 §7 |
| `3f00/7ff2` | ADF.CSIM | The cdma2000 application (AID `A0000003431002FFFFFFFF8907090000`): its commands work with the current file in it and PIN1. A wrong MAC-A of the AKA answers `9862` as in the USIM; on the GSM interface (class `A0`) the same ADF is DF_CDMA `7F25` of the R-UIM (C.S0023), whose failed authentications answer `9804`. The test profile has the mandatory EFs of C.S0065 §5.2 and EF.SPN, EF.3GCIK, EF.ARR | 3GPP2 C.S0065-C |
| `3f00/7ff2/6f22`, `6f23` | EF.IMSI_M, EF.IMSI_T | The IMSI of the CDMA side, coded as in C.S0005 §2.3.1 (IMSI_S2, IMSI_S1 lowest-order byte first). CAVE uses IMSI_S1 and IMSI_S2 of IMSI_M if it is programmed (byte 8 bit 8), else of IMSI_T. Test profile: 001010000000001 | C.S0065 §5.2.2, 5.2.3 |
| `3f00/7ff2/6f42`, `6f31` | EF.USGIND, EF.RUIMID | Bit 1 of EF.USGIND: `0` the ESN of CAVE is the ESN_ME of each command, `1` the UIMID of EF.RUIMID (lowest-order byte first). Test profile: `0`; the UIMID is a pUIMID, `80` and the last 24 bits of the SHA-1 of the ICCID digits | C.S0065 §5.2.17, 5.2.33 |
| `3f00/7ff2/6f38` | EF.ESN_MEID_ME | Written by STORE ESN_MEID_ME | C.S0065 §5.2.24 |
| `3f00/7ff2/6f30`, `6f45` | EF.PRL, EF.MAXPRL | Preferred roaming list (SSPR_P_REV 1) with its CRC; the test profile: SID 1 on PCS channel 25 | C.S0016 §3.5.5 |
| `3f00/7ff2/6f6b` | EF.3GCIK | CK and IK of the last 3G ACCESS AKA, written by CONFIRM_KEYS. The AKA needs service n16 of EF.CSIM_ST | C.S0065 §5.2.70 |
| `3f00/7ff2/6f35` | EF.NAMLOCK | Bit 3 (OTA_MODE), written by the ME, starts an OTASP session: what the last one received is forgotten, SP_LOCK_STATE comes from EF.SPCS. The card keeps bits 1 (NAM_LOCK_STATE) and 2 (NAM_LOCK) and clears bit 1 in a user-initiated session; OTAPA REQUEST sets bit 1 to bit 2, Validate SPASM clears it, COMMIT writes bit 2 | C.S0065 §5.2.21 |
| `3f00/7ff2/6f33`, `6f46`, `6f34` | EF.SPC, EF.SPCS, EF.OTAPASPC | The service programming code (BCD, default `000000`) and its status, which COMMIT writes; bit 1 of EF.OTAPASPC `1` refuses OTAPA, bit 5 `1` refuses a change of the SPC from the default | C.S0065 §5.2.19, 5.2.20, 5.2.37 |
| `3f00/7ff2/6f36` | EF.OTA | The OTASP features of the card: NAM download 2, key exchange 2–8 (A_KEY_P_REV 2, 3, 4, 5, 7 and 8 in MS KEY REQUEST; 6 is Service Key Generation, SERVICE KEY GENERATION REQUEST), SSPR 1, service programming lock 1, OTASP 1, secure mode 2 (C.S0016 table 3.5.1.7-1) | C.S0065 §5.2.22 |
| `3f00/7ff2/6f28`, `6f2c`, `6f2d`, `6f44`, `6f55` | EF.CDMAHOME, EF.ACCOLC, EF.TERM, EF.MDN, EF.MECRP | The NAM of the CONFIGURATION and DOWNLOAD REQUEST blocks (C.S0023 annex F): SID/NID pairs (MAX_SID_NID is the number of records, unused ones all `FF`), the access overload class, the termination preferences, the directory number (test profile: 5551234567), SCM, MOB_P_REV and the local control bits; EF.AH, EF.AOP and EF.ACP for the analog fields when present | C.S0065 §5.2.8, 5.2.12, 5.2.13, 5.2.35, 5.2.52 |
| `3f00/7ff2/6f48`–`6f50`, `6f56`, `6f57` | EF.ME3GPDOPC, EF.3GPDOPM, EF.SIPCAP, EF.MIPCAP, EF.SIPUPP, EF.MIPUPP, EF.SIPSP, EF.MIPSP, EF.SIPPAPSS, EF.HRPDCAP, EF.HRPDUPP | The 3GPD blocks of C.S0016 §3.5.8 as they are (the user profiles and EF.SIPPAPSS with a length byte first). A 3GPD DOWNLOAD REQUEST replaces the NAI entries it names at COMMIT and keeps the others; the capabilities limit the NAI entries, NAI and secret lengths and the algorithms. The ME writes its modes into EF.ME3GPDOPC. The test profile: NAI 0 `sip@open-uicc.test` (CHAP), `mip@open-uicc.test` (home agents 10.0.0.1, 10.0.0.2, MD5), `hrpd@open-uicc.test`; services n8, n14, n15 in EF.CSIM_ST | C.S0065 §5.2.39–5.2.47, 5.2.53, 5.2.54 |
| `3f00/7ff2/6f53`, `6f54` | EF.PUZL, EF.MAXPUZL | The preferred user zone list of C.S0016 §3.5.7: a header of 52 bits, then the user zones, each a whole number of octets from its first bit with its CRC; zero bits after the last one. EF.MAXPUZL limits its size and number of user zones. The test profile: list 1 with the user zone HOME (UZ_ID 1, SID 4660) | C.S0065 §5.2.50, 5.2.51 |
| `3f00/7ff2/6f63`, `6f64` | EF.BAKPARA, EF.UpBAKPARA | BCMCS_Flow_ID, BAK_ID and BAK_Expire of the BAKs in use (linear fixed) and of those delivered but not used yet (cyclic, the latest first); the card writes them from `3f00/a01b`. The test profile: 4 records of 12 bytes each, empty; services n18 BCMCS | C.S0065 §5.2.62, 5.2.63 |
| `3f00/7ff2/6f6a` | EF.AuthCapability | The mechanisms of APPLICATION AUTHENTICATION for each application (byte 2: `01` CRAM-MD5, `02` HTTP Digest MD5, `04` MD5-sess, …, `20` DIGEST-MD5). The test profile: MMS with `27`; service n22 | C.S0065 §5.2.69 |
| `3f00/7ff2/6f77`, `6f78` | EF.LCSVER, EF.LCSCP | The LCS protocol versions (S-SAFE 1, TLS 3.1, PSK version 1) and the H-PS address (`https://hps.open-uicc.test/`); service n17 | C.S0065 §5.2.82, 5.2.83 |
| `3f00/7ff2/6f67` | EF.MMSICP | The sets of MMS issuer connectivity parameters (tag `AB`); the MMS URI of OTASP with index *n* is the MMS Relay/Server address (tag `81`) of set *n*. The test profile: one set, WAP, `http://mms.open-uicc.test/` (service n19) | C.S0065 §5.2.66 |
| `3f00/7ff2/6f70`–`6f73` | EF.HOME_TAG, EF.GROUP_TAG, EF.SPECIFIC_TAG, EF.CALL_PROMPT | The home system tag (34 bytes, "OPEN-UICC") and the three lists of C.S0016 §3.5.11 with their size first and their CRC last (256, 256, 128 bytes, empty) | C.S0065 §5.2.75–5.2.78 |
| `3f00/7f10/5f3c/4f20`–`4f22` | EF.MLPL, EF.MSPL, EF.MMSSMODE in DF.MMSS | The MMSS lists of C.S0016 §3.5.13.3, 3.5.13.4 (unused bytes `FF`) and the mode settings. The test profile: MCC 001 to MSPL 0; LTE, then 1x; all modes allowed | C.S0074-B §3.1 |
| `3f00/7ff2/6f5a`, `6f58` | EF.EPRL, EF.CSSPR | The extended PRL and its protocol revision, when present (not in the test profile: the extended dimensions are those of EF.PRL with CUR_SSPR_P_REV 1, its download is refused) | C.S0065 §5.2.55, 5.2.57 |

The access rule of the proprietary files below is EF.ARR record 6 of the MF, and
record 7 for the secret files (section 1.4). In the test profile, both records give
read and update with the ADM code (key reference `0A`).

### 1.3 Proprietary files (settings of the COS)

These files are not in any specification. The card OS keeps its own settings and
state in them. Multi-byte numbers are big-endian.

#### `3f00/a001`: authentication key and algorithm

Transparent, 34 bytes (33 accepted: then MILENAGE). Read by `load_key()` in
[`uicc_auth.c`](../src/softsim/uicc/uicc_auth.c) for each AUTHENTICATE (USIM, and ISIM
without `a012`).

| Offset | Length | Field |
|---|---|---|
| 0 | 16 | K (MILENAGE) |
| 16 | 16 | OPc, or OP if the flag is `01` |
| 32 | 1 | Flag: `00` = the field holds OPc, `01` = the field holds OP (the card calculates OPc for each AUTHENTICATE) |
| 33 | 1 | Algorithm: `00` MILENAGE (3GPP TS 35.206), `01` Tuak (TS 35.231, keys in `a00b`), `02` the test algorithm of TS 34.108 §8.1.2 ("XOR", for test equipment: K only, the SQN not checked, AMF `FFFF` asks for a resynchronisation), `04` COMP128-1 (the A3/A8 of the GSM Association as published in 1998: K only, SRES and Kc in the GSM context; AUTHENTICATE in the 3G context answers `6F00`). `03` is not used |
| 34 | 1 | Options (optional): bit 1 = the SQN is not checked (a laboratory option: every SQN is accepted, SEQ_MS still follows the highest one); bit 2 = the SIM's RUN GSM ALGORITHM gives SRES by derivation function #2 of TS 55.205 (the first 32 bits of RES) in place of #1 (c2) |
| 35 | 1 | RES length of the test algorithm in bytes, 4 to 16 (optional; absent or `00`: 16) |

Default: K = `000102…0f`, OPc = `101112…1f`, flag `00`, MILENAGE.

#### `3f00/a01f`: keys of the SIM (optional)

Transparent, the layout of `a001` (34 to 36 bytes). With it the SIM's RUN GSM ALGORITHM
(TS 51.011 §9.2.16, DF_GSM) uses K, OPc or OP, the algorithm and the options of this
file; without it those of `a001`. SRES and Kc are the GSM context of the algorithm:
SRES = c2(RES) (or the first 32 bits of RES with option bit 2), Kc = c3(CK, IK) (TS 33.102
§6.8.1.2); with MILENAGE this is GSM-MILENAGE (TS 55.205), with the test algorithm the
GSM mode of TS 34.108 §8.1.2. With algorithm `04` they are those of COMP128-1. The USIM's AUTHENTICATE in the GSM context always uses `a001`
and c2. EF.ARR record 7. The test profile has none: the SIM and the USIM share `a001`.
`utils/image.py` writes a card's K and OPc into `a01f` too when the image has it.

#### `3f00/a014`: MILENAGE constants of the operator (optional)

Transparent, 85 bytes: c1 to c5 (16 bytes each), then r1 to r5 (1 byte each, a left
rotation of 0 to 127 bits), the constants an operator may choose for MILENAGE (TS
35.206 §4.1). With the file every MILENAGE authentication (USIM and ISIM) uses them;
without it the constants of TS 35.206 (r = 64, 0, 32, 64, 96; c = 0, 1, 2, 4, 8).
EF.ARR record 7. The test profile has none.

#### `3f00/a012`, `3f00/a013`: keys and SQN of the ISIM (optional)

`a012` has the layout of `a001`: with it the ISIM authenticates with K and OPc of its
own (a card that keeps one key per application); without it the ISIM uses `a001`.
`a013`, transparent, 264 bytes, is then the SQN of the ISIM: SEQ_MS of IND 0 to 31 (8
bytes each), then the delta (8 bytes), as `a100`–`a120` for the USIM; without it the
ISIM shares those. With Tuak in `a012` the Tuak parameters and keys come from `a00b`
too. EF.ARR record 7 for `a012`, 6 for `a013`. The test profile has neither.

#### `3f00/a00c`: toolkit registry

Linear fixed, one record of 255 bytes for each record of `a007` (`struct tk_record` in
[`cat_re.c`](../src/softsim/uicc/cat_re.c)); `FF` = no toolkit application. INSTALL
with UICC toolkit parameters (TS 102 226 §8.2.1.3.2.2.1, tag `EA`/`80`, or the SIM
toolkit parameters `EF`/`CA`) writes it: priority, number of timers, longest menu text
(at most 20), menu entries (at most 4, position and item identifier each), channels
(at most 7), MSL and TARs (at most 3). `CA` may end after the menu entries (TS 102 226
§8.2.1.3.2.1: 6 to n bytes). Without TAR values an AID of 16 bytes gives the TAR, its bytes
13 to 15 (§8.2.1.3.2.7), unless another application has it. The application then adds its registrations:
events, menu entries with their place in the Menu Entries' list, timers, a poll
interval, files for the file events. EF.ARR record 6.

#### `3f00/a00d`: access domains

Linear fixed, one record of 88 bytes for each record of `a007`: four entries of kind
(`01` FileView, `02` AdminFileView), length and AID of the file system (none: the UICC
file system), access domain parameter (`00` full, `02` UICC access mechanism, `FF`
none) and its 3 data bytes (TS 102 226 §8.2.1.3.2.5). INSTALL writes it from the UICC
access (`EA`/`81`) and administrative access (`EA`/`82`) parameters or the access
domain of the SIM toolkit parameters (`EF`/`CA`). EF.ARR record 6.

#### `3f00/a011`: service identifiers (optional)

Linear fixed, one record of 2 bytes for each record of `a007`: the maximum number of
services of the toolkit application (INSTALL, TS 102 226 §8.2.1.3.2.2.1, at most 8)
and the service identifiers 0–7 allocated to it, one bit each (`FF FF`: free record).
Without the file INSTALL with services is refused (`6A84`). EF.ARR record 6.

#### `3f00/a01d`: icons and text attributes of menu entries (optional)

Linear fixed, one record of 24 bytes for each record of `a007`: for each of the 4
menu entries of the toolkit application, in the order of its record in `a00c`, the
icon list qualifier, the icon identifier (a record of EF.IMG, `00` none) and the text
attribute (TS 123 040 text formatting, `FFFFFFFF` none), all `FF` when free. SET UP
MENU carries the item icon identifier list when every item has an icon, and the item
text attribute list when one item has another attribute than the default
`00000390`. Without the file the icons and attributes of the applications are left
out. EF.ARR record 6.

#### `3f00/a01e`: historical bytes of the ATR (optional)

Transparent, 16 bytes: a length (1 to 15) and the historical bytes of the ATR that
an application with the Card Reset privilege set with `GPSystem.setATRHistBytes()`,
`FF` for none. From the next power-up on the ATR carries them in place of the card's
own (not for a terminated card). Without the file an application cannot set them.
EF.ARR record 6.

#### `3f00/a015`: access rules of the ARA (optional)

Transparent (the test profile: 1024 bytes): the refresh tag of the ARA-M (8 bytes),
the length L of the entries (2 bytes), then L bytes of entries. An entry is a kind
(1 byte), the length and AID of an instance of the built-in ARA module (GlobalPlatform
Secure Element Access Control v1.1, [`ara.c`](../src/softsim/uicc/ara.c)), a data
length (2 bytes) and the data:

| Kind | Data |
|---|---|
| `01` | The rules of the instance: REF-AR-DOs (tag `E2`) one after the other |
| `02` | None: the instance is an ARA-C registered to the ARA-M |
| `03` | The options of the instance (1 byte, from its install parameters) |

The ARA writes the whole file in one storage transaction at each change; do not edit
it by hand unless the card is off. Without the file INSTALL of an ARA is refused
(`6A84`); the file's size limits the number of rules (`6A84` when full). Initial
content: ten bytes `00` (no rules). EF.ARR record 6.

The ARA itself: load file `A00000015141434C` and module `A00000015141434C00`, as
GP SEAC §2.1 gives them for the ARA-M. The instance with the AID `A00000015141434C00`
(§2.1; the AID Android selects for UICC carrier privileges) is the ARA-M, any other
instance of the module an ARA-C (the specification leaves the AIDs of ARA-Cs and their
link to the ARA-M to the implementation, §2.2.2). Rules may have the form of Android's
carrier privileges as well: a REF-DO of a DeviceAppID-REF-DO (20 or 32 bytes) without
AID-REF-DO, optionally with a PKG-REF-DO `CA` (package name, at most 127 bytes), and an
AR-DO with a PERM-AR-DO `DB` (8 bytes). The test profile installs
the ARA-M in record 1 of `a007` (selectable, no privileges). Install parameters (the
contents of tag `C9`): none, or one byte of options; bit 1 lets STORE DATA that
changes rules come directly on a logical channel of the instance. Without it rules
come only through the ISD: INSTALL [for personalization] and STORE DATA in a secure
channel session (SCP02, SCP03) or by remote application management. Bit 2 (ARA-M):
the ARA-M does not read the Access Rule Files.

The ARA-M answers GET DATA [All] and [Specific] also with the rules of the Access Rule
Files (GP SEAC chapter 7), read at each command: the PKCS#15 DF of the record of EF.DIR
with the PKCS#15 AID `A000000063504B43532D3135` (its path `51`, from the MF), else the DF
of the MF with that DF name; in it EF.ODF `5031`, the DODF it names (`A7`), the `oidDO`
entry with the OID 1.2.840.114283.200.1.1 and its path to the ACMF (with or without index
and length), the ACRF and the ACCFs, all transparent, paths relative to the PKCS#15 DF
(or from the MF with `3F00`), padding `FF` allowed. Its refresh tag is then the first
8 bytes of SHA-256 over the refresh tag of `a015` and that of the ACMF, so a new
refresh tag in the ACMF tells the device to read the rules again. The CREATE FILE of
these EFs should give `88 00` (no SFI): their FIDs do not make good SFIs.

#### `3f00/a016`: interface bytes of the ATR (optional)

Transparent: byte 1 has Y1 in its high nibble (b8..b5: TD1, TC1, TB1, TA1 present; the
low nibble `0`), then the interface bytes of ISO/IEC 7816-3 §8.2.3 as they follow T0 in
the ATR, then `FF` padding. The card takes the bytes the indicators call for; if they
are missing or byte 1 is not a Y1, it logs an error and keeps the default interface bytes
(section 3). Example: `90 96 80 1F 87`: TA1 `96` (Fi 512, Di 32), TD1 `80` (T=0), TD2
`1F` (T=15), TA3 `87`; the handset test card of `profile/examples` has it. `80 00`
offers T=0 alone (no TA1, no global bytes, no TCK). EF.ARR record 6. The test profile
has none.

#### `3f00/a017`: keys of the EAP clients for fast re-authentication (optional)

Linear fixed, records of 128 bytes, one for each DF_EAP whose client keeps the keys of
a full authentication (ETSI TS 102 310, [`uicc_eap.c`](../src/softsim/uicc/uicc_eap.c)):
application (1 byte: `01` USIM, `02` ISIM), FID of the DF_EAP (2), EAP type (1),
re-authentication counter (2), MK (20), K_encr (16), K_aut (32), K_re (32), `FF`
padding. A record whose first byte is `00` or `FF` is free. The client writes a record
when the server sends a fast re-authentication identity (AT_NEXT_REAUTH_ID) and keeps
the counter in it; without the file (or a free record) it takes no such identity. The
test profile: 3 records, all free. A secret file (EF.ARR record 7).

#### `3f00/a018`: CDMA secrets of the CSIM (optional)

Transparent, 160 bytes, a secret file (EF.ARR record 7). Numbers with the most
significant byte first:

| Offset | Length | Field |
|---|---|---|
| 0 | 8 | A-key of CAVE |
| 8 | 8 | SSD_A |
| 16 | 8 | SSD_B |
| 24 | 16 | Root key of the AKA of 3GPP2 (3G ACCESS AKA) |
| 40 | 16 | WLAN root key (EAP AKA) |
| 56 | 16 | UAK of the last confirmed AKA |
| 72 | 1 | RES length of the AKA, 1 to 16 bytes |
| 73 | 1 | Flags: `01` root key present, `02` WLAN root key present, `04` UAK present, `08` the card supports UAK |
| 74 | 16 | eHRPD root key (A_KEY_P_REV 7, 8) |
| 90 | 16 | IMS root key (SERVICE KEY GENERATION REQUEST) |
| 106 | 16 | BCMCS root key |
| 122 | 16 | User password MS_PW of A_KEY_P_REV 5 and 8 (C.S0016 §5.5, 5.9) |
| 138 | 1 | Flags: `01` eHRPD root key present, `02` IMS root key, `04` BCMCS root key, `08` the password present (else A_KEY_P_REV 5 and 8 answer "protocol version mismatch"), `10` LCS_ROOT_KEY |
| 139 | 16 | LCS_ROOT_KEY of the IP-based location services (S.S0110 §5.1.1) |
| 155 | 5 | Reserved (`00`) |

The CSIM ([`uicc_csim.c`](../src/softsim/uicc/uicc_csim.c)) runs CAVE (3GPP2 S.S0053,
[`ss_cave.c`](../src/softsim/milenage/ss_cave.c)) on the first three: SSD_A for RUN
CAVE, SSD_B for GENERATE KEY/VPM, the A-key for UPDATE SSD; CONFIRM SSD writes the new
SSD. AUTHENTICATE (3G ACCESS AKA, EAP AKA) runs the SHA-1 based functions of S.S0055
([`ss_aka3gpp2.c`](../src/softsim/milenage/ss_aka3gpp2.c)) with the root keys;
CONFIRM_KEYS writes UAK (f11) when the card supports it, which UMAC GENERATION uses.
OTASP ([`uicc_csim_otasp.c`](../src/softsim/uicc/uicc_csim_otasp.c)) writes the keys of
its key exchanges and service keys here at COMMIT, the SSD of an SSD update with the
process control bit 3 too; a new root key or WLAN root key starts its SQN state in
`a019` again.
Without the file the commands answer `6985`. The test profile: the A-key and SSD of the
test vectors of S.S0053 §3.1, the root key of those of S.S0055 §4.2, WLAN root key
`0F0E…00`, RES of 8 bytes, UAK supported, no eHRPD or IMS root key, the BCMCS root
key `B0B1…BF`, the password `OPEN-UICC MS_PW!`, LCS_ROOT_KEY `C0C1…CF`. BCMCS
derives TK and Auth-Key from the BCMCS root key (S.S0083-A §4.5); the LCS commands
derive LCS_UIM_S_SAFE_KEY, LCS_UIM_HPS_TLS_PSK_KEY and LCS_UIM_PDE_ROOT_KEY from
LCS_ROOT_KEY (S.S0110 §6.1). Without the key the commands answer `6985`.

#### `3f00/a01a`: packet data secrets of the CSIM (optional)

Transparent, 1600 bytes, a secret file (EF.ARR record 7). Entries of a length byte
(`FF`: none) and 31 bytes:

| Offset | Length | Field |
|---|---|---|
| 0 | 16 × 32 | Simple IP CHAP secrets of NAI entries 0–15 |
| 512 | 16 × 32 | Mobile IP MN-AAA secrets |
| 1024 | 16 × 32 | Mobile IP MN-HA secrets |
| 1536 | 32 | HRPD access authentication CHAP secret |
| 1568 | 16 | MILENAGE OP or OPc of eHRPD |
| 1584 | 1 | `01` the OP present, `02` it is OPc |
| 1585 | 15 | Reserved |

C.S0065 has no EF for these: 3GPD DOWNLOAD REQUEST writes them at COMMIT, COMPUTE
IP AUTHENTICATION ([`uicc_csim_3gpd.c`](../src/softsim/uicc/uicc_csim_3gpd.c),
C.S0023 §4.8.1) uses them with MD5; a missing secret answers `6A88`. The test profile:
entry 0 of each, the HRPD secret.

#### `3f00/a01b`: BCMCS keys of the CSIM (optional)

Transparent, 352 bytes, a secret file (EF.ARR record 7): 8 slots of 44 bytes for the
broadcast access keys that BCMCS Update BAK delivers.

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | State: `00` free, `01` delivered (not used yet, in EF.UpBAKPARA), `02` in use (in EF.BAKPARA) |
| 1 | 1 | Order of delivery (the latest highest) |
| 2 | 1 + 8 | Length and BCMCS_Flow_ID |
| 11 | 1 + 4 | Length and BAK_ID |
| 16 | 1 + 8 | Length and BAK_Expire |
| 25 | 16 | BAK |
| 41 | 3 | Reserved |

The first Retrieve SK, Retrieve SRTP SK or Generate Authorization Signature with a
BAK puts it in use and forgets the one in use before it for the flow; Delete BAK
frees the slot. EF.BAKPARA and EF.UpBAKPARA follow the slots. The test profile: all
free (zeros).

#### `3f00/a01c`: application authentication credentials of the CSIM (optional)

Transparent, 256 bytes, a secret file (EF.ARR record 7): for the application IDs 0
to 3 of EF.AuthCapability (0 is MMS), 64 bytes each: a length byte and 31 bytes of
the user name, a length byte and 31 bytes of the password. C.S0065 has no EF for
them. APPLICATION AUTHENTICATION computes CRAM-MD5 (the HMAC-MD5 of the server
nonce, RFC 2195), H(A1) of HTTP Digest MD5 and MD5-sess (RFC 2617, the session key
for MD5-sess) and DIGEST-MD5 (RFC 2831: H(A1), Kic and Kis) with them, for the
mechanisms EF.AuthCapability lists; the AKA, OTP and GSSAPI mechanisms answer
`9804`. The test profile: MMS with `mms-user` and `mms-secret`.

#### `3f00/a019`: SQN of the CSIM's AKA (optional)

Transparent, 528 bytes: for the root key, SEQ_MS of the 32 values of IND (8 bytes each)
and the largest accepted jump delta (8 bytes), as for the USIM (`a100`–`a120`, TS 33.102
Annex C); then the same 264 bytes for the WLAN root key. EF.ARR record 6. The test
profile: all SEQ_MS zero, delta 2^28.

#### `3f00/a00e`: RFM bindings (optional)

Linear fixed, records of 20 bytes: TAR (3), length of an AID (1), AID (16, padded
with `FF`). A remote command session for that TAR starts in the ADF of the AID (TS 102
226 §7.3), or with length 0 in the MF (§7.2). TS 101 220 annex D gives the TARs
`B00000` and `B00120`–`B0012F` to the UICC shared file system and `B00001`,
`B00020`–`B0011F`, `B00140`–`B001FF` to ADFs; which ADF is the card issuer's choice. A
TAR the file does not name works on the UICC shared file system. Without the file the
card keeps the earlier fixed binding: `B00010`–`B0001F` to ADF.USIM (in the standard
the range of the SIM file system), other TARs to the MF. The test profile has no
`a00e`; [`profile/examples/private-network.apdu`](../profile/examples/private-network.apdu)
binds the standard's TARs. The ISD takes `000000` and `B20100` (remote application
management). EF.ARR record 6.

#### `3f00/a00f`: OTA key sets (optional)

Linear fixed, records of 105 bytes: key version number (KVN, `01`–`0F`; `FF` = free
record), then KIc, KID and DEK (KIK), each as algorithm (1, the nibble of the KIc/KID
coding: `05`/`09` Triple DES with 2/3 keys, `02` AES; `FF` none), length (1) and key
(32, padded with `FF`), then the sequence counter of SCP02 sessions (2). A key set of
three two-key Triple DES keys also gives SCP02: INITIALIZE UPDATE with its KVN takes
KIc, KID and KIK as ENC, MAC and DEK, as cards share the key version of OTA and
SCP02 (a key set of `a008` with the same KVN comes first). PUT KEY with a KVN `01`–`0F`
in a secure channel session changes it too, the keys under the DEK of the session. A packet whose KIc/KID key index names a KVN of this file takes
KIc and KID from here, for every TAR, before the keys of `a004`. PUT KEY on the ISD by
remote application management (TS 102 226 §8.2.1.5) writes it: P1 = 0 makes a key set
in a free record, its keys ciphered with the DEK of the packet's key set; P1 = KVN
changes the keys of that key set (P2 = first key identifier: 1 KIc, 2 KID, 3 DEK),
ciphered with that key set's own DEK. An AES DEK ciphers in CBC mode with each key
preceded by its length (AES keys only under an AES DEK at least as long), a Triple DES
DEK in ECB mode. The response is the new KVN and a KCV of each key; a wrong KCV gives
`9485`. The test profile has key version 6 (the Triple DES keys of TAR `000000` with a
DEK) and 8 (AES-128 KIc, KID and DEK), and two free records. EF.ARR record 7.

#### `3f00/a010`: Script Chaining context across a reset (optional)

Transparent, at least 128 bytes. A remote file management script with Script Chaining
`11` (TS 102 226 §5.2.1.4, first script, keep the chaining information across a card
reset) stores here, at the end of each script of the chain, the file context (current
file and active ADF as FIDs from the MF, current record, tag pointer of a BER-TLV
transfer) and the PIN verification status, with the TAR and the magic `CHN` 1. The
next script of the same TAR with `02` or `03` takes it after a reset; the last
script, a script of that TAR without chaining, a new first script or a chaining error
removes it (the magic is overwritten). Without the file `11` is answered with the
Script Chaining Response `03` (unable to process); remote application management
answers `02` (`11` is for RFM only). One chain at a time: a chain of another TAR
replaces it. EF.ARR record 6.

#### `3f00/a00b`: Tuak keys and lengths

Transparent, 68 bytes, a secret file (EF.ARR record 7). Used when `a001` names Tuak.

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | Flag: `00` = TOPc follows, `01` = TOP follows (the card derives TOPc each time) |
| 1 | 1 | Length of K: `10` (128 bits) or `20` (256 bits) |
| 2 | 1 | Length of RES: `04`, `08` or `10` |
| 3 | 1 | Number of Keccak iterations, at least `01` |
| 4 | 32 | TOPc or TOP |
| 36 | 32 | K (the first 16 bytes for a 128-bit K) |

MAC-A/MAC-S are 64 bits, CK and IK 128 bits, as AUTN and the AUTHENTICATE response
of TS 31.102 require; other lengths are refused (`6F00`). In the GSM context
SRES = c2(RES) and Kc = c3(CK, IK) (TS 33.102 §6.8.1.2). Default: TS 35.232 test
set 1 (K `abab…ab`, TOPc `bd04d953…`, 32-bit RES, 1 iteration), not enabled.
With `CONFIG_EXTERNAL_KEY_LOAD` the key comes from `ss_load_key_external()` and
this file holds only the identifier of that key.

#### `3f00/a100` to `3f00/a11f` and `3f00/a120`: SQN state

33 transparent files of 8 bytes. Read by `get_seq_data()` and written after each
successful AUTHENTICATE ([`uicc_auth.c`](../src/softsim/uicc/uicc_auth.c)).

| File | Content |
|---|---|
| `a100` + IND (IND = 0…31) | SEQ_MS of that IND: the highest accepted SEQ (TS 33.102 Annex C.1.2) |
| `a120` | delta: the largest accepted jump of SEQ (Annex C.2.1). Default `0000000010000000` = 2^28 |

The IND length is 5 bits (`SS_MILENAGE_IND_LEN` in
[`ss_milenage.h`](../src/softsim/milenage/ss_milenage.h)). This value is a code
constant: if you change it, you must also change the number of files. The limit L of
the age of SQN (Annex C.2.2) is not used.

#### `3f00/a003`: PINs and their state

Linear fixed, 3 records of 22 bytes, record layout `struct pin_context` in
[`uicc_pin.c`](../src/softsim/uicc/uicc_pin.c). The card writes the counters at each
VERIFY, CHANGE, DISABLE, ENABLE and UNBLOCK. The counter is written before the
comparison, so a power loss cannot give an additional try.

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | Enabled: `01` = verification is necessary |
| 1 | 1 | Maximum number of tries |
| 2 | 1 | Number of failed tries |
| 3 | 1 | Maximum number of tries for the PUK (`00` = no PUK) |
| 4 | 1 | Number of failed PUK tries |
| 5 | 1 | Key reference: `01` PIN1, `81` PIN2, `0A` ADM |
| 6 | 8 | PIN, ASCII digits, padded with `FF` |
| 14 | 8 | PUK |

Default: PIN1 `1234` (disabled), PUK1 `12345678`; PIN2 `1234` (disabled), PUK2
`12345678`; ADM `1234`, 3 tries, no PUK. After 3 wrong ADM codes, ADM is blocked
permanently.

#### `3f00/a004`: OTA keys per TAR

Linear fixed, 74-byte records (the earlier layout of 38 bytes with AES-128 keys is
still read, see below). Read by `find_keys()` in
[`uicc_remote_cmd.c`](../src/softsim/uicc/uicc_remote_cmd.c) for each secured
packet (TS 102 225).

| Offset | Length | Field |
|---|---|---|
| 0 | 3 | TAR |
| 3 | 1 | MSL, coded like SPI1 (TS 102 226 §8.2.1.3.2.4.2). The card compares it field by field: integrity (none, RC, CC), ciphering, counter mode |
| 4 | 1 | KIc key version: compared with the upper nibble of the KIc byte of the packet. `FF` = never used. A packet with version 0 accepts any record |
| 5 | 1 | KID key version: the same for KID |
| 6 | 1 | KIc algorithm, the low nibble of KIc: `02` AES-CBC, `09` Triple DES with three keys, `05` with two keys, `01` DES-CBC and `0D` DES-ECB (earlier releases); `FF` none |
| 7 | 1 | KIc length: AES 16, 24 or 32; Triple DES 24 or 16; DES 8 |
| 8 | 32 | KIc, then `FF` |
| 40 | 1 | KID algorithm: `02` AES-CMAC, `09`, `05` Triple DES CBC MAC, `01` DES CBC MAC; `FF` none |
| 41 | 1 | KID length |
| 42 | 32 | KID, then `FF` |

The earlier layout: TAR (3), MSL (1), KIc and KID key versions (1 each), KIc (16),
KID (16), both AES-128. A file has one record length, so one layout.

A packet whose KIc or KID algorithm nibble is `0` takes the algorithm of the key;
otherwise the key must have the packet's algorithm. A redundancy check needs no key
(KID `.1` CRC 16, `.5` CRC 32).

Default: TAR `B00011` (RFM USIM), MSL `16` (CC, ciphering, counter higher than the
stored one) with AES-128 keys of version 3 (KIc `00112233…ff`, KID `01234567 89abcdef
01234567 01234567`), Triple DES with three keys (version 1), two keys (2), DES (4) and
a DES-ECB KIc (5); TAR `B00012` with MSL `01` (a redundancy check is enough), no keys;
TAR `000000` (remote application management on the ISD) with MSL `16` and Triple DES
keys of two keys, version 6 (KIc `d1d2…d8 e1e2…e8`, KID `c1c2…c8 d8d7…d1`); TAR
`B20200`, the Multiplexing application of TS 102 225 (PUSH for a TCP connection or a
CAT_TP link whose packets go by TAR), MSL `16` with the AES-128 keys of version 3; TAR
`B20100` (remote application management on the ISD in the expanded format or by
automatic detection, also the triggers of SCP81 sessions), MSL `16` with the Triple DES
keys of version 6. Remote
application management requires a cryptographic checksum whatever the MSL says.
The test keys are in [`profile/perso.apdu`](../profile/perso.apdu). All records of one
TAR must have the same MSL; the first record of the TAR gives it.

Security parameters that the card accepts (TS 102 225 §5.1.1):

| Field | Supported | Refused (discarded) |
|---|---|---|
| SPI1 b2b1 | `00` none, `01` redundancy check (CRC 16, 2 bytes; CRC 32, 4 bytes), `10` cryptographic checksum (AES-CMAC or the CBC MAC of Triple DES or DES, 8 bytes) | `11` digital signature |
| SPI1 b3 | ciphering on or off: AES-CBC, Triple DES outer-CBC, DES-CBC, DES-ECB; zero initial value | |
| SPI1 b5b4 | all four counter modes | |
| SPI2 b2b1 | `00` no PoR, `01` PoR, `10` PoR on error only (a refused packet of an authenticated sender, or a remote command that fails) | `11` |
| SPI2 b4b3, b5 | PoR with RC, with CC or without, ciphered or not | signature; RC for one of command and PoR and CC for the other (the one KID cannot be both) |
| SPI2 b6 | PoR by SMS-DELIVER-REPORT or SMS-SUBMIT | |
| KIc | `0` (the key's), `2` AES, `9`, `5` Triple DES, `1` DES-CBC, `D` DES-ECB | others |
| KID | CC: `0`, `2`, `9`, `5`, `1`; RC: `1` CRC 16, `5` CRC 32 | others |

Only a cryptographic checksum proves the sender. The MSL decides which combinations
a TAR takes: a packet below it is answered with PoR status `0A` when its checksum
proves the sender, and discarded otherwise. A packet that meets the MSL and has a
counter out of range is answered with status `02`, `03` or `04`.

How the SMS-PP DOWNLOAD is answered:

| Case | Status word, data |
|---|---|
| PoR with status `00`, or none asked for | `9000` (`61XX`/`9FXX` with the response packet on T=0) |
| PoR with an error status in the SMS-DELIVER-REPORT (RP-ERROR) | `6200` with the response packet (`9EXX` on the GSM interface); on T=0 fetched by GET RESPONSE |
| PoR by SMS-SUBMIT (SPI2 b6) | `9000`/`91XX`: SEND SHORT MESSAGE with the response packet, TP-PID `00`, TP-DCS `F6` |
| PoR too large for the SMS-DELIVER-REPORT | status `0B` there, the response packet by SMS-SUBMIT (TS 31.115 4.1) |
| Discarded: a header that cannot be read, codings or algorithms not supported, no keys for the TAR, a wrong checksum or redundancy check, below the MSL without a checksum | `9000`, no further action (TS 102 225 4.1; TS 31.115 4.2: no response packet for a sender that is not authenticated) |

Padding octets of a ciphered response packet are `00`. In a compact command string
the PoR gives the SW of the last command; `9FXX` of a command of the GSM interface
counts as success, and the SIM's SELECT takes a path from the MF (P1 `08`, TS 31.048
5.4.2.1); the data of a case 4 command comes with a GET RESPONSE in the string, whose
P3 `00` means all of it (TS 102 226 5.1.1).

#### `3f00/a005`: OTA counters

Linear fixed, 11-byte records, `struct cntr_record` in `uicc_remote_cmd.c`.

| Offset | Length | Field |
|---|---|---|
| 0 | 3 | TAR |
| 3 | 3 | TAR mask (`FFFFFF` = exact match) |
| 6 | 5 | CNTR: the last accepted counter |

When the counter reaches `FFFFFFFFFF`, the TAR is blocked (PoR status `04`). A record is
needed only for the counter modes that check the counter (SPI1 b5b4 `10`, `11`); with
`00` and `01` the counter is ignored and not stored (TS 102 225 §5.1.4).
Default: `B00011`, `B00012`, `000000`, `B20200` and `B20100`, each with the exact TAR, and `C00000` with
mask `F00000`: one counter for the TARs of toolkit applications (TS 31.130 formatted
events). A toolkit application's TAR needs no record in `a004`: its MSL comes from the
toolkit parameters of INSTALL, its keys from the key sets of `a00f`.

#### `3f00/7f10/6f53`: EF.RMA

DF.TELECOM with EF.RMA, remote management actions (TS 102 222 7.2): linear fixed,
records of a BER length and the COMPREHENSION-TLVs of a proactive command. An
Immediate or Error Action of a remote script with the referenced format (`01`–`7F`)
issues the command of that record (TS 102 226 5.2.1.2). Access rule: EF.ARR record
6 of the MF (READ and UPDATE: ADM). The default has two empty records of 20 bytes.

#### `3f00/a006`: GlobalPlatform card life cycle

Transparent, 4 bytes: byte 0 is the life cycle state of the card (GP Card Specification
v2.3 §5.1.1); bytes 1 and 2 are the functions of the OPEN and of the ISD disabled by
INSTALL [for registry update] (the Restrict Parameter `D9`, v2.3.1 table 11-53: `01`
DELETE, `02` LOAD, `04` install, `08` make selectable, `10` extradition, `20`
personalization, `40` registry update; b8 set: none); byte 3 is RFU. Default `0F FF FF
FF` = SECURED, nothing disabled. Changed with SET STATUS and INSTALL [for registry
update] ([`gp_isd.c`](../src/softsim/uicc/gp_isd.c)); the restrictions of the OPEN are
for good.

#### `3f00/a007`: application registry

Linear fixed, 8 records of 40 bytes, `struct ss_applet_instance` in
[`applet.h`](../src/softsim/uicc/applet.h). Written by INSTALL and DELETE. The test
profile has the ARA-M in record 1 (see `a015`).

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | Length of the instance AID (`FF` = free record) |
| 1 | 16 | Instance AID |
| 17 | 1 | Length of the module AID |
| 18 | 16 | Module AID (a native module that the integrator registered with `ss_applet_register_module()`, or the built-in ARA) |
| 34 | 1 | Life cycle state of the application (security domains: `03` INSTALLED, `07` SELECTABLE, `0F` PERSONALIZED, b8 LOCKED) |
| 35 | 3 | Privileges (`80 ..` Security Domain: an instance of the module `A000000151535041`) |
| 38 | 1 | Associated security domain: `00` or `FF` the ISD, n the security domain in record n (from 1) |
| 39 | 1 | Of a security domain: the functions disabled by INSTALL [for registry update] (as byte 1 of `a006`; `00` or b8 set: none) |

Default: empty.

#### `3f00/a008`: key sets of the ISD (SCP03, SCP02, SCP81)

Linear fixed, 6 records of 101 bytes, `struct keyset_rec` in `gp_isd.c`. Read by
INITIALIZE UPDATE, written by PUT KEY. The key set named by INITIALIZE UPDATE decides
the protocol: an AES key set SCP03, a DES key set SCP02. A PSK TLS key set of SCP81
(GlobalPlatform Amendment B 3.2.1, 3.3.2) is no secure channel key set (INITIALIZE
UPDATE: `6A88`); it holds the PSK (KID 1) where K-ENC is, the key type and length of
its DEK (KID 2) where K-MAC is, the DEK where K-DEK is. PUT KEY (key type `85`) and
STORE DATA (DGI `00B9` with the CRT of key type `85`, KID 1, then DGI `8113`; the DEK with
KID 2) write it; without INSTALL [for personalization] STORE DATA loads keys of the ISD
itself. A PSK alone replaces the PSK and keeps the DEK.

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | KVN: `30`–`3F` for an AES key set, `20`–`2F` for a DES key set, `40`–`4F` for a PSK TLS key set; `FF` = free record |
| 1 | 1 | Keys: 16, 24 or 32 for AES (SCP03); `90` for DES keys of 16 bytes (SCP02: bit `80` and the length); `40` + the PSK length (1 to 32) for a PSK TLS key set |
| 2 | 3 | Sequence counter of the key set: 3 bytes for SCP03; SCP02 uses the last 2, counted when EXTERNAL AUTHENTICATE succeeds |
| 5 | 32 | K-ENC (only the first 16, 24 or 32 bytes are used) |
| 37 | 32 | K-MAC |
| 69 | 32 | K-DEK |

Default: KVN `30`, AES-128, the public pySim test keys K-ENC `000102…0f`,
K-MAC `101112…1f`, K-DEK `202122…2f`; KVN `20`, DES, the GlobalPlatform test keys
`404142…4f` for all three; KVN `40`, a PSK TLS key set: the PSK `505152…5f` (16 bytes),
an AES-128 DEK `606162…6f`.

#### `3f00/a029`: Delegated Management of the ISD

Linear fixed, 1 record of 19 bytes (`gp_isd.c`): the confirmation counter of the receipts (2
bytes, GP 11.1.6, from 0 up, staying at `FFFF`), the length and the value of the Issuer
Identification Number of the ISD (GET DATA `0042`, up to 16 bytes), `FF`. The Card Image
Number (GET DATA `0045`) is the ICCID; the SD unique data of a confirmation is IIN || CIN. The
token and receipt keys are key sets of the ISD with KVN `70` and `71` (one AES or DES key,
KID 1, loaded with PUT KEY), as the GlobalPlatform UICC Configuration numbers them, or the
asymmetric keys of `a02c`.

Default: counter 0, IIN `894901`.

#### `3f00/a02b`: implicit selection (optional)

Linear fixed, records of 8 bytes (8 in the profile; `gp_isd.c`). Record n belongs to the
application in record n of the registry (`a006`): its implicit selection parameters (GP Card
Specification v2.3.1 11.1.7, table 11-15; `CF` values, up to 8), `FF` after them. Written
by INSTALL [for install], [for make selectable] and [for registry update], freed by DELETE. A
Card Reset application without a `CF` gets the basic channel of the contact interface.
Without the file, or for an application past its last record, a `CF` is refused (`6A80`).

Default: all `FF`.

#### `3f00/a02d`: ECC curve parameters (optional)

Linear fixed, 16 records of 128 bytes (`gp_ecc.c`; GP Card Specification v2.3.1 11.8.2.3.5,
B.4.2): four sets of 512 bytes (four records each), each the length of a key parameter
reference (`FF` for a free set), the reference (2 bytes), then the parameters `B2` P, `B3` A,
`B4` B, `B5` G (uncompressed), `B6` N and `B7` the cofactor as key type, length (2 bytes) and
value, `FF` at the end. Written by PUT KEY to the ISD with a key data field of `F0` and `B2` to
`B7` and no key (table 11-72; any KVN but `70` and `71`, which it does not use): a global
(`40`-`5F`, `C000`-`DFFF`) or local (`60`-`7F`, `E000`-`FFFF`) reference, P1 `00` for a new
one, the KVN to replace one. The parameters are checked before they are kept, as a key's own
parameters are: p an odd prime, 4a³ + 27b² ≠ 0, G on the curve, n a prime of at least 256
bits with nG = O, the cofactor within the Hasse bound (Miller-Rabin with 40 bases derived from
one value of the random source). A key names a set with `F0`.

Default: all `FF`.

#### `3f00/a02e`: the objects of SCP11 (optional)

Linear fixed, 24 records of 250 bytes (`gp_scp11.c`; GP Amendment F v1.4): one object per
record, `FF` for a free one: its kind (1 a key, 2 a part of a certificate store, 3 a CA
identifier, 4 an allowlist, 5 an Application Provider Identifier), its owner (the registry
record of a security domain or application, `FE` the ISD), KVN, KID, the number of the part,
the length (2 bytes) and the data. Keys (5.1) come by PUT KEY with the KID in P2: `B0`
PK.CA-KLOC.ECDSA for KID `10` and `20` to `2F`, `B1` SK.SD.ECKA (ciphered with the DEK of the
session) for KID `11` (SCP11a) and `13` (SCP11b), each with `F0`, no key check value. STORE
DATA in the BER-TLV format (P1 b5-b4 `10`, over several blocks) stores a certificate store
(`A6` `83`, `BF21`, up to 1020 bytes, 7.8), an allowlist (`A6` `83`, `70`; only
AUTHENTICATED, 7.9) or a CA identifier (`A6` `80` `42` `83`, 7.10); replacing or deleting a
key drops what is linked to it. INSTALL [for install] keeps the `5F20` of a `B6` in the
install parameters. Without the file, or with no free record, these commands fail (`6A84`).

Default: all `FF`.

#### `3f00/a02c`: asymmetric token and receipt keys (optional)

Linear fixed, 16 records of 128 bytes (`gp_isd.c`): records 1 to 8 the token key (KVN `70`),
9 to 16 the receipt key (KVN `71`), each read as one area of 1024 bytes: the key type of the
key (`A1` RSA public, `A2` or `A4` RSA private, `B0` or `B1` ECC), then the components as type
(1 byte), length (2 bytes) and value, `FF` at the end; `FF` for no key. Written by PUT KEY
(table 11-16: `A0`, `A1`, `A2`, `A3`, `A4` to `A8`, `B0`, `B1`, `F0`; the private components
decrypted with the DEK of the session, tables 11-70 and 11-71), cleared by DELETE [key]
(`D0`, `D2`). A KVN has either a symmetric key in the key sets or an asymmetric one here.
Tokens (annex C.4): RSA up to 1024 bits with PKCS #1 v1.5 and SHA-1, from 1025 to 2048 bits
with PSS, SHA-256 and a salt of 32 bytes (table C-1, B.3), ECDSA in the `r || s` format with
the digest of table B-3 on the curves `00` to `08` of table B-2, on parameters loaded under
a key parameter reference (`a02d`) or on the key's own parameters `B2` to `B7` (table
11-74; B.4). Receipts (C.5): the
same with the receipt key, the salt of PSS random; RSA receipt keys up to 2048 bits, the
length of such a receipt in BER (`82 01 00`; table 11-13 lists lengths up to `81 FF`) and a
response of more than 256 bytes fetched by GET RESPONSE (11.1.5.2). In an SCP02 session with
R-MAC the response stays within 256 bytes (E.4.5), so a confirmation with a 2048-bit receipt
fails there (`6A84`) and the operation is undone.

Default: all `FF`.

#### `3f00/a02a`: the Controlling Authority Security Domain

Linear fixed, 6 records of 250 bytes, read as one area of 1500 bytes (`gp_casd.c`; GP
Amendment A v1.2). At 0 SK.CASD.CT (KVN `74`, KID `03`): the parts present (b1 p, b2 q, b3 dp,
b4 dq, b5 q^-1 mod p; `FF` none), the length of p and q (64 to 128 bytes: RSA-1024 to
RSA-2048), the five parts of 128 bytes each, right aligned; at 642 the length and the value of
DGI `0070` (BER-TLV data objects, up to 127 bytes; its `66` is GET DATA `66` of the CASD); at
770 the length (2 bytes) and the certificate store (DGI and GET DATA `7F21`, up to 728 bytes).
Written by STORE DATA to the CASD (its own secure channel, or its parent's after INSTALL [for
personalization]), the parts encrypted with the DEK; cleared when the CASD is installed or
deleted. The CASD itself is an instance of the built-in module `A00000015153504341534400` of
the load file `A000000151535043415344`, with the AID of the module, installed by the ISD
while the card is OP_READY or INITIALIZED; its own key sets are in `a020`.

Default: all `FF` (no CASD installed).

#### `3f00/a022`: administration session parameters of the security domains (SCP81)

Linear fixed, records of 200 bytes (4 in the profile). Record 1 is the ISD's: the TLV `85`
of GlobalPlatform Amendment B 3.7.1 (`84` connection parameters, `85` security
parameters, `86` retry policy parameters, `89` HTTP POST parameters), `FF` after it; all
`FF` for none. The other records belong to Supplementary Security Domains: the length of
the AID and the AID (16 bytes), then the TLV `85`; free with the length `FF`, freed when
the TLV is removed or the security domain deleted. Written by STORE DATA of the security
domain with the TLV `85` (a sub-TLV replaces the stored one, an empty one removes it, an
empty `85` removes all; the TLV may span consecutive STORE DATA commands, block numbers in
P2 one after the other, stored when whole), also by its parent after INSTALL [for
personalization] and by the `85` in the `C9` of the INSTALL that makes it; read by GET
DATA `0085` (with a tag list `5C` for one of them). A trigger takes from the triggered
security domain's record, then from the ISD's, the parameters it does not carry; with
every record taken, STORE DATA for a further Supplementary Security Domain gets `6A84`.

Default: none (all `FF`).

#### `3f00/a023`: GBA_U keys (USIM and ISIM)

Linear fixed, 8 records of 40 bytes, secret (EF.ARR record 7), written by AUTHENTICATE in
the GBA context (`uicc_gba.c`). Record 1 belongs to the USIM, record 2 to the ISIM: state
(`01` Ks valid, `FF` none), Ks = CK || IK (32 bytes), options (`00`: the MAC modification
of TS 33.220 5.3.2 with SHA-256; `01`: with SHA-1, for a BSF and HSS that do not use
SHA-256). Records 3 to 8 hold the Ks_int_NAF: application (`00` USIM, `01` ISIM, `FF`
free), the record of EF.GBANL, a use counter (4 bytes, the largest is the most recent),
the key (32 bytes).

Default: no Ks, SHA-256 for both.

#### `3f00/a024`: Ks_local of the Local Key Establishment

Linear fixed, 4 records of 120 bytes, secret (EF.ARR record 7), written by AUTHENTICATE in
the Local Key Establishment context, Key Derivation mode (`uicc_lke.c`): application (`00`
USIM, `01` ISIM, `FF` free), use counter (4 bytes), SHA-256 of the key identifier (NAF_ID,
Terminal_ID, Terminal_appli_ID, UICC_appli_ID, RANDx, each after its length on two
bytes), Ks_local (32 bytes), Counter Limit (16 bytes), SHA-256 of the Ks_Local_Ref of TS
102 484 5.1.4 (Terminal_ID, Terminal_appli_ID, ICCID, UICC_appli_ID, 32 bytes), the Master
SAs of TS 102 484 made with the key (2 bytes), `FF`. A Ks_local of the same Ks_Local_Ref takes
the record of the old one (TS 102 484 5.1.4.1). With all records taken the least
recently used one is replaced (TS 31.102 7.1.1.11). Every Terminal_appli_ID/UICC_appli_ID
association and Terminal_ID is authorized (TS 33.110 leaves the policy to the card).

Default: none.

#### `3f00/a027`: pre-agreed keys of the TS 102 484 secure channels

Linear fixed, 4 records of 84 bytes, secret (EF.ARR record 7), read by MANAGE SECURE CHANNEL
- Establish SA - Master SA (`uicc_sc.c`) for the key agreement "Strong pre-shared keys -
proprietary pre-agreed keys" (TS 102 484 5.1.4.2): state (`01` strong, `02` weak, which is not
used, `FF` free), Counter Limit (16 bytes: RFU (2), Master SAs (2), Connection SAs of each
(4), transactions of each (8)), the PSK (32 bytes), SHA-256 of the Ks_Local_Ref Terminal_ID ||
Terminal_appli_ID || ICCID || UICC_appli_ID (32 bytes; `platform` for both application
identifiers of the Platform to Platform channel, the AID for an application), the Master SAs
made (2 bytes), `FF`. A key that made its Master SAs is deleted. The proprietary mechanism that
agrees the key is outside the card: the profile or an administrator writes the record.

Default: none.

#### `3f00/a028`: Master SAs of the TS 102 484 secure channels

Linear fixed, 4 records of 96 bytes, secret (EF.ARR record 7), written by MANAGE SECURE
CHANNEL (`uicc_sc.c`): state (`01` platform, `02` application, `FF` free), the key's source
(`01` a024, `02` a027) and record, MSA_ID (16), the master secret (32), the Connection SAs made
(4) and their limit (4), the transactions of each Connection SA (8), the first 8 bytes of the
SHA-256 of the key (a Master SA whose key changed or went is dropped), UICC_appli_ID (length
and 16 bytes), `FF`. The Connection SAs are in RAM and end at a reset or when their logical
channel closes. The ATR may announce the secure channels with the first TB after T=15 (`88`,
TS 102 221 6.3.3) in `a016`; the default ATR does not.

Default: none.

#### `3f00/a025`: MBMS keys of the USIM

Linear fixed, 5 records of 72 bytes, secret (EF.ARR record 7), written by AUTHENTICATE in
the MBMS context (`uicc_mbms.c`). Record 1: the last MUK used (state `01`, MUK, SHA-256 of
the MUK ID: Idr and Idi after their lengths on two bytes), against which a message under a
MUK that is not the last generated one is checked (`9865`). Records 2 to 5: MSKs (state
`01`, `FF` free; Key Domain ID, MSK ID, MSK, MIKEY-RAND length and value, SEQl, SEQu).

Default: none.

#### `3f00/a026`: V_Ki of VGCS/VBS

Linear fixed, 4 records of 38 bytes, secret (EF.ARR record 7), read by AUTHENTICATE in the
VGCS/VBS context (`uicc_vgcs.c`). A record: state (`01`, `FF` free), service flag (`01`
VGCS, `00` VBS), the Group ID coded as in EF.VGCS and EF.VBS (4 bytes of BCD, `F` for the
unused digits), the first and the second V_Ki (VK_Id `01` and `02`, 16 bytes each). A8_V is
operator specific (TS 43.020 F.4.4.1): the card uses the test algorithm of TS 34.108 8.1.3
unless the integrator registers its own with `ss_uicc_vgcs_a8v_set()`.

Default: none.

#### `3f00/a020`: key sets of the Supplementary Security Domains

Linear fixed, 8 records of 118 bytes in the profile (`struct sd_keyset_rec` in `gp_isd.c`), shared by
all Supplementary Security Domains. Written by STORE DATA (DGI `00B9` and `8113`) of the
parent after INSTALL [for personalization] or of the security domain itself, and by its
PUT KEY; freed when the security domain is deleted. Secret like `a008` (EF.ARR record 7).

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | Length of the security domain's AID (`FF` = free record) |
| 1 | 16 | AID of the security domain |
| 17 | 101 | Key set as in `a008` (the OTA key sets `01`–`0F` are the ISD's only) |

Default: empty. Without the EF security domains have no keys.

#### `3f00/a021`: security domains of load files

Linear fixed, 8 records of 34 bytes (`struct elf_sd_rec` in `gp_isd.c`): the
security domain a load file is associated with, when it is not the ISD. Written at the
last LOAD block (the security domain of INSTALL [for load], or the one that loads), by
INSTALL [for extradition] and DELETE.

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | Length of the load file AID (`FF` = free record) |
| 1 | 16 | Load file AID |
| 17 | 1 | Length of the security domain's AID |
| 18 | 16 | AID of the security domain |

Default: empty. Without the EF only the ISD can have load files.

#### `3f00/a009`: state stored by SUSPEND UICC

Transparent, 512 bytes, optional. If the file is missing, the state stays in RAM only
and is lost at power off. Layout and version: header comment of
[`uicc_suspend.c`](../src/softsim/uicc/uicc_suspend.c) (magic `SUS` + version 1,
resume token, PIN status, CAT status, terminal profile, per channel the selected path
and application). The card deletes the state after each RESUME.

#### `3f00/a00a`: SUCI calculation by the USIM

Transparent, coded like EF.SUCI_Calc_Info (TS 31.102 §4.4.11.8). The USIM uses it for
GET IDENTITY (TS 31.102 §7.5) with service 125; an ME never reads it (when the USIM
calculates the SUCI, EF.SUCI_Calc_Info must not be available to the ME, so DF.5GS has
no `4f07`). See [`uicc_suci.c`](../src/softsim/uicc/uicc_suci.c).

| Tag | Content |
|---|---|
| `A0` | Protection schemes in priority order, 2 bytes each: scheme identifier (`00` null, `01` profile A X25519, `02` profile B secp256r1), key index (1-based position in `A1`, `00` = no key) |
| `A1` | Home network public keys: `80 01` key identifier, then `81` L key (32 bytes for profile A; 33 compressed or 65 uncompressed for profile B) |

The card takes the first scheme that it supports and that has a key; a null scheme
entry, or no usable entry, gives the null scheme (MSIN in clear). Each SUCI uses a
fresh ephemeral key from `ss_utils_random()`. Default: profile A with key 1, profile B
with key 2, then null; the keys are the **public test keys of TS 33.501 §C.4**, whose
private keys are published. A real profile needs the operator's keys.

#### `5f100001` in each DF: SFI table

Linear fixed, 31 records of 2 bytes. Record N holds the FID of the file with SFI N
in this DF. A command with an SFI uses this table, not the FCP tag `88`. If you
change one, change the other. See [`sfi.c`](../src/softsim/uicc/sfi.c).

#### `3f00/ca000001`, `3f00/ca000002`, `3f00/ca0001xx`: Java Card

Blobs of the Java Card virtual machine (no FCP, never selected, not in a fresh
profile): the load file data block of each loaded CAP file (`ca000100` + slot) and
two copies of the heap image with a sequence number and a CRC-32, the newer one valid
(see [architecture.md](architecture.md), "The Java Card virtual machine"). Deleting
them all empties the card of Java Card applets; the registry `a007` then still lists
their instances, which cannot be selected.

#### `3f00/a1df1d01`: DF name table

Linear fixed, 18-byte records: DF name (AID, 16 bytes, padded with `FF`) + FID
(2 bytes). The card uses it to find the ADF for SELECT by AID. Default: USIM → `7FF0`,
ISIM → `7FF1`. See [`df_name.c`](../src/softsim/uicc/df_name.c).

### 1.4 Access to the secret files

The 16-bit proprietary files (`a001`–`a01e`, `a100`–`a120`) can be selected with
SELECT by FID, like other EFs. Only the 32-bit files (`5f100001`, `a1df1d01`) are
unreachable by SELECT. The access rules come from EF.ARR (`3f00/2f06`):

| EF.ARR record | Files | Test profile | Production profile |
|---|---|---|---|
| 7 | Secret files: `a001` (K, OPc), `a003` (PIN, PUK, ADM values), `a004` (OTA keys), `a008` (SCP03 keys), `a00b` (Tuak keys), `a00f` (OTA key sets), `a012` (ISIM K, OPc), `a014` (MILENAGE constants), `a01f` (SIM K, OPc), `a017` (EAP keys), `a018` (A-key, SSD and the other CDMA keys), `a01a` (packet data secrets), `a01b` (BAKs), `a01c` (application credentials), `a020` (key sets of the Supplementary Security Domains) | READ: ADM, UPDATE: ADM, ACTIVATE/DEACTIVATE: ADM | READ: NEVER, UPDATE: ADM, ACTIVATE/DEACTIVATE: ADM |
| 6 | Other proprietary files: `a005`, `a006`, `a007`, `a009`, `a00a`, `a00c`, `a00d`, `a00e`, `a010`, `a011`, `a013`, `a015`, `a016`, `a01d`, `a01e`, `a021`, `a022`, `a100`–`a120` | READ: ADM, UPDATE: ADM, ACTIVATE/DEACTIVATE: ADM | As required |

The card reads its own keys without an access check: AUTHENTICATE, VERIFY and the
other PIN commands, OTA and SCP03 work with READ: NEVER. Remote commands (RFM) run
with ADM rights, so READ: NEVER also stops a read of the keys over the air.

Record 7 coded as TLV (TS 102 221 §9.2.4, 40 bytes, padded with `FF`):

| Rule | Hex |
|---|---|
| READ: ADM (test profile) | `800101 A40683010A950108` `800102 A40683010A950108` `800118 A40683010A950108` |
| READ: NEVER (production) | `800101 9700` `800102 A40683010A950108` `800118 A40683010A950108` |

How to change the rule:

* **In the profile tree, before the card is used.** Write the record 7 value into
  `files/3f00/2f06` (bytes 240 to 279), then run `utils/tree.py check`.
* **On the card.** VERIFY ADM, SELECT `2F06`, UPDATE RECORD 7 with the new rule. The
  rule applies from the next SELECT of the file. Test:
  [`tests/secret_access`](../tests/secret_access/secret_access_test.c).
* **For one file only.** Change the record number in FCP tag `8B` of that file (for
  example `8B 03 2F06 06`), or point it to another free record (11 to 14; 9 and 10 serve EF.ACM and EF.ADN of the GSM interface).

Rollback: EF.ARR itself is updated with ADM (its record 2). An ADM holder can
therefore write READ: ADM back into record 7. To make READ: NEVER permanent, set FCP
tag `8B` of EF.ARR in the profile tree to a record with UPDATE: NEVER, for example
record 3 (READ: ALWAYS, UPDATE: NEVER): `8B 03 2F06 03` in `files/3f00/2f06.def`. Do
not change record 2 itself, because EF.DIR and EF.UMPC also use it. After that, no
access rule of the card can change over APDU or RFM.

A malformed rule (for example, padding with `00` instead of `FF`) blocks all access
to the files that use it.

## 2. Personalization

* Make the card from APDUs: [`profile/build.sh`](../profile/build.sh) sends
  [`profile/perso.apdu`](../profile/perso.apdu) (the test profile, CREATE FILE and
  UPDATE commands) and further scripts with your values to the blank card of
  [`profile/blank`](../profile/blank); `files/` is made this way
  ([profile/README.md](../profile/README.md)). `utils/tree.py perso` writes the
  script of an existing tree.
* Many cards: the master card (`perso.apdu` without `lock.apdu`) is packed as an image
  and each card is made from it with its own ICCID, IMSI, K, OPc and PINs, then
  locked and tested: `utils/image.py pack`, `clone` (a CSV of cards) or `card` (the
  script of one card) ([profile/README.md](../profile/README.md), "Master image and
  cards"). This covers items 1, 2 and 7 of the [checklist](#6-checklist-for-a-production-profile)
  for each card.
* Ship a full tree: copy `files/` (or the output of `profile/build.sh`), change the
  files above, and set `ss_storage_set_path()`.
* Personalization string: a hex `TAG | LEN | DATA` list (tags in
  [`ss_profile.h`](../include/open-uicc/utils/ss_profile.h): `01` IMSI, `02` ICCID,
  `03` OPc, `04` K, `05` KIc, `06` KID, `07` SMSP, `08` PIN1, `09` PIN2, `0A` ADM,
  `0B` PUK, `0C` SMSC, `FE` CRC32, `FF` end). `ss_profile_provisioning()`
  writes the values into an existing tree (needs `CONFIG_USE_UTILS`). It does not
  change the SCP03 keys, the OTA MSL or the SQN delta.
* ROM image: `utils/tree.py c-array --mode bin|hex --out <file>`
  ([`tree.py`](../utils/tree.py)) converts the tree into C arrays
  (`utils/files-c-array/`).
* `utils/tree.py list` shows every file with its structure, size, SFI and access
  rule; `utils/tree.py check` finds what the card would refuse at run time (FCPs,
  content sizes, SFI tables, access rule references). ctest runs the check.

## 3. Constants in the code

To change one of these values, change the code and rebuild.

| Value | Where | Value now |
|---|---|---|
| ATR | `ss_atr()` in [`softsim.c`](../src/softsim/uicc/softsim.c); the interface bytes can come from EF `a016` | `3B 9F 01 80 1F 87 80 31 E0 73 FE 21 xx 67 4F 55 49 43 43 03 00` + TCK (see below) |
| ISD AID | `ss_gp_isd_aid` in [`applet.c`](../src/softsim/uicc/applet.c) | `A000000151000000` |
| ISD privileges | `isd_privileges` in `gp_isd.c` | `9E FE 80` |
| Card recognition data (GET DATA `66`) | `card_recognition_data` in `gp_isd.c` | GP 2.3.1, SCP03 with i = `70`, SCP02 with i = `35` (R-MAC) |
| KVN ranges | `KVN_MIN`, `KVN_MAX`, `KVN_SCP02_MIN`, `KVN_SCP02_MAX` in `gp_isd.c` | SCP03 `30`–`3F`, SCP02 `20`–`2F` |
| AID prefixes of USIM and ISIM for AUTHENTICATE | `usim_aid_prefix`, `isim_aid_prefix` in `uicc_auth.c` | `A0000000871002`, `A0000000871004` |
| IND length of SQN | `SS_MILENAGE_IND_LEN` in `ss_milenage.h` | 5 bits (32 files `a100`–`a11f`) |
| AMF for re-synchronization | `amf_resync` in `ss_milenage_usim.c` | `0000` (TS 33.102 §6.3.3) |
| MILENAGE constants r1–r5, c1–c5 | `ss_milenage.c` | TS 35.206 values |
| FIDs of the proprietary files | `KEY_DATA_FID`, `SEQ_DATA_FID_BASE` (`uicc_auth.c`), `TAR_KEY_FID`, `TAR_CNTR_FID` (`uicc_remote_cmd.c`), `STATE_FID` (`uicc_suspend.c`), `DF_NAME_FID` (`df_name.c`), `SFI_FID` (`sfi.c`) | see section 1.3 |
| APDU buffer | `apdu.h` | 256 bytes of command and response data for the commands of the card (file system, PINs, CAT, OTA, GlobalPlatform): extended Lc/Le are refused there. A card application that takes extended length APDUs (a Java Card applet with `javacardx.apdu.ExtendedLength`) gets up to 32767 bytes (`SS_APDU_EXT_MAX`) through `ss_application_apdu_transact()` |

ATR byte by byte (ISO/IEC 7816-3 §8 and 7816-4 §8.1.1, TS 102 221 §6.3):

| Byte | Value | Meaning |
|---|---|---|
| TS | `3B` | Direct convention |
| T0 | `9F` | TA1 and TD1 follow, 15 historical bytes |
| TA1 | `01` | Fi/Di = 372/1 (default speed) |
| TD1 | `80` | TD2 follows, T=0 |
| TD2 | `1F` | TA3 follows, T=15 (global interface bytes) |
| TA3 | `87` | Clock stop supported (b8b7 = `10`), classes A, B and C (5 V, 3 V, 1.8 V) |
| Historical | `80` | Category: compact-TLV follows |
| | `31 E0` | Card service data: SELECT by full DF name and by partial DF name, EF.DIR present |
| | `73 FE 21 xx` | Card capabilities. Byte 3 `xx` = `10` + number of logical channels − 1 (from `SS_LCHAN_MAX`), `+40` (b7, extended Lc and Le) with the Java Card virtual machine |
| | `67 4F 55 49 43 43 03 00` | Pre-issuing data (7 bytes): `OUICC` and the version 3.0 |
| | `81 0C` | Only after TERMINATE CARD USAGE, in place of the pre-issuing data: status indicator with the life cycle status of the MF (TS 102 222 6.9, ISO/IEC 7816-4); T0 is then `99` (9 historical bytes) |
| TCK | calculated | XOR of T0 to the last historical byte; absent when only T=0 is offered (ISO/IEC 7816-3 §8.2.5) |

With EF `a016` (section 1.3) the interface bytes TA1 to TD3 above are those of the file;
T0 gets its Y1 and the number of historical bytes.

PPS (ISO/IEC 7816-3 §9, TS 102 221 §6.4): `ss_pps()` answers a PPS request for an
integrator who drives the I/O line itself (PC/SC readers do the PPS on their own). The
card takes (Fi, Di) = (372, 1), (512, 8) and (512, 16) (TS 102 221 §6.3.2) and Fi of
TA1 with a Di up to that of TA1; for other values it leaves PPS1 out of the response,
which keeps the default. It does not answer a request with a protocol the ATR does not
offer, PPS2 without the first TB after T=15, or a wrong PCK. PPS3 is not echoed.

## 4. Build options

Set with `cmake -D<option>=ON`. Full list in [`CMakeLists.txt`](../CMakeLists.txt).

| Option | Effect |
|---|---|
| `CONFIG_SS_STORAGE_PATH_DEFAULT` | Default path of the tree (`./files`) |
| `CONFIG_SS_STORAGE_PATH_MAX` | Maximum length of a path (100) |
| `CONFIG_SS_LCHAN_MAX` | Number of logical channels, basic channel included (4; 1–20). Also changes the ATR |
| `CONFIG_DISABLE_SMS` | No SMS, OTA/RFM and REFRESH |
| `CONFIG_DISABLE_GP` | No applications, ISD, SCP03 and SCP02 |
| `CONFIG_DISABLE_SUSPEND` | No SUSPEND UICC |
| `CONFIG_EXTERNAL_CRYPTO_IMPL` | AES comes from the integrator |
| `CONFIG_EXTERNAL_KEY_LOAD` | Keys come from `ss_load_key_external()` (for example, a secure element); the files hold key identifiers |
| `CONFIG_COMPACT_STORAGE` | Binary storage instead of hex text |
| `CONFIG_ALT_FILE_SEPARATOR` | `_` instead of `/` in paths |
| `CONFIG_DISABLE_ATOMIC_WRITES` | A write outside a transaction goes straight to the file, without the undo journal: fewer writes to flash, but a power loss can leave a file half written. Transactions (`ss_storage_begin()`) still work |
| `SS_STORAGE_JOURNAL_MAX` | Size of the undo journal in stored bytes (8192; hex text needs two per byte): the most that one transaction can change |
| `CONFIG_NO_DEFAULT_IMPL` | No default port functions: the integrator supplies storage, heap, random numbers |
| `CONFIG_USE_SYSTEM_HEAP` | `malloc`/`free` instead of `port_malloc`/`port_free` |
| `CONFIG_USE_LOGS` | Logs are compiled in |
| `CONFIG_USE_UTILS` | Provisioning functions (`ss_profile`, `ss_provision`) |

## 5. Port hooks

Functions that the integrator can replace (details in
[integration.md](integration.md#the-port-surface)):

| Function | Header | Default |
|---|---|---|
| `ss_utils_random()` | [`crypto.h`](../include/open-uicc/softsim/crypto.h) | `getrandom()`, then `/dev/urandom` ([`random.c`](../src/softsim/random.c)). On a microcontroller, connect it to the hardware RNG. The SUSPEND token and the SCP02 card challenge use it |
| `ss_utils_aes_*` | `crypto.h` | Own constant-time AES (`CONFIG_EXTERNAL_CRYPTO_IMPL` replaces it) |
| `ss_load_key_external()` | [`ss_crypto_extension.h`](../include/open-uicc/utils/ss_crypto_extension.h) | Not used (`CONFIG_EXTERNAL_KEY_LOAD`) |
| `ss_fopen()`, `ss_fread()`, …, `ss_truncate()` | [`fs.h`](../include/open-uicc/softsim/fs.h) | POSIX files ([`fs.c`](../src/softsim/fs.c)) |
| `port_malloc()`, `port_free()` | [`mem.h`](../include/open-uicc/softsim/mem.h) | `malloc`/`free` |
| `ss_logp()` | [`log.h`](../include/open-uicc/softsim/log.h) | `stderr` |

## 6. Checklist for a production profile

1. `a001`: own K and OPc for each card (or `CONFIG_EXTERNAL_KEY_LOAD`), `a012` if
   the ISIM has keys of its own; with Tuak,
   own K and TOPc in `a00b`.
2. `a003`: own ADM code for each card, own PUKs; PIN1 enabled if the product needs it.
3. `a004`: own KIc/KID for each TAR (and remove the test keys of other algorithms
   and the TAR `B00012` that needs only a redundancy check); MSL `16` or higher;
   `a00f`: own OTA key sets with own DEKs, or the file deleted.
4. `a005`: counters at 0.
5. `a008`: own SCP03 or SCP02 keys (or PUT KEY at personalization), the test key sets
   (KVN `30` and `20`) deleted.
6. `a100`–`a11f` at 0, `a120` to suit the HSS/AuC.
7. `2fe2`, `6f07`, `6f42`: ICCID, IMSI, SMSP of the card.
8. `ss_utils_random()`: a true RNG on the target.
9. `2f06` record 7: READ: NEVER for the secret files; if the rule must not change back,
   EF.ARR on a record with UPDATE: NEVER ([section 1.4](#14-access-to-the-secret-files)).
10. The tree on the target is in protected storage: anyone who can read it has all keys.
11. `a00a`: the operator's home network public keys (the default ones are the TS 33.501
    test keys); `7ff0/5fc0/4f0a`: the routing indicator of the subscriber.
