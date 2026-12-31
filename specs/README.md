<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Specifications

These are the specifications open-uicc is written from. The code, tests and
profile follow them; where a clause matters, the source comments name it
(`TS 102 221 11.1.9`, `C.S0023 2.6.4`, ...). Every entry links to where the
document can be downloaded and gives the version the code follows. For ETSI and
3GPP that is Release 17 where the specification has one. Other versions: the
last ones of specifications that stopped before Release 17 (TS 102 127 V15.0.0, TS
102 310 V9.1.0, TS 102 484 V11.2.0; TS 51.011 and TS 51.017 of Release 4, TS 31.048
and TS 23.048 of Release 5, continued in other specifications), TS 101 220 V18.3.0
(its V17.2.0 has only void clauses) and TS 33.110 and TS 33.246 V19.0.0 (the editions
the code was written from). Code that cites another version than its row names the
clause it takes from it.

## Licensing

**The documents are not part of open-uicc and are not licensed under
CC BY-SA 4.0.** Each keeps its publisher's copyright and terms of use.

- [`rfc/`](rfc) holds the RFCs used, unmodified, as the IETF Trust Legal
  Provisions (BCP 78) allow. Copyright: the IETF Trust and the authors, as
  each RFC states.
- [`nist/`](nist) holds the NIST publications used (FIPS, SP 800). They are
  works of the United States Government and not subject to copyright in the
  United States.
- [`secg/`](secg) holds "Standards for Efficient Cryptography 1 (SEC 1)" (Certicom
  Corp., version 2.0 of 2009) and "Standards for Efficient Cryptography 2 (SEC 2)"
  (version 1.0 of 2000 and version 2.0 of 2010), unmodified, under their license to
  copy the documents when they are identified by those names.
- ETSI, 3GPP, 3GPP2 (and ARIB), ITU, GlobalPlatform, Oracle, ISO, IEC, IEEE,
  ANSI and GSMA do not allow their documents to be reproduced without permission, so
  they are not in the repository; the links below lead to them. The BSI
  technical guidelines carry no license to copy them, so they are not here either.
  Most are free of charge. [`fetch.sh`](fetch.sh) downloads the free ETSI, 3GPP, 3GPP2, BSI and
  ITU-T documents into `specs/docs/`, which git ignores:

```
sh specs/fetch.sh               # everything it knows
sh specs/fetch.sh 102221 3gpp2  # only what matches
```

## ETSI (smart card platform)

Free of charge from the [ETSI deliverables](https://www.etsi.org/standards).

| Specification | Version | Title | In open-uicc |
|---|---|---|---|
| [ETSI TS 101 220](https://www.etsi.org/deliver/etsi_ts/101200_101299/101220/18.03.00_60/ts_101220v180300p.pdf) | V18.3.0 (Release 18; V17.2.0 of Release 17 has only void clauses and points there) | Smart Cards; ETSI numbering system for telecommunication application providers | BER-TLV and COMPREHENSION-TLV tags, AIDs, TAR values (`ctlv`, `btlv`, CAT, OTA) |
| [ETSI TS 102 221](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/17.04.00_60/ts_102221v170400p.pdf) | V17.4.0 | Smart Cards; UICC-Terminal interface; Physical and logical characteristics | ATR, APDU coding and dispatch, file system, FCP, security attributes, PINs, logical channels, SUSPEND UICC (`src/softsim/uicc`) |
| [ETSI TS 102 222](https://www.etsi.org/deliver/etsi_ts/102200_102299/102222/17.00.00_60/ts_102222v170000p.pdf) | V17.0.0 | Integrated Circuit Cards (ICC); Administrative commands for telecommunications applications | CREATE/DELETE/RESIZE FILE, TERMINATE, life cycle (`uicc_admin.c`) |
| [ETSI TS 102 223](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/17.02.00_60/ts_102223v170200p.pdf) | V17.2.0 | Smart Cards; Card Application Toolkit (CAT) | TERMINAL PROFILE, proactive commands, ENVELOPE, event download, BIP (`uicc_cat.c`, `cat_re.c`, `proactive.c`, `bip.c`) |
| [ETSI TS 102 225](https://www.etsi.org/deliver/etsi_ts/102200_102299/102225/17.00.00_60/ts_102225v170000p.pdf) | V17.0.0 | Smart Cards; Secured packet structure for UICC based applications | Command and response packets, SPI, KIc/KID, counters, packets on CAT_TP and TCP, HTTP content types of SCP81 (§8) (`uicc_remote_cmd.c`, `utils_ota.c`, `scp81.c`) |
| [ETSI TS 102 484](https://www.etsi.org/deliver/etsi_ts/102400_102499/102484/11.02.00_60/ts_102484v110200p.pdf) | V11.2.0 | Smart Cards; Secure channel between a UICC and an end-point terminal | Master and Connection SAs, Kexp, the encrypted data coding of the APDU secure channels (`uicc_sc.c`) |
| [ETSI TS 102 226](https://www.etsi.org/deliver/etsi_ts/102200_102299/102226/17.02.00_60/ts_102226v170200p.pdf) | V17.2.0 | Smart Cards; Remote APDU structure for UICC based applications | RFM, RAM, INSTALL parameters, expanded format, PUSH, automatic format detection with the SCP81 trigger (§5.3), RAM over HTTP (§8.3) (`uicc_remote_cmd.c`, `gp_isd.c`, `bip.c`) |
| [ETSI TS 102 127](https://www.etsi.org/deliver/etsi_ts/102100_102199/102127/15.00.00_60/ts_102127v150000p.pdf) | V15.0.0 | Smart Cards; Transport protocol for CAT applications; Stage 2 | CAT_TP of the card's BIP channel (`cattp.c`, `bip.c`) |
| [ETSI TS 102 241](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/17.05.01_60/ts_102241v170501p.pdf) | V17.5.1 | Smart Cards; UICC Application Programming Interface (UICC API) for Java Card | `uicc.*` API, CAT Runtime Environment, SUSPEND, High Update Array (`src/softsim/jcvm`, `cat_re.c`) |
| [ETSI TS 102 310](https://www.etsi.org/deliver/etsi_ts/102300_102399/102310/09.01.00_60/ts_102310v090100p.pdf) | V9.1.0 | Smart Cards; Extensible Authentication Protocol support in the UICC | DF_EAPs, EAP-SIM/AKA/AKA' on the card (`uicc_eap.c`) |
| [ETSI TS 102 268](https://www.etsi.org/deliver/etsi_ts/102200_102299/102268/07.03.00_60/ts_102268v070300p.pdf) | V7.3.0 | Smart Cards; Test specification for UICC Application Programming Interface for Java Card | Reference for the Java Card tests |

## 3GPP

Free of charge from the [3GPP archive](https://www.3gpp.org/ftp/Specs/archive/)
(Word documents in zip files; ETSI publishes the same texts as PDF, as
ETSI TS 1xx xxx).

| Specification | Version | Title | In open-uicc |
|---|---|---|---|
| [3GPP TS 31.101](https://www.3gpp.org/ftp/Specs/archive/31_series/31.101/31101-h10.zip) | V17.1.0 | UICC-terminal interface; Physical and logical characteristics | 3GPP additions to TS 102 221 |
| [3GPP TS 31.102](https://www.3gpp.org/ftp/Specs/archive/31_series/31.102/31102-hi0.zip) | V17.18.0 | Characteristics of the USIM application | ADF.USIM, its EFs, AUTHENTICATE, GET IDENTITY, DF.5GS (`uicc_auth.c`, `uicc_suci.c`, test profile) |
| [3GPP TS 31.103](https://www.3gpp.org/ftp/Specs/archive/31_series/31.103/31103-h10.zip) | V17.1.0 | Characteristics of the IMS SIM (ISIM) application | ADF.ISIM (`uicc_auth.c`, test profile) |
| [3GPP TS 31.111](https://www.3gpp.org/ftp/Specs/archive/31_series/31.111/31111-he0.zip) | V17.14.0 | USIM Application Toolkit (USAT) | USAT commands and envelopes, event list values, USSD download, geographical location (`uicc_cat.c`, `cat_re.c`, `jc_usim.c`) |
| [3GPP TS 31.115](https://www.3gpp.org/ftp/Specs/archive/31_series/31.115/31115-h00.zip) | V17.0.0 | Secured packet structure for (U)SIM Toolkit applications | SMS-PP, Cell Broadcast and USSD transport of secured packets (`uicc_sms_rx.c`, `uicc_remote_cmd.c`, `uicc_cat.c`) |
| [3GPP TS 31.116](https://www.3gpp.org/ftp/Specs/archive/31_series/31.116/31116-h00.zip) | V17.0.0 | Remote APDU structure for (U)SIM Toolkit applications | The 3GPP part of RFM and RAM: RFM on the ADF of the USIM (the TARs of TS 101 220 annex D bound in `a00e`) and RAM of (U)SIM toolkit applications (`uicc_remote_cmd.c`; tests `ota_*`, card suite `ota`) |
| [3GPP TS 31.130](https://www.3gpp.org/ftp/Specs/archive/31_series/31.130/31130-h40.zip) | V17.4.0 | (U)SIM API for Java Card | `uicc.usim.*` (`jc_toolkit.c`, `jc_usim.c`); the Annex A sources and Annex B export files build the test applet |
| [3GPP TS 31.133](https://www.3gpp.org/ftp/Specs/archive/31_series/31.133/31133-h00.zip) | V17.0.0 | IMS SIM (ISIM) API for Java Card | Reference |
| [3GPP TS 31.213](https://www.3gpp.org/ftp/Specs/archive/31_series/31.213/31213-h00.zip) | V17.0.0 | Test specification for (U)SIM API for Java Card | Reference for the Java Card tests |
| [3GPP TS 23.003](https://www.3gpp.org/ftp/Specs/archive/23_series/23.003/23003-hb0.zip) | V17.11.0 | Numbering, addressing and identification | IMSI, SUCI, NAI (`uicc_suci.c`, EAP); the SUCI in NAI format of 2.2B, 28.7.3 and the 5G NSWO realm of 28.7.12 (`uicc_suci.c`) |
| [3GPP TS 23.032](https://www.3gpp.org/ftp/Specs/archive/23_series/23.032/23032-h20.zip) | V17.2.0 | Universal Geographical Area Description (GAD) | Shapes and velocity of GeoLocationInfo (`jc_usim.c`) |
| [3GPP TS 23.038](https://www.3gpp.org/ftp/Specs/archive/23_series/23.038/23038-h00.zip) | V17.0.0 | Alphabets and language-specific information | Data coding schemes of SMS, CB and USSD |
| [3GPP TS 23.040](https://www.3gpp.org/ftp/Specs/archive/23_series/23.040/23040-h30.zip) | V17.3.0 | Technical realization of the Short Message Service (SMS) | SMS TPDUs, concatenation (`sms.c`, `uicc_sms_rx.c`, `uicc_sms_tx.c`) |
| [3GPP TS 23.041](https://www.3gpp.org/ftp/Specs/archive/23_series/23.041/23041-h70.zip) | V17.7.0 | Technical realization of Cell Broadcast Service (CBS) | CB pages (`uicc_cat.c`) |
| [3GPP TS 24.008](https://www.3gpp.org/ftp/Specs/archive/24_series/24.008/24008-h90.zip) | V17.9.0 | Mobile radio interface Layer 3 specification; Core network protocols; Stage 3 | Location information, cause values; the Descriptive group or broadcast call reference of 10.5.1.9 (Vservice_Id, `uicc_vgcs.c`) |
| [3GPP TS 24.229](https://www.3gpp.org/ftp/Specs/archive/24_series/24.229/24229-hj0.zip) | V17.19.0 | IP multimedia call control protocol based on SIP and SDP; Stage 3 | ISIM data |
| [3GPP TS 24.501](https://www.3gpp.org/ftp/Specs/archive/24_series/24.501/24501-hi1.zip) | V17.18.1 | Non-Access-Stratum (NAS) protocol for 5G System (5GS); Stage 3 | SUCI coding (`uicc_suci.c`) |
| [3GPP TS 33.102](https://www.3gpp.org/ftp/Specs/archive/33_series/33.102/33102-h00.zip) | V17.0.0 | 3G security; Security architecture | AKA, SQN management of Annex C (`uicc_auth.c`) |
| [3GPP TS 33.220](https://www.3gpp.org/ftp/Specs/archive/33_series/33.220/33220-h40.zip) | V17.4.0 | Generic Authentication Architecture (GAA); Generic Bootstrapping Architecture (GBA) | GBA_U: the MAC modification (5.3.2), the KDF and the NAF specific keys (Annex B) (`uicc_gba.c`, `tests/gba`) |
| [3GPP TS 33.110](https://www.etsi.org/deliver/etsi_ts/133100_133199/133110/19.00.00_60/ts_133110v190000p.pdf) | V19.0.0 | Key establishment between a UICC and a terminal | Local Key Establishment: Ks_local and the MACs (`uicc_lke.c`, `tests/gba`) |
| [3GPP TS 33.246](https://www.etsi.org/deliver/etsi_ts/133200_133299/133246/19.00.00_60/ts_133246v190000p.pdf) | V19.0.0 | Security of Multimedia Broadcast/Multicast Service (MBMS) | the MGV-F on the UICC: MSK and MTK messages, key validity, replay (`uicc_mbms.c`, `tests/gba`) |
| [3GPP TS 33.402](https://www.3gpp.org/ftp/Specs/archive/33_series/33.402/33402-h00.zip) | V17.0.0 | 3GPP System Architecture Evolution (SAE); Security aspects of non-3GPP accesses | EAP-AKA' key derivation |
| [3GPP TS 33.501](https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/33501-hg0.zip) | V17.16.0 | Security architecture and procedures for 5G system | SUCI ECIES profiles A and B of Annex C, the SUCI for 5G NSWO of Annex S.3 (`uicc_suci.c`) |
| [3GPP TS 34.108](https://www.3gpp.org/ftp/Specs/archive/34_series/34.108/34108-f20.zip) | V15.2.0 | Common test environments for User Equipment (UE); Conformance testing | XOR test algorithm (`auth_xor`); the test A8_V of 8.1.3 (`uicc_vgcs.c`) |
| [3GPP TS 35.206](https://www.3gpp.org/ftp/Specs/archive/35_series/35.206/35206-h00.zip) | V17.0.0 | MILENAGE algorithm set: Algorithm specification | MILENAGE (`src/softsim/milenage`) |
| [3GPP TS 35.207](https://www.3gpp.org/ftp/Specs/archive/35_series/35.207/35207-h00.zip) | V17.0.0 | MILENAGE algorithm set: Implementers' test data | Test vectors |
| [3GPP TS 35.208](https://www.3gpp.org/ftp/Specs/archive/35_series/35.208/35208-h00.zip) | V17.0.0 | MILENAGE algorithm set: Design conformance test data | Test vectors |
| [3GPP TS 55.205](https://www.3gpp.org/ftp/Specs/archive/55_series/55.205/55205-h00.zip) | V17.0.0 | Specification of the GSM-MILENAGE algorithms: An example algorithm set for the GSM Authentication and Key Generation functions A3 and A8 | RUN GSM ALGORITHM of the SIM (`uicc_2g.c`, `ss_aka_gsm`); its test sets in `tests/gsm` |
| [3GPP TS 43.020](https://www.3gpp.org/ftp/Specs/archive/43_series/43.020/43020-h10.zip) | V17.1.0 | Security related network functions | A3 and A8 of the SIM (reference); A8_V and VSTK of VGCS/VBS, annex F (`uicc_vgcs.c`) |
| [3GPP TS 35.231](https://www.3gpp.org/ftp/Specs/archive/35_series/35.231/35231-h00.zip) | V17.0.0 | Tuak algorithm set: Algorithm specification | Tuak (`src/softsim/milenage`) |
| [3GPP TS 35.232](https://www.3gpp.org/ftp/Specs/archive/35_series/35.232/35232-h00.zip) | V17.0.0 | Tuak algorithm set: Implementers' test data | Test vectors |
| [3GPP TS 43.019](https://www.3gpp.org/ftp/Specs/archive/43_series/43.019/43019-600.zip) | V6.0.0 | SIM API for Java Card; Stage 2 | `sim.toolkit` and `sim.access` in the JCVM (`jc_toolkit.c`, `jc_uicc.c`); its Annex A sources and Annex B export files build the test applet `tests/javacard` sim, the export files give `jc_api_tables.c` (`utils/jc_exp2c.py`) |
| [3GPP TS 51.011](https://www.3gpp.org/ftp/Specs/archive/51_series/51.011/51011-4f0.zip) | V4.15.0 | Specification of the SIM-ME interface (formerly GSM 11.11) | The GSM interface (class `A0`): DF_GSM, its EFs and RUN GSM ALGORITHM of the SIM, the commands of the R-UIM (`uicc_2g.c`) |
| [3GPP TS 51.014](https://www.3gpp.org/ftp/Specs/archive/51_series/51.014/51014-450.zip) | V4.5.0 | Specification of the SIM Application Toolkit for the SIM-ME interface | Toolkit on the GSM interface |

## Conformance test specifications

The test procedures the card tests (`tests/card`, also for physical cards) follow, and
the scripts that can be run against the card.

| Specification | Version | Title | In open-uicc |
|---|---|---|---|
| [3GPP TS 31.122](https://www.3gpp.org/ftp/Specs/archive/31_series/31.122/31122-h40.zip) | V17.4.0 | USIM conformance test specification | Card test suite `c31122`: EFs of the USIM against TS 31.102 clause 4, PIN key references, AUTHENTICATE, GET IDENTITY, the TS 31.101 checks of clause 8 |
| [3GPP TS 51.017](https://www.3gpp.org/ftp/Specs/archive/51_series/51.017/51017-420.zip) | V4.2.0 | Subscriber Identity Module (SIM); conformance test specification | Card test suite `c51017`: the commands of TS 51.011 on the GSM interface |
| [3GPP TS 31.048](https://www.3gpp.org/ftp/Specs/archive/31_series/31.048/31048-510.zip) | V5.1.0 | Security mechanisms for the (U)SIM application toolkit; Test specification | The test card `profile/examples/ts31048.apdu` (key sets of 4.4.1, Annex C); its Annex E test area scripts, converted by `utils/ts31048.py`, run in ctest `ts31048` when the archive is in `specs/docs` (they are ETSI's and not in the repository) |
| [3GPP TS 23.048](https://www.3gpp.org/ftp/Specs/archive/23_series/23.048/23048-590.zip) | V5.9.0 | Security mechanisms for the (U)SIM application toolkit; Stage 2 | The base of TS 31.048 (now TS 31.115, 31.116, ETSI TS 102 225, 102 226) |
| [3GPP TS 51.013](https://www.3gpp.org/ftp/Specs/archive/51_series/51.013/51013-h00.zip) | V17.0.0 | Test specification for SIM API for Java Card | Reference for the tests of `sim.toolkit` and `sim.access` |
| [3GPP TS 31.124](https://www.3gpp.org/ftp/Specs/archive/31_series/31.124/31124-h50.zip) | V17.5.0 | Mobile Equipment (ME) conformance test specification; USAT conformance test specification | Reference for the toolkit (the terminal side) |
| [ETSI TS 102 230-2](https://www.etsi.org/deliver/etsi_ts/102200_102299/10223002/17.05.00_60/ts_10223002v170500p.pdf) | V17.5.0 | Smart Cards; UICC-Terminal interface; Physical, electrical and logical test specification; Part 2: UICC features | The TS 102 221 tests that TS 31.122 clause 6 refers to: card suite `c102230` (the procedures of clause 6 a reader can run, with the USIM as the NAA; not the physical, electrical and protocol tests 6.2 to 6.5), on the card with the files of 4.5.2.2 of [`profile/examples/ts102230.apdu`](../profile/examples/ts102230.apdu) (ctest `profile_ts102230`); what it runs and leaves out: [card-tests.md](../docs/card-tests.md) |

## 3GPP2 (cdma2000)

Free of charge from [3GPP2](https://www.3gpp2.org/Public_html/Specs/index.cfm);
ARIB publishes the same texts as ARIB STD-T64, and the ARIB copies were read.

| Specification | Version | Title | In open-uicc |
|---|---|---|---|
| [3GPP2 C.S0065](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0065-Cv1.0.pdf) | C v1.0 | cdma2000 Application on UICC for Spread Spectrum Systems (CSIM) | ADF.CSIM (`uicc_csim*.c`) |
| [3GPP2 C.S0023](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0023-Dv3.0.pdf) | D v3.0 | Removable User Identity Module for Spread Spectrum Systems (R-UIM) | The R-UIM, cdma2000 commands, EFs (`uicc_2g.c`, `uicc_csim*.c`) |
| [3GPP2 C.S0016](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0016-Dv2.0.pdf) | D v2.0 | Over-the-Air Service Provisioning for Spread Spectrum Systems (OTASP/OTAPA) | OTASP blocks, key exchanges, secure mode (`uicc_csim_otasp.c`) |
| [3GPP2 C.S0074](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0074-Bv1.0.pdf) | B v1.0 | UICC-Terminal interface; Physical and Logical Characteristics for cdma2000 Spread Spectrum Systems | cdma2000 additions to TS 102 221 |
| [3GPP2 C.S0004](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0004-Ev3.0.pdf) | E v3.0 | Signaling Link Access Control (LAC) Standard for cdma2000 Spread Spectrum Systems | The inputs of RUN CAVE (2.1.1.1.2.1, `uicc_csim.c`) |
| [3GPP2 C.S0005](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0005-Ev3.0.pdf) | E v3.0 | Upper Layer (Layer 3) Signaling Standard for cdma2000 Spread Spectrum Systems | IMSI digits (2.3.1), SSD update and unique challenge (2.3.12.1.4, 2.3.12.1.5), AKA (2.3.12.5.2): `uicc_csim*.c`, the tests |
| [3GPP2 S.S0053](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-S.S0053-0v2.0.pdf) | 0 v2.0 | Common Cryptographic Algorithms | CAVE (`src/softsim/milenage/ss_cave.c`, used by `uicc_csim.c` and `uicc_csim_otasp.c`) |
| [3GPP2 S.S0054](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-S.S0054-0v1.0.pdf) | 0 v1.0 | Interface Specification for Common Cryptographic Algorithms | The procedures on CAVE and their inputs: Auth_Signature, Key_VPM_Generation, SSD generation (`ss_cave.h`, RUN CAVE and GENERATE KEY/VPM of `uicc_csim.c`, AUTH_OTAPA of `uicc_csim_otasp.c`) |
| [3GPP2 S.S0055](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-S.S0055-Av4.0.pdf) | A v4.0 | Enhanced Cryptographic Algorithms | 3GPP2 AKA, ESP_AES (`uicc_csim*.c`) |
| [3GPP2 S.S0078](https://www.3gpp2.org/Public_html/Specs/S.S0078-A_v4.0_080118.pdf) | A v4.0 | Common Security Algorithms | EHMAC-SHA-1, BCMCS (`uicc_csim_services.c`) |
| [3GPP2 S.S0078](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-S.S0078-Bv1.0.pdf) | B v1.0 | Common Security Algorithms | UMAC_Generation (2.1.2.3, `ss_aka3gpp2.c`), its test vectors (4.2) |
| [3GPP2 C.R1001](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.R1001-Iv2.0.pdf) | I v2.0 | Administration of Parameter Value Assignments for cdma2000 Spread Spectrum Standards | Data encoding of EF.HOME_TAG (table 9.1-1, `profile/perso.apdu`) |
| [3GPP2 S.S0083](https://www.3gpp2.org/Public_html/Specs/S.S0083-A_v1.0_040826.pdf) | A v1.0 | Broadcast-Multicast Service Security Framework | BCMCS keys |
| [3GPP2 S.S0086](https://www.3gpp2.org/Public_html/Specs/S.S0086-B_v2.0_080222.pdf) | B v2.0 | IMS Security Framework | The IMS root key that SERVICE KEY GENERATION REQUEST makes (C.S0016 3.3.10, `uicc_csim_otasp.c`) |
| [3GPP2 S.S0110](https://www.3gpp2.org/Public_html/Specs/S.S0110-0_v1.0_060224.pdf) | 0 v1.0 | IP-based Location Services Security | S-SAFE, TLS-PSK (`uicc_csim_services.c`) |
| [3GPP2 X.S0022](https://www.3gpp2.org/Public_html/Specs/X.S0022-A_v1.0_070424.pdf) | A v1.0 | Broadcast and Multicast Service in cdma2000 Wireless IP Network | BCMCS |

## GlobalPlatform

Free of charge from the
[GlobalPlatform specifications library](https://globalplatform.org/specs-library/)
after accepting its license.

| Specification | Version | In open-uicc |
|---|---|---|
| [GlobalPlatform Card Specification](https://globalplatform.org/specs-library/card-specification-v2-3-1/) | 2.3.1 | ISD and Supplementary Security Domains (7.2), INSTALL (also [for extradition]), LOAD, DELETE, STORE DATA (key loading 11.11.4), privileges, life cycles, SCP02, Delegated Management with tokens and receipts (9.3.2, 9.5, 11.1.6, annex C) (`gp_isd.c`) |
| [Confidential Card Content Management, Amendment A](https://globalplatform.org/specs-library/confidential-card-content-management-amendment-a-v1-2) | 1.2 | The Controlling Authority Security Domain, its certificate store and CASD data, Scenario #2.B (Push Model without Application Provider Certificate), Forwarded CASD Data (`gp_casd.c`, `gp_isd.c`) |
| [Secure Channel Protocol '03', Amendment D](https://globalplatform.org/specs-library/secure-channel-protocol-03-amendment-d-v1-2/) | 1.2 | SCP03 (`scp03.c`) |
| [Remote Application Management over HTTP, Amendment B](https://globalplatform.org/specs-library/remote-application-management-over-http-amendment-b/) | 1.1.2 | SCP81: administration sessions, PSK TLS key sets, the ISD's administration session parameters (`scp81.c`, `tls.c`, `gp_isd.c`) |
| [GlobalPlatform Card API (`org.globalplatform`)](https://globalplatform.org/specs-library/globalplatform-card-api-org-globalplatform/) | 1.8 | `jc_gp.c`; its export files build the test applets |
| [Secure Element Access Control](https://globalplatform.org/specs-library/secure-element-access-control-v1-1/) | 1.1 | ARA-M and its reading of the Access Rule Files (`ara.c`) |
| [Android UICC carrier privileges](https://source.android.com/docs/core/connect/uicc) (Android Open Source Project) | the page as published | A profile of Secure Element Access Control for Android: rules without AID-REF-DO, DeviceAppID of SHA-1 or SHA-256, PKG-REF-DO `CA`, PERM-AR-DO `DB` (`ara.c`, `tests/ara`) |
| [PKCS #15 v1.1](https://ftp.gwdg.de/pub/cert.dfn/pca/docs/PKCS/ftp.rsa.com/pkcs-15/pkcs-15v1_1.pdf) (RSA Laboratories; also ISO/IEC 7816-15) | 1.1 | ODF, DODF, `oidDO` and Path of the Access Rule Files (`ara.c`, `tests/card/t_ara.c`) |
| [UICC Configuration](https://globalplatform.org/specs-library/uicc-configuration-v2/) | 2.0 | Privileges and security domains of a UICC |

## Java Card (Oracle)

Free of charge from Oracle under the Oracle license:
[specifications](https://www.oracle.com/java/technologies/javacard-specs-downloads.html),
[development kit](https://www.oracle.com/java/technologies/javacard-downloads.html)
(tools, export files, API jar; used to build the test applets, not in the
repository), [API documentation](https://docs.oracle.com/en/java/javacard/3.2/jcapi/api_classic/index.html).

| Specification | Version | In open-uicc |
|---|---|---|
| Java Card Platform, Virtual Machine Specification, Classic Edition | 3.1 (the version the code follows; 3.2 changes nothing it uses) | Byte code interpreter, CAP files, firewall (`src/softsim/jcvm`) |
| Java Card Platform, Runtime Environment Specification, Classic Edition | 3.1 | Applet life cycle, transactions, transient memory, shareable interfaces, Java Card RMI (chapter 8, `jc_service.c`), extended length APDUs (9.4.4) |
| Java Card Platform, Application Programming Interface, Classic Edition | 3.2 (`JCSystem.getVersion()` answers 3.2) | `java.lang`, `javacard.*`, `javacardx.crypto`, `javacardx.apdu`, `java.rmi`, `java.io`, `javacard.framework.service` natives; the optional packages `javacardx.framework.util`, `javacardx.framework.util.intx`, `javacardx.framework.math`, `javacardx.framework.tlv`, `javacardx.framework.string`, `javacardx.framework.time`, `javacardx.security.util` (`jc_x.c`, `jc_tlv.c`, `jc_string.c`) |

## Cryptography

| Specification | Title | In repository | In open-uicc |
|---|---|---|---|
| [FIPS 197](https://doi.org/10.6028/NIST.FIPS.197-upd1) | Advanced Encryption Standard (AES) | [nist/](nist/NIST.FIPS.197-upd1.pdf) | `src/softsim/crypto` |
| [FIPS 46-3](https://csrc.nist.gov/pubs/fips/46-3/final) | Data Encryption Standard (DES), withdrawn | [nist/](nist/fips46-3.pdf) | `ss_des.c` |
| [NIST SP 800-67 Rev. 2](https://doi.org/10.6028/NIST.SP.800-67r2) | Triple Data Encryption Algorithm (TDEA) Block Cipher; withdrawn on 1 January 2024 (kept: Triple DES of the specifications above) | [nist/](nist/NIST.SP.800-67r2.pdf) | `ss_des.c` |
| [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) | Secure Hash Standard (SHA-1, SHA-2) | [nist/](nist/NIST.FIPS.180-4.pdf) | `src/softsim/crypto` |
| [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202) | SHA-3 Standard | [nist/](nist/NIST.FIPS.202.pdf) | `src/softsim/crypto` |
| [FIPS 186-4](https://doi.org/10.6028/NIST.FIPS.186-4) | Digital Signature Standard (DSA, RSA, ECDSA, curves); withdrawn on 3 February 2024, superseded by [FIPS 186-5](https://doi.org/10.6028/NIST.FIPS.186-5) (the curves are in SP 800-186); kept as the version GP Card Specification 2.3.1 B.4 cites | [nist/](nist/NIST.FIPS.186-4.pdf) | ECDSA, DSA, RSA keys |
| [BSI TR-03111](https://www.bsi.bund.de/dok/TR-03111-en) | Elliptic Curve Cryptography, version 2.10 of 1 June 2018 (the file is named `BSI-TR-03111_V-2-1_pdf.pdf`) | — | the ECC keys of PUT KEY (GP 11.8.2.3.5), the plain `r \|\| s` ECDSA signatures of Delegated Management (GP B.4) |
| [NIST SP 800-38A](https://doi.org/10.6028/NIST.SP.800-38A) | Block cipher modes of operation | [nist/](nist/nistspecialpublication800-38a.pdf) | `src/softsim/crypto` |
| [NIST SP 800-38B](https://doi.org/10.6028/NIST.SP.800-38B) | CMAC | [nist/](nist/NIST.SP.800-38B.pdf) | AES-CMAC (OTA, SCP03) |
| [NIST SP 800-38C](https://doi.org/10.6028/NIST.SP.800-38C) | CCM | [nist/](nist/nistspecialpublication800-38c.pdf) | `src/softsim/crypto` |
| [NIST SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) | GCM and GMAC | [nist/](nist/nistspecialpublication800-38d.pdf) | `src/softsim/crypto` |
| [NIST SP 800-108r1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) | Key derivation using pseudorandom functions | [nist/](nist/NIST.SP.800-108r1-upd1.pdf) | SCP03 key derivation |
| [FIPS 186-2 with Change Notice 1](https://csrc.nist.gov/pubs/fips/186-2/upd1/final) | Digital Signature Standard, withdrawn; its random number generator (appendix 3.1, change notice 1) | [nist/](nist/fips186-2-change1.pdf) | PRF of EAP-SIM and EAP-AKA (`ss_sha1.c`, RFC 4186, RFC 4187) |
| [SEC 1 v2.0](https://www.secg.org/sec1-v2.pdf) (Certicom Corp.) | Standards for Efficient Cryptography 1 (SEC 1): Elliptic Curve Cryptography | [secg/](secg/sec1-v2.pdf) | point encoding and decoding (2.3.3, 2.3.4; `ss_ecp.c`, `ss_ec2m.c`, `ss_p256.c`), ECDSA (4.1; `ss_ecdsa.c`), the KDF of ANSI X9.63 (3.6.1; `ss_sha256.c`, SUCI) |
| [SEC 2 v1.0](https://www.secg.org/SEC2-Ver-1.0.pdf), [SEC 2 v2.0](https://www.secg.org/sec2-v2.pdf) (Certicom Corp.) | Standards for Efficient Cryptography 2 (SEC 2): Recommended Elliptic Curve Domain Parameters | [secg/](secg/SEC2-Ver-1.0.pdf), [secg/](secg/sec2-v2.pdf) | secp256r1 (`ss_p256.c`, `ss_fe.c`, SUCI profile B), the curves of Java Card (`jc_curves.c`; sect113r1 is only in v1.0) |
| [BSI TR-03110 Part 3](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr03110/tr-03110.html) | Advanced Security Mechanisms for Machine Readable Travel Documents and eIDAS Token, Part 3: Common Specifications, version 2.21 of 21 December 2016 (the file is named `BSI_TR-03110_Part-3-V2_2.pdf`) | — | Generic mapping of PACE (A.3.4.1) in KeyAgreement (`jc_cipher.c`) |
| ANSI X9.62, X9.63 ([ANSI webstore](https://webstore.ansi.org/)) | ECDSA; key agreement and KDF with elliptic curves | — | ECDSA, ECIES of SUCI; the same algorithms are in SEC 1 (above) |
| ISO/IEC 9796-2, 9797-1, 10118-3 ([ISO](https://www.iso.org/)) | Signatures with message recovery; MAC algorithms; hash functions | — | Java Card signatures, DES MACs |
| ISO/IEC 13239 ([ISO](https://www.iso.org/)) | HDLC procedures | — | CRC of OTA |
| GM/T 0002, 0003, 0004, 0009 ([GB/T 32907, 32918, 32905](https://openstd.samr.gov.cn/)) | SM4, SM2, SM3, SM2 usage | — | SM2, SM3, SM4 (`src/softsim/crypto`) |

## RFCs

All in [`rfc/`](rfc); the links lead to the RFC Editor.

| RFC | Title | In open-uicc |
|---|---|---|
| [RFC 793](https://www.rfc-editor.org/info/rfc793) | Transmission Control Protocol | The checksum of CAT_TP (`cattp.h`, `tests/card/t_bip.c`) |
| [RFC 1321](https://www.rfc-editor.org/info/rfc1321) | The MD5 Message-Digest Algorithm | `src/softsim/crypto`, CSIM services |
| [RFC 2104](https://www.rfc-editor.org/info/rfc2104) | HMAC: Keyed-Hashing for Message Authentication | `src/softsim/crypto` |
| [RFC 2195](https://www.rfc-editor.org/info/rfc2195) | IMAP/POP AUTHorize Extension (CRAM-MD5) | CSIM application authentication |
| [RFC 2202](https://www.rfc-editor.org/info/rfc2202) | Test Cases for HMAC-MD5 and HMAC-SHA-1 | Test vectors |
| [RFC 2246](https://www.rfc-editor.org/info/rfc2246) | The TLS Protocol Version 1.0 | TLS PRF of CSIM services |
| [RFC 2616](https://www.rfc-editor.org/info/rfc2616) | Hypertext Transfer Protocol -- HTTP/1.1 | HTTP of SCP81 (`scp81.c`), as GP Amendment B refers to it |
| [RFC 2617](https://www.rfc-editor.org/info/rfc2617) | HTTP Authentication: Basic and Digest Access Authentication | CSIM application authentication |
| [RFC 2831](https://www.rfc-editor.org/info/rfc2831) | Using Digest Authentication as a SASL Mechanism | CSIM application authentication |
| [RFC 3012](https://www.rfc-editor.org/info/rfc3012) | Mobile IPv4 Challenge/Response Extensions | CSIM Mobile IP |
| [RFC 3711](https://www.rfc-editor.org/info/rfc3711) | The Secure Real-time Transport Protocol (SRTP) | BCMCS keys |
| [RFC 3748](https://www.rfc-editor.org/info/rfc3748) | Extensible Authentication Protocol (EAP) | `uicc_eap.c` |
| [RFC 3830](https://www.rfc-editor.org/info/rfc3830) | MIKEY: Multimedia Internet KEYing | the MBMS context: payloads, PRF, AES-CM, HMAC-SHA-1, verification message (`uicc_mbms.c`) |
| [RFC 4563](https://www.rfc-editor.org/info/rfc4563) | The Key ID Information Type for the General Extension Payload in MIKEY | the MSK, MTK and Key Domain IDs (`uicc_mbms.c`) |
| [RFC 3986](https://www.rfc-editor.org/info/rfc3986) | Uniform Resource Identifier (URI): Generic Syntax | CSIM application authentication |
| [RFC 4186](https://www.rfc-editor.org/info/rfc4186) | EAP-SIM | `uicc_eap.c` |
| [RFC 4187](https://www.rfc-editor.org/info/rfc4187) | EAP-AKA | `uicc_eap.c` |
| [RFC 4231](https://www.rfc-editor.org/info/rfc4231) | Identifiers and Test Vectors for HMAC-SHA-224, -256, -384 and -512 | Test vectors |
| [RFC 4269](https://www.rfc-editor.org/info/rfc4269) | The SEED Encryption Algorithm | `src/softsim/crypto` |
| [RFC 4279](https://www.rfc-editor.org/info/rfc4279) | Pre-Shared Key Ciphersuites for Transport Layer Security (TLS) | PSK TLS of SCP81 (`tls.c`) |
| [RFC 4282](https://www.rfc-editor.org/info/rfc4282) | The Network Access Identifier | EAP identities |
| [RFC 4493](https://www.rfc-editor.org/info/rfc4493) | The AES-CMAC Algorithm | Test vectors |
| [RFC 5114](https://www.rfc-editor.org/info/rfc5114) | Additional Diffie-Hellman Groups | `src/softsim/crypto` |
| [RFC 5246](https://www.rfc-editor.org/info/rfc5246) | The Transport Layer Security (TLS) Protocol Version 1.2 | TLS 1.2 client of SCP81, with session resumption (7.3, F.1.4) (`tls.c`) |
| [RFC 5487](https://www.rfc-editor.org/info/rfc5487) | Pre-Shared Key Cipher Suites for TLS with SHA-256/384 and AES Galois Counter Mode | `TLS_PSK_WITH_AES_128_CBC_SHA256`, `TLS_PSK_WITH_NULL_SHA256` (`tls.c`) |
| [RFC 5639](https://www.rfc-editor.org/info/rfc5639) | ECC Brainpool Standard Curves | `src/softsim/crypto` |
| [RFC 5652](https://www.rfc-editor.org/info/rfc5652) | Cryptographic Message Syntax (CMS) | The padding of 6.3 for the PKCS #5 padding of Java Card (`jc_cipher.c`, with RFC 8018 B.2.5) |
| [RFC 5746](https://www.rfc-editor.org/info/rfc5746) | Transport Layer Security (TLS) Renegotiation Indication Extension | renegotiation_info of SCP81 (`tls.c`) |
| [RFC 6066](https://www.rfc-editor.org/info/rfc6066) | TLS Extensions: Extension Definitions | max_fragment_length of SCP81 (`tls.c`) |
| [RFC 7748](https://www.rfc-editor.org/info/rfc7748) | Elliptic Curves for Security (X25519, X448) | SUCI profile A (`uicc_suci.c`); X25519 and X448 of KeyAgreement (`jc_cipher.c`) |
| [RFC 8017](https://www.rfc-editor.org/info/rfc8017) | PKCS #1: RSA Cryptography Specifications Version 2.2 | RSA of Java Card; RSAES-PKCS1-v1_5 and RSAES-OAEP of the CASD (`gp_casd.c`, tests `casd`) |
| [RFC 8018](https://www.rfc-editor.org/info/rfc8018) | PKCS #5: Password-Based Cryptography Specification Version 2.1 | PKCS #5 padding of Java Card: 6.1.1 for blocks of 8 bytes, B.2.5 (the padding of RFC 5652 6.3) for the 16-byte blocks of AES (`jc_cipher.c`, `jc_sign.c`) |
| [RFC 8032](https://www.rfc-editor.org/info/rfc8032) | Edwards-Curve Digital Signature Algorithm (EdDSA) | `src/softsim/crypto` |
| [RFC 9048](https://www.rfc-editor.org/info/rfc9048) | EAP-AKA' | `uicc_eap.c` |

## ISO/IEC, IEC, IEEE, GSMA

Purchased from their publishers; not free.

| Specification | Title | In open-uicc |
|---|---|---|
| ISO/IEC 7816-3 ([ISO](https://www.iso.org/)) | Cards with contacts; Electrical interface and transmission protocols | ATR, T=0 |
| ISO/IEC 7816-4 ([ISO](https://www.iso.org/)) | Organization, security and commands for interchange | Commands, status words, secure messaging |
| ISO/IEC 8825-1 = [ITU-T X.690](https://www.itu.int/rec/T-REC-X.690) (free) | ASN.1 encoding rules (BER, DER) | BER-TLV |
| ISO 3309 ([ISO](https://www.iso.org/)), withdrawn; its frame check sequence is now in ISO/IEC 13239 (Cryptography, above) | HDLC procedures; Frame structure | CRC-16 and CRC-32 of the Java Card Checksum (`jc_engines.c`), CRC-32 of the stored records (`storage.c`) |
| ISO 16609 ([ISO](https://www.iso.org/)) | Financial services; Requirements for message authentication using symmetric techniques | The DEA (`ss_des.c`), with FIPS 46-3 |
| IEEE 1363 ([IEEE](https://standards.ieee.org/)) | Standard Specifications for Public-Key Cryptography | ECDH primitives SVDP-DH and SVDP-DHC of KeyAgreement (`jc_cipher.c`) |
| IEEE 1619 ([IEEE](https://standards.ieee.org/)) | Cryptographic Protection of Data on Block-Oriented Storage Devices | AES-XTS with ciphertext stealing of Java Card (`jc_cipher.c`) |
| IEC 61162-1 ([IEC webstore](https://webstore.iec.ch/)) | Maritime navigation; Digital interfaces (NMEA 0183) | NMEA sentences of GeoLocationInfo (`jc_usim.c`) |
| GSMA SGP.22 ([GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/)) | RSP Technical Specification (free) | Reference (eUICC is not implemented) |

COMP128: the GSMA gives its A3/A8 example algorithms only to its members under a
confidentiality agreement. COMP128-1 became public in 1998 (pages of the Racal Research
GSM security study, completed by M. Briceno, I. Goldberg and D. Wagner from a SIM);
`ss_comp128.c` is written from that description. COMP128-2 and -3 became public in 2013
only as code (reverse engineering of SIM test software); [`docs/comp128-2-3.md`](../docs/comp128-2-3.md)
describes them from that code, with the tables, a worked example and test vectors. They
are not implemented yet.

For the GSM part none of the documents may be redistributed (3GPP and ETSI): TS 51.011,
51.014, 55.205, 43.020, 33.102 and 34.108 are linked above and `fetch.sh` downloads
them.
