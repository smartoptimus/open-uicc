# Card tests

`uicc-test` checks a UICC the way a terminal and the home network see it. The
same tests run against this library and against a physical card in a PC/SC
reader. The tests are in [`tests/card/`](../tests/card/).

## Running

Against this library, in the same process (the profile directory is changed
by the tests, so use a copy):

```
$ cp -R files /tmp/card && cd /tmp/card
$ build/tests/card/uicc-test --card sim:files --conf tests/card/profiles/softsim.conf
```

Against a card in a reader (the first reader, or the first whose name contains
the text after `pcsc:`):

```
$ build/tests/card/uicc-test --card pcsc:Omnikey --conf mycard.conf
```

PC/SC support is built when `libpcsclite` is found (on Debian:
`apt install libpcsclite-dev pcscd`).

Options:

| Option | Effect |
|---|---|
| `--card sim:<dir>` | this library with the profile in `<dir>` |
| `--card pcsc[:<reader>]` | a card in a PC/SC reader, T=0 or T=1 |
| `--conf <file>` | the card description (below) |
| `--set key=value` | change one value of the description |
| `--modify` | also run the tests that change the card and put it back (also when they fail or are skipped part way: the test registers what puts the card back with `at_end()` in `test.h`) |
| `--destructive` | also run the tests that may not be undone (a blocked PIN that needs the PUK) |
| `--log` | the library log of a `sim:` card on stderr |
| `--list` | list the tests |
| `suite` or `suite/test` | run only these |
| `<file>.apdu` | run this APDU script (see Scripts); with only scripts given, no built-in test runs |

The output is [TAP](https://testanything.org/tap-version-13-specification.html):
`ok` / `not ok` for each test, each APDU and its response as a comment. The exit
status is 0 when no test failed, 1 when one failed, 2 when the card or the
description could not be read.

Each test starts after a reset of the card. The runner does the terminal's
part of T=0 (TS 102 221 7.3): GET RESPONSE after `61xx`, the command again after
`6Cxx`, case 4 commands without Le.

## What the tests change

| Level | Tests | What happens to the card |
|---|---|---|
| safe (always) | all others | Nothing that a phone would not also do: the SQN of AKA and the OTA counter move forward; a SUSPEND is resumed |
| `--modify` | `pin/pin_wrong_right`, `pin/pin_change`, `admin/create_delete`, the MODIFY tests of `c51017` and `c102230` | One wrong PIN1 (the right one follows); PIN1 changed and changed back; PIN1 enabled for the test and disabled again if it was; an EF `2FFE` created and deleted |
| `--destructive` | `pin/pin_block`, the CHV tests of `c51017`, `c102230/c102230_status_pin` | PIN1 blocked with wrong values, then unblocked with the PUK of the description. A wrong PUK in the description costs a PUK try |

A safe test is skipped when PIN1 has fewer than 2 tries left. Check the PIN1
and the PUK of the description before `--modify` or `--destructive`.

## The tests

| Suite | Checks | Specification |
|---|---|---|
| `atr` | TS, the interface bytes, TCK, the category indicator | ISO/IEC 7816-3 8 |
| `files` | SELECT of the MF (FCP: descriptor, FID, life cycle, PIN status template), STATUS, EF.ICCID against the description, EF.DIR lists the USIM, error status words, EF.IMSI by FID and SFI, write protection, DF.5GS | TS 102 221 8, 11.1; TS 31.102 4.2, 4.4.11 |
| `pin` | retry counter, wrong and right PIN, CHANGE, ENABLE/DISABLE, block and UNBLOCK | TS 102 221 11.1.9 to 11.1.13 |
| `aka` | the SQN learned from a resynchronisation (AUTS and its MAC-S checked), RES, CK, IK of a fresh challenge, replay, wrong MAC (`9862`), GSM context (SRES, Kc), AUTHENTICATE outside the USIM | TS 31.102 7.1.2; TS 33.102 6.3, 6.8.1.2, C.3 |
| `chan` | MANAGE CHANNEL, a current application and file on each channel, all channels, closing | TS 102 221 11.1.17 |
| `suci` | GET IDENTITY, deconcealed with the home network private key (X25519 or P-256, X9.63 KDF, MAC tag, AES-CTR); the SUPI against the IMSI; a fresh ephemeral key each time | TS 31.102 7.5; TS 33.501 C.3; TS 24.501 9.11.3.4 |
| `cat` | TERMINAL PROFILE, FETCH and TERMINAL RESPONSE until nothing is pending | TS 31.111 5, 6.6 |
| `ota` | RFM over SMS-PP DOWNLOAD with AES ciphering and CMAC, PoR in the SMS-DELIVER-REPORT; wrong checksum; replayed counter; the same with Triple DES ciphering and CBC MAC (feature `ota3des`); the expanded format with definite and indefinite length coding and a Bad format TLV (feature `expanded`); remote application management: GET STATUS of the ISD in the expanded and the compact format (feature `ram`); EF.IMSI read over a TAR bound to ADF.USIM (feature `ota_usim`); Script Chaining `11` over two card resets, the chain ended by the last script, `01` not kept across a reset (feature `chain_reset`); `bip` (feature `bip`): PUSH '01' and '02' with the PoR by SMS-SUBMIT, the test as terminal (OPEN CHANNEL, SEND and RECEIVE DATA, TIMER MANAGEMENT, SEND SHORT MESSAGE) and as CAT_TP server (SYN/ACK), RFM in a command packet on the link and its response packet checked, RST and CLOSE CHANNEL | TS 102 225; TS 102 226; TS 31.115; TS 102 127; TS 102 223 |
| `suspend` | SUSPEND UICC, reset, RESUME with the token; the token is used up | TS 102 221 11.1.22 |
| `gp` | SCP03 and SCP02: INITIALIZE UPDATE (card cryptogram), EXTERNAL AUTHENTICATE with C-MAC, a command with C-MAC, a wrong C-MAC; `scp02_rmac`: R-MAC of SCP02 from EXTERNAL AUTHENTICATE '11' in a response, and an R-MAC session of BEGIN R-MAC SESSION '00' returned by END R-MAC SESSION (skipped when the card refuses level '11'); the ARA-M as a device's Access Control Enforcer sees it, read only (feature `aram`): SELECT on a logical channel, GET DATA [Config] right after SELECT only (a card of version 1.0 is noted), [Refresh tag], [All] and [Next] to the end, the coding of each rule, the refresh tag unchanged; `aram_arf`: the Access Rule Files read as an enforcer reads them (PKCS#15 DF by its AID or from EF.DIR, ODF, DODF, ACMF, ACRF, ACCFs) and, when the ARA-M answers with them (the issuer's choice), each of them in GET DATA [All] at least as strict as in the ARF; skipped without ARF; `ssd` (feature `ssd`, changes the card and puts it back): a Supplementary Security Domain installed by the ISD with Security Domain and Authorized Management, its key set from STORE DATA (DGI `00B9`, `8113`, encrypted with `scp03_dek`), its own SCP03 session, SET STATUS PERSONALIZED, GET STATUS of the ISD refused, with `javacard` a load file and an applet of its own (`CC` its AID in GET STATUS), DELETE by the ISD refused while it has content, then of the content and of it; `scp81` (feature `scp81`, leaves the key set `4F` on the card): in an SCP03 session PUT KEY of a PSK TLS key set (key type `85`, the PSK and an AES DEK encrypted with `scp03_dek`, the SHA-1 key check value), a wrong key check value (`9485`), the key set in GET DATA `E0`, STORE DATA of the PSK alone (DGI `00B9`, `8113`; a wrong key check value `6982`, the DEK stays), INITIALIZE UPDATE with its KVN refused; the administration session parameters by STORE DATA of the TLV `85`, also in two commands, and GET DATA `0085` (all, one tag by `5C`), one removed, all removed | GP Card Specification v2.3 Amendment D, v2.3.1 7.2, 11.5, 11.11.4, annex E (E.4.5, E.5.3, E.5.4); GP Amendment B v1.1.2 3.7.1, 3.8.1, 3.8.2; GP Secure Element Access Control v1.1 2.3, 3.4.1, 4, 7, annex G; PKCS #15 v1.1 |
| `eap` | Feature `eap`. `eap_dir`: an application of EF.DIR with EAP clients (template `73`/`A0` with types, DF_EAPs and label); in each DF_EAP EF.EAPSTATUS and an EAP-Response/Identity; in the ADF an EAP packet is no AUTHENTICATE data. `eap_aka`: a full EAP-AKA authentication with the keys of the description in the DF_EAP of type 23: SQN_MS from AT_AUTS, AT_RES and the AT_MAC of the answer, EAP-Success, MSK and EMSK in EF.EAPKEYS | TS 102 310 5, 6, 7; RFC 4187 |
| `csim` | Feature `csim`. `csim_files`: the CSIM in EF.DIR, selected by AID, the sizes of EF.IMSI_M, EF.IMSI_T, EF.RUIMID, EF.CSIM_ST, EF.USGIND, EF.ESN_MEID_ME. `csim_cave`: GENERATE KEY/VPM out of sequence after a reset; RUN CAVE with the registers saved and GENERATE KEY/VPM against CAVE with `cave_ssd` (the ESN and IMSI_S1 read from the card's files), a unique challenge. `csim_ssd_order`: the order of BASE STATION CHALLENGE, UPDATE SSD and CONFIRM SSD (`9834`), a wrong AUTHBS. `csim_aka`: 3G ACCESS AKA with `csim_aka_k`: SQN_MS from AUTS, a wrong MAC-A (`9862`), RES, CK and IK, CONFIRM_KEYS and EF.3GCIK, UMAC GENERATION if the card has UAK. `csim_otasp`: CONFIGURATION REQUEST of the NAM blocks and SSPR CONFIGURATION REQUEST (the PRL dimensions, a first segment) in their formats; an MS KEY REQUEST and a KEY GENERATION REQUEST of A_KEY_P_REV 3 (MS_RESULT below the prime, one KEY GENERATION REQUEST per MS KEY REQUEST), without COMMIT; the PUZL dimensions, the home system tag, the MMS URI capabilities and the MMSS air interfaces when the card has them. `csim_services`: BCMCS Retrieve SK of a flow without a BAK (`9404`), the format of a CRAM-MD5 answer, TLS GENERATE VERIFY DATA of an unknown master secret (`6A88`), S-SAFE version 2 (`6985`); nothing changes. `csim_ssd_update` (destructive): an SSD update with `cave_a_key`, then `csim_cave` with the new SSD | 3GPP2 C.S0065 9.4.1, 9.4.2, 9.4.7; C.S0023 4.4, 4.5, 4.12; C.S0016 3.3.1, 5.3; S.S0053 2; S.S0055 2.2.2; S.S0078 2.1.2.3; C.S0065 9.4.5, 9.4.6, 9.4.8; S.S0110 |
| `ruim` | Feature `ruim`. `ruim_files`: on the GSM interface (class `A0`), SELECT of the MF, DF_CDMA `7F25` and EF.IMSI_M with their responses fetched by GET RESPONSE after `9FXX` (file ID, type, structure and size), VERIFY CHV1 when it is enabled, READ BINARY, STATUS of DF_CDMA, EF.ICCID not found from DF_CDMA (`9404`). `ruim_cave`: RUN CAVE (AUTHENTICATE P1 `00`) and GENERATE KEY/VPM against CAVE with `cave_ssd`, the results by GET RESPONSE | 3GPP2 C.S0023 2.6, 4.4; TS 51.011 9.2, 9.4; S.S0053 2 |
| `gsm` | Feature `gsm`. `gsm_files`: on the GSM interface (class `A0`), SELECT of DF_GSM `7F20` with its response after `9FXX`, VERIFY CHV1 when it is enabled, EF.IMSI (transparent, 9 bytes, READ CHV1) against `imsi`, EF.Phase (`00`, `02` or `03`), EF.SST, STATUS of DF_GSM. `gsm_algorithm`: RUN GSM ALGORITHM with a random RAND, SRES and Kc by GET RESPONSE against GSM-MILENAGE (`gsm_sres`), the GSM context of Tuak or COMP128-1 with `gsm_k`, `gsm_opc` (else `k`, `opc`), not answered in the MF; skipped with `gsm_aka = none` | TS 51.011 9.2, 10.3; TS 55.205 |
| `javacard` | Feature `javacard` and the SCP03 keys of the description. `javacard_basic` (MODIFY): LOAD of the test applet Basic of `tests/javacard` through the ISD, INSTALL [for install and make selectable] with application data, SELECT and commands of the virtual machine and `javacard.framework` (short arithmetic, exceptions, static fields, transient arrays, transactions, OwnerPIN), a card reset with the transient arrays cleared and the static fields kept, DELETE with the instance; the answers of the reference implementation ; `javacard_ext` (MODIFY): extended length APDUs to the test applets Ext (`javacardx.apdu.ExtendedLength`) and Plain, over T=1 as they are, over T=0 in ENVELOPE commands and case 2E with P3 `00`, the responses with GET RESPONSE: 1000 bytes of response, 600 bytes of data received in parts with the extended header, 400 bytes back reversed, Ne, an applet without ExtendedLength refusing ('6700' over T=1; over T=0 the ENVELOPE is its own command) ; `javacard_rmi` (MODIFY): Java Card RMI with the test applet Rmi: the answer to SELECT (version 2.2, the INVOKE instruction, the initial reference with the package and class name), INVOKE with short and array parameters, a UserException of the method, a remote reference returned and invoked, an unknown method identifier (error 2), the reference of an earlier selection refused (error 1) ; `javacard_combined` (MODIFY): the combined INSTALL [for load, install and make selectable] (P1 `0E`, P2 `01`, the LOAD commands, P2 `03`) of the test applet Basic, SELECT and a command, DELETE with the instance | Java Card VM 3.1 ch. 6, 7; RES 3, 4.6, 5, 7, 8, 9.4.4, 11; GP 11.2, 11.5, 11.6; ISO/IEC 7816-4 annex A |
| `c31122` | Feature `usim`; the procedures of the USIM conformance test specification that a reader can run. `c31122_efs` (7.1, 8.3): each EF of TS 31.102 clause 4 under ADF.USIM and its DFs with fixed file IDs (table `tests/card/c31122_efs.h`), selected by path through `7FFF`: the mandatory ones there (a missing DF counts for its mandatory EFs), EF.IMSI if and only if service 130 is not available, EF.SUPI_NAI if and only if it is (TS 31.102 4.2.2, 4.4.11.10; ctest `card_c31122_no_supi` checks that a card with service 130 and neither file fails); the EFs that TS 31.102 clause 4 makes present when services are available ("If service n°X is available, this file shall be present", table `tests/card/c31122_services.h`: services of EF.UST, of the ProSe Service Table EF.PST and of the 5G ProSe Service Table read from the card), e.g. EF.SMSS with service 10, DF_GSM-ACCESS with service 27, EF.5GNSWO_CONF with service 142; of each EF there the file ID, the structure, the file size or record length, the SFI (an empty `88` where the table gives none), a reference to EF.ARR and the access conditions of READ and UPDATE in that record (ALW, PIN, PIN2, ADM as the table says). `c31122_ps_do` (7.2): the usage qualifiers of the PS template DO are `00` or `08`. `c31122_authenticate` (7.3.1, 7.3.2.1): `6982` before PIN1 when it is enabled, refused with the MF current, `9862` for a wrong MAC, the GSM context answered or `9864`, AUTS for SQN 0, RES, CK and IK for a fresh SQN. `c31122_gsm_session` (8.1.1): STATUS of class `A0` after the USIM `6E00`, of class `80` `9000`. `c31122_voltage` (8.2.2): the class indicator after T=15 in the ATR is `03`, `06` or `07`. `c31122_clock` (8.2.3): the minimum application clock frequency at most `1E`. `c31122_mf_files` (8.4.1): EF.ARR under the MF; the 3GPP applications in EF.DIR have a label and no path. GET IDENTITY (7.3.3) is suite `suci`; PPS (8.2.1) is beyond a reader driver | 3GPP TS 31.122 V17.4.0 7, 8; TS 31.102 4, 7.1; TS 31.101 4.1, 5, 7, 8.1 |
| `c51017` | Feature `gsm`; the procedures of the SIM conformance test specification on the GSM interface. Each sets up its initial conditions itself (the contents of EF.Kc, EF.ADN, EF.ACM; CHV1 enabled; CHV2 enabled, through ENABLE PIN in the USIM when it is disabled) and puts the card back; ADM through VERIFY PIN of TS 102 221; the PINs of the description stand for the CHVs of the test SIM. Safe: `c51017_fid` (6.3.1.1, 6.6.3: the file type of each file of TS 51.011 10.7 by its file ID, the structure of the EFs), `c51017_df` (6.3.2), `c51017_ef` (6.3.3: the body or all records of each EF that CHV1 lets read, nothing past the end), `c51017_selection` (6.3.4: current directory and EF, the valid selections from each last selected file), `c51017_reserved` (6.3.5), `c51017_sleep` (6.6.2.17), `c51017_get_response` (6.6.2.18: the MF as the first command, nothing after STATUS). Modify: `c51017_access` (6.4.2), `c51017_mapping` (6.6.1), `c51017_select`, `c51017_status`, `c51017_read_binary`, `c51017_update_binary`, `c51017_read_record`, `c51017_update_record` (the record modes on EF.ADN and the cyclic EF.ACM), `c51017_seek`, `c51017_increase`, `c51017_invalidate`, `c51017_rehabilitate` (EF.LOCI), `c51017_run_gsm` (6.6.2.1 to 6.6.2.8, 6.6.2.14 to 6.6.2.16). Destructive: `c51017_verify_chv`, `c51017_change_chv`, `c51017_disable_chv`, `c51017_enable_chv`, `c51017_unblock_chv` (6.6.2.9 to 6.6.2.13 procedure 1) block CHV1 and unblock it with the PUK of the description; procedure 2 of 6.6.2.13, which blocks the UNBLOCK CHV1 for good, is not run | 3GPP TS 51.017 V4.2.0 6.3 to 6.6; TS 51.011 |
| `c102230` | Feature `usim` (`lchan` for the channel tests); the test procedures of ETSI TS 102 230-2 clause 6 that a reader can run, with the USIM as the NAA. The generic files of 4.5.2.2 (EFTRANS_1 `6F0A`, EFLF_1 `6F0B`, EFLF_2 `6F0C`, EFCYCLIC `6F0D`, EFTRANS_2 `6F0E`, DFSUBDIR `5FFA` with `4FFA` to `4FFC`, EFBER-TLV_1 `6F0F`, EFBER-TLV_2 `6F10`) come from the personalization ([`profile/examples/ts102230.apdu`](../profile/examples/ts102230.apdu)): their contents (all records; the data objects of the BER-TLV EFs) are read before a test writes its initial conditions and put back after it, the records of the cyclic EFs in PREVIOUS mode so that their order is the same; files that cannot be read back whole make the test skip. On a card with none of them, where ADM may create files in ADF.USIM, the tests create them and delete them after; a card with only some of them is not changed (the tests are skipped). ctest `card_c102230_restore` (`tests/card/check_restore.py`) gives the files of a card other contents and checks that they are there again after the suite, and that a card with one of them missing is left alone. Procedures by SFI use EF.IMSI, EF.LOCI, EF.ECC and EF.CCP2 of the USIM and put their contents back; without EF.CCP2 those parts do not apply. Safe: `c102230_select_fid`, `_select_path`, `_sfi` (6.6.5), `_select_aid` (6.6.6.1), `_lchan_basic`, `_lchan_open` (6.6.8.2, 6.6.8.3), `_status_words` (6.8.3.1), `_challenge` (6.9.1.18, skipped without GET CHALLENGE). Modify: `_transparent`, `_linear_fixed`, `_cyclic` (6.6.3.2), `_status` (6.9.1.2), `_read_binary`, `_update_binary`, `_read_record`, `_update_record`, `_search_record` (procedures 1 to 3), `_increase`, `_deactivate`, `_activate` (6.9.1.3 to 6.9.1.8, 6.9.1.14, 6.9.1.15), `_retrieve_data`, `_set_data`, `_ber_tlv` (6.9.2). Destructive: `_status_pin` (6.8.3.1 steps 18 to 26: PIN1 blocked and unblocked with the PUK). `_transparent` step 10 is checked as the protocol says: over T=1 Le - 1 bytes and `6282`, over T=0 in the TPDU itself the procedure bytes `6C Le-1` or a warning or an error (not `9000`) and no data. Not run: the physical, electrical and protocol tests (6.2 to 6.5), procedure 4 of 6.9.1.7 (T=1 only); under T=0 the steps that depend on Le compare only the start of the response. With the records that 4.5.2.2.3 suggests, step 6 of 6.9.1.7.4 (`02 03`) does not hold: record 1 has `A0 A1 A2` after offset 3 too, so by TS 102 221 11.1.7 the answer is `01 02`, which the test expects | ETSI TS 102 230-2 V17.5.0 clause 6; TS 102 221 |
| `admin` | CREATE FILE, UPDATE and READ BINARY, DELETE FILE with ADM; skipped when the MF does not allow it | TS 102 222 |

The OTA counter is taken from the clock (seconds since 1970), so it is higher
than in earlier runs. A card whose counter is already higher fails `ota`.

## The card description

A text file of `key = value` lines; `#` starts a comment. Hex values without
spaces. Keys that the card does not need can be left out: tests that need them
are skipped or fail. The description of the test profile in `files/` is
[`tests/card/profiles/softsim.conf`](../tests/card/profiles/softsim.conf).

| Key | Value |
|---|---|
| `name` | text for the output |
| `adm` | ADM (key reference `0A`) as sent in VERIFY, 8 bytes |
| `pin1`, `puk1` | PIN1 and its PUK, 8 bytes, digits in ASCII padded with `FF` |
| `pin2`, `puk2` | PIN2 (CHV2) and its PUK, the same way; for suite `c51017` |
| `imsi` | digits; compared with EF.IMSI and the SUPI of the SUCI |
| `iccid` | digits as on the card label (the start is compared) |
| `features` | words, see below |
| `aka` | `milenage` (default) or `tuak` |
| `k` | K, 16 bytes (Tuak: 16 or 32) |
| `opc`, `op` | OPc, or OP from which OPc is calculated (MILENAGE); TOPc for Tuak |
| `res_len`, `tuak_iterations` | Tuak: RES length in bytes (4, 8, 16, 32), number of Keccak iterations |
| `ota_tar` | TAR of the RFM application, 3 bytes |
| `ota_kic`, `ota_kid` | AES keys, 16 bytes |
| `ota_key_index` | key version number in KIc and KID |
| `ota_des_kic`, `ota_des_kid`, `ota_des_key_index` | Triple DES keys (24 bytes for three keys, 16 for two) and their key version, same TAR (feature `ota3des`) |
| `ota_exp_tar` | TAR for the expanded format when the card distinguishes the formats by TAR; default `ota_tar` |
| `ram_tar` | TAR of remote application management (the ISD); default `000000` |
| `ram_kic`, `ram_kid`, `ram_key_index` | Triple DES keys (16 or 24 bytes) of that TAR and their key version (feature `ram`) |
| `isd_aid` | AID of the issuer security domain |
| `scp03_kvn`, `scp03_enc`, `scp03_mac` | SCP03 key version (hex) and keys |
| `scp03_dek` | DEK of that key set, for the keys the `ssd` test sends to a Supplementary Security Domain and the PSK TLS keys of `scp81`; without it these tests are skipped |
| `scp02_kvn`, `scp02_enc`, `scp02_mac`, `scp02_dek` | SCP02 key version (hex) and DES keys of 16 bytes; without `scp02_kvn` the SCP02 test is skipped |
| `suci_priv_a`, `suci_priv_b` | home network private keys of protection schemes A and B, 32 bytes |
| `lchans` | number of logical channels besides the basic one |
| `create_arr` | EF.ARR file and record (3 bytes) for the EF that `admin` creates |
| `ta1` | TA1 of the ATR (1 byte); `atr` checks it if given |
| `cave_a_key` | CSIM: the A-key of CAVE (8 bytes); `csim_ssd_update` needs it |
| `gsm_aka` | SIM: the A3/A8 of RUN GSM ALGORITHM, `milenage` (GSM-MILENAGE), `tuak` or `comp128v1`, `none` for another one (COMP128-2 or -3, an operator's): `gsm_algorithm` is then skipped. Default: `aka` |
| `gsm_k`, `gsm_opc` | SIM: K and OPc of RUN GSM ALGORITHM when they are not those of the USIM (16 bytes each) |
| `gsm_sres` | SIM: the SRES derivation function of GSM-MILENAGE (TS 55.205), `1` (default) or `2` |
| `cave_ssd` | CSIM: SSD_A and SSD_B of CAVE (16 bytes); `csim_cave` and `ruim_cave` need it |
| `csim_aka_k` | CSIM: the root key of the AKA of 3GPP2 (16 bytes); `csim_aka` needs it |
| `csim_res_len` | CSIM: the RES length of that AKA (default 8) |

`features` names what the card has; tests of other features are skipped:
`usim`, `5gs` (DF.5GS), `suci` (SUCI calculation by the USIM, service n°125),
`lchan`, `ota`, `ota3des` (OTA with Triple DES keys), `expanded` (expanded remote
format), `ota_usim` (`ota_tar` bound to ADF.USIM), `chain_reset` (Script Chaining
`11`: the chained context survives a card reset), `bip` (PUSH opens a BIP
channel and a CAT_TP link for remote management, TS 102 226 §9), `ram` (remote application
management), `suspend`, `gp`, `aram` (an ARA-M with the AID `A00000015141434C00`
and a logical channel for it), `ssd` (Supplementary Security Domains of the module
`A000000151535041`; needs `scp03_dek`), `scp81` (PSK TLS key sets and the
administration session parameters of GlobalPlatform Amendment B; needs `scp03_dek`), `eap` (an application with EAP clients, TS 102 310;
`eap_aka` takes the keys of the description for it), `csim` (a CSIM, 3GPP2 C.S0065), `ruim` (an R-UIM on the GSM interface, 3GPP2 C.S0023), `gsm` (a SIM, DF_GSM on the GSM interface, TS 51.011), `javacard` (Java Card applets loaded through the ISD).

## Through PC/SC with the softsim program

[`tests/card/run-pcsc.sh`](../tests/card/run-pcsc.sh) runs the tests with the
`softsim` program as the card in the virtual reader of vsmartcard: pcscd, the
vpcd driver, softsim, then `uicc-test --card "pcsc:Virtual PCD 00 00"`. This is
the path of a physical card, apart from the reader. It needs pcscd and
vsmartcard-vpcd (on Debian: `apt install pcscd vsmartcard-vpcd`); pcscd is
started with `--disable-polkit` when it is not running. ctest runs it as
`card_test_pcsc` and skips it when these are missing.

## Scripts

An APDU script is a test written as the exchange with the card, one step per line.
The scripts in [`tests/scripts`](../tests/scripts) run in ctest (`script_<name>`), each
on a fresh copy of `files/`; those that only send APDUs (`needs usim`, not
`needs sim`) also run against a physical card.

| Step | Meaning |
|---|---|
| `> 00A4 0004 02 3F00 00` | an APDU; the runner does GET RESPONSE and the repeat after `6Cxx` |
| `>> 00A4 0004 02 3F00` | one TPDU as it is |
| `>app 00A4 0804 000002 2FE2 0000` | an APDU through `ss_application_apdu_transact()`, also with extended lengths (sim only) |
| `< 6229 82027821* 9000` | the expected response: data (hex, `*` for any bytes, `XX` for any byte, `#N` for N bytes) and the status word (`x` for any digit; several separated by commas) |
| `ota <APDUs>` | the remote APDUs in a secured SMS-PP packet for the TAR and keys of the description (`ota-sms`: PoR by SMS) |
| `ota-hdr <spi1> <spi2> <kic> <kid> <APDUs>` | the same with these header bytes |
| `smspp <udh> <ud>` | an ENVELOPE (SMS-PP DOWNLOAD) with an SMS-DELIVER: user data header IEs without UDHL in one word (`-` none, `=` empty) and the user data |
| `save <name> <offset> <len>` | bytes of the last response, used later as `$name` |
| `profile sim\|usim <hex>` | TERMINAL PROFILE (class `A0` or `80`), then FETCH and a TERMINAL RESPONSE of success for each proactive command until none is pending |
| `switch`, `case <SW>,...`, `end` | the steps after the case whose SWs match the SW of the last command |
| `reset` | power cycle |
| `restart` | a new context, as after a host restart without RAM (sim only) |
| `poll [n]` | `ss_poll()`, as the host calls it (sim only) |
| `put`, `patch`, `remove` `<file> ...` | write, overwrite part of or delete a file of the profile (sim only) |
| `needs <feature>` or `needs sim` | skip the script without it |
| `level modify` or `level destructive` | skip it without `--modify` / `--destructive` |

`$adm`, `$pin1`, `$puk1`, `$pin2` and `$puk2` stand for the values of the card description. `#` starts
a comment.

## TS 102 230-2

The card for suite `c102230`: [`profile/examples/ts102230.apdu`](../profile/examples/ts102230.apdu),
after `perso.apdu` and before `lock.apdu`: PIN1 and PIN2 `1234` enabled, the required
application files of TS 102 230-2 4.5.2.2 in ADF.USIM with the contents it suggests and
its access rules (in expanded format), and EF.CCP2 (SFI `16`, USIM service n°14) for the
procedures by SFI. Its description is
[`ts102230.conf`](../profile/examples/ts102230.conf); ctest `profile_ts102230` makes the
card and runs the suite on it.

    profile/build.sh build /tmp/t230 profile/perso.apdu profile/examples/ts102230.apdu profile/lock.apdu
    uicc-test --card sim:/tmp/t230 --conf profile/examples/ts102230.conf --modify --destructive c102230

## TS 31.048

The test suite of 3GPP TS 31.048 V5.1.0 (security mechanisms and remote file and
applet management of the (U)SIM application toolkit) comes as test area scripts in its
Annex E, which are ETSI's and not in this repository. [`utils/ts31048.py`](../utils/ts31048.py)
converts them into APDU scripts: for each test area and number the `.ldr`, `.scr` and
`.clr` files in this order, `RST` as a reset with SELECT of the MF (SIM, class `A0`)
or of the USIM by its partial AID, `INI` as `profile`, `CMD` as a TPDU (`>>`) with its
expected data and status words, `SWI` as `switch`/`case`/`end`.

The card: [`profile/examples/ts31048.apdu`](../profile/examples/ts31048.apdu), made by
[`ts31048.py`](../profile/examples/ts31048.py), after `perso.apdu` and before
`lock.apdu`: the key sets of 4.4.1 (DES 1 to 7, Triple DES 9 and 10, DES-ECB 15),
TARs `012345` and `012347` of remote file management without a minimum security level,
`000000` with a checksum, CHV1 `1111` and UNBLOCK CHV1 `33333333` (Annex C.1), and
DF_SIMTEST `0319` with its EFs `6F01` to `6F12` (Annex C.2). Its description is
[`ts31048.conf`](../profile/examples/ts31048.conf).

    sh specs/fetch.sh 31.048               # specs/docs/3gpp/31048-510.zip (V5.1.0)
    ctest -R ts31048                       # tests/ts31048/run.sh
    python3 utils/ts31048.py specs/docs/3gpp/31048-510.zip /tmp/ts31048
    uicc-test --card pcsc --conf profile/examples/ts31048.conf --modify /tmp/ts31048/usim_rfm_ucc_inpt_1.apdu

`ctest ts31048` runs each script on a fresh copy of the card and compares the result
with [`tests/ts31048/expected.txt`](../tests/ts31048/expected.txt) (the number of
scripts, the result of each) and the checks that fail, by script line and status word,
with [`tests/ts31048/steps.txt`](../tests/ts31048/steps.txt), so that another failing
step does not pass for the expected one; it is skipped without the archive.
`fetch.sh` takes the archive of V5.1.0 by its name (`31048-510.zip`), the version the
expectations are for. Results:

| Test areas | Scripts | Result |
|---|---|---|
| RFM_SCC_INPT, RFM_SCC_OUPT, RFM_SRB_CMDS, RFM_UCC_INPT, RFM_UCC_OUPT, RFM_URB_CMDS (remote file management) | 6 | pass |
| SEC_SPP_* (SMS-PP: counters, checksums, ciphering with DES, Triple DES and DES-ECB, MSL), SEC_SCB_* (Cell Broadcast) | 26 | pass, except SEC_SPP_SMR below |
| RFM_SRP_SMSP, RFM_URP_SMSP, SEC_SPP_SMR, RAM_SRP_SMSP (response packets) | 6 | pass but for the cases of a sender the card cannot authenticate: a wrong checksum, an unknown TAR, below the MSL without a checksum. Release 5 expects a response packet with the error; TS 102 225 4.1 allows it or none; TS 31.115 4.2 (Release 17) requires none for SMS, and the card discards the packet |
| ANA_INS_LOAD, RAM_RAB_CMDS, RAM_RAB_MNGT, RAM_RCC_INPT, RAM_RCC_STRC (remote applet management with the test applets of `sim.toolkit` and `sim.access`) | 10 | pass |
| ANA_INS_INMS (INSTALL parameters, menus, priorities, timers of the test applets) | 2 | pass but for an INSTALL without the non volatile data limit ('C8'): mandatory in Release 5, present only when needed in TS 102 226 8.2.1.3.2 (Release 17), so the applet is installed |
| ANA_RAM_CMDS (the security of remote applet management) | 2 | pass but for the unauthenticated senders above and an INSTALL whose SIM file access and toolkit parameters ask for the access domain '01' (APDU access mechanism of Release 5), reserved in TS 102 226 8.2.1.3.2.5.1 (Release 17), which the card refuses as that clause requires; the commands with that applet fail with it |

## Adding a test

A test is a `void t_<name>(void)` in one of the `tests/card/t_*.c` files and a
line in [`suites.def`](../tests/card/suites.def) with its suite, level and the
feature it needs. `tx("00A4 0004 02 3F00 00")` sends an APDU (format string,
hex with spaces); the data is in `rsp[]`, `rsp_len`. `CHECK()` marks the test
failed and goes on, `REQUIRE()` ends it, `skip()` ends it as skipped. Status
words that the specifications leave open (for example `9000` or `63CX` for
VERIFY without data) are accepted in each allowed form, so that cards of
other makers pass.
