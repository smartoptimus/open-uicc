# Architecture

The code view, for people changing this library.

## Build targets

| Target | Sources | Role |
|---|---|---|
| `uicc` | [`src/softsim/uicc/`](../src/softsim/uicc) | The card: APDU codec + dispatch, filesystem, PIN, authentication glue, CAT, OTA, applications + GlobalPlatform ISD + SCP03 and SCP02 (`applet.c`, `gp_isd.c`, `scp03.c`, `scp02.c`), the ARA (`ara.c`), the EAP clients of TS 102 310 (`uicc_eap.c`), the CSIM of 3GPP2 C.S0065 (`uicc_csim.c`) with OTASP and OTAPA of C.S0016 (`uicc_csim_otasp.c`) 3G packet data (`uicc_csim_3gpd.c`), the PUZL (`uicc_csim_puzl.c`), the system tag lists (`uicc_csim_lists.c`), MMS and MMSS (`uicc_csim_mms.c`), BCMCS, application authentication and LCS (`uicc_csim_services.c`), the R-UIM of C.S0023 on the GSM interface (class `A0`, TS 51.011) (`uicc_2g.c`) |
| `milenage` | [`src/softsim/milenage/`](../src/softsim/milenage) | MILENAGE f1–f5* (TS 35.206, `ss_milenage.c`) and the USIM side of AKA with the SQN check of TS 33.102 Annex C (`ss_milenage_usim.c`); Tuak (`ss_tuak.c`); CAVE of 3GPP2 S.S0053 (`ss_cave.c`); the SHA-1 based AKA functions of S.S0055 (with f0 and f3 for other family keys) and UMAC of S.S0078 (`ss_aka3gpp2.c`), also as the algorithm `SS_AKA_3GPP2` of the USIM check; ESP_AES of S.S0055 2.3.2.2 (`ss_esp.c`) |
| `crypto` | [`src/softsim/crypto/`](../src/softsim/crypto) | AES-128/192/256 bit-sliced in constant time, CBC, CMAC; DES and Triple DES (S-box lookups that read every entry), CBC, ECB; SHA-1, HMAC-SHA-1 and the FIPS 186-2 generator of EAP-SIM/AKA (`ss_sha1.c`); modular exponentiation, multiplication and inverse up to 1024 bits for the OTASP key exchanges, Montgomery multiplication with the same steps for any value (`ss_bn.c`); MD5 (`ss_md5.c`); constant time comparison |
| `storage` | [`src/softsim/`](../src/softsim) | Persistence: `storage.c` (hex text, or raw bytes with `CONFIG_COMPACT_STORAGE`), plus the default POSIX port `fs.c` unless `CONFIG_NO_DEFAULT_IMPL` |
| `utils` (`CONFIG_USE_UTILS`) | [`utils/`](../utils) | Profile decoding and provisioning — off the spec path |
| `softsim` (exe, skipped by `CONFIG_BUILD_LIB_ONLY`) | [`src/softsim/main.c`](../src/softsim/main.c) | vsmartcard/VPCD TCP host (port `0x8C7B`), demo only |

Static archives with no declared interdependencies — link order matters:
`uicc milenage crypto storage [utils]` ([`src/softsim/CMakeLists.txt`](../src/softsim/CMakeLists.txt)).

### Naming traps

- Two `fs.c`: [`src/softsim/uicc/fs.c`](../src/softsim/uicc/fs.c) is the **card**
  filesystem (select, records, EF.ARR lookup); [`src/softsim/fs.c`](../src/softsim/fs.c)
  is the default POSIX implementation of the `ss_f*` **host port** declared in
  [`fs.h`](../include/open-uicc/softsim/fs.h).
- `softsim` the *executable* is `main.c`; the *API implementation* is
  [`src/softsim/uicc/softsim.c`](../src/softsim/uicc/softsim.c), inside lib `uicc`.

## Core state

One [`struct ss_context`](../src/softsim/uicc/context.h) per card:

```
ss_context
├── lchan: ss_lchan                the one and only logical channel (uicc_lchan.h)
│   ├── pin_verified[32]           bitmap indexed by key reference.
│   │                              Read only through uicc_pin.c; setup_ctx_from_tar is
│   │                              the one sanctioned direct writer.
│   ├── fs_path                    selected path as a list of ss_file, MF first
│   ├── adf_path                   last selected ADF
│   ├── current_record             record pointer for record-oriented EFs
│   └── last_apdu (+ keep flag)    backing store for GET RESPONSE
├── proactive: ss_proactive_ctx    TERMINAL PROFILE, pending FETCH data, SMS RX/TX,
│                                  REFRESH state (proactive.h)
├── fs_chg_filelist                changed-file accumulator, 2000 B = 100 × 20-byte
│                                  paths (fs_chg.h); feeds REFRESH
├── fs_chg_record / fs_chg_is_borrowed
└── is_suspended
```

[`struct ss_apdu`](../src/softsim/uicc/apdu.h): fixed `cmd[256]`/`rsp[256]`, `lc`
*includes the Le byte* for case-4 commands (and may exceed that in remote commands),
`processed_bytes` tells the dispatcher how much of a multi-command buffer was consumed.

Two constructors in `softsim.c`: `ss_new_ctx()` for the terminal-facing card and
`ss_new_reporting_ctx()` for the throwaway [OTA context](#the-rfm-inner-context).

## APDU flow

`ss_transact()` / `ss_application_apdu_transact()`
([`softsim.c`](../src/softsim/uicc/softsim.c)) → `apdu_transact()`:

1. CLA checks: secure-messaging bits → `6882`, unknown CLA → `6E00`.
2. GET RESPONSE is special-cased before the table — it needs `lchan->last_apdu`.
3. `ss_command_match()` on `(cla & cla_mask, ins)` against the table in
   [`command.c`](../src/softsim/uicc/command.c); no match → `6D00`.
4. The handler runs after command-case validation; pending proactive data rewrites a
   successful SW to `91xx`.
5. On an unsuccessful SW (except `6Cxx`) the previously selected path is restored from
   a backup taken before dispatch (`softsim.c`, search `backup_path`).

## Storage stack

```
uicc/fs.c ── ss_storage_* ── storage.c ── ss_f* ── fs.c or own port ── host
(card FS)    (storage.h)     (hex/raw)     (fs.h)
```

On the host side of the backend, a DF is a directory and an EF is two entries:
`<fid>` (content) and `<fid>.def` (the FCP). `storage.c` writes both as ASCII hex
text, or as raw bytes with `CONFIG_COMPACT_STORAGE`. Paths are `%04x` per hop (`%08x` for 32-bit
FIDs), rooted at `storage_path`; `CONFIG_ALT_FILE_SEPARATOR` swaps `/` for `_`
(flat, directory-less stores).

Proprietary files (byte layouts, defaults and access in [configuration.md](configuration.md)). The
`a0xx`/`a1xx` files have 16-bit FIDs and can be selected; read access follows EF.ARR
record 6, or record 7 for the secret files `a001`/`a003`/`a004`/`a008`; only `5f100001` and `a1df1d01` use 32-bit FIDs, unreachable by SELECT:

| FID | Content | Layout reference |
|---|---|---|
| `a001` | K (16 B), OP or OPc (16 B), flag (1 B; `01` = OP, derive OPc) | `get_key_data()` in [`uicc_auth.c`](../src/softsim/uicc/uicc_auth.c) |
| `a003` | PIN records: state + retry counters | [`uicc_pin.c`](../src/softsim/uicc/uicc_pin.c) |
| `a004` | OTA key records: `TAR(3) MSL(1) KIc-ind(1) KID-ind(1) KIc-alg(1) KIc-len(1) KIc(32) KID-alg(1) KID-len(1) KID(32)`, or the earlier `TAR MSL KIc-ind KID-ind KIc(16) KID(16)` with AES-128. MSL is coded like SPI1 and checked field by field (TS 102 226 8.2.1.3.2.4.2); the shipped `16` asks for CC, ciphering and a counter higher than the stored one | header comment in [`uicc_remote_cmd.c`](../src/softsim/uicc/uicc_remote_cmd.c) |
| `a005` | OTA counters: 5-byte CNTR per TAR | `get_cntr_from_tar()` in `uicc_remote_cmd.c` |
| `a006` | GlobalPlatform card life cycle state (1 B) + 3 B RFU | `ss_gp_card_lifecycle()` in [`gp_isd.c`](../src/softsim/uicc/gp_isd.c) |
| `a007` | application registry, 40-byte records: `AID-len AID(16) module-AID-len module-AID(16) life-cycle privileges(3) RFU(2)` | `struct ss_applet_instance` in [`applet.h`](../src/softsim/uicc/applet.h) |
| `a008` | Key sets of the ISD, 101-byte records: `KVN keys seq-counter(3) K-ENC(32) K-MAC(32) K-DEK(32)`; keys 16/24/32 for AES (SCP03), `90` for DES (SCP02) | `struct keyset_rec` in `gp_isd.c` |
| `a009` | optional, transparent: the state stored by SUSPEND UICC (channels, PIN status, applications, resume token) | `uicc_suspend.c` |
| `a100`–`a11f`, `a120` | 32 SEQ buckets (8 B big-endian each) + delta | `get_seq_data()` in `uicc_auth.c` |
| `a1df1d01` | DF name (AID) → FID table, 18-byte records | [`df_name.c`](../src/softsim/uicc/df_name.c) |
| `5f100001` | per-DF SFI→FID registry, 31 × 2-byte records, record index = SFI | [`sfi.c`](../src/softsim/uicc/sfi.c) |

Quirk: every `0xa1xx` file resolves to the single `a100.def`
(`borrows_def()` in [`storage.c`](../src/softsim/storage.c)).

### Transactions

`ss_storage_begin()`, `ss_storage_commit()` and `ss_storage_abort()`
([`storage.h`](../include/open-uicc/softsim/storage.h)) make a group of changes all or
nothing, also over a power loss. `storage.c` keeps an undo journal, `<storage>/journal`:
before a write, a length change or a new file, the old bytes (or the old length, or
the name of the new file) are appended to the journal as a record with a CRC-32, and
the journal is closed before the change starts. Commit deletes the journal. Abort, and
recovery at each reset (`ss_reset()` calls `ss_storage_recover()`), undo the whole
records from the last to the first and then delete the journal; a torn record at the
end belongs to a change that never started, and undoing twice gives the same result, so
a power loss during recovery is harmless. Deleting a file, a new directory and a new
FCP are refused inside a transaction (`-EBUSY`); a change whose record does not fit in
`SS_STORAGE_JOURNAL_MAX` stored bytes is refused (`-ENOSPC`) and the transaction stays
open.

Unless built with `CONFIG_DISABLE_ATOMIC_WRITES`, a write outside a transaction is a
transaction of its own: UPDATE BINARY, UPDATE RECORD, a PIN counter, an SQN bucket are
written whole or not at all. Pushing a record of a cyclic EF moves all records in one
transaction, and the content management commands of the ISD (PUT KEY, INSTALL, DELETE,
SET STATUS) change their records in one transaction that is taken back when the command
fails. A PIN counter is stored, and the store finished, before the PIN is compared, so
undoing never gives back a try.

## The RFM inner context

`run_script()` ([`uicc_remote_cmd.c`](../src/softsim/uicc/uicc_remote_cmd.c)) looks at
the first byte of the secured data (TS 102 226 5.3): `AA`/`AE` is the expanded format,
anything else the compact one. Both execute the commands on a second context from
`ss_new_reporting_ctx()`, which *borrows* the outer context's `fs_chg_filelist`
(`fs_chg_is_borrowed`). File changes recorded there surface later as a REFRESH
proactive command ([`uicc_refresh.c`](../src/softsim/uicc/uicc_refresh.c) ←
[`fs_chg.c`](../src/softsim/uicc/fs_chg.c)). The inner context starts with the MF
selected, or the ADF the TAR is bound to in EF `a00e` (without the file, the ADF of the
USIM for TARs `B00010`–`B0001F`), and ADM1 verified.

For TAR `000000` or `B20100` (remote application management) the inner context selects the ISD
and sets `remote_admin`; `ss_gp_isd_process()` then treats the commands as protected,
as in a secure channel session with C-MAC, since the OTA layer checked the packet
(a cryptographic checksum is required). PUT KEY takes the static DEK of the key set
whose keys change. With a KVN `01`–`0F` in its data PUT KEY works on the OTA key sets
of EF `a00f` (TS 102 226 §8.2.1.5): a new key set is ciphered with the DEK of the key
version of the command packet (`ss_ota_packet_kvn()`), new keys of a key set with its
own DEK. In a secure channel session the keys come under the DEK of the session.
INITIALIZE UPDATE with the KVN of an OTA key set of three two-key Triple DES keys (and
no `a008` key set of that KVN) opens SCP02 with them (`initialize_update_ota()`); the
key set's own sequence counter counts its sessions.

The inner context normally ends with the script. It is kept in the outer context
(`remote_chain`, with its TAR) in two cases: a Script Chaining TLV `01` or `02`, until
the next script of the same TAR, and a compact RAM script that leaves a LOAD sequence
open, until the last LOAD. `ss_reset()` and `ss_free_ctx()` of the outer context drop it.
A chain of remote file management that began with `11` is also written to EF `a010`
at the end of each script (current file, active ADF, current record, tag pointer,
verified PINs); after a reset the next script of the TAR with `02` or `03` builds the
inner context again from it (`chain_load()`: a new command session context, then
`ss_uicc_lchan_restore()` and the PIN status).

Immediate and Error Actions put their proactive command into the outer context with
`ss_proactive_put()`, unless a proactive session is already running there.

## The CAT Runtime Environment

[`cat_re.c`](../src/softsim/uicc/cat_re.c) is the toolkit framework of TS 102 241 §6
for native applications (and later a virtual machine). The registry is EF `a00c`,
one record per record of the application registry `a007`, written by INSTALL from the
toolkit parameters and by the applications through
[`toolkit.h`](../include/open-uicc/softsim/toolkit.h). Events come from
`ss_uicc_cat_cmd_term_profile()` (PROFILE_DOWNLOAD), `ss_uicc_cat_cmd_envelope()`
(every template but SMS-PP: menu selection, timer expiration, event download, call
control, terminal applications, unrecognized), and from the hooks around each APDU in
`apdu_transact()` (FIRST_COMMAND_AFTER_ATR, STATUS, TERMINAL CAPABILITY,
EXTERNAL_FILE_UPDATE, APPLICATION_DESELECT). The inner context of remote commands
(`remote_parent` set) collects the updates of a command string for
REMOTE_FILE_UPDATE, which `ss_uicc_remote_cmd_receive()` triggers at its end. An
application's proactive command goes into the one proactive slot with `term_resp()` as
its handler, which notes channels opened and closed and calls the application's
callback. `ss_cat_re_poll()` (after each event, after each TERMINAL RESPONSE, from
`ss_proactive_poll()`) sends the system commands when the slot is free and then
triggers PROACTIVE_HANDLER_AVAILABLE, cycling through applications of equal priority.

The (U)SAT framework of TS 31.130 §6.2 sits on top of it. A secured packet whose TAR
belongs to a toolkit application (the TARs of INSTALL in `a00c`) is checked against
the application's MSL and the key sets of `a00f` in `find_keys()`; `run_app()` in
[`uicc_remote_cmd.c`](../src/softsim/uicc/uicc_remote_cmd.c) then triggers
FORMATTED_SMS_PP_ENV through `ss_cat_re_formatted()` with an ENVELOPE in which the
command packet is in clear and `ss_tk_secured_data()` gives the application data; what
the application posts becomes the additional response data of the response packet. A
short message without a command packet goes, single or reassembled
(`ss_uicc_sms_rx_ex()`: 8-bit or UCS2 parts, the TPDU of the last part without the
concatenation IEs), to the applications registered to UNFORMATTED_SMS_PP_ENV; without
such an application it is refused as before. Cell Broadcast download
(`cb_download()` in [`uicc_cat.c`](../src/softsim/uicc/uicc_cat.c)) collects the
pages of a message; message identifiers `1080`–`109F` carry a command packet
(TS 31.115 §5, `ss_uicc_remote_cmd_receive_cb()`, no response packet) for
FORMATTED_SMS_CB or remote management, the others go to UNFORMATTED_SMS_CB. MO SHORT
MESSAGE CONTROL goes to its one application like call control. A successful UPDATE
RECORD of EF.SMS (under DF.TELECOM or an ADF) with record status `03` (to be read)
calls `ss_uicc_cat_sms_update()`: the record becomes the device identities (record
number, status), address, SMS TPDU and AID objects; a command packet goes, without a
response packet, to FORMATTED_SMS_PP_UPD of the application owning its TAR, other
messages to UNFORMATTED_SMS_PP_UPD.

Service identifiers (TS 102 241 §6.2, §6.4): INSTALL gives an application a maximum
number of services, kept with the identifiers allocated to it in EF `a011`;
`ss_tk_allocate_service_identifier()` hands out the free identifiers 0 to 7 of the
card. DECLARE SERVICE is refused for an identifier that is not the application's; its
TERMINAL RESPONSE (successful) adds or deletes the service in `service_owner` for the
card session, SET UP EVENT LIST then has the local connection event, and EVENT
DOWNLOAD (local connection) goes only to the application that declared the service of
its service record.

POLL INTERVAL NEGOTIATION (TS 102 223 §7.5.22) triggers the registered applications
without a proactive handler, then `poll_negotiated()` answers with the Call
control/Poll Interval Negotiation result (tag `11`): "Modified" with the Duration of
the shortest interval the applications registered to STATUS ask for, if it is shorter
than the proposal, else "Accepted" (TS 102 241 §6.2: longer requests are ignored).
The answer is the interval in use; no POLL INTERVAL follows for it.

Not covered: the USSD events and EVENT_MEMORY_FAILURE (registration answers
`-ENOTSUP`).

## File views

[`fileview.c`](../src/softsim/uicc/fileview.c) keeps the access domains of the
applications in EF `a00d` (from INSTALL) and gives views. A view runs the commands of
TS 102 221/102 222 on a context of its own whose `access_domain` is set; `sc_satisfied()`
in [`access.c`](../src/softsim/uicc/access.c) then decides with the access domain in
place of the PIN states. After each SELECT the view checks that its path stays in its
file system and goes back otherwise. RETRIEVE DATA and SET DATA of BER-TLV EFs
(`ss_fv_retrieve_data()`, `ss_fv_set_data()`, first and next blocks) keep their tag
pointer in the view's channel, apart from the terminal's.

## Testing

**Golden transcripts.** Most suites run a plain-C `main()`, redirect stdout, and
compare it with `diff` against a committed `.ok` file. Consequence:
changing log output breaks goldens; the fix is regenerate, review the diff, commit.
`BUILD_TESTING` changes the build: it adds `log.c` to lib `uicc` and defines
`CONFIG_USE_LOGS` ([`src/softsim/uicc/CMakeLists.txt`](../src/softsim/uicc/CMakeLists.txt))
and force-defines `CONFIG_USE_SYSTEM_HEAP` ([root `CMakeLists.txt`](../CMakeLists.txt)).
Tests never build when the repo is consumed via `add_subdirectory` (project-name gate).

| Suite(s) | Covers |
|---|---|
| `card` (`uicc-test`) | The card as a terminal and the home network see it: files, PINs, AKA with resynchronisation, logical channels, SUCI, CAT, OTA, SUSPEND, SCP03, SCP02; in process and over PC/SC with the `softsim` program ([card-tests.md](card-tests.md)); also against physical cards |
| `scripts/*.apdu` | APDU scripts run by `uicc-test`, one ctest each (`script_<name>`): SELECT/STATUS, read and record limits, access conditions, GET RESPONSE on T=0, the application entry point with extended lengths, modem start-up, PIN state, CREATE FILE templates, SMS-PP and OTA headers, REFRESH flows, SUSPEND |
| `core` | APDU parser cases, BER-TLV depth and random input, FCP helpers |
| `base` | Lists, hex and integer helpers, status words, BER-TLV, TLV8 |
| `atr` | The default ATR; interface bytes from EF `a016` (TA1 `96`, T=0 alone without TCK, T=0/T=1/T=15 with the TB of T=15, an `FF` interface byte, contents that are not valid); PPS with the speeds of TS 102 221 and TA1, a Di above TA1, a protocol not offered, a wrong PCK, PPS2 and PPS3 |
| `auth_consts` | MILENAGE with constants of the operator in `a014` (c1..c5, r1..r5 with rotations that are no multiple of a byte): the AUTN of another implementation refused with the standard constants and accepted with those of the file, RES, CK and IK as expected |
| `ara` | The ARA of GlobalPlatform Secure Element Access Control v1.1 against a host written in Python from the specification: GET DATA [Config], [Refresh tag], [All] and [Next] in parts, [Specific], `6984` when the rules change during a retrieval; INSTALL [for personalization] and STORE DATA in an SCP02 session: store with the overwrite of table 5-3 and an unknown data object left out (`6382`), wrong codings, a rule over several commands and with Block-DO over two sessions, the four forms of Command-Delete, Get, Get-All, Get-Next with and without Block-DO, Get-Device-Config with two enforcers; ARA-Cs: refused until registered, registration, conflict `6A89`, consolidated rules, STORE DATA on the channel of an ARA-C allowed by its install parameter, DELETE of an ARA-C; rules in the form of Android's carrier privileges (the example of source.android.com, a SHA-256 hash, PERM-AR-DO added and deleted, wrong codings); the rules after a reset |
| `csim` | The CSIM against a network written in Python from 3GPP2 S.S0053, C.S0023, C.S0004 and C.S0005 (its CAVE checked first with the vectors of S.S0053 3.1): RUN CAVE with those vectors, AUTH_DATA from IMSI_S1 and dialled digits, the unique challenge, GENERATE KEY/VPM from the saved registers, the SSD update with its order and a wrong AUTHBS, STORE ESN_MEID_ME, the UIMID for EF.USGIND bit 1; 3G ACCESS AKA and EAP AKA with S.S0055 (its functions and UMAC checked first with the vectors of S.S0055 4.2 and S.S0078 4.2): RES, CK, IK, AUTS, a wrong MAC-A, CONFIRM_KEYS and EF.3GCIK, UMAC GENERATION, service 16; OTASP and OTAPA of C.S0016 (the network side computed in Python, the card's X known from the test's random bytes): the key exchanges of A_KEY_P_REV 2 to 8 and their MS_RESULT, the A-key, root key and SSD at COMMIT seen in CAVE and AKA, the SSD update and re-authentication of bit 3, the service keys (EAP AKA with the new WLAN root key), the secure mode with ESP_AES and FRESH, VALIDATE (SPC, SPASM with AUTH_OTAPA), the locks, CONFIGURATION and DOWNLOAD of the NAM and PRL blocks and the EFs after COMMIT, the CRC and the errors of the PRL segments; the 3GPD blocks (configuration, the NAI tables after COMMIT, the capability checks, the secrets in the secure mode) and COMPUTE IP AUTHENTICATION (CHAP, HRPD, the Mobile IP sequence with chained blocks) against MD5 of Python; the system tag lists with their CRC and a change of list; the PUZL: insert in segments, update, delete, priority, flags, the list after COMMIT; the MMS URIs of EF.MMSICP; MMSS mode, MLPL and MSPL; BCMCS against TK, SK, the SRTP key derivation and EHMAC-SHA-1 written in Python (EHMAC checked first with the vectors of S.S0078-A), the BAKs in use and delivered; APPLICATION AUTHENTICATION against hmac and hashlib; S-SAFE and the TLS commands of LCS against the TLS 1.0 PRF of Python; PIN1, a reset, the commands outside the CSIM |
| `ruim` | The R-UIM of C.S0023 on the GSM interface (class `A0`), its answers from TS 51.011 9.2.1, 9.4 and C.S0023 2.6 in Python and the profile's files, CAVE from the `csim` vectors: SELECT of the MF, DF_CDMA, EFs with GET RESPONSE after `9FXX`, the selection rules (children, parent, DFs next to the current one, the ADFs hidden), STATUS, READ and UPDATE BINARY and RECORD, SEEK of both types, INCREASE, INVALIDATE, the access conditions of the EF responses from EF.ARR, the CHV commands (CHV1 disabled and enabled, blocked and unblocked, the counters in STATUS), SLEEP; after a reset with CHV1 enabled the cdma2000 commands from DF_CDMA: RUN CAVE with the vector of S.S0053, GENERATE KEY/VPM, the SSD update with a wrong AUTHBS (`9804`), MMD requests, the commands outside DF_CDMA (`9804`) |
| `eap` | The EAP clients of the ISIM (TS 102 310) against an EAP server written in Python from RFC 4186, 4187 and 9048 (its MILENAGE, FIPS 186-2 generator, KDF of TS 33.402 and PRF' checked first with the vectors of TS 35.208 set 19, RFC 4186 Appendix A and RFC 9048 Appendix D): EAP-AKA with identity requests and AT_CHECKCODE, encrypted pseudonym and re-authentication identity, a protected notification, EF.EAPKEYS, EF.EAPSTATUS, EF.CurID, EF.Ps, EF.ReID; fast re-authentication, AT_COUNTER_TOO_SMALL, wrong AT_MAC, wrong MAC in AUTN, AT_AUTS, AT_BIDDING, EAP-Failure, packets silently ignored; EAP-AKA' with KDF negotiation and the AMF separation bit; ODD AUTHENTICATE in blocks with retransmission; EAP-SIM with three RANDs and fast re-authentication, also after a card reset |
| `auth_xor` | The test algorithm of TS 34.108 on the ISIM (RES of 8 bytes, the same vector twice, resynchronisation on AMF `FFFF`, a wrong MAC) and MILENAGE with the SQN unchecked on the USIM (a replay and a jump beyond the delta accepted); values from other implementations |
| `isim_keys` | K and OPc of the ISIM in `a012` and its SQN in `a013`: test set 1 of TS 35.207 answered by the ISIM, the same vector again a synchronisation failure, the USIM (K of `a001`) refusing the MAC |
| `se_access` | Access rules referenced by SE ID: EFs of ADF.USIM and the MF with different EF.ARR records for SE00 and SE01, the rule following ENABLE/DISABLE PIN while the file stays selected, an active application or none, an EF without a rule for SE00 |
| `fs_unit` | Access rule evaluation, loading rules from EF.ARR, a path not rooted at the MF, CREATE FILE cleanup, the REFRESH file list |
| `storage_rw`, `storage_faults` | Storage layer in both encodings; the storage root and write failures through the weak port functions |
| `storage_tx` | Transactions: abort and commit of writes, lengths and new files, what is refused while one is open, a full journal; a power loss at every change of an operation (a transaction over two files, one write, a cyclic record, lengths and a new file) gives the state before or after it, also with a second power loss at every point of the recovery |
| `cat_core`, `refresh_soak` | COMPREHENSION-TLV, the proactive channel; REFRESH with long file lists and a random soak |
| `sms_codec`, `sms_tpdu` | TPDUs (all types), the send queue, concatenation |
| `ota_crypto`, `ota_security`, `ota_spi` | OTA padding and checksum helpers, the DES CBC MAC, CRC 16 and CRC 32 against TS 102 225 annex B; security levels, counters, SPI combinations |
| `ota_des` | Packets with Triple DES (three and two keys), DES and DES-ECB, the algorithm of the key, CRC 16 and CRC 32; refused codings. Packets and expected response packets come from [`gen_vectors.py`](../tests/ota_des/gen_vectors.py) with another DES implementation; the card must answer them byte for byte |
| `ota_expanded` | Remote scripts of TS 102 226: the expanded format (definite and indefinite), R-APDUs kept, Le, errors, Bad format TLVs, Immediate and Error Actions with FETCH of their proactive commands, EF.RMA, Script Chaining (also `11` across card resets, with the file context and PIN1 kept); remote application management on the ISD in both formats (GET STATUS, PUT KEY, a load file over three compact scripts, INSTALL, DELETE); PUT KEY of OTA key sets (new KIc and KID of a Triple DES key set and a packet with them, a new AES key set under an AES DEK and a packet with it, a wrong KCV, an AES key under a Triple DES DEK, a KVN in use). Packets and expected responses from [`gen_vectors.py`](../tests/ota_expanded/gen_vectors.py) with other Triple DES, AES and CMAC implementations, byte for byte |
| `usat_events` | The (U)SAT events of TS 31.130 with two native toolkit applications: registration rules (no formatted event without a TAR, one application for MO SM control), a formatted SMS-PP for an application's TAR with its posted response in the response packet, below the MSL, for a TAR nobody has; unformatted SMS-PP single and in two parts; Cell Broadcast of one and two pages and a secured one (message identifier `1080`); MO SHORT MESSAGE CONTROL; formatted and unformatted short messages stored by UPDATE RECORD of EF.SMS, and one already read; service identifiers within the maximum of INSTALL, DECLARE SERVICE refused for another identifier, SET UP EVENT LIST with the local connection event, EVENT DOWNLOAD (local connection) for the declaring application only. Packets from [`gen_vectors.py`](../tests/usat_events/gen_vectors.py) with another Triple DES implementation |
| `cat_re` | The CAT Runtime Environment with two native toolkit applications installed by the ISD: registration at installation, SET UP MENU (EF.SUME title, Menu Entries' list, help, next actions), SET UP EVENT LIST, POLL INTERVAL, menu selection with and without help, proactive commands with their TERMINAL RESPONSE and the commands refused, timer expiration, an unrecognized ENVELOPE with a posted response, event download, STATUS, EXTERNAL_FILE_UPDATE, POLL INTERVAL NEGOTIATION answered "Modified" and "Accepted", PROACTIVE_HANDLER_AVAILABLE, DELETE |
| `fileview` | File views of applications installed with access parameters: the UICC access mechanism with and without ALWAYS, full access, no access, the SIM access domain, views confined to their file system, rules applied with the access domain and not the PIN states, RETRIEVE DATA and SET DATA of a BER-TLV EF (a set in two blocks, an object larger than the file, an unknown tag), an AdminFileView, DELETE |
| `sms_off` | Only with `CONFIG_DISABLE_SMS`: the card still works, SMS-PP DOWNLOAD answered `6F00` (TS 31.111 7.1.1.1), the reason in the log, no OTA AES linked |
| `crypto`, `ecies`, `tuak` | Crypto, ECIES and Tuak known answer tests |
| `scp03`, `applet` | SCP03 card side against RFC 4493 and pySim's `test_globalplatform.py` sessions; ISD and native applications (skipped with `CONFIG_DISABLE_GP`) |
| `scp02` | An SCP02 session (levels `03` and `01`, C-MAC and C-DECRYPTION, PUT KEY of a DES key set and a session with it, the sequence counter, a wrong C-MAC, a wrong host cryptogram, R-MAC refused) against a host made by [`gen_vectors.py`](../tests/scp02/gen_vectors.py) with another DES implementation |
| `scp02_ota` | SCP02 on OTA key set 6 of EF `a00f` (KIc, KID, KIK as ENC, MAC, DEK), PUT KEY of its KIc in the session, a session with the new key and the counter of the key set, an AES key set and a missing one refused; vectors from `gen_vectors.py ota` |
| `suspend_state` | The state stored by SUSPEND UICC: restored after a reset (RAM kept) and from EF A009 after a new context (RAM lost) |
| `pin_tearing` | PIN retry counter written before the comparison, with a simulated power cut (`--wrap=ss_fs_write_file_record`) |
| `secret_scrub` | Linux only: wraps `free()`; no freed block holds K, OPc, the OTA keys or an SCP03 key, in bytes or as hex text |
| `profile` | Personalization strings and writing them into the tree (with `CONFIG_USE_UTILS`) |
| `profile_tree_check` | `utils/tree.py check`: FCPs, content sizes, SFI tables, access rule references of `files/` |
| `profile_clone` | The master card and its image (the same bytes each time, a changed image refused), two cards made from it with their own values, the card tests on each; a wrong ICCID check digit refused |

**Interactive rig.** The `softsim` executable speaks VPCD; through pcscd it is a card
in the reader "Virtual PCD 00 00" for any PC/SC tool: `uicc-test --card pcsc` with the
APDU scripts of [`tests/scripts`](../tests/scripts), pcsc-tools, or pySim-shell.
[`utils/tree.py`](../utils/tree.py) lists the profile tree (`list`), checks it
(`check`) and renders it as C arrays (`c-array`). [`utils/image.py`](../utils/image.py)
packs a card as an image and makes cards from it.
