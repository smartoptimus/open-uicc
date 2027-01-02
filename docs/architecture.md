# Architecture

The code view, for people changing this library.

## Build targets

| Target | Sources | Role |
|---|---|---|
| `uicc` | [`src/softsim/uicc/`](../src/softsim/uicc) | The card: APDU codec + dispatch, filesystem, PIN, authentication glue, CAT, OTA, the card's own BIP channel with CAT_TP for remote management (`bip.c`, `cattp.c`), SCP81 administration sessions over HTTP with PSK TLS 1.2 (`scp81.c`, `tls.c`), applications + GlobalPlatform ISD + SCP03 and SCP02 (`applet.c`, `gp_isd.c`, `scp03.c`, `scp02.c`), the ARA (`ara.c`), the EAP clients of TS 102 310 (`uicc_eap.c`), the CSIM of 3GPP2 C.S0065 (`uicc_csim.c`) with OTASP and OTAPA of C.S0016 (`uicc_csim_otasp.c`) 3G packet data (`uicc_csim_3gpd.c`), the PUZL (`uicc_csim_puzl.c`), the system tag lists (`uicc_csim_lists.c`), MMS and MMSS (`uicc_csim_mms.c`), BCMCS, application authentication and LCS (`uicc_csim_services.c`), the R-UIM of C.S0023 on the GSM interface (class `A0`, TS 51.011) (`uicc_2g.c`) |
| `jcvm` | [`src/softsim/jcvm/`](../src/softsim/jcvm) | The Java Card virtual machine and runtime environment on the card applications of `applet.c`: CAP components (`jc_cap.c`), packages, classes and token linking (`jc_link.c`), objects, transient memory, transactions and garbage collection (`jc_heap.c`), the heap and the load files in storage (`jc_store.c`), the interpreter with the firewall (`jc_interp.c`), the API in C bound by name to the tokens of the export files (`jc_native.c`, `jc_api_tables.c` made by `utils/jc_exp2c.py`, `jc_lang.c`, `jc_framework.c`, `jc_apdu.c` with extended length and `javacardx.apdu.util`; Java Card RMI and `javacard.framework.service` in `jc_service.c`; `javacard.security` and `javacardx.crypto` in `jc_keys.c`, `jc_curves.c`, `jc_engines.c`, `jc_cipher.c`, `jc_sign.c`; the file access API of TS 102 241 in `jc_uicc.c`, its TLV handlers, `uicc.system` and the CAT Runtime Environment for applets and `uicc.usim.toolkit` of TS 31.130 in `jc_toolkit.c`, `uicc.usim.suci` and `uicc.usim.geolocation` in `jc_usim.c`; `sim.toolkit` of TS 43.019 on the same runtime in `jc_toolkit.c`, `sim.access` (the SIMView through the GSM interface of the view) in `jc_uicc.c`; the GlobalPlatform Card API in `jc_gp.c`; the optional packages `javacardx.framework.util`, `.util.intx`, `.math`, `.time` and `javacardx.security.util` in `jc_x.c`, `javacardx.framework.tlv` in `jc_tlv.c`, `javacardx.framework.string` in `jc_string.c`; a native may suspend the thread of the applet, whose frames then stay at the base of the stack until `jc_resume()`), the load file handler and the applet modules (`jc_runtime.c`) |
| `milenage` | [`src/softsim/milenage/`](../src/softsim/milenage) | MILENAGE f1–f5* (TS 35.206, `ss_milenage.c`) and the USIM side of AKA with the SQN check of TS 33.102 Annex C (`ss_milenage_usim.c`); Tuak (`ss_tuak.c`); CAVE of 3GPP2 S.S0053 (`ss_cave.c`); the SHA-1 based AKA functions of S.S0055 (with f0 and f3 for other family keys) and UMAC of S.S0078 (`ss_aka3gpp2.c`), also as the algorithm `SS_AKA_3GPP2` of the USIM check; ESP_AES of S.S0055 2.3.2.2 (`ss_esp.c`) |
| `crypto` | [`src/softsim/crypto/`](../src/softsim/crypto) | AES-128/192/256 bit-sliced in constant time, CBC, CMAC; DES and Triple DES (S-box lookups that read every entry), CBC, ECB; SHA-1, HMAC-SHA-1 and the FIPS 186-2 generator of EAP-SIM/AKA (`ss_sha1.c`); modular exponentiation, multiplication and inverse up to 1024 bits for the OTASP key exchanges, Montgomery multiplication with the same steps for any value (`ss_bn.c`); MD5 (`ss_md5.c`); constant time comparison. For the Java Card API: integers up to 4160 bits with Montgomery multiplication, inverses for any modulus, Miller-Rabin and prime generation (`ss_mpi.c`); MD5, SHA-1, RIPEMD-160, SHA-2, SHA-3, SHAKE256, SM3 and HMAC behind one interface with the chaining value readable and settable (`ss_hash.c`); SEED (`ss_seed.c`); SM4 with an S-box read in full (`ss_sm4.c`); SM2 signatures, key exchange with confirmation and encryption (`ss_sm2.c`); curves over prime fields with any domain parameters (`ss_ecp.c`) and over binary fields (`ss_ec2m.c`), point compression; the named curves of the Java Card API and of GP table B-2 (`ss_curves.c`) and ECDSA on them for the ISD's Delegated Management (`ss_ecdsa.c`); Ed25519, Ed448 and X448 (`ss_ed.c`); RSA with CRT keys, key generation, PKCS #1 v1.5, PSS and OAEP (`ss_rsa.c`) |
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

1. CLA checks: secure-messaging bits → `6882`, unknown CLA → `6E00`; class `A0` after
   the USIM was selected on a channel → `6E00` until the next reset (TS 31.101 4.1:
   no GSM session after a 3G session).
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
| `a006` | GlobalPlatform card life cycle state (1 B), the functions of the OPEN and the ISD disabled by INSTALL [for registry update] (2 B), 1 B RFU | `ss_gp_card_lifecycle()` in [`gp_isd.c`](../src/softsim/uicc/gp_isd.c) |
| `a007` | application registry, 40-byte records: `AID-len AID(16) module-AID-len module-AID(16) life-cycle privileges(3) SD(1) RFU(1)`; SD is the associated security domain (0 the ISD, n+1 the one in record n) | `struct ss_applet_instance` in [`applet.h`](../src/softsim/uicc/applet.h) |
| `a008` | Key sets of the ISD, 101-byte records: `KVN keys seq-counter(3) K-ENC(32) K-MAC(32) K-DEK(32)`; keys 16/24/32 for AES (SCP03), `90` for DES (SCP02), `40` + PSK length for a PSK TLS key set of SCP81 (PSK, DEK type and length, DEK) | `struct keyset_rec` in `gp_isd.c` |
| `a020` | Key sets of the Supplementary Security Domains, 118-byte records: `AID-len AID(16)` and a key set as in `a008` | `struct sd_keyset_rec` in `gp_isd.c` |
| `a021` | Security domains of load files, 34-byte records: `ELF-AID-len ELF-AID(16) SD-AID-len SD-AID(16)`; without a record the ISD | `struct elf_sd_rec` in `gp_isd.c` |
| `a022` | Administration session parameters of the security domains (SCP81), 200-byte records: the ISD's TLV `85` of GP Amendment B 3.7.1 in the first, `AID-len AID(16)` and the TLV of a Supplementary Security Domain in the others, `FF` after it | `admin_rec()`, `admin_params_read()` in `gp_isd.c` |
| `a029` | Delegated Management of the ISD, one 19-byte record: `counter(2) IIN-len IIN(16)` | `dm_confirmation()`, `dm_iin()` in `gp_isd.c` |
| `a02b` | optional, implicit selection: record n of 8 bytes for registry entry n, `CF(up to 8) FF..` | `implicit_read()`, `implicit_add()` in `gp_isd.c` |
| `a02c` | optional, asymmetric token (records 1-8) and receipt keys (9-16) of 1024 bytes each: `kind (type len(2) value)* FF` | `asym_load()`, `asym_store()` in `gp_isd.c` |
| `a02e` | optional, the objects of SCP11, 24 records of 250 bytes: `kind owner kvn kid part len(2) data` | header comment in [`gp_scp11.c`](../src/softsim/uicc/gp_scp11.c) |
| `a02d` | optional, ECC curve parameters under key parameter references, 4 sets of 512 bytes: `ref-len ref(2) (type len(2) value)* FF` | `ss_gp_ec_store()`, `ss_gp_ec_curve()` in `gp_ecc.c` |
| `a02a` | The Controlling Authority Security Domain, 6 records of 250 bytes read as one area: `parts len(p) p q dp dq qinv (5 x 128)` at 0, `len DGI-0070(127)` at 642, `len(2) certificate-store(728)` at 770 | header comment in [`gp_casd.c`](../src/softsim/uicc/gp_casd.c) |
| `a023` | GBA_U keys, 40-byte records: Ks of the USIM and of the ISIM (`state Ks(32) options`), then Ks_int_NAF (`app GBANL-record counter(4) key(32)`) | header comment in [`uicc_gba.c`](../src/softsim/uicc/uicc_gba.c) |
| `a024` | Ks_local of the Local Key Establishment, 120-byte records: `app counter(4) SHA-256(key identifier)(32) Ks_local(32) Counter-Limit(16) SHA-256(Ks_Local_Ref)(32) MasterSAs(2) FF` | header comment in [`uicc_lke.c`](../src/softsim/uicc/uicc_lke.c) |
| `a025` | MBMS keys of the USIM, 72-byte records: the last MUK used (`state MUK(32) SHA-256(MUK-ID)(32)`), then MSKs (`state KDID(3) MSK-ID(4) MSK(16) RAND-len RAND(16) SEQl(4) SEQu(4)`) | header comment in [`uicc_mbms.c`](../src/softsim/uicc/uicc_mbms.c) |
| `a027` | pre-agreed keys of the TS 102 484 secure channels, 84-byte records: `state Counter-Limit(16) PSK(32) SHA-256(Ks_Local_Ref)(32) MasterSAs(2) FF` | header comment in [`uicc_sc.c`](../src/softsim/uicc/uicc_sc.c) |
| `a028` | Master SAs of the TS 102 484 secure channels, 96-byte records | header comment in [`uicc_sc.c`](../src/softsim/uicc/uicc_sc.c) |
| `a026` | V_Ki of VGCS/VBS, 38-byte records: `state SF GroupID(4) V_Ki1(16) V_Ki2(16)` | header comment in [`uicc_vgcs.c`](../src/softsim/uicc/uicc_vgcs.c) |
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

The TAR of a Supplementary Security Domain (its TAR values from INSTALL, else bytes 13
to 15 of its 16-byte AID: `ss_gp_sd_of_tar()`) gets an inner context from
`ss_uicc_remote_cmd_sd_ctx()` that selects that security domain: with SCP02/SCP03 key sets
its own secure channel verifies the commands (`remote_sc`, TS 102 226 §10.2), without
them they are trusted (`remote_admin`; the ISD processed the packet, §6.1). The same
function makes the command sessions of SCP81 (`scp81.c`), classified by
`ss_gp_scp81_target()` from the security domain that unwraps the session: the ISD, or a
Supplementary Security Domain whose own session it is (`remote_unwrap_rec`). A trigger
to such a TAR, or `ss_scp81_request()` from an application (the OPEN service `8400` of the
Java Card VM, `jcre/GpHttp`), starts a session owned by that security domain: its PSK
TLS key set (`ss_gp_psk()`), its parameters before the ISD's (`ss_gp_admin_params()`),
the outcome to the application through the applet operation `admin_report`.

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
FORMATTED_SMS_CB or remote management, the others go to UNFORMATTED_SMS_CB. USSD
download (`ussd_download()`, TS 31.111 §7.6): a string with DCS `96` and a PFI of
TS 31.115 annex A, collected by its CCF when it comes in parts, carries a command
packet after the CPI `03` (`ss_uicc_remote_cmd_receive_ussd()`: the CPI is covered by
the checksum, the response packet starts with the RPI `04` and goes back after the
PFI in the answer when it has up to 159 bytes; a longer one is answered by the notice
with response status `0C` and goes by SEND USSD as a concatenated USSD message, TS
31.115 §6.4: DCS `96`, PFI `05`, CCF, 156 bytes of the packet per string,
`ss_uicc_ussd_tx()` in `uicc_sms_tx.c`) for FORMATTED_USSD or remote management;
other strings go to UNFORMATTED_USSD, whose first application may answer. The 3GPP
event downloads of TS 31.111 §8.25 (event list values `11`, `12`, `15`, `17`, `18`,
`1D`, `1E`) trigger their events and are in SET UP EVENT LIST. MO SHORT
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

Not covered: EVENT_MEMORY_FAILURE (registration answers `-ENOTSUP`).

## File views

[`fileview.c`](../src/softsim/uicc/fileview.c) keeps the access domains of the
applications in EF `a00d` (from INSTALL) and gives views. A view runs the commands of
TS 102 221/102 222 on a context of its own whose `access_domain` is set; `sc_satisfied()`
in [`access.c`](../src/softsim/uicc/access.c) then decides with the access domain in
place of the PIN states. After each SELECT the view checks that its path stays in its
file system and goes back otherwise. RETRIEVE DATA and SET DATA of BER-TLV EFs
(`ss_fv_retrieve_data()`, `ss_fv_set_data()`, first and next blocks) keep their tag
pointer in the view's channel, apart from the terminal's.

## The Java Card virtual machine

[`src/softsim/jcvm`](../src/softsim/jcvm) implements the Java Card Platform Virtual
Machine Specification and the Runtime Environment Specification (Classic Edition 3.1,
API 3.2) on the module interface of [`applet.h`](../include/open-uicc/softsim/applet.h).

**Linking.** The API packages (`java.lang`, `javacard.framework`) are tables of the
tokens of their export files ([`jc_api_tables.c`](../src/softsim/jcvm/jc_api_tables.c),
made by [`utils/jc_exp2c.py`](../utils/jc_exp2c.py) from the export files of the
development kit, which are not in this repository); their methods are C functions
bound by name and descriptor ([`jc_native.c`](../src/softsim/jcvm/jc_native.c)), with
the argument and result words from the descriptor. `javacard.security` and
`javacardx.crypto` are written the same way on the crypto library: keys are instances
of hidden runtime classes (`jcre/Key*`, [`jc_keys.c`](../src/softsim/jcvm/jc_keys.c))
whose components live in one byte array, persistent or transient by key type; engines
(Signature, Cipher, AEADCipher, MessageDigest, KeyAgreement, RandomData, Checksum and
their one-shot forms; [`jc_engines.c`](../src/softsim/jcvm/jc_engines.c),
[`jc_cipher.c`](../src/softsim/jcvm/jc_cipher.c),
[`jc_sign.c`](../src/softsim/jcvm/jc_sign.c)) keep what lies between two calls outside
the heap, which a card reset clears; the default domain parameters of key pairs are in
[`jc_curves.c`](../src/softsim/jcvm/jc_curves.c). A loaded CAP file is linked when its
last LOAD block arrives: its imports by AID and version, its classes with their
superclasses and interfaces (also of other packages), its applets and its static field
image (the arrays of `<clinit>` made then). Constant pool entries are resolved when
used. Package slots 0–31 are the API packages in table order and the runtime's own
classes (slot 31: implementations of API interfaces, as the PINs of
`OwnerPINBuilder`), the loaded ones follow; a class id is slot << 8 | index and is
kept in storage, so the order of the API packages never changes.

**Objects** are handles into a table; their contents are big-endian words and
elements, as they are stored. An instance of a subclass of an API class has the API
class's native state first (the reason of an exception, the bytes of an AID, the
state of an OwnerPIN) and its own fields after it. Transient contents
(CLEAR_ON_RESET, CLEAR_ON_DESELECT) are cleared at a reset and when no applet of their
context is active any more, and are not stored. A write to persistent contents in a
transaction keeps the old bytes in a log (the commit capacity); abort puts them back
and makes the objects of the transaction dead (their references are null). The
garbage collector runs when an applet requested it (`requestObjectDeletion`), after
the command.

**Contexts.** The JCRE is context 0, a package's applets share the context slot − 31.
Every field, array and method access of another context's object goes through the
checks of RES 6.2.8: entry point objects of the JCRE (the APDU object, the exceptions,
the applets' AID objects), global arrays (the APDU buffer, the install parameters),
shareable interfaces with a context switch, array views with their rights. A native
runs in the context of its object, with the caller's context for the arrays it is
given.

**Persistence.** The loaded CAP files are blobs `ca0001xx`; the heap image (the
packages in load order with their statics, the applets, the objects) is written after
every command, install, selection or deletion that changed something, into the older
of two blobs (`ca000001`, `ca000002`), each with a sequence number and a CRC-32: a
power loss while writing leaves the one before. OwnerPIN saves at once after counting
a try.

**Tests.** The test applets of [`tests/javacard`](../tests/javacard) (Java, built with
the converter of the development kit by `build.sh` into
[`tests/jcvm/caps.h`](../tests/jcvm/caps.h)) run from the scripts of
[`tests/jcvm`](../tests/jcvm); the expected answers are those of the reference
implementation (the Oracle Java Card simulator) for the same scripts. The card test
`javacard_basic` loads one of them through the ISD with SCP03, also on physical cards.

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
| `get_identity` | GET IDENTITY in the SUCI context deconcealed with the home network private keys of TS 33.501 C.4 (profiles A and B, the null scheme, the priority list of `a00a`), and in the SUCI 5G NSWO context: the NAI of TS 23.003 28.7.12 read back and deconcealed, a routing indicator of three digits, the services 124, 125 and 142 |
| `sc` | The APDU secure channels of ETSI TS 102 484 against a terminal written in Python from the specification: Retrieve UICC Endpoints, Master SAs with pre-agreed keys for the platform and the USIM, Connection SAs with AES and CMAC, Triple DES with the retail MAC and with CRC32, a wrong SSCMAC, the commands refused outside the channel, TRANSACT DATA in containers both ways with logical channels inside, wrong counters and checksums, the Counter Limits, the termination of SAs, a reset; the GBA key of the Local Key Establishment in `gba` |
| `core` | APDU parser cases, BER-TLV depth and random input, FCP helpers |
| `base` | Lists, hex and integer helpers, status words, BER-TLV, TLV8 |
| `atr` | The default ATR; interface bytes from EF `a016` (TA1 `96`, T=0 alone without TCK, T=0/T=1/T=15 with the TB of T=15, an `FF` interface byte, contents that are not valid); PPS with the speeds of TS 102 221 and TA1, a Di above TA1, a protocol not offered, a wrong PCK, PPS2 and PPS3 |
| `auth_consts` | MILENAGE with constants of the operator in `a014` (c1..c5, r1..r5 with rotations that are no multiple of a byte): the AUTN of another implementation refused with the standard constants and accepted with those of the file, RES, CK and IK as expected |
| `ara` | The ARA of GlobalPlatform Secure Element Access Control v1.1 against a host written in Python from the specification: GET DATA [Config], [Refresh tag], [All] and [Next] in parts, [Specific], `6984` when the rules change during a retrieval; INSTALL [for personalization] and STORE DATA in an SCP02 session: store with the overwrite of table 5-3 and an unknown data object left out (`6382`), wrong codings, a rule over several commands and with Block-DO over two sessions, the four forms of Command-Delete, Get, Get-All, Get-Next with and without Block-DO, Get-Device-Config with two enforcers; ARA-Cs: refused until registered, registration, conflict `6A89`, consolidated rules, STORE DATA on the channel of an ARA-C allowed by its install parameter, DELETE of an ARA-C; rules in the form of Android's carrier privileges (the example of source.android.com, a SHA-256 hash, PERM-AR-DO added and deleted, wrong codings); the rules after a reset |
| `csim` | The CSIM against a network written in Python from 3GPP2 S.S0053, C.S0023, C.S0004 and C.S0005 (its CAVE checked first with the vectors of S.S0053 3.1): RUN CAVE with those vectors, AUTH_DATA from IMSI_S1 and dialled digits, the unique challenge, GENERATE KEY/VPM from the saved registers, the SSD update with its order and a wrong AUTHBS, STORE ESN_MEID_ME, the UIMID for EF.USGIND bit 1; 3G ACCESS AKA and EAP AKA with S.S0055 (its functions and UMAC checked first with the vectors of S.S0055 4.2 and S.S0078 4.2): RES, CK, IK, AUTS, a wrong MAC-A, CONFIRM_KEYS and EF.3GCIK, UMAC GENERATION, service 16; OTASP and OTAPA of C.S0016 (the network side computed in Python, the card's X known from the test's random bytes): the key exchanges of A_KEY_P_REV 2, 3, 4, 5, 7 and 8 and their MS_RESULT (6, Service Key Generation of C.S0016-D table 3.5.1.7-1, and 9 refused with protocol version mismatch), the A-key, root key and SSD at COMMIT seen in CAVE and AKA, the SSD update and re-authentication of bit 3, the service keys (EAP AKA with the new WLAN root key), the secure mode with ESP_AES and FRESH, VALIDATE (SPC, SPASM with AUTH_OTAPA), the locks, CONFIGURATION and DOWNLOAD of the NAM and PRL blocks and the EFs after COMMIT, the CRC and the errors of the PRL segments; the 3GPD blocks (configuration, the NAI tables after COMMIT, the capability checks, the secrets in the secure mode) and COMPUTE IP AUTHENTICATION (CHAP, HRPD, the Mobile IP sequence with chained blocks) against MD5 of Python; the system tag lists with their CRC and a change of list; the PUZL: insert in segments, update, delete, priority, flags, the list after COMMIT; the MMS URIs of EF.MMSICP; MMSS mode, MLPL and MSPL; BCMCS against TK, SK, the SRTP key derivation and EHMAC-SHA-1 written in Python (EHMAC checked first with the vectors of S.S0078-A), the BAKs in use and delivered; APPLICATION AUTHENTICATION against hmac and hashlib; S-SAFE and the TLS commands of LCS against the TLS 1.0 PRF of Python; PIN1, a reset, the commands outside the CSIM |
| `ruim` | The R-UIM of C.S0023 on the GSM interface (class `A0`), its answers from TS 51.011 9.2.1, 9.4 and C.S0023 2.6 in Python and the profile's files, CAVE from the `csim` vectors: SELECT of the MF, DF_CDMA, EFs with GET RESPONSE after `9FXX`, the selection rules (children, parent, DFs next to the current one, the ADFs hidden), STATUS, READ and UPDATE BINARY and RECORD, SEEK of both types, INCREASE, INVALIDATE, the access conditions of the EF responses from EF.ARR, the CHV commands (CHV1 disabled and enabled, blocked and unblocked, the counters in STATUS), SLEEP; after a reset with CHV1 enabled the cdma2000 commands from DF_CDMA: RUN CAVE with the vector of S.S0053, GENERATE KEY/VPM, the SSD update with a wrong AUTHBS (`9804`), MMD requests, the cdma2000 commands outside DF_CDMA (`9804`), RUN CAVE outside DF_CDMA and DF_GSM (`9408`) |
| `jcvm` | The Java Card virtual machine with the test applets of `tests/javacard`, the answers of the reference implementation (the Oracle Java Card simulator) for the same scripts: `basic` (short arithmetic, switches, exceptions caught and uncaught with their status words, static fields with `<clinit>` arrays, classes, interfaces, package-visible and super calls, arrays and `Util`, transient arrays over deselection and reset, transactions with abort, commit and the runtime's abort, OwnerPIN, AID and `JCSystem`, the APDU states and errors, SELECT and a failing `select()`), `shared` (a library with statics and a class subclassed in another package, a shareable interface across the firewall, arrays and objects of other contexts, temporary objects not stored, MultiSelectable on two channels with the shared CLEAR_ON_DESELECT memory, the deletion refused for a referenced object and an imported package), `ints` (the int type), `crypto_*` (`javacard.security` and `javacardx.crypto`: digests, symmetric keys and ciphers in all modes and paddings, MACs, GCM and CCM, RSA with PKCS #1, PSS, ISO 9796-2 and message recovery, CRT keys, OAEP, ECDSA and ECDH on prime and binary curves, PACE GM, DSA, DH, Ed25519, Ed448, X25519, X448, SM2 signatures, encryption and key exchange with an `SM2KeyAgreementParameterSpec` of the applet, SM3, SM4 and its MAC, key pair generation, transient keys over deselection and reset, the one-shot objects; the steps where the reference implementation does not follow the specification are listed in `tests/javacard/README.md`); `uicc_fileview` (the FileView, BERTLVFileView and AdminFileView of TS 102 241 on transparent, linear fixed, cyclic and BER-TLV EFs of the UICC and of the USIM: select by FID and SFI, status, binary and record reads and updates also of parts of a record, the record modes, simple and enhanced search, increase and the copy to the oldest record, activation, BER-TLV objects over several blocks, the tag list (getTAGList, from the first tag and on), deletion of files, the file context of each transient type over deselection and reset, the exception of each status word), `uicc_handler` (HandlerBuilder, the ViewHandler and EditHandler methods on an edit and a BER handler, the volatile byte array, files created and resized with a handler), `uicc_toolkit` (a toolkit applet registered at its installation: PROFILE DOWNLOAD, SET UP MENU and SET UP EVENT LIST, a menu selection with DISPLAY TEXT and GET INPUT while the applet waits in send(), REPLY BUSY for the waiting applet, a TERMINAL RESPONSE without a result, the commands refused, a transaction aborted by send(), an uncaught exception, event download and an unrecognized envelope with its response, the registry methods and their exceptions with the system proactive commands that follow, icons and text attributes in SET UP MENU, TerminalProfile and the TerminalCapabilityHandler, the registration over a reset and a restart, the waiting applet dropped by a reset and by its deletion), `uicc_suspend` (the test `jcvm_suspend`, without `CONFIG_DISABLE_SUSPEND`: SuspendUtil, SUSPEND UICC refused by the applet in each way and accepted with its lower maximum, the transient memory and the selection kept over a reset until RESUME, the reset taking effect after another command or a wrong token), `gp_api` (GPSystem and GPRegistryEntry: life cycle states of the card and of applets with the privileges they need, registry entries of the applet, the ISD and another applet, card information, historical bytes of the ATR; STORE DATA through Personalization and Application processData(); the SecureChannel with SCP03 sessions at levels '33' and '01', the abort and its compulsory level, sensitive data, R-MAC by setSecurityLevel(), the host side from [`gen_gp_sc.py`](../tests/jcvm/gen_gp_sc.py); the PINs as CVMs: verify() in each format, update(), the try limit, block and unblock, the shared state with VERIFY PIN, a transaction aborted and one committed, the end of the card session; Global Services: the High Update Array Builder and the CVMs of the runtime, names recorded at INSTALL and registered as unique with their conflicts, a CVM and an Echo of a Global Services Application by name and by AID, the names over a restart and after the deletion), `usat_toolkit` (the test `jcvm_usat`, without `CONFIG_DISABLE_SMS`; from [`gen_usat.py`](../tests/jcvm/gen_usat.py): the USATEnvelopeHandler of TS 31.130 on formatted and unformatted short messages, 8-bit and 7-bit with a user data header, Cell Broadcast messages, USSD strings, and an event download, with the response packets of the formatted ones and the answers of the applet; the applet as SUCI calculator of the USIM: registration and its exceptions, GET IDENTITY with the applet's SUCI and in the 5G NSWO context its NAI, after an exception, over a restart, after the deregistration; the geolocation: without class "n", the parameters and their ranges, GEOGRAPHICAL LOCATION REQUEST and its TERMINAL RESPONSE, a second request, the reporting with a point with altitude and velocity, with $GPGGA, with $GPRMC after another sentence, with a polygon and velocity with uncertainty, without location, "ME currently unable", a reporting without a request, a request dropped by a reset), `sim_toolkit` (in `jcvm_usat`: the SIM API of TS 43.019: the registry taken in the constructor before `register()`, setEvent of a menu selection refused, the SIMView the same object, the handlers outside `processToolkit()`, the exceptions of `sim.toolkit` and `sim.access`, MEProfile before and after TERMINAL PROFILE, a menu selection with DISPLAY TEXT and GET INPUT, unformatted short messages answered with the acknowledgement and with SW1_RP_ERROR, a command packet without security for the applet's TAR, event lists all or none, timers, the poll interval, menu entries; the SIMView back at the MF at each activation: STATUS, SELECT with its GSM response, binary reads and updates, past the end, INVALIDATE and REHABILITATE, whole and partial records, record numbers and modes refused, SEEK, INCREASE of a cyclic EF linked to the USIM's); `javacardx` (the optional packages: ArrayLogic, JCint, BCDUtil, ParityBit, BigNumber, MonotonicCounter, TimeDuration and SysTime, their exceptions), `javacardx_tlv` (BER tags and TLVs in bytes and as objects with their references and growth, long lengths, StringUtil on UTF-8 with ill-formed sequences, numbers and the UCS-2 conversion; where the reference implementation contradicts the specification, `tests/javacard/README.md` lists it); `restart` starts the virtual machine again from storage |
| `eap` | The EAP clients of the ISIM (TS 102 310) against an EAP server written in Python from RFC 4186, 4187 and 9048 (its MILENAGE, FIPS 186-2 generator, KDF of TS 33.402 and PRF' checked first with the vectors of TS 35.208 set 19, RFC 4186 Appendix A and RFC 9048 Appendix D): EAP-AKA with identity requests and AT_CHECKCODE, encrypted pseudonym and re-authentication identity, a protected notification, EF.EAPKEYS, EF.EAPSTATUS, EF.CurID, EF.Ps, EF.ReID; fast re-authentication, AT_COUNTER_TOO_SMALL, wrong AT_MAC, wrong MAC in AUTN, AT_AUTS, AT_BIDDING, EAP-Failure, packets silently ignored; EAP-AKA' with KDF negotiation and the AMF separation bit; ODD AUTHENTICATE in blocks with retransmission; EAP-SIM with three RANDs and fast re-authentication, also after a card reset |
| `gba` | GBA_U of the USIM and the ISIM, the MBMS context of the USIM (MSK Update with a wrong MAC, a replay, the V bit and its verification message, under the last MUK used, MTK Generation within and outside the MTK ID interval, MSK and MUK Deletion; MIKEY messages built in Python from RFC 3830 and TS 33.246), and the Local Key Establishment of TS 33.110 in the USIM and in the ISIM (Key Derivation with a right and a wrong request MAC, with the Ks_int_NAF of the other application, Key Availability Check, the least recently used Ks_local replaced, the ODD AUTHENTICATE in blocks), the VGCS/VBS context (the VSTK with both V_Ki of a group and the test A8_V of TS 34.108, a group outside EF.VGCS or without a key, a wrong VK_Id or VSTK_RAND, a service taken away; the Vservice_Id examples of TS 31.102 annex K), against a BSF, NAFs and a NAF Key Centre written in Python from TS 33.220 and TS 33.110 (MILENAGE checked with TS 35.208 set 19): wrong MAC*, SHA-1 or SHA-256 MAC modification, RES with its last bit flipped, RAND in EF.GBABP, AUTS keeping the key material, Ks_ext_NAF, EF.GBANL with the B-TID, its least recently used record replaced, `6985` before a bootstrapping, `9864` for the contexts not supported |
| `auth_xor` | The test algorithm of TS 34.108 on the ISIM (RES of 8 bytes, the same vector twice, resynchronisation on AMF `FFFF`, a wrong MAC) and MILENAGE with the SQN unchecked on the USIM (a replay and a jump beyond the delta accepted); values from other implementations |
| `gsm` | The SIM on the GSM interface: class `A0` after the USIM refused until a reset (`6E00`, STATUS of class `80` still answered); SELECT of DF_GSM and EF.IMSI with GET RESPONSE after `9FXX`, RUN GSM ALGORITHM refused before CHV1 (`9804`), in the MF (`9408`), with P1 `01` (`6B00`) and 15 bytes (`6710`); with `a001` the USIM's GSM context; the 19 test sets of GSM-MILENAGE of TS 55.205 §6.3 in `a01f` with SRES derivation function #1 and #2, with OPc and with OP; COMP128-1 (algorithm `04`) with vectors of another implementation of the published algorithm; the test algorithm of TS 34.108 with RES of 8 and 16 bytes worked out in the test |
| `linked_ef` | File body sharing: EF.LOCI written by the SIM and read by the USIM, EF.IMSI the other way, EF.PSLOCI as EF.LOCIGPRS; each side's own FID and access conditions (a reset between the USIM and the SIM); the link EFs counted in DF_GSM; CREATE FILE with file mirroring (`91`) refused for an EF of another structure, a DF, a link EF, no EF, EF.ARR, a path with the MF, a DF (`6A80`); by AID and path with size 0, the FCP with the data EF's size and without the card's own objects; RESIZE FILE of a link EF and of a data EF with link EFs (`6985`); a data EF deleted logically (not found, not counted, its FID taken: `6A89`, its content read and written through the link EF) and gone with its last link EF; a DF holding such a data EF kept (`6985`); a write through a link EF undone by an aborted transaction |
| `isim_keys` | K and OPc of the ISIM in `a012` and its SQN in `a013`: test set 1 of TS 35.207 answered by the ISIM, the same vector again a synchronisation failure, the USIM (K of `a001`) refusing the MAC |
| `se_access` | Access rules referenced by SE ID: EFs of ADF.USIM and the MF with different EF.ARR records for SE00 and SE01, the rule following ENABLE/DISABLE PIN while the file stays selected, an active application or none, an EF without a rule for SE00 |
| `fs_unit` | Access rule evaluation (AM_DOs that cover a command as an OR), loading rules from EF.ARR, a path not rooted at the MF, CREATE FILE cleanup, the REFRESH file list |
| `storage_rw`, `storage_faults` | Storage layer in both encodings; the storage root and write failures through the weak port functions |
| `storage_tx` | Transactions: abort and commit of writes, lengths and new files, what is refused while one is open, a full journal; a power loss at every change of an operation (a transaction over two files, one write, a cyclic record, lengths and a new file) gives the state before or after it, also with a second power loss at every point of the recovery |
| `cat_core`, `refresh_soak` | COMPREHENSION-TLV, the proactive channel; REFRESH with long file lists and a random soak |
| `sms_codec`, `sms_tpdu` | TPDUs (all types), the send queue, concatenation |
| `ota_crypto`, `ota_security`, `ota_spi` | OTA padding and checksum helpers, the DES CBC MAC, CRC 16 and CRC 32 against TS 102 225 annex B; security levels, counters, SPI combinations |
| `ota_des` | Packets with Triple DES (three and two keys), DES and DES-ECB, the algorithm of the key, CRC 16 and CRC 32; refused codings. Packets and expected response packets come from [`gen_vectors.py`](../tests/ota_des/gen_vectors.py) with another DES implementation; the card must answer them byte for byte |
| `ota_expanded` | Remote scripts of TS 102 226: the expanded format (definite and indefinite), R-APDUs kept, Le, errors, Bad format TLVs, Immediate and Error Actions with FETCH of their proactive commands, EF.RMA, Script Chaining (also `11` across card resets, with the file context and PIN1 kept); remote application management on the ISD in both formats (GET STATUS, PUT KEY, a load file over three compact scripts, INSTALL, DELETE); PUT KEY of OTA key sets (new KIc and KID of a Triple DES key set and a packet with them, a new AES key set under an AES DEK and a packet with it, a wrong KCV, an AES key under a Triple DES DEK, a KVN in use). Packets and expected responses from [`gen_vectors.py`](../tests/ota_expanded/gen_vectors.py) with other Triple DES, AES and CMAC implementations, byte for byte |
| `usat_events` | The (U)SAT events of TS 31.130 with two native toolkit applications: registration rules (no formatted event without a TAR, one application for MO SM control), a formatted SMS-PP for an application's TAR with its posted response in the response packet, below the MSL, for a TAR nobody has; unformatted SMS-PP single and in two parts; Cell Broadcast of one and two pages and a secured one (message identifier `1080`); MO SHORT MESSAGE CONTROL; formatted and unformatted short messages stored by UPDATE RECORD of EF.SMS, and one already read; USSD download formatted for the TAR (single and in two strings by the CCF, the response packet after the PFI, a long answer by SEND USSD in two strings), for a TAR nobody has, unformatted; the 3GPP event downloads in SET UP EVENT LIST and for the registered application; service identifiers within the maximum of INSTALL, DECLARE SERVICE refused for another identifier, SET UP EVENT LIST with the local connection event, EVENT DOWNLOAD (local connection) for the declaring application only. Packets from [`gen_vectors.py`](../tests/usat_events/gen_vectors.py) with another Triple DES implementation |
| `cat_re` | The CAT Runtime Environment with two native toolkit applications installed by the ISD: registration at installation, SET UP MENU (EF.SUME title, Menu Entries' list, help, next actions), SET UP EVENT LIST, POLL INTERVAL, menu selection with and without help, proactive commands with their TERMINAL RESPONSE and the commands refused, timer expiration, an unrecognized ENVELOPE with a posted response, event download, STATUS, EXTERNAL_FILE_UPDATE, POLL INTERVAL NEGOTIATION answered "Modified" and "Accepted", PROACTIVE_HANDLER_AVAILABLE, DELETE |
| `fileview` | File views of applications installed with access parameters: the UICC access mechanism with and without ALWAYS, full access, no access, the SIM access domain, views confined to their file system, rules applied with the access domain and not the PIN states, RETRIEVE DATA and SET DATA of a BER-TLV EF (a set in two blocks, an object larger than the file, an unknown tag), an AdminFileView, DELETE |
| `sms_off` | Only with `CONFIG_DISABLE_SMS`: the card still works, SMS-PP DOWNLOAD answered `6F00` (TS 31.111 7.1.1.1), the reason in the log, no OTA AES linked |
| `crypto`, `ecies`, `tuak` | Crypto, ECIES and Tuak known answer tests |
| `pkcrypto` | The integers, digests, HMAC, SEED, prime and binary curves (nineteen curves of SEC 2 and Brainpool), EdDSA, X448, RSA encodings, SM3, SM4 and SM2 (signatures and ciphertexts of gmssl) of the crypto library against [`vectors.txt`](../tests/pkcrypto/vectors.txt) made by [`gen_vectors.py`](../tests/pkcrypto/gen_vectors.py) with other implementations (Python's integers, hashlib, cryptography, pycryptodome, gmssl, ecdsa, OpenSSL); primality, prime and RSA key generation, PSS, OAEP and PKCS #1 v1.5 encryption through their decoders, the chaining value of a digest |
| `scp03`, `applet` | SCP03 card side against RFC 4493 and pySim's `test_globalplatform.py` sessions; ISD and native applications (skipped with `CONFIG_DISABLE_GP`) |
| `scp02` | An SCP02 session (levels `03` and `01`, C-MAC and C-DECRYPTION, PUT KEY of a DES key set and a session with it, the sequence counter, a wrong C-MAC, a wrong host cryptogram, R-MAC refused) against a host made by [`gen_vectors.py`](../tests/scp02/gen_vectors.py) with another DES implementation |
| `scp02_ota` | SCP02 on OTA key set 6 of EF `a00f` (KIc, KID, KIK as ENC, MAC, DEK), PUT KEY of its KIc in the session, a session with the new key and the counter of the key set, an AES key set and a missing one refused; vectors from `gen_vectors.py ota` |
| `suspend_state` | The state stored by SUSPEND UICC: restored after a reset (RAM kept) and from EF A009 after a new context (RAM lost) |
| `pin_tearing` | PIN retry counter written before the comparison, with a simulated power cut (`--wrap=ss_fs_write_file_record`) |
| `secret_scrub` | Linux only: wraps `free()`; no freed block holds K, OPc, the OTA keys or an SCP03 key, in bytes or as hex text |
| `profile` | Personalization strings and writing them into the tree (with `CONFIG_USE_UTILS`) |
| `profile_tree_check` | `utils/tree.py check`: FCPs, content sizes, SFI tables, access rule references of `files/` |
| `specs_catalog` | `tests/specs/check_catalog.py`: every RFC cited in the repository is in `specs/rfc` with its row in `specs/README.md`, every file of `specs/rfc`, `specs/nist`, `specs/secg`, `specs/tca`, `specs/oasis` and `specs/gp` has its row, every ETSI, 3GPP and 3GPP2 specification of the catalog (the next steps included) is in `specs/fetch.sh` once |
| `profile_clone` | The master card and its image (the same bytes each time, a changed image refused), two cards made from it with their own values, the card tests on each; a wrong ICCID check digit refused |

**Interactive rig.** The `softsim` executable speaks VPCD; through pcscd it is a card
in the reader "Virtual PCD 00 00" for any PC/SC tool: `uicc-test --card pcsc` with the
APDU scripts of [`tests/scripts`](../tests/scripts), pcsc-tools, or pySim-shell.
[`utils/tree.py`](../utils/tree.py) lists the profile tree (`list`), checks it
(`check`) and renders it as C arrays (`c-array`). [`utils/image.py`](../utils/image.py)
packs a card as an image and makes cards from it.
