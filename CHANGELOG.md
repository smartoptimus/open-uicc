<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Changelog

## 3.0.0 (2026-12-22)

The first release of open-uicc. All code, tests, tools and the test profile are
written in this repository from the specifications and are licensed under
CC BY-SA 4.0.

- Files: transparent, linear fixed, cyclic and BER-TLV EFs, INCREASE, RETRIEVE/SET
  DATA, ACTIVATE/DEACTIVATE FILE, the administrative commands of TS 102 222 (CREATE,
  DELETE, RESIZE, TERMINATE), access rules with OR/AND/NOT templates and command
  headers.
- Logical channels (up to 20), SUSPEND/RESUME UICC with the state kept over a
  power loss, TERMINAL CAPABILITY.
- USIM Rel-17: MILENAGE and Tuak, DF.5GS, SUCI calculation (profile A and B) with
  GET IDENTITY.
- ISIM; GlobalPlatform ISD with SCP03 and native card applications.
- CAT and OTA: all SPI combinations, minimum security level, counters.
- Own crypto library: AES in constant time, CMAC, SHA-256, HMAC, X25519, P-256,
  Keccak.
- Card tests for this library and physical cards over PC/SC, APDU scripts, fuzz
  targets on command sessions.
- The test profile is made from a personalization script on a blank card
  (`profile/`).
- Storage transactions: an undo journal makes each write, and a group of changes
  (`ss_storage_begin()`/`commit()`/`abort()`), all or nothing over a power loss; a
  cyclic record and the ISD's content management commands use them.
- OTA with Triple DES (two and three keys) and DES for ciphering and the
  cryptographic checksum, redundancy checks with CRC 16 and CRC 32, an algorithm
  taken from the key; OTA key records with the algorithm and length of each key
  (AES-192/256 too); DES and Triple DES in the crypto library.
- SCP02 (GlobalPlatform annex E, option '15'): DES key sets with KVN '20'..'2F',
  C-MAC with ICV encryption, C-DECRYPTION, PUT KEY of DES keys under the DEK session
  key; the card recognition data name SCP02 too.
- Remote APDUs (TS 102 226): the expanded format with definite and indefinite length
  coding next to the compact one (automatic detection), R-APDUs, Bad format TLVs,
  Immediate Action (proactive command, EF.RMA record, proactive session indication,
  early response), Error Action, Script Chaining; remote application management on
  the ISD (TAR `000000`, a cryptographic checksum required, SELECT refused, PUT KEY
  under the static DEK of the key set, the INSTALL [for load] context kept over
  compact scripts until the last LOAD). The MF or the ADF is selected at the start of
  each command session. The profile has DF.TELECOM with EF.RMA and Triple DES keys
  for TAR `000000`.
- CAT Runtime Environment (TS 102 241 6): toolkit registry in EF `a00c` from the
  toolkit parameters of INSTALL, `toolkit.h` for native applications
  (`process_toolkit()`), events with their handlers, PROACTIVE_HANDLER_AVAILABLE,
  system proactive commands SET UP MENU, SET UP EVENT LIST, POLL INTERVAL and POLLING
  OFF. The profile has EF.SUME.
- File access of applications (`fileview.h`): views of the UICC file system and of
  ADFs with the access domains of the UICC (administrative) access parameters or the
  SIM toolkit parameters of INSTALL, kept in EF `a00d`; SELECT confined to the view's
  file system, READ/UPDATE BINARY and RECORD, SEARCH RECORD, INCREASE, RETRIEVE DATA
  and SET DATA of BER-TLV EFs, STATUS, ACTIVATE/DEACTIVATE, and CREATE/DELETE/RESIZE
  FILE for an AdminFileView.
- MILENAGE with constants of the operator (c1..c5, r1..r5 of TS 35.206 §4.1, any
  rotation) from the optional EF `a014`.
- Access Rule Application (GlobalPlatform Secure Element Access Control v1.1) as a
  module built into the library: the ARA-M with the AID `A00000015141434C00` and
  ARA-Cs; GET DATA [All], [Next], [Specific], [Refresh tag] and [Config] for the
  device's Access Control Enforcer, STORE DATA with all command data objects
  (store with the overwrite rules, delete, refresh tag, registration of ARA-Cs, get,
  get-all, get-next, client AIDs, device configurations), chained commands and
  Block-DO, '6984' when the rules change during a retrieval, '6A89' on conflicts
  between ARAs, unknown data objects left out with '6382'. The AIDs are those of
  GP SEAC §2.1. Rules in the form of Android's UICC carrier privileges are taken as
  well: a REF-DO without AID-REF-DO, a SHA-256 DeviceAppID, PKG-REF-DO `CA` and
  PERM-AR-DO `DB`.
- Example personalization of a handset test card (`profile/examples/handset-test.*`,
  made by `handset-test.py`): the layout of common handset validation sample cards on
  Release 17 files, ISIM identities from the IMSI, an ARA-C with access rules and the
  same rules as Access Rule Files in a PKCS#15 application; ctest `profile_handset`.
- ATR with interface bytes from the optional EF `a016` (TA1, the protocols, the global
  bytes of T=15; no TCK when only T=0 is offered) and `ss_pps()`, the PPS exchange of
  ISO/IEC 7816-3 §9 with the speeds of TS 102 221 §6.3.2 and TA1. The handset test card
  has TA1 `96`. Test `atr`; the card description may give `ta1`. The rules are in the new
  EF `a015`, written in one storage transaction. The ISD has INSTALL [for
  personalization] and passes STORE DATA to the application's new `process_data()`
  callback. The test profile installs the ARA-M; card test `gp/aram` (feature
  `aram`).
- EAP clients of UICC applications (ETSI TS 102 310): EAP-SIM (RFC 4186), EAP-AKA
  (RFC 4187) and EAP-AKA' (RFC 9048) on the keys of the application, in the DF_EAPs
  that its EF.DIR record names (template `73`). AUTHENTICATE with the EVEN and the
  ODD instruction code (data object `53` in blocks, TS 102 221 §11.1.16), identity
  requests with AT_CHECKCODE, pseudonyms and fast re-authentication identities
  (AT_IV/AT_ENCR_DATA), fast re-authentication with the keys kept in the new secret
  EF `a017`, notifications, AT_RESULT_IND, KDF negotiation and the AMF separation
  bit of EAP-AKA', AT_BIDDING; MSK and EMSK in EF.EAPKEYS, EF.EAPSTATUS, EF.CurID,
  EF.Ps, EF.ReID. SHA-1, HMAC-SHA-1 and the FIPS 186-2 generator in the crypto
  library. The test profile's ISIM has DF_EAPs `5F30` (EAP-SIM), `5F40` (EAP-AKA)
  and `5F41` (EAP-AKA') with the identities of TS 23.003 §14.2 and §19.3.2; EF.DIR
  records are 50 bytes long. Test `eap` against an independent model checked with
  the vectors of the RFCs; card tests `eap/eap_dir` and `eap/eap_aka` (feature
  `eap`).
- CSIM (3GPP2 C.S0065-C) with CAVE (S.S0053): BASE STATION CHALLENGE, MANAGE SSD
  (UPDATE SSD, CONFIRM SSD) in their order (`9834` out of order), AUTHENTICATE (RUN
  CAVE) with AUTH_DATA from IMSI_S1 and the dialled digits and the unique challenge,
  GENERATE KEY/VPM (CMEA key, voice privacy mask), STORE ESN_MEID_ME; the ESN from
  the command or the UIMID (EF.USGIND). The A-key and the SSD are in the new secret EF
  `a018`. The test profile has ADF.CSIM `7FF2` with the mandatory EFs, a third EF.DIR
  record and the A-key and SSD of the S.S0053 test vectors. Test `csim` against an
  independent model, CAVE vectors in `crypto`; card tests `csim/*` (feature `csim`,
  description keys `cave_a_key`, `cave_ssd`).
- The AKA of 3GPP2 on the CSIM: the SHA-1 based functions f1–f5*, f11 of S.S0055 and
  UMAC_Generation of S.S0078 (`ss_aka3gpp2.c`, also the algorithm `SS_AKA_3GPP2` of the
  USIM check); AUTHENTICATE (3G ACCESS AKA with the root key, EAP AKA with the WLAN root
  key) with the SQN check of TS 33.102 Annex C (new EF `a019`), CONFIRM_KEYS into
  EF.3GCIK with UAK, UMAC GENERATION. EF `a018` grows to 128 bytes with the root keys,
  UAK and the RES length. Card test `csim/csim_aka` (description keys `csim_aka_k`,
  `csim_res_len`).
- OTASP and OTAPA on the CSIM (C.S0016-D, C.S0023-D 4.5, C.S0065-C 9.4.2,
  `uicc_csim_otasp.c`): GENERIC KEY GENERATION REQUEST (MS KEY REQUEST and KEY
  GENERATION REQUEST for A_KEY_P_REV 2, 3, 4, 5, 7, 8; SERVICE KEY GENERATION
  REQUEST), VALIDATE (Verify SPC, Change SPC, Validate SPASM), GENERIC CONFIGURATION
  and DOWNLOAD REQUEST for the NAM blocks (C.S0023 annex F) and the SSPR blocks (PRL
  and extended PRL with the CRC of 3.5.5.1), COMMIT, OTAPA REQUEST, SECURE MODE and
  FRESH. UPDATE SSD and RUN CAVE take bit 3 of the process control (the SSD of the
  session until COMMIT). The session follows EF.NAMLOCK, EF.SPCS and EF.OTAPASPC. New
  in the crypto library: modular arithmetic for the key exchanges (`ss_bn.c`), f0 and
  f3 with a family key, ESP_AES (`ss_esp.c`), with known-answer tests. EF `a018` grows
  to 160 bytes (eHRPD, IMS, BCMCS root keys, the user password of A_KEY_P_REV 5 and
  8); the test profile has EF.MDN and EF.OTA with the features. Test `csim` covers it
  against an independent model; card test `csim/csim_otasp`.
- 3G packet data on the CSIM (`uicc_csim_3gpd.c`): 3GPD CONFIGURATION and DOWNLOAD
  REQUEST (C.S0016 3.5.8, 4.5.7) on EF.ME3GPDOPC, EF.3GPDOPM, EF.SIPCAP, EF.MIPCAP,
  EF.SIPUPP, EF.MIPUPP, EF.SIPSP, EF.MIPSP, EF.SIPPAPSS, EF.HRPDCAP, EF.HRPDUPP (NAI
  entries replaced by index, checked against the capabilities), the CHAP, Mobile IP
  and HRPD secrets and the eHRPD MILENAGE OP in the new secret EF `a01a`, their
  blocks only in the secure mode; COMPUTE IP AUTHENTICATION (C.S0023 4.8.1): CHAP,
  MN-HA authenticator, MIP-RRQ hash and MN-AAA authenticator in sequence with chained
  blocks, HRPD access authentication. MD5 (RFC 1321) in the crypto library. The test
  profile has the 3GPD EFs and services 8, 14 and 15.
- The remaining blocks of OTASP on the CSIM (GENERIC CONFIGURATION and DOWNLOAD REQUEST
  with P2 `02`, `04`, `05`, `06`): PUZL (C.S0016 3.5.6, 3.5.7, 4.5.6, `uicc_csim_puzl.c`):
  dimensions, priorities, a user zone and the list in segments from EF.PUZL with the
  limits of EF.MAXPUZL; user zones inserted and updated in segments (parsed for the
  types 1 to 6 and checked with their CRC), deleted, with a new priority, the PUZL
  flags; COMMIT writes the new list. System Tag (3.5.10, 3.5.11, 4.5.9,
  `uicc_csim_lists.c`): the home system tag and the group tag, specific tag and call
  prompt lists of EF.HOME_TAG, EF.GROUP_TAG, EF.SPECIFIC_TAG, EF.CALL_PROMPT in
  segments with their CRC. MMS (3.5.12, 4.5.10, `uicc_csim_mms.c`): the MMS URIs are
  the MMS Relay/Server addresses of the sets of EF.MMSICP, a new index starts a set.
  MMSS (3.5.13, 3.5.14, 4.5.11): the mode settings, MLPL and MSPL of DF.MMSS
  (C.S0074-B 3.1) in segments with their size and CRC; no WLAN parameters (no EF for
  them). The test profile has EF.PUZL with one user zone, EF.MAXPUZL, EF.MMSICP with
  service n19, larger tag EFs and DF.MMSS `5F3C` in DF.TELECOM. MMD has no command on
  the CSIM (its parameters are the ISIM's).
- The service commands of the CSIM (`uicc_csim_services.c`): BCMCS (C.S0023 4.9,
  S.S0083-A 4.5, X.S0022-A 11.3.2): Retrieve SK, Update BAK (the BAK decrypted with
  ESP_AES under TK of the BCMCS root key), Delete BAK, Retrieve SRTP SK (the key
  derivation of RFC 3711), Generate Authorization Signature (EHMAC-SHA-1), BCMCS
  Authentication (Auth-Key); the BAKs in the new secret EF `a01b`, their parameters in
  EF.BAKPARA and EF.UpBAKPARA. APPLICATION AUTHENTICATION (C.S0023 4.10): CRAM-MD5,
  HTTP Digest MD5 and MD5-sess, SASL DIGEST-MD5 with the credentials of the new secret
  EF `a01c` as EF.AuthCapability allows. LCS (S.S0110-0, C.S0065 9.4.8): S-SAFE
  VERIFICATION AND DECRYPTION, TLS GENERATE MASTER SECRET (Session-A and Session-B,
  chained blocks), TLS GENERATE VERIFY DATA, TLS VERIFICATION AND GENERATE KEY BLOCK;
  LCS_ROOT_KEY in `a018`. New in the crypto library: EHMAC-SHA-1 of S.S0078-A with its
  test vectors, f4 with a family key, HMAC-MD5, the PRF of TLS 1.0; ESP_AES takes no
  fresh. Status words `9402`, `9404`, `9804`. The test profile has the BCMCS root key,
  LCS_ROOT_KEY, EF.BAKPARA, EF.UpBAKPARA, EF.AuthCapability, EF.LCSVER, EF.LCSCP and
  services n17, n18, n22. Card test `csim/csim_services`.
- The R-UIM (3GPP2 C.S0023-D) on the GSM interface of the card (class `A0`, TS 51.011
  9, `uicc_2g.c`): SELECT by file ID with the responses of an MF, a DF and an EF
  (9.2.1, the access conditions of an EF from its rule in EF.ARR, INCREASE from an
  AM_DO with its header) fetched by GET RESPONSE after `9FXX`, STATUS, READ and
  UPDATE BINARY and RECORD, SEEK, INCREASE, INVALIDATE, REHABILITATE, the CHV commands
  (CHV1 is PIN1, CHV2 the second PIN), SLEEP, the toolkit commands, the status words
  of 9.4. DF_CDMA `7F25` is the CSIM's ADF, so both share every EF; the ADFs are not
  seen on this interface. The cdma2000 commands of C.S0023 2.6.2 run on the CSIM's
  implementation from DF_CDMA after CHV1, a failed authentication answers `9804`;
  MMD CONFIGURATION and DOWNLOAD REQUEST answer "BLOCK_ID not supported". `A0` is no
  longer an unknown class. Test `ruim`, card tests `ruim/ruim_files` and
  `ruim/ruim_cave` (feature `ruim`).
- Crypto library for the Java Card API: integers up to 4160 bits (`ss_mpi`:
  Montgomery multiplication, inverses for odd and even moduli, gcd, Miller-Rabin,
  prime generation), message digests behind one interface with the chaining value
  readable and settable (`ss_hash`: MD5, SHA-1, RIPEMD-160, SHA-224 to SHA-512,
  SHA-3, SHAKE256, HMAC), SEED (`ss_seed`), elliptic curves over prime fields with
  any domain parameters and point compression (`ss_ecp`) and over binary fields
  (`ss_ec2m`, ladder of Lopez and Dahab), Ed25519, Ed448 and X448 (`ss_ed`), RSA
  with CRT keys, key generation, PKCS #1 v1.5, PSS and OAEP (`ss_rsa`). The test
  `pkcrypto` checks them against vectors from other implementations
  (`tests/pkcrypto/gen_vectors.py`).
- A Java Card virtual machine and runtime environment (library `jcvm`, Java Card
  Platform 3.1 VM and RES, API 3.2 Classic): CAP files of compact format 2.1 to 2.3
  through the ISD (INSTALL [for load], LOAD with DAP blocks, DELETE of load files and
  instances), linked by token against `java.lang` and `javacard.framework` written in C
  and bound to the tokens of the export files (`utils/jc_exp2c.py`); the interpreter
  with all byte codes and the int type; static fields and `<clinit>` arrays, library
  packages, classes subclassed across packages (token mapping of format 2.3); the
  firewall of RES 6.2.8 with entry point objects, global arrays, shareable interfaces,
  array views and temporary objects; transient memory, transactions with the commit
  capacity, object deletion; select, deselect and process with the SELECT command,
  MultiSelectable on logical channels, AppletEvent, the deletion checks of RES 11.3.4;
  APDU, AID, OwnerPIN and OwnerPINBuilder, JCSystem, Util, SensitiveArrays, Resources.
  The heap is kept in storage blobs, two copies with a sequence number and a CRC. New
  in `applet.h`: `select_cmd`, `install_full`, `delete_check` and the loader's
  `power_up`; in `storage.h`: blobs. Test applets in Java (`tests/javacard`), the test
  `jcvm` against the answers of the reference implementation, card test
  `javacard/javacard_basic` (feature `javacard`) through the ISD with SCP03. Option
  `CONFIG_DISABLE_JCVM`.
- `javacard.security` and `javacardx.crypto` of API 3.2 in the Java Card virtual
  machine: KeyBuilder with all key types (DES, AES, SEED, HMAC, generic secret, RSA
  and RSA CRT, DSA, DH, EC over prime and binary fields, XEC with
  NamedParameterSpec, shared domain parameters, transient keys), KeyPair with
  generation (default curves and groups, DSA parameters, RSA with a set exponent);
  MessageDigest, InitializedMessageDigest, RandomData, Checksum (ISO 3309 CRC 16 and
  CRC 32); Signature with DES/AES MACs (ISO 9797-1 algorithms 1 and 3 with all
  paddings, CMAC), HMAC, RSA (PKCS #1 v1.5, PSS, ISO 9796-2 scheme 1 with
  SignatureMessageRecovery), DSA, ECDSA (DER and plain), Ed25519 and Ed448, signing
  of pre-computed hashes; Cipher with DES, AES, SEED in ECB, CBC, CFB, CTR, XTS and
  all paddings, RSA PKCS #1 v1.5, OAEP and no padding; AEADCipher with GCM and CCM;
  KeyAgreement with ECDH (cofactor, plain, x and y), PACE generic mapping, DH, X25519
  and X448; the one-shot objects. An engine keeps its state outside the heap; a card
  reset clears it but keeps its key. The test applet `org.openuicc.jctest.crypto`
  and 25 scripts of `jcvm` with answers checked against the reference
  implementation (the differences, where the simulator does not follow the
  specifications, are listed in `tests/javacard/README.md`).
- SM2, SM3 and SM4 in the crypto library (`ss_sm2`, SM3 in `ss_hash`, `ss_sm4`)
  and in the Java Card API: MessageDigest.ALG_SM3, SM4 keys (TYPE_SM4, also
  transient through ALG_TYPE_SM4), Cipher SM4 in ECB and CBC with all paddings,
  the CBC-MAC of SM4, SM2 keys with NamedParameterSpec.SM2, SM2 signatures with
  SM3 over Z of the default identity (DER), SM2 encryption (C1 || C2 || C3) and
  the key exchange of KeyAgreement.ALG_SM2 and ALG_SM2_WITH_CONFIRMATION with
  the applet's SM2KeyAgreementParameterSpec. Test `crypto_sm` of `jcvm` against
  Bouncy Castle and cryptography, SM vectors of gmssl in `pkcrypto`.
- The file access API of ETSI TS 102 241 in the Java Card virtual machine:
  `uicc.access` (UICCSystem, FileView, UICCException),
  `uicc.access.bertlvfile` (BERTLVFileView) and
  `uicc.access.fileadministration` (AdminFileViewBuilder, AdminFileView,
  AdminException) on the views of `fileview.h`, for the access domains given at
  INSTALL; a view keeps its file context per transient type (persistent,
  CLEAR_ON_RESET, CLEAR_ON_DESELECT). The packages of TS 102 241 are linked
  (the export files of its Annex B, `utils/jc_exp2c.py`). New in `fileview.h`:
  `ss_fv_select_sfi()`, `ss_fv_read_record_full()`, `ss_fv_search()`; a case 4
  command answered with a warning ('62F1') gets its data with GET RESPONSE. Test
  applet `org.openuicc.jctest.uicc` and script `uicc_fileview` of `jcvm`.
- The TLV handlers of TS 102 241 in the Java Card virtual machine: `uicc.system`
  (HandlerBuilder with EDIT_HANDLER and BER_EDIT_HANDLER, the volatile byte array
  of UICCPlatform, UICCSystemException), ViewHandler, EditHandler,
  BERTLVViewHandler, BERTLVEditHandler of `uicc.toolkit` (COMPREHENSION-TLVs
  with the CR flag, the current TLV of findTLV()), ToolkitException;
  AdminFileView.createFile() and resizeFile() with the FCP template of a
  handler. Script `uicc_handler` of `jcvm`.
- The CAT Runtime Environment of TS 102 241 for Java Card applets: ToolkitRegistrySystem
  and the ToolkitRegistry of an applet (events, menu entries, timers, poll interval
  in seconds, service identifiers, file events by File List or FileView, the
  priority query of PROACTIVE_HANDLER_AVAILABLE), available from the applet's
  install() on; the ProactiveHandler (init, the command helpers, send),
  ProactiveResponseHandler, EnvelopeHandler (with the BER tag of the envelope,
  'D8' for the intra-UICC events) and EnvelopeResponseHandler (post,
  postAsBERTLV) as temporary entry points, available as TS 102 241 6.6 says;
  applets triggered through their ToolkitInterface, ISOException '9300' as
  REPLY BUSY. ProactiveHandler.send() suspends the thread of the applet until
  the TERMINAL RESPONSE: the card goes on with other commands and applets, the
  applet resumes with the general result (UNAVAILABLE_ELEMENT without one or
  when the command is given up), a transaction of the applet is aborted; an
  applet triggered while it waits answers REPLY BUSY; a reset or its deletion
  drops it. Test applet `org.openuicc.jctest.toolkit` and script `uicc_toolkit`
  of `jcvm`.
- INSTALL [for install] registers the instance and its toolkit and file access
  parameters before the application installs itself (its registry is there for
  install()), and takes them back if the installation fails. The CAT Runtime
  Environment sends its system proactive commands (SET UP MENU, SET UP EVENT
  LIST, POLL INTERVAL) also right after a command of an application that
  changed its registration. An event not defined by TS 102 241 or TS 31.130 is
  not supported. New in `toolkit.h`: `ss_tk_open()`, `ss_tk_close()`,
  `ss_tk_post_available()`, `ss_tk_envelope_tag()`, `ss_tk_has_menu_entry()`,
  `ss_tk_pha_prioritized()` (a menu entry of another application is now
  `-ENOENT`); in `fileview.h`: `ss_fv_path()`.
- Icons and text attributes of menu entries (TS 102 241 initMenuEntry(),
  changeMenuEntry(), setMenuEntryTextAttribute()): SET UP MENU carries the item
  icon identifier list when every item has an icon ('not self-explanatory' when one
  application prefers it) and the item text attribute list when one is not the
  default; kept in the new EF `a01d` of the test profile (`ss_tk_set_menu_icon()`,
  `ss_tk_set_menu_text_attribute()`). TerminalProfile (check, getValue, copy) and
  the TerminalCapabilityHandler of `uicc.system` on the TERMINAL PROFILE and
  TERMINAL CAPABILITY of the card session (`ss_tk_terminal_profile()`,
  `ss_tk_terminal_capability()`).
- `uicc.suspendresume` of TS 102 241 10.2: SUSPEND UICC calls suspendRequest() of
  the applets that are a SuspendMechanism (refused with '9864' by an exception,
  SUSPEND_REQUEST_REJECTED, less than the minimum or a unit not defined; the
  lowest maximum answered), then suspendOperation(); the transient memory and the
  selections of the applets stay over the resets until RESUME, which reselects
  them without deselect() and select() and calls resumeIndication(); a command
  before RESUME or a wrong token makes the reset take effect. SuspendUtil
  (timeCompare, timeToSeconds, secondsToTime with the units of Annex A) and
  SuspendException. New in `applet.h`: the `suspend` callback of the load file
  handler and `ss_applet_suspend()`. Script `uicc_suspend` of `jcvm`.
- The GlobalPlatform Card API (`org.globalplatform` 1.8) in the Java Card virtual
  machine: GPSystem (life cycle states of the card and of the applet, lockCard()
  and terminateCard() with their privileges, setCardContentState(),
  getRegistryEntry() of the applet itself or, with Global Registry, of another
  application or the ISD, getCardInfo() with the historical bytes of the ATR and
  the card data, setATRHistBytes() with Card Reset) and GPRegistryEntry (AID,
  privileges, state, association with the ISD, setState() with the rules of
  GP Card Specification 5.1 and 5.3). STORE DATA after INSTALL [for
  personalization] reaches a Java Card applet through Personalization or
  Application processData(). New EF `a01e` of the test profile for the
  historical bytes (`ss_atr_set_historical()`); `ss_gp_card_lifecycle_change()`,
  `ss_gp_card_data()`. Test applets `org.openuicc.jctest.gp` and script `gp_api`
  of `jcvm`.
- The SecureChannel of the GlobalPlatform Card API (with SecureChannelx and
  SecureChannelx2): an applet opens an SCP03 or SCP02 session of the ISD's key
  sets on its logical channel with processSecurity() (INITIALIZE UPDATE,
  EXTERNAL AUTHENTICATE), unwraps its commands (C-MAC, C-DECRYPTION) and wraps
  its responses (R-MAC, R-ENCRYPTION), decrypts and encrypts sensitive data with
  the DEK, changes the security level, not below the compulsory one that stays
  after an abort until resetSecurity(); the session ends with the selection.
  Java Card applets get commands with secure messaging. New in `applet.h`:
  `ss_gp_sc_*()`; `ss_scp03_dek_encrypt()`. The host side of the test sessions
  comes from `tests/jcvm/gen_gp_sc.py`, written with the Python package
  cryptography.
- CVMs and Global Services of the GlobalPlatform Card API. GPSystem.getCVM()
  gives the PINs of the card ('01' to '08', the Universal PIN '11', '81' to
  '88') as CVMs: verify() in ASCII or BCD with the try counter of the PIN,
  update(), setTryLimit(), blockState() and resetAndUnblockState() with the CVM
  Management privilege, resetState(); VALIDATED is the verified state of the
  PIN, shared with VERIFY PIN, INVALID_SUBMISSION ends with the card session;
  changes in a transaction are put back when it is aborted. Global Services:
  service names recorded at INSTALL (Global Service Parameters 'CB' in 'EF'),
  GPRegistryEntry.registerService() and deregisterService() with the Global
  Service privilege and unique names, GPSystem.getService() by name or by
  AID through the applet's GlobalService, getCVM() of other CVM identifiers
  through a Global Service; the runtime has the names of its CVMs and the
  High Update Array Builder of TS 102 241 9.1 (`uicc.services.highupdatearray`,
  JX property JC). The names are kept in a blob and go with their applet. New
  in `uicc_pin.h`: `ss_uicc_pin_cvm_*()`; the PIN state has the failed CVM
  comparisons, kept over SUSPEND UICC (state version 2). The `jcvm_test`
  script command `install` takes the system specific parameters. Test
  applets GpApp (a Global Services Application), GpCvm and Echo.
- USSD download (3GPP TS 31.111 7.6) and the remaining (U)SAT events of TS
  31.130: a USSD string of TS 31.115 6 (DCS '96', PFI, CCF of concatenated
  strings, the CPI '03') carries a command packet for remote management or for
  the TAR of a toolkit application (EVENT_FORMATTED_USSD, data deciphered); the
  response packet (RPI '04') goes back after the PFI in the answer. Other strings
  go to EVENT_UNFORMATTED_USSD. The 3GPP event downloads (I-WLAN access status,
  network rejection, CSG and CAG cell selection, IMS registration, incoming IMS
  data, data connection status change) trigger their events and are in SET UP
  EVENT LIST. New: `ss_uicc_remote_cmd_receive_ussd()`, the event constants in
  `toolkit.h`.
- `uicc.usim.toolkit` of TS 31.130 for Java Card applets: the
  USATEnvelopeHandler (USATEnvelopeHandlerSystem) with the TP-UDL, user data,
  short message and secured data of short messages, Cell Broadcast messages and
  USSD strings; `uicc.usim.suci`: SUCIRegistry keeps one SUCICalculator per
  USIM (kept over a restart, gone with the applet's package), whose getSUCI()
  answers GET IDENTITY in SUCI context ('6F00' after an exception);
  `uicc.usim.access` (constants). The API tables have the packages of TS
  31.130. New: `ss_suci_calculator_set()`, `ss_suci_usim_aid()`, `jc_usim.c`.
- `uicc.usim.geolocation` of TS 31.130: GeoLocationBuilder and GeoLocation with
  the Geographical Location Parameters of TS 31.111 8.94 (checked ranges, alpha
  and icon identifiers); performGeoLocationRequest() sends GEOGRAPHICAL LOCATION
  REQUEST ('16') to a terminal with class "n" and waits for its TERMINAL
  RESPONSE (FUNCTION_DISABLED, UNABLE_TO_PROCESS_COMMAND, one request at a
  time); the ENVELOPE (Geographical Location Reporting, 'DD') goes to the
  listener with a GeoLocationInfo: latitude and longitude in degrees, minutes
  and seconds (a point of TS 23.032 or the centroid of a polygon; $--RMC,
  $--GGA, $--GLL, $--GNS), altitude, the velocity fields, the buffer of the
  location. New: `ss_uicc_cat_geo_set()`.
- Test applet `org.openuicc.jctest.usat` for the three packages (built with the
  sources of TS 31.130 Annex A, `USIM_API` of `tests/javacard/build.sh`) and
  script `usat_toolkit` (test `jcvm_usat`) from `tests/jcvm/gen_usat.py`.
- A USSD response packet longer than 159 bytes (TS 31.115 6.4) goes by SEND
  USSD as a concatenated USSD message (DCS '96', PFI '05', CCF; the strings one
  after the other, the rest dropped when one fails), the answer to the USSD
  download is the notice with RSC '0C'. New: `ss_uicc_ussd_tx()`; the
  parameter `ussd_response` of `ss_uicc_remote_cmd_receive_ussd()`.
- Fixed: the PC/SC tests waited for a pcscd stopped by the test before them.
- RandomData refuses to generate no bytes (ILLEGAL_VALUE, as the reference
  implementation); script `crypto_random`.
- Fixed: a point multiplied in place on a binary curve (`ss_ec2m_mul()` with the
  result in place of the point) came out wrong. A command answered `6Cxx` again
  after its repetition with that Le is no longer repeated without end
  (`ss_application_apdu_transact()`).
- The test algorithm of TS 34.108 §8.1.2 ("XOR-3G") as algorithm `02` of `a001`/`a012`:
  RES of a configurable length, CK, IK, AK, no SQN check, resynchronisation on AMF
  `FFFF`; the GSM context gives c2/c3 of it. A laboratory option bit in the key file
  leaves the SQN unchecked for MILENAGE and Tuak.
- K and OPc of the ISIM apart from the USIM's in the optional EF `a012` (the layout of
  `a001`), and its SQN in the optional EF `a013`; without them the ISIM shares the
  USIM's.
- SCP02 on OTA key sets: INITIALIZE UPDATE with the KVN of an `a00f` key set of three
  two-key Triple DES keys opens SCP02 with KIc, KID and KIK as ENC, MAC and DEK and a
  sequence counter of the key set (now 105-byte records), as on cards that share the
  key version of OTA and SCP02; PUT KEY of OTA key sets also in a secure channel
  session. The private network example uses SCP02 on key set 1, as the manual's card.
- Access rules referenced by SE ID (TS 102 221 table 9.0c): the EF.ARR record of the
  channel's security environment, SE01 with the application PIN enabled (the global
  PIN of the active application, or every application PIN without one) or the
  Universal PIN enabled and not used, SE00 else (tables 9.0d, 9.1); taken again when
  the SE changes while the file is selected. For the terminal and for file views.
- POLL INTERVAL NEGOTIATION is answered with the Call control/Poll Interval
  Negotiation result: "Modified" with the shorter interval the applications ask for,
  else "Accepted" (TS 102 223 §7.5.22, TS 102 241 §6.2).
- Service identifiers of toolkit applications (TS 102 241 §6.2, §6.4): the maximum
  number of services of INSTALL and the identifiers allocated in the optional EF
  `a011`, `ss_tk_allocate_service_identifier()` and `_release_`, DECLARE SERVICE only
  for an identifier of the application, the local connection event in SET UP EVENT
  LIST once a service is declared and EVENT DOWNLOAD (local connection) for the
  application that declared it.
- The (U)SAT events of TS 31.130 for toolkit applications: FORMATTED_SMS_PP_ENV (a
  packet for the application's TAR, its MSL, the data deciphered,
  `ss_tk_secured_data()`, the posted data in the response packet),
  UNFORMATTED_SMS_PP_ENV (single and concatenated messages), Cell Broadcast download
  with pages collected, FORMATTED_SMS_CB (message identifiers `1080`–`109F`, also for
  remote management, no response packet) and UNFORMATTED_SMS_CB, MO SHORT MESSAGE
  CONTROL, FORMATTED_SMS_PP_UPD and UNFORMATTED_SMS_PP_UPD for short messages
  stored by UPDATE RECORD of EF.SMS; registration rules of §6.3. EF `a005` of the
  test profile has a counter for the TARs `C00000`–`CFFFFF`; the USIM of the test
  profile has EF.SMS (4 records, service n°10).
- Script Chaining `11` for remote file management: the chained context (current file,
  active ADF, current record, tag pointer, PIN verification status) is kept across
  card resets in the optional EF `a010` until the last script; without the file the
  Script Chaining Response is `03`. Card test `ota_chain_reset` (feature
  `chain_reset`).
- PUT KEY of OTA key sets by remote application management (TS 102 226 §8.2.1.5): key
  sets with KIc, KID and DEK (KIK) in the optional EF `a00f`, taken before `a004` for
  every TAR; new keys of a key set under its own DEK, a new key set under the DEK of
  the packet's key version; AES (CBC, key length and padding) and Triple DES (ECB)
  DEKs, KCVs checked and returned. The test profile and the private network example
  have key sets in `a00f`.
- RFM bindings in the optional EF `a00e` (TAR to the UICC shared file system or an
  ADF by AID); `B20100` is the ISD's TAR as well. An example personalization for a
  private network test card with the TARs of TS 101 220 annex D
  (`profile/examples/private-network.apdu`), its card description and known AKA
  answers, run as ctest `profile_example`; card test `ota/ota_usim`.
- Master image and cards: the master card is packed as an image before it is locked;
  each card is made from it with its own ICCID, IMSI, K, OPc and PINs, then locked and
  tested with its own card description (`utils/image.py`).
- Specifications: `specs/README.md` lists every specification the code is written from
  (version, title, where the code uses it); the RFCs and NIST publications used are in
  `specs/rfc` and `specs/nist` under their own terms, not CC BY-SA 4.0;
  `specs/fetch.sh` downloads the free ETSI, 3GPP and 3GPP2 documents into
  `specs/docs/`, which git ignores.
- SIM on the GSM interface (class `A0`, 3GPP TS 51.011): DF_GSM `7F20` with the EFs of
  10.3 in the test profile (IMSI, Kc, PLMNsel, HPPLMN, SST, SPN, BCCH, ACC, FPLMN, LOCI,
  AD, Phase, KcGPRS, LOCIGPRS) and RUN GSM ALGORITHM (9.2.16) in DF_GSM after CHV1:
  GSM-MILENAGE of TS 55.205 with SRES derivation function #1 or #2 (option bit 2 of the
  key file), the GSM context of Tuak and of the test algorithm of TS 34.108; keys in
  the optional `3f00/a01f`, else `a001`. INS `88` is RUN CAVE in DF_CDMA. Tests
  `gsm` (the 19 test sets of TS 55.205) and card tests `gsm/gsm_files`,
  `gsm/gsm_algorithm` (descriptions: `gsm_aka`, `gsm_k`, `gsm_opc`, `gsm_sres`); the
  example profiles and `utils/image.py` write DF_GSM's EF.IMSI (and `a01f`) too.
- COMP128-1 for the SIM's RUN GSM ALGORITHM and the GSM context (algorithm `04` of the
  key file), written from the description published in 1998; test vectors from another
  implementation. RUN GSM ALGORITHM answers `6710` for a length other than 16 and
  `9408` outside DF_GSM (RUN CAVE outside DF_CDMA too), as TS 51.011 9.4 has it.
- File body sharing (link EFs and data EFs) as the card vendors' COS have it: CREATE
  FILE with the file mirroring object `91` in `A5` (`9A` the AID of an ADF, `9B` the
  path of the data EF) makes a link EF that uses the data EF's content and takes its
  structure and size; the card keeps the path (`93`) and the number of link EFs
  (`92`) in the FCPs. RESIZE FILE of either answers `6985`; DELETE FILE of a data EF in
  use deletes it logically until its last link EF goes. The test profile makes EF.IMSI,
  HPPLMN, ACC, FPLMN, LOCI, AD and LOCIGPRS of DF_GSM link EFs of the USIM's EFs;
  `utils/tree.py` lists, checks and writes them. Test `linked_ef`.
- After the USIM is selected on a logical channel, commands of class `A0` answer `6E00`
  until the next reset (TS 31.101 4.1, TS 31.122 8.1.1). Tests `gsm` and `linked_ef`
  reset the card between the USIM and the SIM.
- docs/comp128-2-3.md: COMP128-2 and COMP128-3 described for implementers (round
  function, compression, tables, a worked example, test vectors); no code yet.
- specs/README.md and `specs/fetch.sh`: the conformance test specifications TS 31.122,
  TS 51.017, TS 31.048, TS 23.048, TS 51.013, TS 31.124 and ETSI TS 102 230-2.
- Card test suite `c31122`: the procedures of the USIM conformance test specification
  (TS 31.122 7.1, 7.2, 7.3.1, 7.3.2.1, 8.1.1, 8.2.2, 8.2.3, 8.3, 8.4.1) for the simulator
  and cards in a reader; the EF table of TS 31.102 clause 4 in `tests/card/c31122_efs.h`.
- AUTHENTICATE answers `9864` (security context not supported) for the GSM context
  without service 27, for the GSM context in the ISIM and for the VGCS/VBS, GBA, MBMS and
  local key contexts (TS 31.102 7.1.1, TS 31.122 7.3.1); `6B00` only for the RFU values.
- Test profile, found by `c31122`: EF.UST has SFI `04` and EF.SMSP is read and updated
  with PIN1 (TS 31.102 4.2.8, 4.2.27). The handset example: EF.PNN and EF.OPL read
  always, EF.MMSUP, EF.Pseudo, EF.CSGT and EF.HNBN updated with PIN1.
- Fixed: CREATE FILE with an object of a two-byte tag in the FCP template made the card
  read past the template while it removed the objects of file body sharing (found by
  the fuzzer); objects whose length does not fit are now refused (`6A80`).
- Card test suite `c51017`: the procedures of the SIM conformance test specification
  (TS 51.017 6.3 to 6.6) on the GSM interface, for the simulator and cards in a reader;
  each sets up its initial conditions and puts the card back. The card description
  takes `pin2` and `puk2`.
- GSM interface: GET RESPONSE as the first command after a reset answers the MF's
  response; GET RESPONSE only after a command that answered `9FXX` (`6F00` after STATUS).
- Test profile: EF.ACM in the USIM (cyclic, INCREASE with PIN1) with its link EF in
  DF_GSM, EF.ADN in DF_TELECOM, records 9 and 10 of the MF's EF.ARR and 8 of the USIM's.
- Test profile: the `80 01 00` access rules of the EF.ARR records (an access mode byte
  that covers no command) are `80 01 18`: DEACTIVATE and ACTIVATE FILE (INVALIDATE and
  REHABILITATE on the GSM interface) with ADM, as TS 31.102 and TS 51.011 give them.
- UNBLOCK PIN enables the PIN and satisfies its access condition level (TS 102 221
  11.1.13.1.1). On the GSM interface ENABLE CHV satisfies CHV1 (TS 51.011 9.2.10).
- GSM interface (TS 51.011, TS 51.017): READ and UPDATE BINARY past the end answer
  `67XX` with the bytes there are (not `6CXX`), an offset past the end `6B00`; UPDATE
  RECORD of a cyclic EF in another mode than PREVIOUS `6B00`; after SELECT of a cyclic
  EF the record pointer is on record 1, the last updated.
- Fixed: loading a persistent Java Card object of length 0 passed a null pointer to
  `memcpy()` (UBSan).
- TS 31.048 test suite: `utils/ts31048.py` converts the test area scripts of its Annex
  E (from the specification's archive, not in the repository) into APDU scripts;
  `profile/examples/ts31048.apdu` (made by `ts31048.py`) is its test card (key sets of
  4.4.1, TARs `012345`, `012347`, `000000`, CHV1 of Annex C.1, DF_SIMTEST of Annex C.2);
  ctest `ts31048` compares the results with `tests/ts31048/expected.txt`. Remote file
  management and the security test areas pass, but for response packets to senders the
  card cannot authenticate (none, as TS 31.115 4.2 requires); remote applet management
  with the test applets needs `sim.toolkit` of TS 43.019.
- APDU scripts: `XX` for any byte in expected data, several status words separated by
  commas, `profile sim|usim <hex>` (TERMINAL PROFILE and the proactive commands
  answered), `switch` / `case` / `end`.
- OTA (found by TS 31.048): a discarded command packet (unreadable header, unsupported
  coding, no keys, wrong checksum, below the MSL without a checksum) answers `9000`
  with no further action (TS 102 225 4.1); a response packet with an error status goes
  with `6200` (`9EXX` on the GSM interface) as an RP-ERROR; a counter out of range is
  reported when the packet meets the MSL; a PoR asked for by SMS-SUBMIT goes only by
  SEND SHORT MESSAGE (no status `0B` notice), with TP-PID `00`; padding octets of a
  ciphered response packet are `00`.
- Remote file management of the SIM: `9FXX` counts as success in a command string,
  SELECT by path from the MF (P1 `08`) in a command string (TS 31.048 5.4.2.1); GET
  RESPONSE with P3 `00` gives all the data in a command string (TS 102 226 5.1.1), and
  `6CXX` on the T=0 interface (ISO/IEC 7816-3: 256 bytes).
- Card tests: on T=0 a warning (`62XX`, `63XX`) to a command with data has its data
  fetched by GET RESPONSE.
- SIM API for Java Card of 3GPP TS 43.019 in the JCVM: `sim.toolkit` (ToolkitRegistry
  from the constructor on, before `Applet.register()`; the system handlers, sharing the
  lists of those of `uicc.toolkit`; MEProfile; `processToolkit(byte)` on the Applet
  object; the ToolkitException of `sim.toolkit`) and `sim.access` (the SIMView of each
  applet through the GSM interface, under the access domain of its SIM toolkit
  parameters, at the MF at each activation; SIMViewException from the status words of TS
  51.011). The API tables come from the export files of its Annex B. Test applet
  `tests/javacard` sim and script `sim_toolkit` (in `jcvm_usat`).
- TS 31.048 remote applet management now runs with the test applets: ANA_INS_LOAD,
  RAM_RAB_CMDS, RAM_RAB_MNGT, RAM_RCC_INPT and RAM_RCC_STRC pass; ANA_INS_INMS and
  ANA_RAM_CMDS but for Release 17 differences (`tests/ts31048/expected.txt`).
- CAT runtime: applications registered to one event are triggered one after the other
  also when one waits for the TERMINAL RESPONSE of its proactive command (the others
  after it, TS 102 241 6.2); SET UP MENU, SET UP EVENT LIST and POLL INTERVAL only when
  the TERMINAL PROFILE has them; the menu again after an application is locked,
  unlocked or made selectable; command number `01` for the commands of applets too.
- INSTALL: the SIM file access and toolkit parameters (`CA`) may end after the menu
  entries; without TAR values the TAR comes from bytes 13 to 15 of an AID of 16 bytes;
  memory limits `C6`, `C7`, `C8` of 2 bytes, or 4 for a value above 32767 (`6A80`
  otherwise); packages with up to 32 applets (`SS_APPLET_MODULES_MAX`).
- GlobalPlatform: SET STATUS of an application by the ISD locks with b8 set and unlocks
  with b8 clear, the other bits ignored, to the current state refused (GP 2.3.1
  11.10.2.2); load files without applets (libraries) in GET STATUS and DELETE (loader
  `elf_at()`); GET STATUS also in the response format of older versions (P2 b2 `0`).
- OTA: a counter record (`a005`) is needed only for the counter modes that check the
  counter (TS 102 225 5.1.4).
- SCP02 R-MAC (GP 2.3.1 E.4.5, option `35`): EXTERNAL AUTHENTICATE at levels `10`, `11`,
  `13` with an R-MAC in each response; BEGIN R-MAC SESSION (`7A`, P1 `10` or `00`) and
  END R-MAC SESSION (`78`, P2 `01` or `03`); errors are in the R-MAC chain but carry no
  R-MAC (no data field). Also for the SecureChannel of applications: setSecurityLevel()
  with R-MAC, BEGIN and END R-MAC SESSION through processSecurity(). Host side in
  `tests/scp02/gen_vectors.py`.
- Access Rule Files in the ARA-M's answers (GP SEAC v1.1 2.3, chapter 7, annex G): the
  ARA-M reads the PKCS#15 DF (EF.DIR or DF name), ODF, DODF, ACMF, ACRF and ACCFs and adds
  their rules to GET DATA [All] and [Specific], with what they leave out filled in as
  table G-2 says and the rules of one REF-DO combined as 3.4.1 says (NEVER before APDU
  filters before ALWAYS, filters joined); the refresh tag covers the ACMF's; '6F00' for
  a wrong coding (7.3); install parameter '02' turns it off. Tests in `tests/ara`, the
  handset card (`profile_handset`) and the card test `gp/aram_arf`.
- Extended length APDUs (ISO/IEC 7816-4 5.1, annex A; Java Card RES 9.4.4): an applet that
  implements `javacardx.apdu.ExtendedLength` takes up to 32767 bytes of data (the 7-byte
  header, the data from offset 7, received in parts) and answers up to 32767 bytes; on the
  APDU interface as they are, over T=0 the extended APDU in ENVELOPE commands (`00 C2`) and
  case 2E with P3 `00` (Ne 32767), long responses with `61xx` and GET RESPONSE; `6700` for
  an applet without ExtendedLength and for more than 256 bytes to the card's own commands;
  `javacardx.apdu` and `javacardx.apdu.util` (APDUUtil) in the API tables; CLA validity of
  ISO/IEC 7816-4 5.4.1 in isValidCLA() and isSecureMessagingCLA(); the ATR's card
  capabilities tell extended Lc and Le. An `extended_length()` callback for modules in C.
  Tests: script `ext` of `jcvm_test` (checked on the reference implementation up to the T=0
  steps), the parser in `core_test`, the card test `javacard/javacard_ext`.
- Java Card RMI (Runtime Environment Specification chapter 8) with `javacard.framework.service`,
  `java.rmi` and `java.io` in the API tables: BasicService and its Common Service Format,
  Dispatcher (services by phase in their order, process() sending the Output Ready data),
  RMIService (the answer to SELECT with the initial reference, INVOKE: the remote method by its
  hash in the remote_interface_info of the Class Component, primitive and array parameters by
  the signature pool, global arrays for array parameters, results of every kind, remote
  references in the class and the interfaces format, API and applet exceptions, the error
  responses, the identifiers of the current selection only, setInvokeInstructionByte()),
  CardRemoteObject (export and unexport kept in the heap), ServiceException. Tests: script
  `rmi` of `jcvm_test` (answers of the specification: the reference implementation has no RMI)
  with a restart from storage, the card test `javacard/javacard_rmi`.
- Supplementary Security Domains (GlobalPlatform Card Specification v2.3.1 7.2): the
  built-in security domain module (load file `A0000001515350`, module `A000000151535041`),
  installed with the Security Domain privilege (and only it has it; no Delegated Management);
  SELECT with its own FCI, its own SCP02/SCP03 key sets in the new EF `a020` (SCP03 card
  challenge from its AID), the first ones from its parent by INSTALL [for personalization]
  and STORE DATA with DGI `00B9` and `8113` (11.11.4.1: key check values, keys over several
  commands), also to itself, and PUT KEY; SET STATUS from SELECTABLE to PERSONALIZED;
  INSTALL, LOAD and DELETE when PERSONALIZED with Authorized Management; GET STATUS, SET STATUS
  and DELETE only of what is associated with it unless Global Registry; card life cycle only
  with Card Lock or Card Terminate; INSTALL [for extradition] (P1 `10`) of applications,
  security domains (no loops) and load files; the associated security domain in the registry
  record and, for load files, in the new EF `a021` (INSTALL [for load] with a security
  domain AID), `CC` of GET STATUS from them; DELETE of a security domain with content
  refused, its key sets deleted with it; an application's SecureChannel uses its security
  domain's keys. GET STATUS of load files now lists the security domain load file. Tests:
  `ssd_test` (vectors of `gen_vectors.py` with the DES, AES and CMAC of Python's
  cryptography), the card test `gp/ssd` (feature `ssd`, `scp03_dek` in the card
  description).
- The card's own BIP channel for remote management (`bip.c`, `cattp.c`): PUSH (ETSI TS 102
  226 §9, CLA `80` INS `EC`) in a compact script of an SMS-PP DOWNLOAD opens a channel with
  OPEN CHANNEL from its data objects ('01': no local address, login and password together),
  a CAT_TP link on a UDP channel ('02', TS 102 127: active open with the identification of
  the PUSH or the ICCID, the peer's PDU and SDU sizes, a window of one PDU, segmentation and
  reassembly, positive acknowledgement, retransmission at TIMER EXPIRATION of a timer the
  card starts with TIMER MANAGEMENT, three retries, RST, NUL, duplicates, checksums), a TCP
  connection ('03') or sends the identification packet ('04', TS 102 225 table 6). The
  script waits for the result ('6F00' with the reason or the Result TLV when it fails) and
  its response packet goes by SMS-SUBMIT, announced with '0B' in the SMS-DELIVER-REPORT when
  the PoR was asked for there. Command packets on the link or connection (TS 102 225 §6, §7:
  CPI '01', BER CPL) run like those of an SM, by TAR, and their response packets (RPI '02')
  go back with SEND DATA (store mode for more than one command); Data available leads to
  RECEIVE DATA, a dropped link or RST to CLOSE CHANNEL. The AES checksum now takes headers
  of no whole blocks. Tests: `bip_test` (vectors of `gen_vectors.py`: the terminal and the
  server side worked out with Python's cryptography), the card test `ota/bip` (feature
  `bip`).
- BIP for remote management, completed: PUSH in the expanded format too (TS 102 226 §9.2 with
  §5.2: the script waits for it, its R-APDU TLV in the Response Scripting template); CAT_TP
  port addressing (TS 102 225 §6): on a link opened by PUSH to an application only its
  packets are run, by TAR when the PUSH went to the Multiplexing application (TAR `B20200`,
  TS 101 220 annex D), on TCP always by TAR (§7). The test profile has TAR `B20200` (AES,
  key version 3) in `a004` and its counter in `a005`.
- SCP81 (GlobalPlatform Card Specification Amendment B; ETSI TS 102 225 §8, TS 102 226
  §8.3): the administration session triggering parameters (tag `81`) in a command packet to
  the ISD's TAR `B20100` (automatic format detection, TS 102 226 §5.3) start a session; the
  card opens a TCP connection on its BIP channel (OPEN CHANNEL with the connection
  parameters), runs TLS 1.2 with a pre-shared key (`TLS_PSK_WITH_AES_128_CBC_SHA256`,
  `TLS_PSK_WITH_NULL_SHA256`, RFC 5246, 4279, 5487; max_fragment_length of RFC 6066) as
  client (`tls.c`), sends HTTP POST requests with X-Admin-Protocol, X-Admin-From,
  X-Admin-Script-Status and X-Admin-Resume, runs the remote APDU strings of the responses in
  the expanded format (Content-Length or chunked, X-Admin-Next-URI or SCWS-Next-URI,
  X-Admin-Targeted-Application) and posts their response strings, close_notify and CLOSE
  CHANNEL at the end (`scp81.c`). A failure of TLS sends a fatal alert and ends the session;
  a second trigger waits for the end of the first; the retry policy (retry counter, retry
  waiting delay on the card's timer) opens the channel again after a communication
  breakdown and resumes with the last request. Parameters missing from the trigger come
  from the ISD's administration session parameters: STORE DATA of the TLV `85`, GET DATA
  `0085` (EF `a022`). PSK TLS key sets (key type `85`, KVN `40`–`4F`, a DEK with them,
  KCV the first bytes of SHA-1) by PUT KEY in an SCP03 or SCP02 session, or in an SCP81
  session under the DEK of its key set (3.8.3); in GET DATA `E0`; INITIALIZE UPDATE does
  not take them. The test profile has the PSK TLS key set `40` in `a008` (now 6 records),
  TAR `B20100` in `a004` (Triple DES, key version 6) with its counter in `a005`, and the
  empty EF `a022`. Tests: `tests/scp81` (sessions against a TLS and HTTP server worked out
  in Python from the RFCs, byte by byte: both cipher suites, a PSK identity hint, a chunked
  script for an unknown application, a wrong server Finished, the ISD's parameters, PUT KEY
  of the PSK and a session with the new one, a retry after a failed OPEN CHANNEL, a resume
  after the link dropped), `scp81_live` (the card's channel on a socket to OpenSSL through
  Python's `ssl` module, both cipher suites; skipped without PSK support), card test
  `gp/scp81` (feature `scp81`); the applet test with PUT KEY of a PSK TLS key set and the
  administration session parameters.
- SCP81 key loading completed (GP Amendment B 3.7.1, 3.8, TS 102 226 §8.2.1.5): PSK TLS keys by
  STORE DATA (DGI `00B9` with a CRT of key type `85`, KID 1, and the DEK with KID 2, then DGI
  `8113`; the optional way of 3.8), also to the ISD itself without INSTALL [for
  personalization]; a PSK alone, by PUT KEY or STORE DATA, keeps the DEK of the key set.
  Under remote application management the DEK of PSK TLS keys: in an SCP81 session the DEK
  of its PSK TLS key set, Triple DES now too, CBC with a zero ICV (3.3.3.1, 3.8.3); by RAM
  over SMS and the other OTA transports the DEK of the changed key set, or for a new key set
  the DEK of the key version of the command packet (Triple DES ECB, AES CBC). The TLV `85` of
  the administration session parameters may span consecutive STORE DATA commands (block
  numbers in P2). Tests: `tests/scp81` (PUT KEY of a new PSK TLS key set and of a PSK alone
  over SMS, the parameters in two STORE DATA commands over SMS, PUT KEY under a Triple DES
  DEK and STORE DATA of a PSK in SCP81 sessions, a session with each new PSK), the applet
  test and the card test `gp/scp81` (STORE DATA of PSK TLS keys and of the TLV in two parts).
  `specs/README.md` links TS 101 220 V18.3.0, the version that has the TAR values (Annex D).
- SCP81 targeted security domains (GP Amendment B 3.3.3, 3.3.3.2, 3.6): a remote APDU string
  whose X-Admin-Targeted-Application names a Supplementary Security Domain goes to it in a
  command session whose context lasts from string to string until the target or the content
  type changes, the channel closes or the session ends. Without key sets and associated with
  the ISD the string is trusted (rule 1a); without key sets and associated with another
  security domain that one's secure channel verifies it (1b: INITIALIZE UPDATE takes the key
  sets of the associated security domain, `ss_gp_scp81_target()`, the context's
  `remote_sc`); with SCP02 or SCP03 key sets its own secure channel, opened by INITIALIZE
  UPDATE and EXTERNAL AUTHENTICATE in the strings, ended by an error of protection or the end
  of the command session (2a, 2b); with SCP81 key sets only "security-error". In the ISD's
  own strings a secure channel is refused (`6985`). Under SCP81 PUT KEY and STORE DATA take
  all keys under the DEK of the session's PSK TLS key set, also for a trusted Supplementary
  Security Domain. TLS (RFC 6066 4, RFC 5746, RFC 5246 7.4.1.4): the ServerHello must confirm
  max_fragment_length 2^10 (without it `handshake_failure`, another length
  `illegal_parameter`), renegotiation_info must be empty, any other extension gets
  `unsupported_extension`; records with up to 256 bytes of padding are taken, a record over the
  length or a plaintext of more than 2^10 bytes gets `record_overflow`. Tests in
  `tests/scp81`: four security domains made in a session (keys by STORE DATA under the PSK TLS
  key set's Triple DES DEK), strings for each kind of target, a wrong C-MAC, the first key set
  of a trusted one by PUT KEY; ServerHellos without max_fragment_length, with another length,
  with an extension not asked for, with renegotiation_info not empty; long padding, an
  oversized plaintext, an oversized record.
- SCP81 sessions of Supplementary Security Domains (GP Amendment B 3.2, 3.3.3.2, 3.6, 3.7,
  3.7.1, chapter 4): a command packet with the triggering parameters to the TAR of a
  Supplementary Security Domain (its TAR values from INSTALL, else bytes 13 to 15 of its
  16-byte AID; `ss_gp_sd_of_tar()`) opens a session that it unwraps with its own PSK TLS key
  set (`ss_gp_psk()` of its record); the parameters come from the trigger, then from the
  security domain's own TLV `85`, then from the ISD's. The TLV `85` of every security domain:
  STORE DATA to it, GET DATA `0085`, `85` in the `C9` of INSTALL; EF `a022` grows to 4
  records (the ISD's, then three Supplementary Security Domains' with their AIDs), EF `a020`
  to 8 key set records. In such a session the security domain's own strings are trusted, the
  others are judged from it by the rules of 3.3.3.2 (the ISD as a target through its own
  secure channel), keys come under the DEK of its key set. Applications ask for sessions
  through the OPEN, service name `8400` (`HTTPAdministration`, `AdministrationSession` of
  `org.globalplatform`, the hidden class `jcre/GpHttp`; `ss_scp81_request()`): the session
  of their security domain; the outcome (`NO_ERROR`, `ERROR`) goes to their
  `HTTPReportListener` (`FAMILY_HTTP_REPORT`) or `AdminSessionListener`
  (`SERVICE_ADMIN_SESSION_REPORT`) through the new applet operation `admin_report`. RAM over
  SMS to the TAR of a Supplementary Security Domain (TS 102 226 10.2, 6.1): through its own
  SCP02/SCP03 secure channel, trusted without one (a PSK TLS key set counts as none there).
  Tests: `tests/scp81` (a security domain installed with its parameters in `C9`, its
  parameters by STORE DATA in two blocks, its PSK TLS key set by the ISD, an SMS to its TAR
  before and after it has an SCP03 key set, its own session with the ISD and a PSK-only
  security domain as targets and PUT KEY under its DEK), `tests/jcvm/gp_admin.script` in
  `jcvm_usat` (wrong and missing parameters, sessions through both interfaces whose channel
  fails, the reports to both listeners); the gp test applet `GpApp` uses the API.
- BER-TLV EFs: RETRIEVE DATA of the tag list answers the TLV `5C` with its length and the
  tags as its value (TS 102 221 11.3.0, as TS 102 230-2 6.9.2.3.4 checks), not the bare
  tags; also in blocks. `BERTLVFileView.getTAGList()` of TS 102 241 in the Java Card VM
  (modes FIRST and NEXT, the number of tags left) instead of `COMMAND_INCOMPATIBLE`. The
  `uicc_fileview` script of `jcvm_test` selects the MF first: an applet of an earlier script
  had kept the basic channel, so that its files were never made and its FileView,
  BERTLVFileView and AdminFileView steps answered errors; their answers are now those of the
  files (checked against TS 102 241 and TS 102 221). Tests: `btlv_file` (the TLV, in two
  blocks), `uicc_fileview` (getTAGList of all tags, one by one, after the last one, with a
  wrong mode, on a transparent EF).
- `tests/scp81`: an application asks for an administration session (a native module of the
  test installed by RAM over SMS, calling `ss_scp81_request()` as HTTPAdministration does):
  without parameters `6A80`, with them a whole session of the ISD, at its end `NO_ERROR` to
  the application through `admin_report`.
- Security attributes in the FCP (TS 102 221 9.2.4 to 9.2.6, annex E): besides the reference
  to EF.ARR (`8B`) a file may carry its rule in the expanded format (`AB`: the data objects
  of a record of EF.ARR) or in the compact format (`8C`: AM bytes with one SC byte for each
  bit b7..b1; `00` always, `FF` never, user authentication with the implicitly known key
  reference, which this card takes as ADM1 as annex E.2.3 shows for ADM; external
  authentication and secure messaging are not met at this interface). CREATE FILE takes
  exactly one of `8C`, `AB`, `8B` (TS 102 222 6.3). Several AM_DOs (or AM bytes) that cover
  a command are an OR (E.2.1, E.3.1): access is granted when the conditions of one of them
  hold; before, the first one decided. Tests: `admin` (files with compact and expanded
  rules, the example of E.2.3, an OR of two sets, a malformed compact rule, a CREATE FILE
  with two formats), `fs_unit`.
- GBA_U in the USIM and the ISIM (3GPP TS 31.102 7.1.1.4, 7.1.1.5, 7.1.2.3, 7.1.2.4; TS
  31.103 7.1.1.2, 7.1.1.3; TS 33.220 5.3.2, Annex B): AUTHENTICATE in the GBA context.
  Bootstrapping Mode: MAC = MAC* ⊕ Trunc(SHA-256(IK)) (or SHA-1, an option of the card),
  then AUTN as in the 3G or IMS AKA context; Ks = CK || IK kept in the new internal EF
  `a023`, RAND written into EF.GBABP, RES with its last bit flipped, AUTS on a
  synchronisation failure. NAF Derivation Mode: Ks_ext_NAF = KDF(Ks, "gba-me", RAND, IMPI,
  NAF_Id) returned, Ks_int_NAF ("gba-u") kept, EF.GBANL with the NAF_ID and the B-TID of
  EF.GBABP in the record of that NAF_ID, a free one, or the one whose Ks_int_NAF was used
  least recently; `6985` without bootstrapped key material. `ss_aka_ik()` computes IK
  before AUTN is checked. Profile: EF.GBABP and EF.GBANL in ADF.USIM (UST service 68) and
  ADF.ISIM (IST service 2), EF `a023`. Tests: `tests/gba` against a BSF and NAFs in Python.
- GBA-based Local Key Establishment of the USIM and the ISIM (3GPP TS 31.102 7.1.1.11,
  7.1.1.12, 7.1.2.6; TS 31.103 7.1.1.5, 7.1.1.6, 7.1.2.5; TS 33.110 5 and Annex A): the ODD
  AUTHENTICATE in ADF.USIM and ADF.ISIM (`uicc_auth_odd.c`, the data object in blocks as
  for the EAP clients, which keep it in a DF_EAP) with the context Local Key
  Establishment. Key Derivation mode: Ks_local = KDF(Ks_int_NAF, B-TID, Terminal_ID, ICCID,
  Terminal_appli_ID, UICC_appli_ID, RANDx, Counter Limit) with the Ks_int_NAF of the NAF
  Key Centre and the B-TID of its record of EF.GBANL (`6A88` without), the request MAC
  checked (`9862`), Ks_local kept in the new internal EF `a024` (the least recently used
  one replaced), control `DB` and the response MAC; Key Availability Check mode (`6A88`
  without the key). A Ks_int_NAF in use becomes the most recent one of EF.GBANL. Profile:
  EF.NAFKCA in both applications, UST service 76, IST service 4, EF `a024`. In an ADF the
  ODD AUTHENTICATE with P2 `00` is `6B00` (was `6985`). Tests: `tests/gba`, `tests/eap`.
- MBMS security context of the USIM (3GPP TS 31.102 7.1.1.6 to 7.1.1.10, 7.1.2.5; TS 33.246
  6.3 to 6.5; RFC 3830, RFC 4563): the MGV-F on the card (`uicc_mbms.c`), ODD AUTHENTICATE
  with the data object `53`. MSK Update: the MIKEY message of the pre-shared key method
  (HDR, EXT with the Key ID sub-payloads, T counter, RAND, IDi, IDr, KEMAC with AES-CM-128
  and HMAC-SHA-1-160; the PRF of RFC 3830 4.1.2), its MUK the Ks_int_NAF of the BM-SC (IDi)
  and the B-TID (IDr); under another MUK the last one used decides (`9865`, `9862`), else
  `6A88`, `6985` without a key of the BM-SC; replays `9865`; the MSK with MIKEY-RAND and
  the MTK ID interval kept in the new internal EF `a025`, EF.MSK (two MSK IDs per Key Domain
  ID and Key Group, the newer first) and EF.MUK updated (`9866`, `9867`); with the V bit the
  verification message. MTK Generation: `6A88` without the MSK, `6985` for an invalid one,
  `9865` outside the interval, `9862`; MTK and salt out, SEQl and the timestamp updated. MSK
  and MUK Deletion (the Ks_int_NAF, its record of EF.GBANL, the Ks of the B-TID and EF.GBABP
  with the MUK). Profile: EF.MSK, EF.MUK, UST service 69, EF `a025`. Tests: `tests/gba`
  against a BM-SC written in Python. RFC 3830 and RFC 4563 in `specs/rfc`.
- VGCS/VBS security context of the USIM (3GPP TS 31.102 7.1.1.3, 7.1.2.2; TS 43.020
  F.4.4.1): AUTHENTICATE with P2 `82` (`uicc_vgcs.c`). The Group_Id and the service flag
  come from Vservice_Id (TS 24.008 10.5.1.9, the examples of TS 31.102 annex K checked);
  the group must be in EF.VGCS or EF.VBS and have a V_Ki in the new internal EF `a026`
  (`6A88` otherwise), VK_Id `01` or `02`, VSTK_RAND 36 bits in 5 bytes (`6A80`), services
  57 and 64 or 58 and 65 (`9864`); the response `DB 10` VSTK. A8_V is operator specific:
  the default is the test algorithm of TS 34.108 8.1.3, `ss_uicc_vgcs_a8v_set()` registers
  another. The ISIM answers `9864`. Profile: EF.VGCS, EF.VGCSS, EF.VBS, EF.VBSS,
  EF.VGCSCA, EF.VBSCA, UST services 57, 58, 64, 65, EF `a026`. Tests: `tests/gba`.
- SUCI 5G NSWO context of GET IDENTITY (3GPP TS 31.102 7.5.1.2, 7.5.2.2; TS 23.003 2.2B,
  28.7.3, 28.7.12; TS 33.501 S.3): with services 124, 125 and 142 the SUCI in NAI format,
  `01` and `type0.rid<RI>.schid<id>...@5gc-nswo.mnc<MNC>.mcc<MCC>.3gppnetwork.org` (the
  MSIN for the null scheme; the home network public key identifier, the ephemeral key, the
  ciphertext and the MAC tag in hexadecimal for profiles A and B; `out` for an HPLMN
  scheme); `6985` without service 142. The SUCI of an applet's SUCICalculator is converted
  alike (TS 31.130 9). Profile: EF.UST of 18 bytes with service 142, EF.5GNSWO_CONF.
  Tests: `get_identity` (the NAI read back and deconcealed), `jcvm_usat`.
- The header comment of `uicc_csim_otasp.c` listed the PUZL, 3GPD, MMS, System Tag and
  MMSS blocks as not supported; they are (`uicc_csim_puzl.c`, `uicc_csim_3gpd.c`,
  `uicc_csim_mms.c`, `uicc_csim_lists.c`).
- TLS session resumption for SCP81 (RFC 5246 7.3, 7.4.1.2, 7.4.1.3, F.1.4): a full
  handshake whose ServerHello has a session ID leaves the session (session ID, cipher
  suite, master secret) in RAM for the PSK identity and key; the next ClientHello offers
  it, a ServerHello with the same session ID resumes it (keys from the master secret and
  the new randoms; the server's ChangeCipherSpec and Finished, then the card's), with
  another cipher suite `illegal_parameter`; another session ID is a full handshake that
  replaces it; a fatal alert drops it, and a reset all of them. Tests: `scp81` (a session
  kept, resumed, not resumed, resumed with another cipher suite, none offered after the
  alert).
- APDU secure channels of ETSI TS 102 484 (clauses 5, 7, 9.1, 10, 11) with MANAGE SECURE
  CHANNEL and TRANSACT DATA of TS 102 221 (8.9, 11.1.20, 11.1.21; `uicc_sc.c`): Retrieve
  UICC Endpoints (the ICCID, the platform and the applications of EF.DIR); Establish SA -
  Master SA with the strong pre-shared key of the Ks_Local_Ref, the Ks_local of the
  Local Key Establishment (a024, now with the SHA-256 of its Ks_Local_Ref, one key per
  Ks_Local_Ref) or a pre-agreed key of the new internal EF a027, MS = HMAC-SHA-256(PSK,
  MSA_ID), the Master SAs in the new internal EF a028; Connection SA with Kexp and the
  CSAMAC, AES-128 CBC or Triple DES with 2 or 3 keys, AES CMAC, the retail MAC or CRC32;
  Start Secure Channel with the SSCMAC (`9862`) and the container size; Terminate secure
  channel SA. The Platform to Platform channel on the basic channel lets only MANAGE
  SECURE CHANNEL, TRANSACT DATA and GET RESPONSE through (`6989`), an application channel
  so on its logical channel; TRANSACT DATA in containers both ways, the C-APDU of the
  blob run as one of the terminal, logical channels inside, `92XX`; the counters, the
  checksum (`9862`) and the Counter Limits (`9863`, `6400`). The command data of MANAGE
  SECURE CHANNEL in blocks (`63F1`, `62F3`, `62F1`). Tests: `sc`, `gba` (a Master SA with
  the LKE key).
- Two card-owned BIP channels at a time (`bip.c`): the channel of the remote commands
  (PUSH, TS 102 226 9) and that of an SCP81 administration session each have their own
  state, queue and timer (`ss_cat_re_free_timer()` leaves out the timer of the other);
  their proactive commands go out one at a time, the sessions in turn, and a TERMINAL
  RESPONSE or an event goes to the session of its command or channel. Tests: `scp81` (an
  SCP81 session on channel 2 while the PUSH channel 1 is open).
- Delegated Management (GlobalPlatform Card Specification v2.3.1 9.3.2, 9.5, 11.1.6, annex
  C; `gp_isd.c`): a Supplementary Security Domain with the Delegated Management privilege
  (not together with Authorized Management, Token Verification or Receipt Generation)
  manages card content with tokens: INSTALL [for load], [for install], [for make
  selectable], [for extradition] and DELETE (`B6`, `9E`) are verified with the ISD's token
  key (`6982` without a token or with a wrong one; a token in a command of another security
  domain is verified too); a delegated load needs the Load File Data Block Hash (SHA-1 or
  SHA-256), checked over the `C4` value before the last block goes to the loader. Receipts
  with the ISD's receipt key: the confirmation (11.1.6) with the counter of the new internal
  EF `a029`, the IIN and CIN of the ISD and the token identifier, in the responses of the
  last LOAD, INSTALL and DELETE (C.5). The token and receipt keys: PUT KEY of a single AES
  or DES key with KVN `70` or `71` (CMAC; the retail MAC with the padding of B.1.3). GET DATA
  `0042` and `0045` of the ISD. LOAD answers `00` to every block, not only the last
  (11.6.3.1). RSA and ECC tokens and receipts and the combined load and install are not
  supported. Tests: `ssd` against an off-card entity
  written in Python, `applet`, `ota_expanded`.
- The Controlling Authority Security Domain and the confidential setup of security domains
  (GlobalPlatform Card Specification v2.3 Amendment A v1.2, Scenario #2.B as TS 102 226 10.3
  requires it; `gp_casd.c`, `gp_isd.c`): the built-in CASD module (load file
  `A000000151535043415344`), one instance with the AID of the module, installed only while
  the card is OP_READY or INITIALIZED; in the new internal EF `a02a` SK.CASD.CT (DGI `00B9`
  with the five CRTs of the CRT format, KVN `74`, KID `03`, and DGIs `8121` to `8125`
  encrypted with the DEK; RSA-1024 to RSA-2048), the certificate store (DGI and GET DATA
  `7F21`, all certificates at once) and DGI `0070` (GET DATA `66` as stored, else table 3-1
  with the CASD Capability Information of the key). An Application Provider Security Domain
  takes DGI `00A6` (Scenario `04`, three keys, KID 1, the KVN of SCP02 or SCP03, `91`
  sequence counter, `96`, `45`) and DGI `8010` in its own secure channel session (not by its
  parent, `6985`): the CASD decrypts the keys (RSAES-PKCS1-v1_5 with RSA-1024, RSAES-OAEP
  with SHA-256 above, GP B.3), the key set is stored and replaces the temporary key set of
  the session. GET DATA `BF30` (Forwarded CASD Data) in every security domain, in a `BF30`
  with a GlobalPlatform class byte. STORE DATA in the DGI format takes a DGI value over
  several commands (GP 11.11.2.3). GET DATA of a security domain answers with up to 1024
  bytes. Fixed: an APDU in the extended form to a security domain crashed the card. Not
  supported: the Pull Model, Scenario #2.A and the key agreement scenarios, confidential
  loading. Tests: `casd` (an off-card entity in Python; RSA from a seeded generator,
  the cryptograms checked against the package `cryptography`), `ssd`, `applet`.
- Optional packages of the Java Card platform 3.2 in the virtual machine (`jc_x.c`):
  `javacardx.framework.util` (ArrayLogic: repack, fill, compare and find over byte, short
  and int arrays as their big-endian bytes; UtilException), `javacardx.framework.util.intx`
  (JCint with transient int arrays and int array views), `javacardx.framework.math`
  (BCDUtil up to 32 bytes, ParityBit, BigNumber up to 32 bytes with its maximum),
  `javacardx.security.util` (MonotonicCounter, persistent or transient) and
  `javacardx.framework.time` (TimeDuration as signed microseconds, SysTime with the new port
  function `ss_port_uptime_us()`, DateTimeException); their export files appended to the API
  tables. Tests: the applet X of `tests/javacard` and the script `javacardx` with the answers
  of the reference implementation, except two places where it contradicts the
  specification (listed in `tests/javacard/README.md`); the scripts `ext` and `rmi` delete
  their packages at the end.
- The optional packages `javacardx.framework.tlv` (`jc_tlv.c`: BERTag, PrimitiveBERTag,
  ConstructedBERTag, BERTLV, PrimitiveBERTLV, ConstructedBERTLV and TLVException, the
  static methods on byte arrays and the objects holding their tags and contained TLVs by
  reference, arrays made larger as needed; tags of up to 3 bytes, lengths written as the
  reference implementation writes them) and `javacardx.framework.string` (`jc_string.c`:
  StringUtil on UTF-8 with ill-formed sequences as single code points, Basic Latin case
  mappings, decimal and hexadecimal numbers, the encodings UTF-8 and UCS-2, and
  StringException). Tests: the applet XT of `tests/javacard` and the script
  `javacardx_tlv` with the answers of the reference implementation, except one place where
  it contradicts the specification.
- Card test suite `c102230`: the test procedures of ETSI TS 102 230-2 clause 6 that a
  reader can run (EF structures, selection by file ID, path, SFI and AID, logical
  channels, status words, STATUS, READ/UPDATE BINARY and RECORD, SEARCH RECORD, INCREASE,
  DEACTIVATE/ACTIVATE FILE, GET CHALLENGE, RETRIEVE and SET DATA, BER-TLV files), on the
  test card `profile/examples/ts102230.apdu` (the generic files of 4.5.2.2, EF.CCP2, PIN1
  and PIN2 enabled; ctest `profile_ts102230`) or on any USIM in a reader. Fixes it found:
  SEARCH RECORD finds the pattern anywhere after the start (TS 102 221 11.1.7.1), takes
  the enhanced modes "from the next/previous record" with P1 '00' and without a current
  record, and returns at most Le record numbers; SELECT by file ID with a length other
  than 2 answers '6A87'; the FCP of a BER-TLV EF gives the memory its objects use in '80'
  and the available memory, file details and reserved size in 'A5' (11.1.1.4.1,
  11.1.1.4.6); a RETRIEVE DATA "first block" that fails leaves the ongoing transfer alone
  (11.3.0).
- Specifications: `specs/README.md` lists the documents the code cites that were
  missing (RFC 793, RFC 8018 for PKCS #5, FIPS 186-2 with change notice 1, SEC 2,
  BSI TR-03110 Part 3, 3GPP2 C.R1001-I, S.S0078-B, C.S0004-E, C.S0005-E, ISO 3309,
  ISO 16609, IEEE 1363, IEEE 1619) with their versions and links; RFC 793, RFC 8018,
  FIPS 186-2 and SEC 2 (v1.0, v2.0, under its license to copy) are now in `specs/`;
  `specs/fetch.sh` also downloads ETSI TS 102 127, 102 268, 102 484, 3GPP TS 33.110,
  33.246, TS 101 220 V18.3.0 (the version of the catalog), 3GPP2 C.S0004, C.S0005,
  S.S0054, S.S0078-B, C.R1001 and BSI TR-03110 Part 3.
- `GPRegistryEntry.isAssociated()` (org.globalplatform) answers for the security
  domain of the entry's registry record: an application that a Supplementary
  Security Domain installed is associated with it and not with the ISD (it said the
  ISD for every application); the ISD itself with none. Test `gp_api.script`.
- Card test `c31122_efs`: with USIM service n°130 EF.SUPI_NAI is mandatory (TS 31.102
  4.4.11.10; a card with neither EF.IMSI nor EF.SUPI_NAI passed), and a missing DF
  counts as missing its mandatory EFs; ctest `card_c31122_no_supi`.
- INSTALL [for registry update] (GP Card Specification v2.3.1 9.4.2, 11.5.2.3.5, table
  11-46): the privileges of an application associated with the security domain (1 or 3
  bytes; the Security Domain privilege stays, Delegated Management not with Authorized
  Management, Token Verification or Receipt Generation), its extradition to another
  security domain, the Global Service Parameters (`CB`) of a Java Card applet (the loader
  hook `update_services`), the Restrict Parameter (`D9`, table 11-53) of a security domain,
  of the ISD, or without an application AID of the OPEN for good (Global Lock privilege);
  the disabled functions answer `6985`. Lengths of 1 to 3 bytes for the parameters and the
  token. With Delegated Management the Registry Update Token (C.4.5) and Receipt (C.5.4),
  otherwise a token is refused (`6A80`).
  `a006` bytes 1–2 and `a007` byte 39 keep the restrictions. Tests: `ssd`, `jcvm_test`
  (`gp_api.script`).
- Card tests: a test registers with `at_end()` what puts the card back, and the runner
  runs it also when the test fails or is skipped. Suite `c102230` with `--modify` reads
  the test files of TS 102 230-2 4.5.2.2 the card has (all records; the data objects of
  the BER-TLV EFs) before it writes their initial conditions and puts them back after
  (before, their contents stayed those of the test); a card with only some of the files is
  left alone instead of having them deleted and made again; the type of a saved EF comes
  from the file descriptor byte (a cyclic EF was taken for a linear fixed one).
  `c102230_transparent` step 10: over T=1 `6282` and Le - 1 bytes, over T=0 the TPDU's
  `6C Le-1` or a warning or error, not `9000` (any other status passed before). ctest
  `card_c102230_restore`.
- SCP81: a resumed TLS session (RFC 5246 7.3) keeps the max_fragment_length of its full
  handshake; its ServerHello without the extension, as RFC 6066 1.1 and 4 require, is
  taken (before, the card answered handshake_failure; servers that repeat the extension,
  as OpenSSL does, worked). The same value again is taken too, another one is
  illegal_parameter. Vectors of `scp81` for the three cases and no extensions at all;
  `scp81_live` runs two sessions one after the other against OpenSSL, the second one
  resumed (`scp81_live` takes several ENVELOPEs).
- Card test `c31122_efs`: an EF of TS 31.102 clause 4 that "shall be present" when
  services are available is mandatory when they are (137 EFs: services of EF.UST, of the
  ProSe Service Table and of the 5G ProSe Service Table; `tests/card/c31122_services.h`
  from the clauses of V17.18.0). The profile had service 10 without EF.SMSS and service
  27 without DF_GSM-ACCESS: `perso.apdu` now makes EF.SMSS (`6F43`) and DF_GSM-ACCESS
  (`5F3B`) with EF.Kc and EF.KcGPRS; the example `handset-test` takes them from there.
  Docs: EF.ARR is TS 31.102 4.2.55; EF.PROSE_UIRC and EF.PROSE_GM_DISCOVERY both have
  4.4.8.12 in V17.18.0; the Tuak limits of the USIM's AUTHENTICATE.
- `gba`: Local Key Establishment in the ISIM too (its own bootstrapping and Ks_int_NAF;
  the USIM's Ks_int_NAF refused there). `csim`: MS KEY REQUEST with A_KEY_P_REV 6 (Service
  Key Generation in C.S0016-D table 3.5.1.7-1, not a key exchange of 4.5.1.3) answered
  protocol version mismatch, as the card did; the documentation lists 2, 3, 4, 5, 7 and 8.
- Specifications and references: the catalog says which versions differ from Release 17
  and why; TS 102 230-2, TS 31.116, S.S0053 (`ss_cave.c`, there was no
  `uicc_csim_cave.c`), S.S0054 and S.S0086 name the code they are in; TS 51.011 is GSM
  11.11; Android's UICC carrier privileges as a profile of SE Access Control (and an `ara`
  test with a SHA-256 hash and a package name together); NIST SP 800-67r2 and FIPS 186-4
  are marked withdrawn; BSI TR-03110 Part 3 is version 2.21; RFC 7748 for X448, RFC 8017
  for the CASD, RFC 8018 B.2.5 for the AES padding; the optional `javacardx` packages.
  The code cites GP Card Specification v2.3.1 (the ISD, SELECT, the tables) and TS 102 223
  V17.2.0 for TERMINAL PROFILE; the identifiers of the UDH are TS 31.115 4.1, 4.2 and 4.4
  (not 6.2, which is USSD); `9834` is not one of TS 51.011. The SCP02 test runs option
  `35`, SCP03 is in S8 mode, the Java Card API is 3.2 on the VM and RE 3.1, the 256-byte
  APDU limit is that of the card's own commands.
- TS 31.048 tests: `specs/fetch.sh` takes `31048-510.zip` by name (before, the newest
  file of Release 5, which a later version would have changed); `tests/ts31048/run.sh`
  checks the number of scripts, that the scripts named in its expectations exist, and the
  failed checks of each script by line and status word (`tests/ts31048/steps.txt`), not
  only their number; the documentation gives `sh specs/fetch.sh` (the script is not
  executable).
- Implicit selection (GP Card Specification v2.3.1 6.4.1, 11.1.7, table 11-15): `CF` in
  INSTALL [for install], [for make selectable] and [for registry update] (it was refused):
  contact interface, channels 0 to 19 (as many as the card has), a value taken by another
  application `6985`, contactless or RFU bits `6A80`, more than 8 `6A84`; GET STATUS gives them; DELETE frees
  them; a Card Reset application without `CF` takes the basic channel. The Card Reset and
  the Final Application privileges (6.6.2) go to one application at a time and the ISD
  gives them up; in INSTALL [for make selectable] the privileges are 0, 1 or 3 bytes and
  only Card Reset counts (table 11-44). The UICC still selects the MF after the reset and
  on MANAGE CHANNEL (TS 102 221). New optional EF `a02b`; Java Card `GPRegistryEntry`
  and GET STATUS see the privileges as they are now.
- Chains of commands (11.1.5.1, 11.5.2.1): INSTALL, PUT KEY and DELETE with P1 b8 set are
  kept until the last one (up to 1024 bytes), a chain broken by another command or P1 is
  dropped (`6A86` for another P1 or P2). The combined INSTALL [for load, install and make
  selectable] (P1 `0E`, P2 `01`, LOAD, P2 `03`; 9.3.8, 11.5.2.1): another INSTALL in between `6985`, a
  failed last step deletes the load file; under Delegated Management the token over both
  commands (C.4.7) and one receipt (C.5.6, with the security domain's AID). Lengths of 1
  to 3 bytes in all INSTALL parameter and token fields. Test `ssd`, card test
  `javacard_combined`.
- Delegated Management with RSA and ECC keys (GP Card Specification v2.3.1 annex B.3, B.4,
  C, table C-1): PUT KEY of RSA public and private keys (also in the Chinese remainder form)
  and ECC keys with a key parameter reference `00` to `08` (table B-2; P-256, P-384, P-521,
  brainpoolP256r1/t1, P384r1/t1, P512r1/t1) as the token (`70`) and receipt (`71`) keys,
  the private components encrypted with the DEK, no key check value; DELETE [key] with
  `D0` and `D2` (table 11-24). Tokens: PKCS #1 v1.5 with SHA-1 up to 1024 bits, PSS with
  SHA-256 above, ECDSA; receipts the same (RSA up to 1024 bits). Receipt lengths in BER.
  New optional EF `a02c`. The curve tables of the Java Card API are shared with the ISD
  (`crypto/ss_curves.c`), ECDSA in `crypto/ss_ecdsa.c`. Test `ssd` with keys and
  signatures of another implementation.
- The specification catalog: RFC 5652 (the padding of 6.3, cited for the PKCS #5 padding of
  Java Card) and SEC 1 v2.0 (point encoding, ECDSA, the X9.63 KDF, cited in the crypto code)
  are now in `specs/rfc` and `specs/secg` with their rows; `fetch.sh` also downloads BSI
  TR-03111 v2.10 and ITU-T X.690 (`<url>#<file>` names a download). All
  stored RFCs, NIST publications and SEC documents are byte for byte the publishers' files,
  all 71 downloads of `fetch.sh` work. New test `specs_catalog`: every RFC the repository
  cites is stored and listed, every stored document is listed, every ETSI, 3GPP and 3GPP2
  row of the catalog is in `fetch.sh`.
- The next steps estimated in `docs/roadmap.md` (Release 19 of the UICC, USIM, ISIM and
  USAT with MILENAGE-256; eUICC SGP.22 v2.7; IoT eUICC SGP.32 v1.3; GlobalPlatform still
  open; TS 102 484 over IP; contactless), with their specifications in the catalog
  (`specs/README.md`, "Next steps"): 34 more RFCs in `specs/rfc` (X.509, TLS 1.3 and
  ECC suites, DTLS, CoAP, IPsec and IKEv2, ...), NIST SP 800-56A Rev. 3 and SP 800-57
  Part 1 Rev. 5, the TCA eUICC Profile Package technical (V3.4.1) and test (V3.4)
  specifications in `specs/tca`, MQTT 5.0 in `specs/oasis`; `fetch.sh` downloads the
  newest ETSI editions (group `etsi19`), the Release 19 3GPP specifications (group
  `3gpp19`), TS 102 483, 102 600, 102 613, 102 622, 102 705 and ITU-T X.680, X.520,
  E.118, E.212; GSMA and GlobalPlatform documents are linked. `specs_catalog` also
  checks the new folders and the downloads of the next steps.
- Delegated Management: RSA receipt keys up to 2048 bits (Scheme 2 of table C-1: RSASSA-PSS with
  SHA-256, MGF1 and a random salt of 32 bytes; receipts of 1024 bits stay PKCS #1 v1.5 with
  SHA-1); the lengths of the receipt and of the confirmation in BER up to 3 bytes. INSTALL,
  LOAD and DELETE of a security domain answer more than 256 bytes by `61xx` and GET RESPONSE
  (11.1.5.2); the R-MAC of SCP03 covers such a response whole. A delegated operation fails
  without a receipt key (`6A88`, C.1.1.2) or without room for its confirmation (`6A84`), and is
  undone; before, it went through with the response `00`. Test `ssd`: the 2048-bit receipt
  checked against another implementation, GET RESPONSE in the test.
- ECC keys on curves of their own (GP Card Specification v2.3.1 11.8.2.3.5, tables 11-72 to
  11-74, B.4.2): the token and receipt keys of Delegated Management with their own parameters
  `B2` to `B7`, or on parameters loaded with PUT KEY under a global or local key parameter
  reference (new optional EF `a02d`, 4 sets; RFU and preloaded references refused). Own and
  loaded parameters are checked (`ss_ecdsa_curve_valid()`: p and n prime, a nonsingular
  curve, G on it, nG = O, n of at least 256 bits, the cofactor within the Hasse bound); the
  curve code for keys is in the new `gp_ecc.c`. Test `ssd`: secp256k1 as own and as loaded
  parameters, tokens and receipts checked against another implementation.
- GP: SCP11a and SCP11b (GP Amendment F v1.4) in the new `gp_scp11.c`: the keys of SCP11 by
  PUT KEY, certificate stores, CA identifiers and allowlists by STORE DATA (BER-TLV) and GET
  DATA (`BF21`, `0083`, `FF33`, `FF34`, the key information template), PERFORM SECURITY
  OPERATION with GP certificates and chains, MUTUAL and INTERNAL AUTHENTICATE with ECKA,
  the X9.63 KDF and the receipt, SCP03 secure messaging on the new session keys with the
  S-DEK, the Security Levels AUTHENTICATED and ANY_AUTHENTICATED (the owner by the IIN or the
  Application Provider Identifier of INSTALL), card content management only AUTHENTICATED;
  the same through processSecurity() with GET RESPONSE for long GET DATA responses (`61xx`).
  The card recognition data announce SCP11 (i `0B`); new optional EF `a02e`.
  `ss_ec_public()` returned an error for every key; `ss_ec_keygen()`, `ss_ecka()` added.
  Test `scp11`: an off-card entity in Python (P-256, ECDSA, ECKA, X9.63, CMAC).
