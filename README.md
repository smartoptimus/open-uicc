<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
open-uicc: a software UICC
==========================

open-uicc is a UICC in software: a C library that answers the commands a terminal
sends to a SIM card, with the USIM and ISIM applications, a GlobalPlatform security
domain and card applications. It runs on a host as a card for PC/SC tools and test
rigs, and in the firmware of a modem or microcontroller as an integrated SIM. Every
part is written in this repository from the ETSI, 3GPP and GlobalPlatform
specifications ([code](#code)); it has no dependencies.

What the card does
------------------

**UICC, ETSI TS 102 221 and TS 102 222**
- File system: MF, DFs, ADFs; transparent, linear fixed, cyclic and BER-TLV EFs;
  selection by FID, path, SFI and DF name (also right-truncated).
- SELECT, STATUS, READ/UPDATE BINARY, READ/UPDATE/SEARCH RECORD, INCREASE, RETRIEVE
  DATA and SET DATA (multi block; the tag list as the TLV `5C`), DEACTIVATE/ACTIVATE FILE.
- CREATE FILE (with filling and repeat patterns), DELETE FILE, RESIZE FILE, TERMINATE
  EF, TERMINATE DF, TERMINATE CARD USAGE.
- Access rules by reference to EF.ARR, also by SE ID (SE00/SE01 from the application
  PIN state), or in the FCP itself in the expanded (`AB`) and the compact (`8C`) format,
  with AM bytes and command headers, OR, AND and NOT templates, the sets of AM and SC
  covering a command as an OR; PINs: VERIFY, CHANGE, DISABLE, ENABLE, UNBLOCK; ADM keys.
- Logical channels (MANAGE CHANNEL, up to 19 besides the basic one), GET RESPONSE on
  T=0, TERMINAL CAPABILITY, SUSPEND/RESUME UICC (the state kept over a power loss).
- Storage that survives a power loss: every write is done whole or not at all, and
  transactions make a group of changes all or nothing (an undo journal, recovered at
  reset).

**USIM and ISIM, 3GPP TS 31.102 and TS 31.103 (Release 17)**
- AUTHENTICATE with MILENAGE (also with constants of the operator) or Tuak (TS 35.231
  with keys of 128 and 256 bits and 1 to 255 iterations; through the AUTHENTICATE of
  the USIM, whose AUTN and response TS 31.102 7.1.2 fix, a MAC of 8 bytes, CK and IK of
  16 bytes and RES of 4, 8 or 16 bytes; all the lengths of TS 35.231 in the library) or
  the test algorithm of TS 34.108
  (XOR, for test equipment), resynchronisation, the GSM context
  and the IMS AKA context; SQN handling of TS 33.102 Annex C; the ISIM with keys and SQN
  of its own or the USIM's. GBA_U in the USIM and the ISIM (TS 31.102 §7.1.1.4,
  §7.1.1.5, TS 31.103, TS 33.220): Bootstrapping Mode with the MAC modification of SHA-256
  (or SHA-1 on a card set up for it), Ks kept on the card, RAND in EF.GBABP; NAF
  Derivation Mode with Ks_ext_NAF out and Ks_int_NAF kept, EF.GBANL with the least
  recently used record replaced. GBA-based Local Key Establishment (TS 33.110; the ODD
  AUTHENTICATE with the data object `73` in blocks): Key Derivation of Ks_local from the
  Ks_int_NAF of the NAF Key Centre with the request and response MACs, Key Availability
  Check. The MBMS security context of the USIM (TS 33.246, the MGV-F on the card): MIKEY
  messages of RFC 3830 with the Key ID extension of RFC 4563, MSK Update with the MUK
  (the Ks_int_NAF of the BM-SC) and the verification message, MTK Generation within the
  MTK ID interval, MSK and MUK Deletion, EF.MSK and EF.MUK. The VGCS/VBS security context
  of the USIM (TS 43.020): the VSTK of a group of EF.VGCS or EF.VBS from its V_Ki with
  A8_V, by default the test algorithm of TS 34.108 8.1.3 (A8_V is operator specific; an
  operator's own one is registered with `ss_uicc_vgcs_a8v_set()`).
- DF.5GS and SUCI calculation by the USIM: GET IDENTITY with the null scheme and the
  ECIES profiles A (X25519) and B (P-256) of TS 33.501 Annex C; in the SUCI 5G NSWO
  context (service 142) the SUCI in NAI format of TS 23.003 28.7.12, also for the SUCI of
  an applet's SUCICalculator (TS 31.130 9).
- APDU secure channels between the UICC and the terminal (ETSI TS 102 484, TS 102 221
  MANAGE SECURE CHANNEL and TRANSACT DATA): the Platform to Platform channel on the basic
  channel and application channels on the logical channel of an application, Master SAs
  with the Ks_local of the Local Key Establishment or a pre-agreed strong key, Connection
  SAs with AES-128 CBC or Triple DES and AES CMAC, the retail MAC or CRC32, the C-APDUs and
  R-APDUs enciphered in containers, the Counter Limits, commands refused outside the
  channel.
- EAP clients of ETSI TS 102 310 in DF_EAPs of an application (in the test profile
  the ISIM): EAP-SIM, EAP-AKA and EAP-AKA' (RFC 4186, 4187, 9048) with pseudonyms,
  fast re-authentication, KDF negotiation, MSK and EMSK in EF.EAPKEYS; AUTHENTICATE
  with the EVEN and the ODD instruction code.

**SIM, 3GPP TS 51.011, on the GSM interface (class `A0`)**
- DF_GSM `7F20` with the EFs of TS 51.011 10.3 (IMSI, Kc, SST, Phase, LOCI, GPRS
  files, ...), the commands of TS 51.011 9.2 with their responses and status words.
- RUN GSM ALGORITHM: GSM-MILENAGE of TS 55.205 (SRES derivation function #1 or #2),
  COMP128-1 (written from its 1998 publication), the GSM context of Tuak or of the test
  algorithm of TS 34.108; keys of the SIM's own or the USIM's.
- File body sharing as on commercial cards: an EF of DF_GSM can be a link EF of the
  USIM's EF (IMSI, LOCI, ...), named in CREATE FILE by the vendors' file mirroring
  object (AID and path); link counts, logical deletion of a data EF still in use.
- After the USIM is selected the GSM interface is closed until the next reset (TS 31.101
  4.1: commands of class `A0` answer `6E00`).

**CSIM, 3GPP2 C.S0065 (cdma2000)**
- CAVE of S.S0053: the SSD update (BASE STATION CHALLENGE, UPDATE SSD, CONFIRM SSD),
  RUN CAVE for global and unique challenges, GENERATE KEY/VPM (CMEA key and voice
  privacy mask), STORE ESN_MEID_ME with the ESN_ME or the UIMID of the card.
- AKA of 3GPP2 with the SHA-1 based functions of S.S0055: 3G ACCESS AKA and EAP AKA
  with their own SQN, CONFIRM_KEYS into EF.3GCIK, UMAC GENERATION with UAK.
- OTASP and OTAPA of C.S0016: the Diffie-Hellman key exchanges of A_KEY_P_REV 2, 3, 4,
  5, 7 and 8 (A-key, root key, eHRPD root key; the password-based ones too), service
  keys (IMS, BCMCS, WLAN), the SSD update and re-authentication that wait for COMMIT,
  VALIDATE (SPC, SPASM), configuration and download of the NAM blocks and of the
  preferred roaming list with its CRC, COMMIT into the EFs, OTAPA REQUEST with
  AUTH_OTAPA, the secure mode with ESP_AES (S.S0055) and FRESH.
- 3G packet data: the 3GPD blocks of OTASP (capabilities, user profiles with their NAI
  tables, status, the PAP, CHAP, Mobile IP and HRPD shared secrets in the secure mode)
  and COMPUTE IP AUTHENTICATION with MD5 (CHAP, MN-HA, MIP-RRQ hash, MN-AAA, HRPD).
- The other blocks of OTASP: the preferred user zone list (PUZL) with its user zones
  inserted, updated, deleted and given new priorities; the home system tag and the
  group tag, specific tag and call prompt lists; the MMS URIs of EF.MMSICP; MMSS
  (mode settings, MLPL and MSPL in DF.MMSS of C.S0074).
- BCMCS key management (BAK delivery with TK, SK, the SRTP session key, the
  authorization signature with EHMAC-SHA-1 of S.S0078, Auth-Key), APPLICATION
  AUTHENTICATION (CRAM-MD5, HTTP Digest MD5 and MD5-sess, SASL DIGEST-MD5) and the IP-based
  location services of S.S0110 (S-SAFE verification and decryption, TLS 1.0 with a
  pre-shared key: master secret, verify data, key block).

**Card application toolkit and OTA**
- TERMINAL PROFILE, ENVELOPE, FETCH, TERMINAL RESPONSE; REFRESH after files changed
  over the air; SEND SHORT MESSAGE.
- The CAT Runtime Environment of ETSI TS 102 241 for card applications: the toolkit
  registry from the INSTALL parameters (menu entries, events, timers, channels, poll
  interval, file events), triggering by priority on menu selection, timer expiration,
  event download, call control, STATUS, file updates by the terminal or over the air,
  local connections of the services an application declared (service identifiers),
  the first command after the ATR and others; the proactive and envelope response
  handlers; SET UP MENU (title from EF.SUME), SET UP EVENT LIST and POLL INTERVAL sent
  by the card, POLL INTERVAL NEGOTIATION answered (accepted or modified).
- The (U)SAT events of 3GPP TS 31.130: secured short messages, Cell Broadcast
  messages and USSD strings (USSD download, TS 31.115 §6) for an application's TAR
  (data deciphered, the application's answer in the response packet), unformatted
  short messages (also concatenated), Cell Broadcast messages (pages collected) and
  USSD strings (also concatenated), short messages stored in EF.SMS, MO short message
  control, the 3GPP event downloads (network rejection, CSG and CAG cell selection,
  IMS registration, incoming IMS data, data connection status change).
- SMS-PP data download with secured packets (ETSI TS 102 225): ciphering with AES or
  Triple DES (and DES of earlier releases), cryptographic checksums with AES-CMAC or
  the DES CBC MAC, redundancy checks with CRC 16 or CRC 32, in any combination, the
  counter modes, PoR in the DELIVER-REPORT or by SMS,
  the minimum security level; concatenated SMs.
- Remote APDUs (ETSI TS 102 226) in the compact and the expanded format (definite and
  indefinite length coding, found by the first byte): remote file management of the
  shared file system and ADF.USIM, remote application management on the ISD (TAR
  `000000`: INSTALL, LOAD over several scripts, DELETE, GET STATUS, PUT KEY under the
  static DEK, PUT KEY of the OTA key sets: new KIc/KID/KIK or a new key set, AES or
  Triple DES); Immediate and Error Actions (DISPLAY TEXT, PLAY TONE, REFRESH, also from
  EF.RMA), early response, Script Chaining with the file context and PIN status kept, for RFM
  also across a card reset (`11`).
- The card's own BIP channels for remote management, two at a time (one of the remote
  commands, one of an SCP81 session, each with its own timer): PUSH (ETSI TS 102 226 §9) opens a
  UDP channel (OPEN CHANNEL with the PUSH's data objects), a CAT_TP link on it (ETSI TS
  102 127: SYN with the identification, window of one PDU, segmentation, retransmission
  with TIMER MANAGEMENT, RST), a TCP connection, or sends the identification packet; the
  script waits for the result and its PoR goes by SMS; command packets on the link or the
  connection (TS 102 225 §6, §7) are run and answered the same way: on the link opened by
  PUSH to the Multiplexing application (TAR `B20200`) and on TCP by TAR, otherwise for the
  application the link's CAT_TP port belongs to; PUSH in the compact and the expanded format.
- SCP81, remote application management over HTTP (GlobalPlatform Amendment B; ETSI TS
  102 225 §8, TS 102 226 §8.3): the administration session triggering parameters (tag
  `81`) in a command packet to the ISD (TAR `B20100`, automatic format detection of TS
  102 226 §5.3) open a TCP connection on the card's BIP channel, TLS 1.2 with a pre-shared
  key (`TLS_PSK_WITH_AES_128_CBC_SHA256`, `TLS_PSK_WITH_NULL_SHA256`; RFC 5246, 4279,
  5487; max_fragment_length 2^10 of RFC 6066, which the server must confirm, records over
  it refused with record_overflow; renegotiation_info of RFC 5746, no other extension in
  the ServerHello; the session of a full handshake with a session ID resumed by the next
  ClientHello with the abbreviated handshake of RFC 5246 7.3, whose ServerHello need not
  repeat max_fragment_length (RFC 6066 1.1: the 2^10 of the session stays), dropped after
  a fatal alert) runs on it, the card sends HTTP POST requests
  (X-Admin-Protocol, X-Admin-From, X-Admin-Script-Status, X-Admin-Resume) and runs the
  remote APDU strings of the responses (expanded format; Content-Length or chunked,
  X-Admin-Next-URI), close_notify at the end. X-Admin-Targeted-Application names the
  security domain of a command session (§3.3.3.2, §3.6) that lasts from string to string:
  the ISD trusted (no secure channel in it); a Supplementary Security Domain without key
  sets trusted when associated with the ISD, else through the secure channel of its
  associated security domain; one with SCP02 or SCP03 key sets through its own secure
  channel, opened in the strings; one with SCP81 key sets only `security-error`. A
  Supplementary Security Domain has sessions of its own too (§3.2, §3.7): triggered by a
  command packet to its TAR (from `C9`/`EA` of INSTALL, or bytes 13 to 15 of its AID) or by
  an application associated with it, unwrapped with its own PSK TLS key set, its strings
  trusted and the others' judged from it. Missing parameters come from the triggered
  security domain's own and then the ISD's (TLV `85`: STORE DATA, GET DATA `0085`, in
  `C9` of INSTALL); one session at a time, a further trigger waits; the retry policy (retry counter, retry waiting
  delay on the card's timer) with resume after a communication breakdown; the TLV `85` also
  across two STORE DATA commands. PSK TLS key sets (key type `85`, KVN `40`–`4F`, with a
  DEK) by PUT KEY or by STORE DATA (DGI `00B9`, `8113`): in an SCP03 or SCP02 session under
  its DEK, in an SCP81 session under the DEK of its key set (Triple DES or AES, CBC), by RAM
  over SMS under the DEK of TS 102 226 §8.2.1.5 (the key set's own, or for a new key set the
  one of the packet's key version); in the key information template. Applications ask for
  sessions through the OPEN (chapter 4 of Amendment B: `HTTPAdministration` and
  `AdministrationSession` of `org.globalplatform`, service name `8400`), the outcome goes
  to their `HTTPReportListener` or `AdminSessionListener`. RAM over SMS to a
  Supplementary Security Domain's TAR (TS 102 226 §10.2): its own SCP02/SCP03 secure
  channel, without such keys trusted (the ISD processes the packet's security, §6.1).

**GlobalPlatform**
- Issuer Security Domain (Card Specification v2.3.1): GET DATA, GET STATUS, INSTALL
  (also [for personalization], with STORE DATA passed to the application),
  LOAD, DELETE, SET STATUS, PUT KEY (AES and DES key sets, OTA key sets); SCP02 (option
  `35`: C-MAC, C-DECRYPTION, R-MAC from EXTERNAL AUTHENTICATE or BEGIN/END R-MAC SESSION) with DES key sets, also on the OTA key sets; SCP03 (Amendment D) in S8 mode (8-byte
  cryptograms and MACs; not S16) with AES-128/192/256 and all security levels.
- SCP11a and SCP11b (Amendment F v1.4, "i" `0B` in the card recognition data) for the ISD
  and, through the SecureChannel (processSecurity()), for applications: PK.CA-KLOC.ECDSA (KID
  `10`, `20`-`2F`) and SK.SD.ECKA (KID `11`, `13`) by PUT KEY on any curve of the ISD, the
  certificate store, CA-KLOC and CA-KLCC identifiers and allowlists by STORE DATA (GET DATA
  `BF21`, `0083`, `FF33`, `FF34`), PERFORM SECURITY OPERATION with GP certificates and
  certificate chains, MUTUAL and INTERNAL AUTHENTICATE (ECKA of BSI TR-03111, the X9.63
  KDF with SHA-256, the receipt), then SCP03 secure messaging on the session keys and the
  S-DEK; AUTHENTICATED for the owner (the ISD's IIN, an application's Application Provider
  Identifier of INSTALL `B6`/`5F20`), ANY_AUTHENTICATED otherwise, card content management
  only AUTHENTICATED (table 11-2). Not: SCP11c, the `BF20` authorizations, a persistent
  PK.OCE.ECKA, X.509 certificates, static Key-DEKs (KID `12`, `14`).
- Supplementary Security Domains (Card Specification v2.3.1 7.2): instances of the built-in
  security domain module (`A000000151535041`) with their own SCP02/SCP03 key sets, first
  loaded by their parent with INSTALL [for personalization] and STORE DATA (DGI `00B9`,
  `8113`); SELECTABLE to PERSONALIZED, card content management with Authorized Management,
  or with Delegated Management (9.3.2, annex C): the tokens of INSTALL [for load], [for
  install], [for make selectable], [for extradition] and DELETE verified with the ISD's token
  key (KVN `70`: AES, DES, an RSA public key of 1024 to 2048 bits or an ECC public key on a
  curve of table B-2, of parameters loaded under a key parameter reference (table 11-72) or of
  its own parameters `B2` to `B7` (table 11-74), checked; annex B.3, B.4), the Load File Data Block Hash checked, receipts with
  the receipt key (KVN `71`: AES, DES, RSA up to 2048 bits, with PSS above 1024, or ECC) and
  the confirmation counter, a response of more than 256 bytes by GET RESPONSE (11.1.5.2); a
  delegated operation fails without a receipt key (C.1.1.2); GET STATUS, SET STATUS and DELETE of what is associated
  with them, INSTALL [for extradition], load files and applications associated with the
  security domain that made them; INSTALL [for registry update] (11.5.2.3.5) of privileges,
  Global Service Parameters (`CB`, Java Card applets) and the security domain, and the
  Restrict Parameter (`D9`, table 11-53) of a security domain or, with Global Lock, of the
  OPEN, with the Registry Update Token and Receipt under Delegated Management; an application's SecureChannel uses its security domain's
  keys. Implicit selection (`CF`, 11.1.7, table 11-15) on the contact interface for channels
  0 to 19 in INSTALL [for install], [for make selectable] and [for registry update], unique per
  channel (6.4.1), in GET STATUS; the Card Reset and Final Application privileges held by one
  application at a time, the ISD giving them up (6.6.2). Chains of INSTALL, PUT KEY and DELETE
  commands (P1 b8, 11.1.5.1, 11.5.2.1) and the combined INSTALL [for load, install and make
  selectable] (P1 `0E`, P2 `01` and `03`, 9.3.8, 11.5.2.1) with its token over both commands
  (C.4.7) and its receipt (C.5.6).
- Confidential setup of security domains (Amendment A v1.2, TS 102 226 10.3): the
  Controlling Authority Security Domain (`A00000015153504341534400`, installed before the
  card is SECURED) with SK.CASD.CT (RSA-1024 to RSA-2048 in the CRT format), its
  certificate store (`7F21`) and CASD data (`66` with the CASD Capability Information);
  Scenario #2.B: an Application Provider Security Domain takes its keys from DGI `00A6` and
  `8010` (RSAES-PKCS1-v1_5 or RSAES-OAEP under PK.CASD.CT) in its own secure channel
  session, in place of its temporary key set; Forwarded CASD Data (GET DATA `BF30`) in every
  security domain.
- Card applications in C next to the file system, selected by AID on any channel,
  and an interface for a virtual machine to load code.
- A Java Card virtual machine and runtime environment (Java Card Classic: the API of
  3.2, `JCSystem.getVersion()` 3.2, on the Virtual Machine and Runtime Environment
  Specifications 3.1): CAP
  files (compact format 2.1 to 2.3) loaded through the ISD, linked by token against
  `java.lang`, `javacard.framework`, `javacard.security`, `javacardx.crypto` and the
  optional packages `javacardx.framework.util` (with `intx`), `javacardx.framework.math`,
  `javacardx.framework.tlv`, `javacardx.framework.string`, `javacardx.framework.time` and
  `javacardx.security.util` implemented in C (all algorithms of the API 3.2, SM2, SM3 and SM4 included), and the file
  access API of ETSI TS 102 241 (`uicc.access` with the BER-TLV and administrative views) on the
  access domains given at INSTALL, and the toolkit of TS 102 241 (`uicc.toolkit`: the registry,
  the system handlers, applets triggered on their events and waiting in
  ProactiveHandler.send() for the TERMINAL RESPONSE, TerminalProfile; `uicc.system` with
  the TerminalCapabilityHandler; `uicc.suspendresume`: applets asked and told about SUSPEND
  UICC, their transient memory and selections kept until RESUME); `uicc.usim.toolkit` of
  3GPP TS 31.130 (the (U)SAT events, the USATEnvelopeHandler), `uicc.usim.suci` (an
  applet's SUCICalculator answers GET IDENTITY) and `uicc.usim.geolocation` (GEOGRAPHICAL
  LOCATION REQUEST, the location of the reporting envelope in GAD shapes or NMEA
  sentences); the SIM API for Java Card of 3GPP TS 43.019 (`sim.toolkit`: the registry
  from the applet's constructor on, the system handlers, MEProfile, processToolkit(byte);
  `sim.access`: the SIMView on the GSM interface); the GlobalPlatform Card API
  (`org.globalplatform`: GPSystem, GPRegistryEntry with the privileges, the SecureChannel
  of the ISD with SCP03 and SCP02 sessions for applets, personalization data through
  Application and Personalization, the PINs of the card as CVMs, Global Services of applets
  and of the runtime with the High Update Array Builder of `uicc.services.highupdatearray`
  and the administration sessions of Amendment B, HTTPAdministration and
  AdministrationSession with their listeners);
  the byte code interpreter
  with the int type; the firewall of contexts with shareable interfaces, entry point
  objects, global arrays and array views; transient memory, transactions, object
  deletion; applets selected on any channel (MultiSelectable), AppletEvent,
  deletion of instances and load files; the heap kept in storage over a power
  loss; extended length APDUs (`javacardx.apdu.ExtendedLength`, `javacardx.apdu.util`:
  up to 32767 bytes of data and of response, as they are on the APDU interface, over
  T=0 in ENVELOPE commands and case 2E with P3 `00`, long responses with GET RESPONSE;
  `6700` for an applet without ExtendedLength and for the card's own commands; the ATR
  tells extended Lc and Le); Java Card RMI with the service framework
  (`javacard.framework.service`: BasicService with the Common Service Format, Dispatcher,
  RMIService with SELECT and INVOKE of chapter 8 of the Runtime Environment Specification,
  remote methods found by their hash in the Class Component, primitive and array
  parameters and results, remote references in both formats, exceptions and errors;
  CardRemoteObject export kept in the heap). Test applets in Java (`tests/javacard`) checked against the reference
  implementation.
- Access Rule Application of Secure Element Access Control v1.1, built in: the ARA-M
  (`A00000015141434C00`, in the test profile) answers the device's GET DATA ([All],
  [Next], [Specific], [Refresh tag], [Config]); rules come by STORE DATA through the
  ISD (secure channel or OTA) or, if allowed at INSTALL, on a logical channel, also in
  blocks, also in the form of Android's UICC carrier privileges (package name,
  SHA-256 hash, PERM-AR-DO); ARA-Cs register to the ARA-M, whose answers combine their rules
  with those of the Access Rule Files of a PKCS#15 DF (ARF, chapter 7; the attributes
  left out as table G-2 says, the rules of one REF-DO combined as 3.4.1 says; '6F00'
  for a wrong coding, so that the device denies access). The rules live in EF `a015`.
- File access of applications (FileView and AdminFileView of TS 102 241) under the
  access domains given at INSTALL (full, UICC access mechanism with PINs, ADMs and
  ALWAYS, no access), independent of the PIN states at the terminal interface; also
  RETRIEVE DATA and SET DATA of BER-TLV files.

**Not there (yet)**: of the Java Card platform the optional packages `javacardx.framework.nio`,
`javacardx.framework.event`,
`javacardx.biometry`, `javacardx.external` and `javacardx.security.cert`, `.derivation`; more than one
card-owned BIP channel of the same kind at a time, eUICC (SGP.22/32); implicit
selection (`CF`) on a contactless interface and at the reset of a UICC (TS 102 221 has the MF
selected after the reset and on a new channel);
of Amendment A the Pull Model, Scenario #2.A,
the key agreement scenarios, confidential loading (`D4`); of TS 102 484 the TLS and IPsec channels,
the Platform to Platform CAT channel, eCAT, weak keys and certificates; COMP128-2
and COMP128-3 for the SIM's RUN GSM ALGORITHM (described for implementers in
[docs/comp128-2-3.md](docs/comp128-2-3.md)).

The specifications used are listed with download links in [specs/README.md](specs/README.md),
the conformance test specifications (TS 31.122, TS 51.017, TS 31.048, TS 102 230-2) included.
The next steps (Release 19, eUICC for consumer and IoT devices, the rest of
GlobalPlatform, TS 102 484 over IP, contactless) are estimated in
[docs/roadmap.md](docs/roadmap.md); their specifications are in the same catalog.

Building
--------

```
cmake -S . -B build -DBUILD_TESTING=y -DCONFIG_USE_SYSTEM_HEAP=y
cmake --build build
(cd build && ctest)
```

Build options (SMS, GlobalPlatform and SUSPEND can be compiled out, compact storage,
external crypto or keys, the number of logical channels) are listed in
[docs/configuration.md](docs/configuration.md).

The card in a PC/SC reader
--------------------------

The `softsim` program is a card for the virtual reader of
[vsmartcard](https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html):

```
sudo apt install pcscd vsmartcard-vpcd pcsc-tools
cp -R files /tmp/card && (cd /tmp/card && ~/open-uicc/build/src/softsim/softsim)
```

pcscd then shows a card in the reader "Virtual PCD 00 00" (`pcsc_scan`). Any PC/SC
tool talks to it: the card tests and APDU scripts of this repository, pcsc-tools,
pySim-shell (`pySim-shell.py -p 0`).

Tests
-----

- `uicc-test` checks a card as the terminal and the network see it: files, PINs, AKA,
  channels, SUCI, CAT, OTA, SUSPEND, SCP03, SCP02, and the USIM conformance procedures of
  TS 31.122 (every EF of TS 31.102 clause 4 against its table, access rules, AUTHENTICATE,
  the ATR, EF.DIR) and the SIM conformance procedures of TS 51.017 on the GSM interface
  (files, selection, access conditions, every command of TS 51.011), the UICC
  procedures of ETSI TS 102 230-2 (file structures, selection, logical channels, status
  words, the generic commands, BER-TLV files) with its test card; the test area
  scripts of TS 31.048 (remote file management, OTA security) through a converter
  and a test card. The same tests and the APDU scripts of
  [`tests/scripts`](tests/scripts) run against this library and against a physical
  card in a reader ([docs/card-tests.md](docs/card-tests.md)).
- Unit tests for the layers below the commands, fuzz targets on command sessions
  ([docs/architecture.md](docs/architecture.md), "Testing").

Making a card
-------------

A card is made as in a factory: the blank card of [`profile/blank`](profile/blank)
(the MF in its initialization state) gets the personalization script
[`profile/perso.apdu`](profile/perso.apdu), CREATE FILE and UPDATE commands, then
[`profile/lock.apdu`](profile/lock.apdu) activates the MF; the test profile in
[`files/`](files) is the result. Further scripts on top give other cards. For many
cards, the master card is saved as an image before the lock, and each card is made
from the image with its own ICCID, IMSI, keys and PINs, then tested with them
([`utils/image.py`](utils/image.py), [profile/README.md](profile/README.md)). A personalization string with the values of
one subscriber (`ss_profile_provisioning()`) and C arrays for a ROM image are
described in [docs/configuration.md](docs/configuration.md).

The test profile's keys and PINs are public test values. A card that leaves the lab
needs its own (docs/configuration.md, "Checklist for a production profile").

Documentation
-------------

[`docs/`](docs/README.md): the API and how to integrate the library, every setting of
the card and the files that hold it, the structure of the code, the tests.

[`specs/`](specs/README.md): the specifications the code is written from, with their
versions, where to get them and where the code uses them. The RFCs and the NIST
publications used are in the repository; `specs/fetch.sh` downloads the free ETSI,
3GPP and 3GPP2 documents.

Code
----

All of the code is written in this repository from the specifications: the library,
its public headers, the tools, the tests and the test profile, which is made from
the personalization script.

Every file carries `SPDX-License-Identifier: CC-BY-SA-4.0` and no copyright notice,
except the specifications in `specs/rfc` and `specs/nist`.
Third-party code: none. Other implementations serve at most as test partners (pySim,
GlobalPlatformPro); test vectors come from the specifications.

License
-------

[![License: CC BY-SA 4.0](https://img.shields.io/badge/License-CC%20BY--SA%204.0-lightgrey.svg)](https://creativecommons.org/licenses/by-sa/4.0/)

open-uicc is licensed under
[Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/)
(SPDX-License-Identifier: CC-BY-SA-4.0, full text in [LICENSE](LICENSE)). When you
reuse it, give attribution as "open-uicc, https://github.com/smartoptimus/open-uicc",
state the license and any changes, and share your adaptation under CC BY-SA 4.0 (or,
as Creative Commons allows, under GPLv3: CC BY-SA 4.0 is one-way compatible with
GPLv3).

The specifications in [`specs/`](specs/README.md) are not part of open-uicc and are not
licensed under CC BY-SA 4.0: the RFCs keep the IETF Trust's terms, the NIST
publications are works of the United States Government. The license applies to
everything else.
