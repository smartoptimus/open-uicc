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
- Master image and cards: the master card is packed as an image before it is locked;
  each card is made from it with its own ICCID, IMSI, K, OPc and PINs, then locked and
  tested with its own card description (`utils/image.py`).
