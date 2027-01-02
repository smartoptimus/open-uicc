<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Next steps

An estimate of the work after 3.0.0, in the order proposed. Each step names what
is new, what of the library it builds on, how it is tested and its size. The
specifications of each step are in [specs/README.md](../specs/README.md#next-steps):
the free ones are in `specs/` or downloaded by `sh specs/fetch.sh etsi19 3gpp19 itu`,
the others are linked.

Sizes are rough, against work already done: **S** is the size of one AUTHENTICATE
context (VGCS/VBS, LKE), **M** the size of Delegated Management with RSA and ECC
keys, **L** the size of SCP81 with its TLS, **XL** several L.

| Step | What | Size | Depends on |
|---|---|---|---|
| 1 | Release 19 of the UICC, USIM, ISIM and USAT; MILENAGE-256 | M | — |
| 2 | eUICC for consumer devices (SGP.22 v2.7) | XL | 1 for the profile contents |
| 3 | eUICC for IoT devices (SGP.32 v1.3) | L | 2 |
| 4 | GlobalPlatform still open: SCP11, Amendment A, RSA receipts over 1024 bits, ECC keys on curves of their own | M | the ECKA and certificates of 2 |
| 5 | TS 102 484 TLS and IPsec channels (with TS 102 483 IP and TS 102 600 USB) | L | — |
| 6 | Contactless: SWP, HCI, `uicc.hci`, Amendment C, `CF` b8 | XL | 4 for Amendment C |

Small items that fit between the steps: COMP128-2 and COMP128-3
([comp128-2-3.md](comp128-2-3.md), S); more than one card-owned BIP channel of the
same kind (OPEN CHANNEL, TS 102 223 6.4.27; S to M); the Java Card packages
`javacardx.security.cert` (after the certificate code of step 2, S),
`javacardx.security.derivation` (S), `javacardx.framework.nio`,
`javacardx.framework.event`, `javacardx.biometry` and `javacardx.external` (M each,
Java Card API 3.2).

## Step 1: Release 19

Release 19 is frozen; Release 20 editions have started (TS 31.102 V20.1.0, TS 31.111
V20.0.0) and are not the target. The code follows Release 17 now (TS 31.102 V17.18.0).

What changes, from the clause headings and service tables of the Release 17 and
Release 19 texts:

- **TS 31.102 V19.7.0**: services 147 to 152 (5MBS UE pre-configuration, OCST, A2X,
  IMS Data Channel Indication, operator-controlled LSP PLMN, PeriodicSearchTimerNonLSP)
  and twenty EFs: seven of 5G ProSe (UE-to-UE relay, end UE, multi-hop relays and UEs,
  under DF_5G_ProSe, TS 24.555), EF_5MBSUECONFIG and EF_5MBSUSD (TS 24.575, TS 26.346),
  DF_A2X with EF_AST and five A2X policy EFs (TS 24.578), EF_IMSDCI, EF_LSPPLMN,
  EF_OPLMNwACT-LSP (TS 24.368), EF_OCST (TS 23.122), EF_AC_GBAUAPI (TS 31.130). The
  presence rules of clause 4 for them go into `tests/card/c31122_services.h`.
- **TS 31.103 V19.1.0**: EF_AC_GBAUAPI and EF_IMSDCI in the ISIM.
- **TS 31.111 V19.5.0**: network slice information (allowed, rejected, partial NSSAI,
  S-NSSAI mapping) and the Slices Status Change event, LSI COMMAND, More Data, DNN
  list.
- **TS 102 223 V19.0.0**: Battery State Change event, Extended Poll Interval
  Negotiation, availability indicator of proactive commands, extended duration;
  TS 102 241 V18.1.0 has the matching `uicc.toolkit` constants.
- **TS 102 221 V18.4.0**, TS 102 225 and TS 102 226 V19.0.0: to be compared clause by
  clause; no new command is visible in the headings.
- **MILENAGE-256** (TS 35.234, test data TS 35.235): a third AKA algorithm set with a K
  of 256 bits, next to MILENAGE and Tuak (TS 31.102 6.1 already allows a K of 256
  bits). TS 35.235 gives independent test vectors.

Builds on: the file system, `profile/perso.apdu`, the CAT and USAT code, `uicc_auth.c`.
Tests: the profile rebuilt with the new EFs, c31122 with the Release 19 rules,
TS 31.121/31.124 Release 19 steps where the simulator can run them, TS 35.235 vectors.

## Step 2: eUICC for consumer devices

SGP.22 v2.7 first (the active version-2 line that devices use), the version-3
functions (several enabled profiles and the other v3 changes) later.

Milestones:

1. **ASN.1 DER and X.509.** A DER decoder and encoder for the SGP.22 and profile
   package types (ITU-T X.680, X.690), certificate parsing and path checks of RFC 5280
   for the CI, EUM, eUICC and SM-DP+ certificates (RFC 5480, RFC 5758, BSI TR-03111
   formats), ECDSA on P-256 and brainpoolP256r1 (`ss_ecdsa.c`, `ss_curves.c`
   exist). The same code serves `javacardx.security.cert`.
2. **ISD-R and ECASD.** The ISD-R application and STORE DATA of ES10a/b/c, GetEID
   (SGP.29), GetEUICCInfo1 and 2, GetEuiccChallenge, the ECASD with its key pair and
   certificates; test keys from SGP.26.
3. **Mutual authentication and key agreement.** AuthenticateServer, PrepareDownload
   (one-time key pair), the ECKA of SP 800-56A and TR-03111 with the X9.63 KDF
   (`ss_sha256.c` has it for SUCI), the session keys.
4. **Bound Profile Package.** LoadBoundProfilePackage: InitialiseSecureChannel,
   ConfigureISDP, StoreMetadata, ReplaceSessionKeys, the SCP03t segments (AES-CBC and
   CMAC exist in `scp03.c`), the Profile Installation Result.
5. **Profile Package interpreter.** The profile elements of the TCA specification
   V3.4.1 (header, MF, USIM, ISIM, CSIM, 5GS templates, PIN and PUK codes, AKA
   parameters, security domains, applications, RFM and RAM) built on the existing file
   system and storage, one ISD-P per profile.
6. **Profile management.** Enable, Disable, Delete, ListProfileInfo, notifications,
   memory reset, the REFRESH of the terminal on a profile change.

Tests: a Python SM-DP+ (as `tests/scp81/live.py` is for SCP81) with the SGP.26 test
certificates, written with another implementation of the cryptography; the profile
elements and test applets of the TCA test specification V3.4 loaded through the card;
the eUICC cases of SGP.23 the simulator can run.

Risks: the size of the profile package interpreter; the memory of embedded targets for
several profiles; GSMA and GlobalPlatform documents can only be linked.

## Step 3: eUICC for IoT devices

SGP.32 v1.3 on the eUICC of step 2: the eIM configuration, eUICC packages signed by the
eIM (profile state management, eIM configuration operations), the ESipa functions the
IPA in the device calls. An IPA in the eUICC (IPAe) also needs a transport: HTTPS or
CoAP over DTLS (RFC 7252, RFC 6347 or RFC 9147) over BIP; that part is optional and
the larger one. SGP.02 (M2M, SM-SR) is linked as reference only.

Tests: an eIM in Python next to the SM-DP+ of step 2; SGP.33-1 cases.

## Step 4: GlobalPlatform still open

SCP11a, b and c (Amendment F) with the ECKA and certificates of step 2; of Amendment A
the Pull Model, Scenario #2.A, key agreement Scenario #3, confidential loading (`D4`);
RSA receipts over 1024 bits (a response buffer of more than 200 bytes, or the receipt
by GET RESPONSE); ECC keys on curves of their own (key types `B2` to `B7`).

Done: the RSA receipts up to 2048 bits, the ECC keys on curves of their own and loaded
curve parameters (EF `a02d`), SCP11a and SCP11b (EF `a02e`, test `scp11`). Open: SCP11c
with the self-deletion of a security domain and PERFORM TRANSACTION OPERATION (Amendment F
7.11, 8), Amendment A.

## Step 5: TS 102 484 over IP

The TLS (RFC 4346, RFC 4279) and IPsec (RFC 4301, RFC 4303, IKEv2 of RFC 5996)
secure channels of TS 102 484 need IP between terminal and UICC (TS 102 483), which in
turn needs the USB interface of TS 102 600. Few terminals have it; the step stays last
but one.

## Step 6: contactless

The Single Wire Protocol (TS 102 613) and HCI (TS 102 622) to a contactless front-end,
the `uicc.hci` API (TS 102 705), the contactless registry of GlobalPlatform
Amendment C and implicit selection on the contactless interface (`CF` b8). It needs a
model of the front-end for the tests.
