<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# The test profile and how a card is made

A card is made in two steps, as in a card factory:

1. **The blank card** ([`blank/`](blank)) is what the COS brings along before
   personalization: the MF in the initialization state (life cycle status `03`, TS 102 221
   11.1.1.4.9) and its empty SFI table. While the MF is in the creation or
   initialization state, access conditions are not checked, so the files can be
   made without keys.
2. **The personalization script** ([`perso.apdu`](perso.apdu)) is the list of APDUs
   that a personalization machine sends: CREATE FILE (ETSI TS 102 222 6.3) with the FCP
   of each DF and EF, UPDATE BINARY / UPDATE RECORD with the content. The card itself
   keeps the SFI tables and the DF name table up to date while the files are made.
3. **The lock** ([`lock.apdu`](lock.apdu)): ACTIVATE FILE of the MF, which ends the
   initialization state. From now on the access conditions are checked.

[`files/`](../files) is the result of `perso.apdu` and `lock.apdu` on the blank card. To change the test
profile, change `perso.apdu` and make `files/` again:

```
rm -rf /tmp/card && profile/build.sh build /tmp/card && rm -rf files && cp -R /tmp/card files
utils/tree.py check
```

ctest checks that they agree (`profile_perso`, and `profile_perso_pcsc` over PC/SC).

## build.sh

```
profile/build.sh [--pcsc] <build dir> <out dir> [script.apdu ...]
```

copies the blank card to `<out dir>` and sends the scripts one after the other
(without scripts: `perso.apdu` and `lock.apdu`). More scripts on top make other cards, for example an
operator's values after the test profile:

```
profile/build.sh build /tmp/card profile/perso.apdu my-operator.apdu profile/lock.apdu
```

Without `--pcsc` the card is the library in the process. With `--pcsc` it is the
`softsim` program, started on the blank card in the virtual reader of vsmartcard and
personalized over pcscd: the path of a physical card in a reader (needs pcscd and
vsmartcard-vpcd).

[`examples/private-network.apdu`](examples/private-network.apdu) is such a script:
a test card for a private network in the manner of common programmable test cards
(IMSI in MCC 999, PIN1 `0000` off, PIN2 `0000`, PUK `12345678`, an 8-digit ADM1,
three OTA key sets with MSL `06` for the RFM and RAM TARs, SCP02 from key set 1,
SQN delta 2^33). [`private-network.conf`](examples/private-network.conf) describes
the card for `uicc-test`, and
[`private-network-aka.apdu`](examples/private-network-aka.apdu) checks its MILENAGE
answers against a published example (ctest `profile_example`).

[`examples/handset-test.apdu`](examples/handset-test.apdu) is a test card for handset
validation in the layout of the sample cards handset makers use, on the files of
Release 17: PIN1 `1234`, PIN2 `5678`, ADM1 `ADM11111`, IMSI 001010123456789, SPN
`OPEN-UICC`, the ISIM identities made from the IMSI (TS 23.003 §13), the EAP clients
of the ISIM with the permanent user names of that IMSI, the CSIM's IMSI_M and
IMSI_T of that IMSI, the USIM files of
TS 31.102 with DF.GSM-ACCESS, DF.WLAN, DF.HNB and EF.UST to match, the global phone
book, graphics and multimedia DFs in DF.TELECOM, and access control: an ARA-C
registered to the ARA-M with eight rules, the same rules as Access Rule Files in a
PKCS#15 DF selectable by the PKCS#15 AID. [`handset-test.py`](examples/handset-test.py)
makes the script (run it after a change); [`handset-test.conf`](examples/handset-test.conf)
describes the card, [`handset-test-check.apdu`](examples/handset-test-check.apdu) and
[`handset-test-ara.apdu`](examples/handset-test-ara.apdu) check it (ctest
`profile_handset`).

[`examples/ts31048.apdu`](examples/ts31048.apdu), made by [`ts31048.py`](examples/ts31048.py),
is the card for the test suite of 3GPP TS 31.048: its key sets and TARs, CHV1 `1111`
and DF_SIMTEST `0319` with its test EFs ([docs/card-tests.md](../docs/card-tests.md),
"TS 31.048"; ctest `ts31048`).

[`examples/ts102230.apdu`](examples/ts102230.apdu) is the card for the tests of ETSI
TS 102 230-2: PIN1 and PIN2 enabled, the generic test files of its clause 4.5.2.2 in
ADF.USIM and EF.CCP2 ([docs/card-tests.md](../docs/card-tests.md), "TS 102 230-2"; ctest
`profile_ts102230`).

The scripts are APDU scripts of `uicc-test` ([docs/card-tests.md](../docs/card-tests.md),
"Scripts"): `> APDU` and `< expected response` lines. A step without its expected
answer is reported, the following steps are still sent, and the run fails.

## Master image and cards

A card factory does not personalize each card from the beginning. It personalizes
one card, the master, takes the image of its whole memory before the card is locked,
loads the image into each new card and then writes only what belongs to that card:
ICCID, IMSI, K and OPc, PINs. Then it locks the card. [`utils/image.py`](../utils/image.py)
does the same with this card:

```
profile/build.sh build /tmp/master profile/perso.apdu     # the master, not locked
utils/image.py pack /tmp/master master.img                # its image
utils/image.py info master.img                            # SHA-256, ICCID, IMSI, state
utils/image.py clone --build build --image master.img --cards cards.csv --out cards --check
```

`cards.csv` has one line for each card (header names in any case; `ki` is the same as
`k`, `op` takes the place of `opc`; `adm`, `pin1`, `puk1`, `pin2`, `puk2` are optional):

```
iccid,imsi,k,opc,adm,pin1,puk1
8999901000000000013,001010123456789,00112233445566778899aabbccddeeff,0123456789abcdef0123456789abcdef,,,
```

For each card, `cards/<ICCID>/` gets:

| File | What |
|---|---|
| `files/` | the card: the image, then `card.apdu` |
| `card.apdu` | the APDUs with this card's values (it holds the keys: keep it secret) |
| `card.conf` | the card description for `uicc-test` with this card's values |
| `perso.log`, `check.log` | what the card answered; the card tests with `--check` |

`card.apdu` writes EF.ICCID and EF.IMSI and reads them back; it writes the IMS
identities of the ISIM (IMPI, IMPU, domain) when the image holds the ones derived from
its IMSI (3GPP TS 23.003 13.3, 13.4B, 13.2); then K and OPc (`a001`) and the PINs
(`a003`), and at the end ACTIVATE FILE of the MF. `--check` runs the card tests with
`card.conf` on a copy of each card (on a copy, because AKA and OTA move counters
forward), so each card is tested with its own keys before it is delivered.

The image is a gzip'd tar of the tree with a manifest; the same tree gives the same
image byte for byte, and `unpack` refuses an image whose tree does not match its
SHA-256. `pack` refuses a card that was used (SQN state not at 0). An ICCID must have
a right Luhn check digit (`--no-luhn` to allow others).

`utils/image.py card` writes the script of one card without making it, for example
for a card in a reader:

```
utils/image.py card --tree /tmp/master --iccid 8999901000000000013 --imsi 001010123456789 \
    --k 00112233445566778899aabbccddeeff --opc 0123456789abcdef0123456789abcdef --out card.apdu
build/tests/card/uicc-test --card pcsc:Reader --conf mycard.conf --modify card.apdu
```

The first part of `card.apdu` (EF.ICCID, EF.IMSI, ISIM) uses only standard commands.
The keys and PINs are in this card's own files; on a physical card, they go where its
COS keeps them, with its own commands.

## From a tree to a script

`utils/tree.py perso --tree <tree> --out <script.apdu> [--no-lock]` writes the
personalization script of any profile tree in this format (with `--no-lock`, without
the ACTIVATE FILE at the end), for example of a tree changed by hand or
read out of another card. The files that the card makes itself (`5f100001`,
`a1df1d01`) are left out; the SQN files `a101`..`a120` get the FCP of `a100` with
their own FID.

## On a physical card

The standard part — the files of TS 102 221, TS 31.102 and TS 31.103, created with
CREATE FILE in a DF that allows it — is the same on a physical card in its creation
state, or after VERIFY of its administrative key. The files `a001`..`a120` are this
card's own way to hold keys, PINs and counters; a physical card's COS has its own
commands or files for them.
