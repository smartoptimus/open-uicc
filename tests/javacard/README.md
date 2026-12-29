<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Test applets for the Java Card virtual machine

Java sources of the applets that `tests/jcvm` (the virtual machine) and the card
test `javacard` run. The uicc and toolkit applets also need the files of ETSI TS 102 241
(`UICC_API`: the jar of its Annex A and the export files of its Annex B), the gp applets
the GlobalPlatform Card API org.globalplatform 1.8 (`GP_API`: its jar and `exports23`), the usat applet
the files of 3GPP TS 31.130 (`USIM_API`: the sources of its Annex A in `src`, compiled here, and the
export files of its Annex B in `exp`), the sim applet the files of 3GPP TS 43.019 (`SIM_API`: its
Annex A sources in `Annex_A_java`, its Annex B export files in `Annex_B_Export_Files`). `build.sh` compiles them with a JDK and converts them with the
converter of the Java Card Development Kit Tools into CAP files, and writes their load
file data blocks into `tests/jcvm/caps.h`, which is part of the repository, so the
tests need no development kit.

| Package | AID | Applet | What it exercises |
|---|---|---|---|
| `org.openuicc.jctest.basic` | `F05549434310` | `F0554943431001` | The byte codes, exceptions, statics, classes, arrays, transient memory, transactions, OwnerPIN, AID, APDU, JCSystem |
| `org.openuicc.jctest.lib` | `F05549434320` | — | A library: statics, a class subclassed in another package, a shareable interface |
| `org.openuicc.jctest.server` | `F05549434321` | `F055494343210001` | A shareable interface object, MultiSelectable, AppletEvent |
| `org.openuicc.jctest.client` | `F05549434322` | `F055494343220001` | The firewall from the client side |
| `org.openuicc.jctest.ints` | `F05549434330` | `F0554943433001` | The int type (converted with `-i`) |
| `org.openuicc.jctest.uicc` | `F05549434360` | `F0554943436001` | The file access API of ETSI TS 102 241 (`uicc.access`, converted with the export files of TS 102 241 Annex B): views in numbered slots, one operation per command (INS '50' to '61'); status words `64xx` UICCException, `65xx` AdminException |
| `org.openuicc.jctest.toolkit` | `F05549434370` | `F0554943437001` | The toolkit of ETSI TS 102 241 (`uicc.toolkit`): registration at its installation, a log of the events it is triggered on with what their handlers give, the registry and the handlers in commands (INS '70' to '73'); status words `66xx` ToolkitException |
| `org.openuicc.jctest.gp` | `F05549434380` | `F0554943438001`, `F0554943438002` | The GlobalPlatform Card API (`org.globalplatform`, converted with its export files): GPSystem and GPRegistryEntry (INS '30' to '39'), the SecureChannel ('50', '82', '3A' to '3F'), CVMs and Global Services ('40' to '4F') in commands, personalization data through Personalization (`…01`) and Application (`…02`, also a Global Services Application with GpCvm and Echo; `…03` another instance) |
| `org.openuicc.jctest.usat` | `F05549434390` | `F0554943439001` | `uicc.usim.toolkit` of 3GPP TS 31.130: the (U)SAT events with TAR `C00021`, a log of the USATEnvelopeHandler of each (INS '30'); status words `66xx` ToolkitException; `uicc.usim.suci`: the applet as SUCICalculator (INS '32' to '34'), `69xx` SUCIException; `uicc.usim.geolocation`: the parameters (INS '35'), a request on EVENT_DOWNLOAD_USER_ACTIVITY and the listener in the log, `6Axx` GeoLocationException (converted with `-i`) |
| `org.openuicc.jctest.sim` | `F055494343A0` | `F055494343A001` | The SIM API for Java Card of 3GPP TS 43.019 (`sim.toolkit`, `sim.access`; script `sim_toolkit` in `jcvm_usat`): the registry taken in the constructor before `register()`, the handlers in `processToolkit(byte)` with a log (INS '30'), the registry ('32'), MEProfile ('33'), the handlers outside `processToolkit()` ('34'), the exceptions ('35'), the SIMView with a path per command ('31'); status words `64xx` SIMViewException, `66xx` ToolkitException of `sim.toolkit` |
| `org.openuicc.jctest.ext` | `F055494343B0` | `F055494343B001`, `F055494343B002` | Extended length APDUs (script `ext`): Ext implements `javacardx.apdu.ExtendedLength` (INS '50' the data received in parts with its length, sum, offset and the header bytes 4 to 6; '20' a long response in parts; '22' Ne; '30' the data back reversed; '40' `javacardx.apdu.util.APDUUtil` for a CLA), Plain does not (INS '50') |
| `org.openuicc.jctest.rmi` | `F055494343C0` | `F055494343C001` (another instance with INVOKE `3A`: install parameter `C9 01 3A`) | Java Card RMI with the service framework (script `rmi`, converted with `-i`): a Dispatcher with a Logger (BasicService in the input phase, INS '1C'), the RMIService of PurseImpl (remote methods with boolean, byte, short, int, arrays, remote references to a CounterImpl, an unexported one, exceptions of the API and of the applet) and Plain (BasicService helpers, INS '10' to '1A') |
| `org.openuicc.jctest.x` | `F055494343D0` | `F055494343D001` | The optional packages (API 3.2, script `javacardx`, converted with `-i`): `javacardx.framework.util` and `intx` (INS '01', '07', '02'), `javacardx.framework.math` ('03', '04', '08' a conversion of the command data), `javacardx.security.util` ('05'), `javacardx.framework.time` ('06'), returns and exceptions with offsets ('09'): each call a number from 'A0', its result or 'EE', the class of the exception and its reason |
| `org.openuicc.jctest.xt` | `F055494343E0` | `F055494343E001` | `javacardx.framework.tlv` and `javacardx.framework.string` (API 3.2, script `javacardx_tlv`): tags and TLVs in bytes and as objects (INS '10' to '13', '17' long lengths), StringUtil ('14' to '16', '18'), with the numbers and exception classes of X ('0A' TLVException, '0B' StringException) |
| `org.openuicc.jctest.crypto` | `F05549434350` | `F0554943435001` | `javacard.security` and `javacardx.crypto` (API 3.2, converted with `-target 3.2.0`): keys, key pairs, Signature, Cipher, AEADCipher, MessageDigest, KeyAgreement, RandomData, Checksum and the one-shot objects in numbered slots, one operation per command; status words `6Axx` CryptoException (`xx` the reason), `6Bxx` another CardRuntimeException, `6F01`..`6FFF` other exceptions |

The expected answers of `tests/jcvm/*.script` (`jcvm_test.ok`) come from the
reference implementation: the scripts run against the Oracle Java Card simulator,
loaded and installed with the same parameters. The key material and the expected
results of `crypto_*.script` were made with Python libraries (PyCryptodome,
cryptography, hashlib) and checked on the simulator too. A ciphertext with random
padding (RSA PKCS #1 v1.5 and OAEP encryption) is shown as its length only (a step
name ending in `~`), a signature with a random nonce (DSA, ECDSA) is checked by a
verification in the same command.

The simulator has no `java.rmi` and no `javacard.framework.service` (the load
of the rmi package ends with `6438`), and it takes no extended length APDU over
T=0: the answers of `rmi.script` and of the T=0 steps of `ext.script` are those
of the Runtime Environment Specification (chapter 8; 9.4.4 and ISO/IEC 7816-4
annex A).

Where the answers of this virtual machine differ from the simulator's, the
simulator does not do what the specifications say, and `jcvm_test.ok` keeps the
answer of the specification:

| Script | Steps | The simulator | Here |
|---|---|---|---|
| `crypto_digest` | `md10-inter`, `md10-final2`, `md11-inter`, `md11-final2` | Wrong SHA3-384 and SHA3-512 values from `doFinal` after `update` of a whole block | The FIPS 202 values (as hashlib) |
| `crypto_modes` | `x-fin` | `ILLEGAL_USE` from `doFinal` of AES-XTS with ciphertext stealing after `update` | IEEE 1619 ciphertext stealing over the held-back blocks |
| `crypto_mac` | `m14k0-sign16`, `m14k0-sign33`, `m14k0-sign2` | Wrong ISO 9797-1 MAC algorithm 3 (retail MAC) over more than one block | ISO 9797-1 algorithm 3: single DES chaining, Triple DES on the last block |
| `crypto_aead` | `aF3k2-fin8`, `aF3k4-fin8` | A tag from `doFinal` after an `init` that failed, of the state before it | `ILLEGAL_USE`: no message started since the last successful `init` |
| `crypto_f2m_sect233r1` | all after `sect233r1-gen` | `ILLEGAL_VALUE` for a binary field that is not one of the `LENGTH_EC_F2M_*` lengths, also with all parameters set | Any binary field: the parameters set in the keys are used |
| `crypto_xec` | `ed-kp-gen` and the steps after it | `NO_SUCH_ALGORITHM` from `KeyPair.genKeyPair(NamedParameterSpec)` for any curve | The keys generated on the named curve |
| `javacardx` | `bcd` (call `A1`), `bcd-12345`, `bcd-0000` | `BCDUtil.convertToBCD` of a value with leading zero bytes: more BCD bytes than the value has digits (`00003039` gives `01234500`) | The shortest BCD, right-justified (`012345`), as its description says |
| `javacardx` | `bignumber` (call `A8`) | `BigNumber.multiply` beyond the size of the instance keeps the low bytes | `ArithmeticException`, the value unchanged |
| `javacardx_tlv` | `strings3` (calls `AA`, `AB`) | `StringUtil.parseLongInteger` of 9223372036854775807 (the largest long) in decimal: `ILLEGAL_NUMBER_FORMAT` (in hexadecimal it takes it) | The value; the next call then shows the shorts it left in the array |
| `crypto_keypair` | `kpe-e` | The RSA public exponent always 65537 | An exponent set before `genKeyPair()` is kept (API `KeyPair.genKeyPair()`) |

The simulator has no SM2, SM3 or SM4 (`NO_SUCH_ALGORITHM`). The answers of
`crypto_sm.script` therefore come from other implementations: SM3 and SM4 (also
its CBC-MAC) from the package cryptography, SM2 signatures, ciphertexts
(C1 || C2 || C3 of GM/T 0003.4-2012) and the key exchange with its
confirmations (GM/T 0003.3-2012) from Bouncy Castle, with the keys of the
example of GM/T 0003.5. A signature of this virtual machine is checked by a
verification in the same command, a ciphertext by its length.

The simulator also stops answering on some steps, which the scripts therefore
leave out of one run: `Cipher.init(null, ...)` (here `ILLEGAL_VALUE`, as the
simulator answers for `Signature.init`), RSA PSS signatures with CRT keys, and too
many engine objects or keys at the same time.
