<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Test applets for the Java Card virtual machine

Java sources of the applets that `tests/jcvm` (the virtual machine) and the card
test `javacard` run. `build.sh` compiles them with a JDK and converts them with the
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

The expected answers of `tests/jcvm/*.script` (`jcvm_test.ok`) come from the
reference implementation: the scripts run against the Oracle Java Card simulator,
loaded and installed with the same parameters.
