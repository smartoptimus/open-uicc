/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * SCP02 on an OTA key set (EF A00F): its KIc, KID and KIK as ENC, MAC and
 * DEK, with the sequence counter of the key set, as cards share the key
 * version of OTA and SCP02; PUT KEY of its KIc in the session under the DEK
 * session key; key versions without three two-key Triple DES keys give no
 * session. The steps come from gen_vectors.py ota.
 */

#define SCP02_OTA
#include "scp02_test.c"
