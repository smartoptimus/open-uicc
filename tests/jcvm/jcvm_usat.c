/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The script usat_toolkit of jcvm_test (uicc.usim of 3GPP TS 31.130 with
 * a Java Card applet), a test of its own since its secured packets need
 * the SMS part, which can be compiled out, and the key sets of the profile
 * (not with CONFIG_EXTERNAL_KEY_LOAD).
 */

#define JCVM_TEST_USAT
#include "jcvm_test.c"
