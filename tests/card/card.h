/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * A card under test, reached like a terminal reaches it: by T=0 TPDUs
 * (ETSI TS 102 221 7.3), with GET RESPONSE after '61xx' and the command
 * again after '6Cxx' done here. Two kinds of card:
 *   sim:<dir>       this library in the same process, profile in <dir>
 *   pcsc[:<name>]   a card in a PC/SC reader (the first reader, or the
 *                   first whose name contains <name>)
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct card;

/* NULL with a message in err when the card cannot be reached */
struct card *card_open(const char *spec, char *err, size_t err_len);
void card_close(struct card *card);
bool card_is_sim(const struct card *card);
/* "T=0", "T=1" */
const char *card_protocol(const struct card *card);

/* Reset the card (power cycle where possible) and get its ATR; 0 or -1 */
int card_reset(struct card *card, uint8_t *atr, size_t *atr_len);

/* Send a command APDU of any case (CLA INS P1 P2 [Lc data] [Le]); the
 * response data goes to rsp (at least 256 + 2 bytes), the status word is
 * returned, 0 when the card did not answer */
uint16_t card_apdu(struct card *card, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t *rsp_len);

/* One TPDU as it is, without GET RESPONSE or the repeat after '6Cxx'; the
 * response with its status word goes to out, its length is returned */
size_t card_tpdu(struct card *card, const uint8_t *tpdu, size_t len, uint8_t *out, size_t out_size);
/* An extended length APDU (case 2E, 3E, 4E; ISO/IEC 7816-4 5.1): as it is
 * over T=1, over T=0 case 2E with P3 '00' and case 3E and 4E in ENVELOPE
 * commands (annex A); the response data fetched with GET RESPONSE while
 * '61xx' comes, at most rsp_max bytes. Returns the SW, 0 on a transport
 * error. */
uint16_t card_apdu_ext(struct card *card, const uint8_t *cmd, size_t len, uint8_t *rsp, size_t rsp_max,
		       size_t *rsp_len);

/* Only for a sim: card */
/* The APDU through ss_application_apdu_transact() (also extended lengths);
 * response with SW in out, its length returned */
size_t card_sim_app_apdu(struct card *card, const uint8_t *apdu, size_t len, uint8_t *out, size_t out_size);
/* A new context, as after a host restart without RAM; 0 or -1 */
int card_sim_restart(struct card *card);
/* ss_poll(), as the host calls it from time to time */
void card_sim_poll(struct card *card);
/* The directory of the profile */
const char *card_sim_dir(const struct card *card);
