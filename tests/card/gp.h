/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The host side of GlobalPlatform card content management for the card
 * tests (gp.c): an SCP03 session with C-MAC (security level '01') to the
 * ISD of the description, LOAD of a load file data block, INSTALL [for
 * install and make selectable], DELETE.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* select the ISD and open the secure channel; false without keys */
bool gp_open(void);
/* the same with a security domain and an SCP03 key set of it */
bool gp_open_sd(const uint8_t *aid, size_t aid_len, uint8_t kvn, const uint8_t enc[16], const uint8_t mac[16]);
/* a command in the secure channel (CLA '84', C-MAC); Le '00' if le */
uint16_t gp_cmd(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, bool le);
/* INSTALL [for load] and LOAD of a load file data block ('C4' TLV) */
uint16_t gp_load(const uint8_t *elf_aid, size_t elf_aid_len, const uint8_t *block, size_t len);
/* INSTALL [for install and make selectable], application data c9 */
uint16_t gp_install(const uint8_t *elf_aid, size_t elf_len, const uint8_t *module_aid, size_t module_len,
		    const uint8_t *aid, size_t aid_len, const uint8_t *c9, size_t c9_len);
/* DELETE of an AID, with its related objects if related */
uint16_t gp_delete(const uint8_t *aid, size_t aid_len, bool related);
