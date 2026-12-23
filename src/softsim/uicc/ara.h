/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Access Rule Application (GlobalPlatform Secure Element Access Control
 * v1.1), a module built into the firmware: ara.c.
 */

#pragma once

#include <stdint.h>
#include <open-uicc/softsim/applet.h>

/* AID of the ARA-M (GP SEAC 1.1, 4) */
extern const uint8_t ss_ara_m_aid[9];

extern const struct ss_applet_module ss_ara_module;

#ifndef CONFIG_DISABLE_GP
/* A power-up: STORE DATA sessions end, the configurations of the Access
 * Control Enforcers are forgotten */
void ss_ara_power_up(void);
#else
static inline void ss_ara_power_up(void)
{
}
#endif
