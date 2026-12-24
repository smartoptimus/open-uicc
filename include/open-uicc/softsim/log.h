/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Logging. With CONFIG_USE_LOGS, SS_LOGP() calls ss_logp(), which the
 * library implements in src/softsim/uicc/log.c and an integrator may replace
 * (see docs/integration.md). Without it, SS_LOGP() compiles to an empty
 * statement and its arguments are not evaluated.
 */

#pragma once

#include <stdint.h>
#include <stdio.h>

/*! Subsystems. ss_log_mask has one bit per subsystem (bit n = subsystem n). */
enum log_subsys {
	SBTLV,
	SCTLV,
	SVPCD,
	SIFACE,
	SUICC,
	SCMD,
	SLCHAN,
	SFS,
	SSTORAGE,
	SACCESS,
	SADMIN,
	SSFI,
	SDFNAME,
	SFILE,
	SPIN,
	SAUTH,
	SPROACT,
	STLV8,
	SSMS,
	SREMOTECMD,
	SREFRESH,
	SAPDU,
	SJCVM,
	_NUM_LOG_SUBSYS
};

/*! Levels, from the most to the least important. */
enum log_level { LERROR, LINFO, LDEBUG, _NUM_LOG_LEVEL };

/*! Bit n set: messages of subsystem n are printed. All set by default. */
extern uint32_t ss_log_mask;

/*! Print a log message of a subsystem at a level, printf style. */
void ss_logp(uint32_t subsys, uint32_t level, const char *file, int line, const char *format, ...)
	__attribute__((format(printf, 5, 6)));

#ifdef CONFIG_USE_LOGS
#define SS_LOGP(subsys, level, fmt, args...) ss_logp(subsys, level, __FILE__, __LINE__, fmt, ##args)
#else
/* a statement that does nothing: if (x) SS_LOGP(...); stays valid */
#define SS_LOGP(subsys, level, fmt, args...) ((void)0)
#endif
