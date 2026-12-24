/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Default ss_logp(): one line prefix "<subsystem> <level> " (each right
 * aligned in 8 columns) on stderr, then the message. File and line are not
 * printed, so the test expectations do not depend on them.
 */

#include <stdarg.h>
#include <stdio.h>
#include <open-uicc/softsim/log.h>

uint32_t ss_log_mask = UINT32_MAX;

struct subsys_info {
	const char *name;
	/* the least important level that is printed */
	enum log_level max_level;
};

static const struct subsys_info subsys_info[_NUM_LOG_SUBSYS] = {
	[SBTLV] = { "BTLV", LDEBUG },	    [SCTLV] = { "CTLV", LDEBUG },
	[SVPCD] = { "VPCD", LINFO },	    [SIFACE] = { "IFACE", LDEBUG },
	[SUICC] = { "UICC", LDEBUG },	    [SCMD] = { "CMD", LDEBUG },
	[SLCHAN] = { "LCHAN", LDEBUG },	    [SFS] = { "FS", LDEBUG },
	[SSTORAGE] = { "STORAGE", LDEBUG }, [SACCESS] = { "ACCESS", LDEBUG },
	[SADMIN] = { "ADMIN", LDEBUG },	    [SSFI] = { "SFI", LDEBUG },
	[SDFNAME] = { "DFNAME", LDEBUG },   [SFILE] = { "FILE", LDEBUG },
	[SPIN] = { "PIN", LDEBUG },	    [SAUTH] = { "AUTH", LDEBUG },
	[SPROACT] = { "PROACT", LDEBUG },   [STLV8] = { "TLV8", LDEBUG },
	[SSMS] = { "SMS", LDEBUG },	    [SREMOTECMD] = { "REMOTECMD", LDEBUG },
	[SREFRESH] = { "REFRESH", LDEBUG }, [SAPDU] = { "APDU", LDEBUG },
	[SJCVM] = { "JCVM", LDEBUG },
};

static const char *const level_name[_NUM_LOG_LEVEL] = { "ERROR", "INFO", "DEBUG" };

void ss_logp(uint32_t subsys, uint32_t level, const char *file, int line, const char *format, ...)
{
	va_list ap;

	(void)file;
	(void)line;

	/* An unknown subsystem or level is a programming error; drop the
	 * message instead of reading outside the tables. */
	if (subsys >= _NUM_LOG_SUBSYS || level >= _NUM_LOG_LEVEL)
		return;
	if (!(ss_log_mask & (UINT32_C(1) << subsys)))
		return;
	if (level > (uint32_t)subsys_info[subsys].max_level)
		return;

	fprintf(stderr, "%8s %8s ", subsys_info[subsys].name, level_name[level]);
	va_start(ap, format);
	vfprintf(stderr, format, ap);
	va_end(ap);
}
