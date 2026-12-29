/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Command table, see command.h. The mask names the bits of the stripped
 * CLA that must equal cla: '70' (b7..b5) takes the classes '0X' and '8X',
 * 'B0' (b8, b6, b5) one of '0X' or '8X' with b7 free, 'F0' exactly one.
 */

#include <stdbool.h>
#include <open-uicc/softsim/log.h>
#include <open-uicc/softsim/utils.h>
#include "apdu.h"
#include "command.h"
#include "context.h"
#include "sw.h"
#include "uicc_admin.h"
#include "uicc_auth.h"
#include "uicc_btlv_file.h"
#include "uicc_csim.h"
#include "uicc_auth_odd.h"
#include "uicc_eap.h"
#include "uicc_cat.h"
#include "uicc_file_ops.h"
#include "uicc_ins.h"
#include "uicc_pin.h"
#include "uicc_sc.h"
#include "uicc_suci.h"
#include "uicc_suspend.h"
#include "uicc_term_cap.h"

#define C(n, c, m, i, h, k)                                                                              \
	{                                                                                                \
		.name = n, .cla = c, .cla_mask = m, .ins = i, .handler = h, .case_ = SS_COMMAND_CASE_##k \
	}

/* clang-format off */
static const struct ss_command commands[] = {
	/* TS 102 221 11.1: PIN */
	C("VERIFY PIN", 0x00, 0x70, TS_102_221_INS_VERIFY_PIN, ss_uicc_pin_cmd_verify_pin, 3),
	C("CHANGE PIN", 0x00, 0x70, TS_102_221_INS_CHANGE_PIN, ss_uicc_pin_cmd_change_pin, 3),
	C("DISABLE PIN", 0x00, 0x70, TS_102_221_INS_DISABLE_PIN, ss_uicc_pin_cmd_disable_pin, 3),
	C("ENABLE PIN", 0x00, 0x70, TS_102_221_INS_ENABLE_PIN, ss_uicc_pin_cmd_enable_pin, 3),
	C("UNBLOCK PIN", 0x00, 0x70, TS_102_221_INS_UNBLOCK_PIN, ss_uicc_pin_cmd_unblock_pin, 3),
	/* files */
	C("STATUS", 0x00, 0x70, TS_102_221_INS_STATUS, ss_uicc_file_ops_cmd_status, 2),
	C("READ BINARY", 0x00, 0x70, TS_102_221_INS_READ_BINARY, ss_uicc_file_ops_cmd_read_binary, 2),
	C("UPDATE BINARY", 0x00, 0x70, TS_102_221_INS_UPDATE_BINARY, ss_uicc_file_ops_cmd_update_binary, 3),
	C("READ RECORD", 0x00, 0x70, TS_102_221_INS_READ_RECORD, ss_uicc_file_ops_cmd_read_record, 2),
	C("UPDATE RECORD", 0x00, 0x70, TS_102_221_INS_UPDATE_RECORD, ss_uicc_file_ops_cmd_update_record, 3),
	C("SEARCH RECORD", 0x00, 0x70, TS_102_221_INS_SEARCH_RECORD, ss_uicc_file_ops_cmd_search_record, 4),
	C("INCREASE", 0x80, 0xB0, TS_102_221_INS_INCREASE, ss_uicc_file_ops_cmd_increase, 4),
	{ .name = "RETRIEVE DATA", .cla = 0x80, .cla_mask = 0xB0, .ins = TS_102_221_INS_RETRIEVE_DATA,
	  .handler = ss_uicc_btlv_cmd_retrieve_data, .case_ = SS_COMMAND_CASE_4,
	  .case_of = ss_uicc_btlv_retrieve_case },
	C("SET DATA", 0x80, 0xB0, TS_102_221_INS_SET_DATA, ss_uicc_btlv_cmd_set_data, 3),
	C("SELECT FILE", 0x00, 0x70, TS_102_221_INS_SELECT_FILE, ss_uicc_file_ops_cmd_select, 3),
	C("ACTIVATE", 0x00, 0xB0, TS_102_221_INS_ACTIVATE_FILE, ss_uicc_file_ops_cmd_activate_file, 3),
	C("DEACTIVATE", 0x00, 0xB0, TS_102_221_INS_DEACTIVATE_FILE, ss_uicc_file_ops_cmd_deactivate_file, 3),
	/* TS 102 222 */
	C("CREATE FILE", 0x00, 0xB0, TS_102_222_INS_CREATE_FILE, ss_uicc_admin_cmd_create_file, 3),
	C("DELETE FILE", 0x00, 0xB0, TS_102_222_INS_DELETE_FILE, ss_uicc_admin_cmd_delete_file, 3),
	C("TERMINATE DF", 0x00, 0xB0, TS_102_222_INS_TERMINATE_DF, ss_uicc_admin_cmd_terminate_df, 1),
	C("TERMINATE EF", 0x00, 0xB0, TS_102_222_INS_TERMINATE_EF, ss_uicc_admin_cmd_terminate_ef, 1),
	C("TERMINATE CARD USAGE", 0x80, 0xB0, TS_102_222_INS_TERMINATE_CARD_USAGE,
	  ss_uicc_admin_cmd_terminate_card_usage, 1),
	C("RESIZE FILE", 0x80, 0xB0, TS_102_222_INS_RESIZE_FILE, ss_uicc_admin_cmd_resize_file, 3),
	/* TS 102 221 11.2: CAT */
	C("TERMINAL PROFILE", 0x80, 0xB0, TS_102_221_INS_TERMINAL_PROFILE, ss_uicc_cat_cmd_term_profile, 3),
	C("ENVELOPE", 0x80, 0xB0, TS_102_221_INS_ENVELOPE, ss_uicc_cat_cmd_envelope, 3),
	C("FETCH", 0x80, 0xB0, TS_102_221_INS_FETCH, ss_uicc_cat_cmd_fetch, 2),
	C("TERMINAL RESPONSE", 0x80, 0xB0, TS_102_221_INS_TERMINAL_RESPONSE, ss_uicc_cat_cmd_term_resp, 3),
	/* channels, security, terminal */
	C("MANAGE CHANNEL", 0x00, 0xB0, TS_102_221_INS_MANAGE_CHANNEL, ss_uicc_lchan_cmd_manage_channel, 2),
	C("AUTHENTICATE EVEN", 0x00, 0x70, TS_102_221_INS_AUTHENTICATE_EVEN, ss_uicc_auth_cmd_authenticate_even_fn, 4),
	/* TS 102 310 6.1: EAP clients, the ODD code for long packets */
	{ .name = "AUTHENTICATE ODD", .cla = 0x00, .cla_mask = 0x70, .ins = TS_102_221_INS_AUTHENTICATE_ODD,
	  .handler = ss_uicc_auth_cmd_authenticate_odd, .case_ = SS_COMMAND_CASE_3,
	  .case_of = ss_uicc_auth_odd_case },
	/* TS 102 221 11.1.20, 11.1.21: TS 102 484 secure channels */
	{ .name = "MANAGE SECURE CHANNEL", .cla = 0x00, .cla_mask = 0xB0, .ins = TS_102_221_INS_MANAGE_SECURE_CHANNEL,
	  .handler = ss_uicc_sc_cmd_manage, .case_ = SS_COMMAND_CASE_3, .case_of = ss_uicc_sc_manage_case },
	{ .name = "TRANSACT DATA", .cla = 0x00, .cla_mask = 0xB0, .ins = TS_102_221_INS_TRANSACT_DATA,
	  .handler = ss_uicc_sc_cmd_transact, .case_ = SS_COMMAND_CASE_3, .case_of = ss_uicc_sc_transact_case },
	C("TERMINAL CAPABILITY", 0x80, 0xF0, TS_102_221_INS_TERMINAL_CAPABILITY, ss_uicc_term_cap_cmd, 3),
	/* TS 31.102 7.5 */
	C("GET IDENTITY", 0x80, 0xB0, TS_102_221_INS_GET_IDENTITY, ss_uicc_suci_cmd_get_identity, 2),
#ifndef CONFIG_DISABLE_SUSPEND
	C("SUSPEND UICC", 0x80, 0xB0, TS_102_221_INS_SUSPEND_UICC, ss_uicc_suspend_cmd, 3),
#endif
};
/* clang-format on */

const struct ss_command *ss_command_match(struct ss_apdu *apdu)
{
	uint8_t cla = ss_apdu_cla_strip(apdu->hdr.cla);
	bool class_known = false;
	size_t i;
	const struct ss_command *csim = ss_csim_command_match(apdu);

	/* the commands of the CSIM first when it is the application */
	if (csim)
		return csim;

	for (i = 0; i < SS_ARRAY_SIZE(commands); i++) {
		if ((cla & commands[i].cla_mask) != commands[i].cla)
			continue;
		class_known = true;
		if (apdu->hdr.ins == commands[i].ins) {
			SS_LOGP(SCMD, LINFO, "%s\n", commands[i].name);
			return &commands[i];
		}
	}
	SS_LOGP(SCMD, LERROR, "no command for CLA %02X INS %02X\n", apdu->hdr.cla, apdu->hdr.ins);
	apdu->sw = class_known ? SS_SW_ERR_INS : SS_SW_ERR_CLA;
	return NULL;
}
