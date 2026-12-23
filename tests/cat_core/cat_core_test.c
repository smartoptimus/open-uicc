/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * CAT core: COMPREHENSION-TLV forms (TS 101 220 7.1.1, 7.1.2), the
 * proactive channel (length forms of template 'D0', the FETCH limit, a
 * TERMINAL RESPONSE before FETCH), ENVELOPE data checks, and the reset of
 * the location files, DF.5GS included, after a remote change of EF.IMSI.
 */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <open-uicc/softsim/softsim.h>
#include <open-uicc/softsim/utils.h>
#include "uicc/context.h"
#include "uicc/ctlv.h"
#include "uicc/fs.h"
#include "uicc/proactive.h"
#include "uicc/uicc_refresh.h"

extern uint32_t ss_log_mask;
static struct ss_context *ctx;
static uint8_t rsp[300];
static size_t rsp_len;

static uint16_t send(const char *name, const char *hex)
{
	uint8_t cmd[300];
	size_t len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	uint16_t sw;

	rsp_len = ss_application_apdu_transact(ctx, rsp, sizeof(rsp), cmd, &len);
	assert(rsp_len >= 2);
	rsp_len -= 2;
	sw = (uint16_t)(rsp[rsp_len] << 8 | rsp[rsp_len + 1]);
	printf("%s: %04x %s\n", name, sw, rsp_len > 40 ? "(long)" : ss_hexdump(rsp, rsp_len));
	return sw;
}

static void tlv(void)
{
	uint8_t buf[300], data[260];
	struct ss_list *list;
	struct cmp_tlv_ie *ie;
	size_t len;

	printf("== COMPREHENSION-TLV\n");
	list = SS_ALLOC(struct ss_list);
	ss_list_init(list);
	ss_ctlv_new_ie(list, 0x0080, false, 2, (const uint8_t *)"\x01\x02");
	ss_ctlv_new_ie(list, 0x7E, true, 0, NULL);
	ss_ctlv_new_ie(list, 0x1234, true, 1, (const uint8_t *)"\x05");
	memset(data, 0xA5, sizeof(data));
	ss_ctlv_new_ie(list, 0x0D, false, 256, data);
	len = ss_ctlv_encode(buf, sizeof(buf), list);
	printf("tags 0080, 7E (CR), 1234 (CR), 256 bytes: %s...\n", ss_hexdump(buf, 18));
	assert(len == 6 + 2 + 5 + 4 + 256);
	assert(memcmp(buf, "\x7f\x00\x80\x02\x01\x02\xfe\x00\x7f\x92\x34\x01\x05\x0d\x82\x01\x00", 17) == 0);
	assert(ss_ctlv_encode(buf, 100, list) == 0);
	ss_ctlv_free(list);

	list = ss_ctlv_decode(buf, len);
	assert(list);
	ie = ss_ctlv_get_ie(list, 0x1234);
	assert(ie && ie->cr && ie->value->len == 1);
	assert(ss_ctlv_get_ie_minlen(list, 0x0D, 256) && ss_ctlv_get_ie(list, 0x80));
	ss_ctlv_free(list);

	len = ss_binary_from_hexstr(buf, sizeof(buf), "810301130082028183ffffff");
	list = ss_ctlv_decode(buf, len);
	printf("padding after the objects: %s\n", list ? "accepted" : "refused");
	assert(list);
	ss_ctlv_free(list);
	len = ss_binary_from_hexstr(buf, sizeof(buf), "0d8400000001ff");
	printf("length form '84': %s\n", ss_ctlv_decode(buf, len) ? "accepted" : "refused");
	assert(!ss_ctlv_decode(buf, len));
	len = ss_binary_from_hexstr(buf, sizeof(buf), "8103011300820281");
	printf("truncated object: %s\n", ss_ctlv_decode(buf, len) ? "accepted" : "refused");
	assert(!ss_ctlv_decode(buf, len));
}

static void channel(void)
{
	uint8_t data[260];

	printf("== proactive channel\n");
	memset(data, 0x22, sizeof(data));
	assert(send("FETCH before TERMINAL PROFILE", "8012000010") == 0x6a81);
	assert(send("TERMINAL PROFILE", "8010000014ffffffffffffffffffffffffffffffffffffffff") == 0x9000);
	assert(ss_proactive_put(ctx, NULL, data, 252) == 0);
	assert(ss_proactive_put(ctx, NULL, data, 1) == -EBUSY);
	printf("252 bytes: %u bytes to fetch, starting %02x %02x %02x\n", ctx->proactive.data_len,
	       ctx->proactive.data[0], ctx->proactive.data[1], ctx->proactive.data[2]);
	assert(ctx->proactive.data_len == 255 && ctx->proactive.data[1] == 0x81);
	assert(send("TERMINAL RESPONSE before FETCH (ignored)", "801400000c810301130082028281830100") == 0x91ff);
	assert(send("FETCH", "80120000ff") == 0x9000 && rsp_len == 255);
	assert(send("TERMINAL RESPONSE", "801400000c810301130082028281830100") == 0x9000);
	assert(ss_proactive_rts(ctx));
	assert(ss_proactive_put(ctx, NULL, data, 253) == -EINVAL);
	assert(ss_proactive_rts(ctx));
	assert(ss_proactive_put(ctx, NULL, data, 127) == 0 && ctx->proactive.data_len == 129);
	ss_proactive_reset(ctx);
	assert(ss_proactive_rts(ctx));

	printf("== ENVELOPE\n");
	assert(send("template longer than the data", "80c2000003d10501") == 0x6a80);
	/* the CAT RE takes it; no application is registered */
	assert(send("event download (user activity), no application", "80c2000009d60799010482028281") == 0x9000);
	assert(send("event download without event list", "80c2000005d603020282") == 0x6a80);
#ifndef CONFIG_DISABLE_SMS
	assert(send("SMS-PP download without SMS TPDU", "80c2000006d10482028381") == 0x6a80);
#else
	/* without SMS every SMS-PP download is answered '6F00' */
	assert(send("SMS-PP download, SMS not built in", "80c2000006d10482028381") == 0x6f00);
#endif
}

#ifndef CONFIG_DISABLE_SMS
static void loci_reset(void)
{
	struct ss_list path;

	printf("== EF.IMSI changed remotely: location files reset\n");
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("SELECT DF.5GS", "00a40004025fc0") == 0x9000);
	assert(send("SELECT EF.5GS3GPPLOCI", "00a40004024f01") == 0x9000);
	assert(send("UPDATE BINARY: a 5G-GUTI", "00d6000014"
						"0b0102030405060708090a0b0c00f110000001"
						"00") == 0x9000);

	ss_fs_init(&path);
	assert(ss_fs_select(&path, 0x7ff0) == 0 && ss_fs_select(&path, 0x6f07) == 0);
	assert(ss_fs_chg_add(ctx->fs_chg_filelist, &path) == 0);
	ss_path_reset(&path);
	ss_uicc_refresh_session_end(ctx);

	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("SELECT DF.5GS", "00a40004025fc0") == 0x9000);
	assert(send("READ EF.5GS3GPPLOCI", "00b0810014") == 0x9000);
	assert(memcmp(rsp, "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00\x00\x01", 20) ==
	       0);
	assert(send("READ EF.5GSN3GPPLOCI", "00b0820014") == 0x9000 && rsp[19] == 0x01);
	assert(send("SELECT USIM", "00a4040c07a0000000871002") == 0x9000);
	assert(send("READ EF.LOCI", "00b08b000b") == 0x9000 && rsp[10] == 0x01);
}
#endif

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	tlv();
	channel();
#ifndef CONFIG_DISABLE_SMS
	loci_reset();
#endif

	ss_free_ctx(ctx);
	printf("done\n");
	return 0;
}
