/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * javacard.framework.APDU (Java Card API 3.2, Runtime Environment
 * Specification 9.4): the object of the runtime that carries a command to an
 * applet and its response back. The command arrives whole (the card's
 * transport has received it before the applet runs), so the incoming data
 * is received at once; the response is collected and handed to the card,
 * which sends it with the status word (T=0 GET RESPONSE and '6Cxx' are the
 * card's).
 *
 * The APDU object and its buffer are temporary entry point objects of the
 * runtime: applets may use them but not keep references to them.
 *
 * An applet that implements javacardx.apdu.ExtendedLength gets extended
 * length APDUs (RES 9.4.4.1): the 7-byte header with the data from offset
 * 7, the data received in parts of what fits the buffer, Ne and the
 * response up to 32767 bytes. javacardx.apdu.util.APDUUtil is here too.
 */

#include <string.h>
#include "jcvm_i.h"

#define ARGS struct jc_vm *vm, jc_word *a, jc_word *r

static uint8_t *buffer(struct jc_vm *vm)
{
	struct jc_obj *o = jc_obj(vm, vm->apdu_buf);

	return o ? o->data : NULL;
}

static int illegal(struct jc_vm *vm)
{
	return jc_throw(vm, JC_EXC_APDU, JC_AE_ILLEGAL_USE);
}

static int get_buffer(ARGS)
{
	(void)a;
	r[0] = (jc_word)vm->apdu_buf;
	return 0;
}

static int get_nad(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 0;
	return 0;
}

/* As many of the data bytes not yet received as fit the buffer from off:
 * all of a short APDU, those of an extended one in parts (RES 9.4.4.1.2,
 * 9.4.4.1.3) */
static int receive(struct jc_vm *vm, int16_t off, jc_word *r)
{
	struct jc_apdu_state *s = &vm->apdu;
	uint8_t *b = buffer(vm);
	size_t n = s->lc - s->received;

	if (off < 0 || off > JC_APDU_BUF || (!s->extended && (size_t)off + n > JC_APDU_BUF))
		return jc_throw(vm, JC_EXC_APDU, JC_AE_BUFFER_BOUNDS);
	if ((size_t)off + n > JC_APDU_BUF)
		n = JC_APDU_BUF - (size_t)off;
	memcpy(b + off, s->in + s->received, n);
	s->received = (uint16_t)(s->received + n);
	s->state = s->received < s->lc ? JC_APDU_PARTIAL_INCOMING : JC_APDU_FULL_INCOMING;
	r[0] = (jc_word)n;
	return 0;
}

static int set_incoming_and_receive(ARGS)
{
	(void)a;
	if (vm->apdu.state != JC_APDU_INITIAL)
		return illegal(vm);
	return receive(vm, vm->apdu.extended ? 7 : 5, r);
}

static int receive_bytes(ARGS)
{
	if (vm->apdu.state != JC_APDU_PARTIAL_INCOMING && vm->apdu.state != JC_APDU_FULL_INCOMING)
		return illegal(vm);
	if (vm->apdu.state == JC_APDU_FULL_INCOMING) {
		if (a[1] < 0 || a[1] > JC_APDU_BUF)
			return jc_throw(vm, JC_EXC_APDU, JC_AE_BUFFER_BOUNDS);
		r[0] = 0;
		return 0;
	}
	return receive(vm, a[1], r);
}

static int outgoing(struct jc_vm *vm, jc_word *r, bool no_chaining)
{
	struct jc_apdu_state *s = &vm->apdu;

	if (s->state >= JC_APDU_OUTGOING || s->state < 0)
		return illegal(vm);
	/* data not yet received is lost */
	s->state = JC_APDU_OUTGOING;
	s->no_chaining = no_chaining;
	r[0] = (jc_word)s->le_max;
	return 0;
}

static int set_outgoing(ARGS)
{
	(void)a;
	return outgoing(vm, r, false);
}

static int set_outgoing_no_chaining(ARGS)
{
	(void)a;
	return outgoing(vm, r, true);
}

static int set_outgoing_length(ARGS)
{
	struct jc_apdu_state *s = &vm->apdu;
	int16_t n = a[1];

	(void)r;
	if (s->state != JC_APDU_OUTGOING)
		return illegal(vm);
	if (n < 0 || (size_t)n > s->rsp_max || (s->no_chaining && n > s->le_max))
		return jc_throw(vm, JC_EXC_APDU, JC_AE_BAD_LENGTH);
	s->out_len = (uint16_t)n;
	s->sent = 0;
	s->state = JC_APDU_OUTGOING_LENGTH_KNOWN;
	return 0;
}

static int send(struct jc_vm *vm, const uint8_t *data, int16_t n)
{
	struct jc_apdu_state *s = &vm->apdu;

	if (s->state != JC_APDU_OUTGOING_LENGTH_KNOWN && s->state != JC_APDU_PARTIAL_OUTGOING)
		return illegal(vm);
	if ((size_t)s->sent + (size_t)n > s->out_len)
		return illegal(vm);
	memcpy(s->rsp + s->rsp_len, data, (size_t)n);
	s->rsp_len += (size_t)n;
	s->sent = (uint16_t)(s->sent + n);
	s->state = s->sent == s->out_len ? JC_APDU_FULL_OUTGOING : JC_APDU_PARTIAL_OUTGOING;
	return 0;
}

static int send_bytes(ARGS)
{
	int16_t off = a[1], n = a[2];

	(void)r;
	if (off < 0 || n < 0 || (int32_t)off + n > JC_APDU_BUF)
		return jc_throw(vm, JC_EXC_APDU, JC_AE_BUFFER_BOUNDS);
	return send(vm, buffer(vm) + off, n);
}

static int send_bytes_long(ARGS)
{
	uint8_t *d;
	uint16_t len;

	(void)r;
	if (jc_byte_array(vm, jc_arg_ref(a, 1), JC_ACC_READ, &d, &len, NULL) < 0 ||
	    jc_check_range(vm, a[2], a[3], len) < 0)
		return -1;
	return send(vm, d + a[2], a[3]);
}

static int set_outgoing_and_send(ARGS)
{
	jc_word t[3] = { a[0], a[2], 0 };
	jc_word x[3] = { a[0], a[1], a[2] };

	if (outgoing(vm, r, false) < 0 || set_outgoing_length(vm, t, r) < 0)
		return -1;
	return send_bytes(vm, x, r);
}

static int get_state(ARGS)
{
	(void)a;
	r[0] = vm->apdu.state;
	return 0;
}

static uint8_t cla(struct jc_vm *vm)
{
	uint8_t *b = buffer(vm);

	return b ? b[0] : 0;
}

static int is_chaining(ARGS)
{
	uint8_t c = cla(vm);

	(void)a;
	r[0] = (c & 0x80) == 0 && (c & 0x10) != 0;
	return 0;
}

/* b8 b7 b6 '001' is RFU, 'FF' not a class (ISO/IEC 7816-4 5.4.1) */
static bool cla_valid(uint8_t c)
{
	return c != 0xFF && (c & 0xE0) != 0x20;
}

static int is_sm(ARGS)
{
	uint8_t c = cla(vm);

	(void)a;
	if ((c & 0x80) || !cla_valid(c))
		r[0] = 0;
	else if (c & 0x40)
		r[0] = (c & 0x20) != 0;
	else
		r[0] = (c & 0x0C) != 0;
	return 0;
}

static int is_interindustry(ARGS)
{
	(void)a;
	r[0] = (cla(vm) & 0x80) == 0;
	return 0;
}

static int incoming_length(ARGS)
{
	(void)a;
	if (vm->apdu.state < JC_APDU_PARTIAL_INCOMING || vm->apdu.state > JC_APDU_FULL_INCOMING)
		return illegal(vm);
	r[0] = (jc_word)vm->apdu.lc;
	return 0;
}

static int offset_cdata(ARGS)
{
	(void)a;
	if (vm->apdu.state < JC_APDU_PARTIAL_INCOMING || vm->apdu.state > JC_APDU_FULL_INCOMING)
		return illegal(vm);
	r[0] = vm->apdu.extended ? 7 : 5;
	return 0;
}

static int is_valid_cla(ARGS)
{
	(void)a;
	r[0] = cla_valid(cla(vm));
	return 0;
}

static int lc_encoding(ARGS)
{
	(void)vm;
	(void)a;
	/* channels 0..3 and 4..19 */
	r[0] = 2;
	return 0;
}

static int in_block_size(ARGS)
{
	(void)vm;
	(void)a;
	/* T=0 */
	r[0] = 1;
	return 0;
}

static int out_block_size(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 258;
	return 0;
}

static int protocol(ARGS)
{
	(void)vm;
	(void)a;
	r[0] = 0;
	return 0;
}

static int wait_extension(ARGS)
{
	(void)a;
	(void)r;
	if (vm->current_applet < 0 || jc_applet_ctx(vm, vm->current_applet) != vm->ctx)
		return illegal(vm);
	return 0;
}

static int current_apdu(ARGS)
{
	(void)a;
	if (vm->current_applet < 0 || (vm->ctx != JC_CTX_JCRE && jc_applet_ctx(vm, vm->current_applet) != vm->ctx))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	r[0] = (jc_word)vm->apdu_obj;
	return 0;
}

static int current_buffer(ARGS)
{
	(void)a;
	if (vm->current_applet < 0 || (vm->ctx != JC_CTX_JCRE && jc_applet_ctx(vm, vm->current_applet) != vm->ctx))
		return jc_throw(vm, JC_EXC_SECURITY, 0);
	r[0] = (jc_word)vm->apdu_buf;
	return 0;
}

static int cla_channel(ARGS)
{
	(void)a;
	r[0] = vm->apdu.channel;
	return 0;
}

/* javacardx.apdu.util.APDUUtil: the CLA tests of the APDU class for a
 * given CLA byte */
static int u_channel(ARGS)
{
	uint8_t c = (uint8_t)a[0];

	(void)vm;
	if (!cla_valid(c))
		r[0] = 0;
	else
		r[0] = (c & 0x40) ? (jc_word)(4 + (c & 0x0F)) : (jc_word)(c & 0x03);
	return 0;
}

static int u_chaining(ARGS)
{
	uint8_t c = (uint8_t)a[0];

	(void)vm;
	r[0] = (c & 0x80) == 0 && (c & 0x10) != 0;
	return 0;
}

static int u_sm(ARGS)
{
	uint8_t c = (uint8_t)a[0];

	(void)vm;
	if ((c & 0x80) || !cla_valid(c))
		r[0] = 0;
	else if (c & 0x40)
		r[0] = (c & 0x20) != 0;
	else
		r[0] = (c & 0x0C) != 0;
	return 0;
}

static int u_interindustry(ARGS)
{
	(void)vm;
	r[0] = ((uint8_t)a[0] & 0x80) == 0;
	return 0;
}

static int u_valid(ARGS)
{
	(void)vm;
	r[0] = cla_valid((uint8_t)a[0]);
	return 0;
}

#define N(s, f)                                          \
	{                                                \
		"javacard/framework/APDU", s, f, 0, 0, 0 \
	}

const struct jc_native jc_natives_apdu[] = {
	{ "javacard/framework/APDU", NULL, jc_no_new, 0, 0, 0 },
	N("getBuffer()[B", get_buffer),
	N("getNAD()B", get_nad),
	N("receiveBytes(S)S", receive_bytes),
	N("sendBytes(SS)V", send_bytes),
	N("sendBytesLong([BSS)V", send_bytes_long),
	N("setIncomingAndReceive()S", set_incoming_and_receive),
	N("setOutgoing()S", set_outgoing),
	N("setOutgoingAndSend(SS)V", set_outgoing_and_send),
	N("setOutgoingLength(S)V", set_outgoing_length),
	N("setOutgoingNoChaining()S", set_outgoing_no_chaining),
	N("getCurrentState()B", get_state),
	N("isCommandChainingCLA()Z", is_chaining),
	N("isSecureMessagingCLA()Z", is_sm),
	N("isISOInterindustryCLA()Z", is_interindustry),
	N("getIncomingLength()S", incoming_length),
	N("getOffsetCdata()S", offset_cdata),
	N("isValidCLA()Z", is_valid_cla),
	N("getLogicalChannelEncoding()B", lc_encoding),
	N("getInBlockSize()S", in_block_size),
	N("getOutBlockSize()S", out_block_size),
	N("getProtocol()B", protocol),
	N("waitExtension()V", wait_extension),
	N("getCurrentAPDU()Ljavacard/framework/APDU;", current_apdu),
	N("getCurrentAPDUBuffer()[B", current_buffer),
	N("getCLAChannel()B", cla_channel),
	{ "javacardx/apdu/util/APDUUtil", NULL, jc_no_new, 0, 0, 0 },
	{ "javacardx/apdu/util/APDUUtil", "getCLAChannel(B)B", u_channel, 0, 0, 0 },
	{ "javacardx/apdu/util/APDUUtil", "isCommandChainingCLA(B)Z", u_chaining, 0, 0, 0 },
	{ "javacardx/apdu/util/APDUUtil", "isSecureMessagingCLA(B)Z", u_sm, 0, 0, 0 },
	{ "javacardx/apdu/util/APDUUtil", "isISOInterindustryCLA(B)Z", u_interindustry, 0, 0, 0 },
	{ "javacardx/apdu/util/APDUUtil", "isValidCLA(B)Z", u_valid, 0, 0, 0 },
	{ NULL, NULL, NULL, 0, 0, 0 },
};
