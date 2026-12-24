/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * java.lang (JCVM specification 2.2.2.4): Object, Throwable and the
 * exceptions of the virtual machine. They have no state; Object.equals is
 * the identity of references.
 */

#include "jcvm_i.h"

static int nop(struct jc_vm *vm, jc_word *a, jc_word *r)
{
	(void)vm;
	(void)a;
	(void)r;
	return 0;
}

static int object_equals(struct jc_vm *vm, jc_word *a, jc_word *r)
{
	jc_ref x = jc_arg_ref(a, 0), y = jc_arg_ref(a, 1);

	if (!jc_obj(vm, y))
		y = 0;
	r[0] = x == y;
	return 0;
}

#define INIT(c)                                           \
	{                                                 \
		"java/lang/" c, "<init>()V", nop, 0, 0, 0 \
	}

const struct jc_native jc_natives_lang[] = {
	INIT("Object"),
	{ "java/lang/Object", "equals(Ljava/lang/Object;)Z", object_equals, 0, 0, 0 },
	INIT("Throwable"),
	INIT("Exception"),
	INIT("RuntimeException"),
	INIT("IndexOutOfBoundsException"),
	INIT("ArrayIndexOutOfBoundsException"),
	INIT("NegativeArraySizeException"),
	INIT("NullPointerException"),
	INIT("ClassCastException"),
	INIT("ArithmeticException"),
	INIT("SecurityException"),
	INIT("ArrayStoreException"),
	{ NULL, NULL, NULL, 0, 0, 0 },
};
