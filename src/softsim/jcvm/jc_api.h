/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The Java Card API packages of the card as tables of tokens
 * (jc_api_tables.c, made by utils/jc_exp2c.py from the export files): the
 * names and tokens that loaded CAP files are linked against. The methods are
 * implemented in C (jc_lang.c, jc_framework.c, ...), bound by name.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* access flags of the export file (JCVM specification 5.7, 5.9) */
#define JC_API_ACC_PUBLIC 0x0001
#define JC_API_ACC_FINAL 0x0010
#define JC_API_ACC_INTERFACE 0x0200
#define JC_API_ACC_ABSTRACT 0x0400
#define JC_API_ACC_SHAREABLE 0x0800

struct jc_api_method {
	uint8_t token;
	/* static method or constructor (static method token), else virtual
	 * method or, in an interface, interface method token */
	uint8_t is_static;
	/* name and descriptor, as "getBuffer()[B" */
	const char *sig;
};

struct jc_api_field {
	uint8_t token;
	uint8_t is_static;
	const char *name;
	const char *desc;
};

struct jc_api_class {
	const char *name;
	uint8_t pkg;
	uint8_t token;
	uint16_t flags;
	/* index of the superclass in jc_api_classes, -1 for Object and the
	 * interfaces */
	int16_t super;
	/* virtual method tokens 0 .. vt_count - 1, static 0 .. st_count - 1 */
	uint8_t vt_count;
	uint8_t st_count;
	uint8_t n_methods;
	uint8_t n_fields;
	uint8_t n_ifaces;
	const struct jc_api_method *methods;
	const struct jc_api_field *fields;
	/* implemented interfaces (superinterfaces of an interface), indexes
	 * into jc_api_classes */
	const uint16_t *ifaces;
};

struct jc_api_package {
	const char *name;
	uint8_t aid[16];
	uint8_t aid_len;
	uint8_t major;
	uint8_t minor;
	/* its classes in jc_api_classes, ordered by token */
	uint16_t first;
	uint16_t count;
};

extern const struct jc_api_class jc_api_classes[];
extern const struct jc_api_package jc_api_packages[];
extern const unsigned int jc_api_class_count;
extern const unsigned int jc_api_package_count;
