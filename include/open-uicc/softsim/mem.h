/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Heap access of the library. By default the integrator supplies
 * port_malloc() and port_free() (see docs/integration.md);
 * CONFIG_USE_SYSTEM_HEAP uses malloc() and free() of the C library.
 */

#pragma once

#include <stddef.h>

#ifdef CONFIG_USE_SYSTEM_HEAP
#include <stdlib.h>
#define SS_HEAP_ALLOC(size) malloc(size)
#define SS_HEAP_FREE(ptr) free(ptr)
#else
void *port_malloc(size_t size);
void port_free(void *ptr);
#define SS_HEAP_ALLOC(size) port_malloc(size)
#define SS_HEAP_FREE(ptr) port_free(ptr)
#endif

/*! Allocate memory for one object of the type (or the size) of obj. */
#define SS_ALLOC(obj) SS_HEAP_ALLOC(sizeof(obj))
/*! Allocate n bytes. */
#define SS_ALLOC_N(n) SS_HEAP_ALLOC(n)
/*! Free memory from SS_ALLOC() or SS_ALLOC_N(); NULL is allowed. */
#define SS_FREE(ptr) SS_HEAP_FREE(ptr)
