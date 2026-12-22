/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * The list of card tests, in the order they run.
 */

#include "test.h"

#define T(suite, name, level, needs) void t_##name(void);
#include "suites.def"
#undef T

const struct test tests[] = {
#define T(suite, name, level, needs) { #suite, #name, level, needs, t_##name },
#include "suites.def"
#undef T
};

const size_t n_tests = sizeof(tests) / sizeof(tests[0]);
