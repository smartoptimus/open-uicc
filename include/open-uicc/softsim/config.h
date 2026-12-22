/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Shows the build options at compile time and refuses combinations that
 * do not work together.
 */

#pragma once

#ifdef CONFIG_USE_SYSTEM_HEAP
#pragma message "Using CONFIG_USE_SYSTEM_HEAP"
#else
#pragma message "Using port_malloc and port_free instead of system default"
#endif

#ifdef CONFIG_DISABLE_SUSPEND
#pragma message "Using CONFIG_DISABLE_SUSPEND"
#endif

#ifdef CONFIG_DISABLE_GP
#pragma message "Using CONFIG_DISABLE_GP"
#endif

#ifdef CONFIG_EXTERNAL_KEY_LOAD
#pragma message "Enabling CONFIG_EXTERNAL_KEY_LOAD"
#endif

#ifdef CONFIG_EXTERNAL_CRYPTO_IMPL
#pragma message "Enabling CONFIG_EXTERNAL_CRYPTO_IMPL"
#endif

/* With its own crypto implementation the port also holds the keys */
#if defined(CONFIG_EXTERNAL_KEY_LOAD) && defined(CONFIG_EXTERNAL_CRYPTO_IMPL)
#error "CONFIG_EXTERNAL_KEY_LOAD and CONFIG_EXTERNAL_CRYPTO_IMPL cannot be used together"
#endif
