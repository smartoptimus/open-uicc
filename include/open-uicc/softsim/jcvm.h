/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 */

#pragma once

/*! \file jcvm.h
 *  The Java Card virtual machine and runtime environment (src/softsim/jcvm,
 *  Java Card Platform 3.1/3.2 Classic Edition).
 *
 *  ss_jcvm_init() links the API packages, reads the loaded packages and the
 *  heap from storage and registers the load file handler and one executable
 *  module per applet with applet.h: the Issuer Security Domain then loads
 *  CAP files (INSTALL [for load], LOAD), installs, selects and deletes their
 *  applets. Call it once after the storage path is set and before the first
 *  command; ss_jcvm_exit() frees it all again. */

/*! Start the virtual machine; 0 or a negative error */
int ss_jcvm_init(void);
/*! Stop it and free its memory (what is stored stays) */
void ss_jcvm_exit(void);
