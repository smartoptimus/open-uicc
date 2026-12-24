// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.lib;

import javacard.framework.Shareable;

/** The shareable interface of the server applet. */
public interface Service extends Shareable {
	short add(short a, short b);

	/** writes v into buf[off] (an array of the caller) */
	void fill(byte[] buf, short off, byte v);

	/** the length of the previous context's AID, 0 if none */
	byte caller();
}
