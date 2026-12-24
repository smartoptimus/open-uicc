// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.lib;

/** Static fields and methods of a library package. */
public class Shared {
	public static short calls;
	public static byte[] table;

	public static short twice(short x) {
		calls++;
		return (short) (2 * x);
	}

	public static void init() {
		if (table == null)
			table = new byte[] { 9, 8, 7 };
	}

	/** an object of the library, made in the caller's context */
	public static Counter make() {
		return new Counter();
	}
}
