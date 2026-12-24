// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.lib;

/** A class of the library that applets subclass. */
public class Counter {
	protected short value;

	public short next() {
		return ++value;
	}

	public short step() {
		return 1;
	}

	public short advance() {
		value += step();
		return value;
	}
}
