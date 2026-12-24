// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.client;

import org.openuicc.jctest.lib.Counter;

/** A subclass of a class of another package that overrides its method. */
class Fast extends Counter {
	public short step() {
		return 10;
	}
}
