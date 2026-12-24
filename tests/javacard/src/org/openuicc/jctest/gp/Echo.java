// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.gp;

import javacard.framework.Shareable;

/** A service of GpApp: the value with its bytes swapped. */
public interface Echo extends Shareable {
	short echo(short v);
}
