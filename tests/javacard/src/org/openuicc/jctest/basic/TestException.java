// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.basic;

import javacard.framework.CardRuntimeException;

/** An exception of the applet. */
class TestException extends CardRuntimeException {
	short extra;

	TestException(short reason, short extra) {
		super(reason);
		this.extra = extra;
	}
}
