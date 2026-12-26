// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import javacard.framework.CardRuntimeException;

/** An exception of the applet: a subclass of an API exception. */
public class TestException extends CardRuntimeException {
	public TestException(short reason) {
		super(reason);
	}
}
