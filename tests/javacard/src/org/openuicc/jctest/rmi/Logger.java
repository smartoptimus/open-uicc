// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import javacard.framework.APDU;
import javacard.framework.service.BasicService;

/**
 * An input service: for INS '1C' (class '00') it processes the command
 * itself in the input phase, the other services do not see it.
 */
public class Logger extends BasicService {
	public boolean processDataIn(APDU apdu) {
		byte[] b = apdu.getBuffer();

		if ((getCLA(apdu) & 0x80) != 0 || getINS(apdu) != 0x1C || selectingApplet())
			return false;
		b[5] = (byte) 0xAA;
		setOutputLength(apdu, (short) 1);
		return succeed(apdu);
	}
}
