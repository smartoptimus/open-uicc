// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.ext;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/** An applet without ExtendedLength: the length of the data received. */
public class Plain extends Applet {
	public static void install(byte[] b, short off, byte len) {
		new Plain().register(b, (short) (off + 1), b[off]);
	}

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();

		if (selectingApplet())
			return;
		if (a[ISO7816.OFFSET_INS] != 0x50)
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		short n = apdu.setIncomingAndReceive();
		Util.setShort(a, (short) 0, n);
		apdu.setOutgoingAndSend((short) 0, (short) 2);
	}
}
