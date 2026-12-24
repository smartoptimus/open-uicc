// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.gp;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import org.globalplatform.Application;

/**
 * Personalization data through Application.processData() (no response
 * data); any command answers with the last data it got.
 */
public class GpApp extends Applet implements Application {
	private final byte[] perso = new byte[64];
	private short persoLen;

	public static void install(byte[] b, short o, byte l) {
		new GpApp().register();
	}

	public void processData(byte[] buf, short off, short len) {
		short n = len > (short) perso.length ? (short) perso.length : len;
		/* the data with a runtime exception: '6F00' */
		if (buf[(short) (off + 5)] == (byte) 0xEE)
			throw new ArithmeticException();
		Util.arrayCopy(buf, off, perso, (short) 0, n);
		persoLen = n;
	}

	public void process(APDU apdu) {
		if (selectingApplet())
			return;
		byte[] buf = apdu.getBuffer();
		if (buf[ISO7816.OFFSET_INS] != 0x58)
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		Util.arrayCopyNonAtomic(perso, (short) 0, buf, (short) 0, persoLen);
		apdu.setOutgoingAndSend((short) 0, persoLen);
	}
}
