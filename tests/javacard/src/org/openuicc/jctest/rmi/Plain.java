// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.framework.service.BasicService;

/**
 * A service of BasicService helpers (class '00'): INS '10' the data back
 * with its length, '12' fail() with P1 P2 as status word, '14'
 * succeedWithStatusWord('6310') with no data, '16' an ISOException, '18'
 * the CLA, INS, P1 and P2 seen, '1A' setOutputLength(257) refused.
 */
public class Plain extends BasicService {
	public boolean processCommand(APDU apdu) {
		byte[] b = apdu.getBuffer();
		short n;

		if ((getCLA(apdu) & 0x80) != 0 || selectingApplet())
			return false;
		switch (getINS(apdu)) {
		case 0x10:
			n = receiveInData(apdu);
			b[(short) (ISO7816.OFFSET_CDATA + n)] = (byte) n;
			setOutputLength(apdu, (short) (n + 1));
			return succeed(apdu);
		case 0x12:
			return fail(apdu, Util.getShort(b, ISO7816.OFFSET_P1));
		case 0x14:
			setOutputLength(apdu, (short) 0);
			return succeedWithStatusWord(apdu, (short) 0x6310);
		case 0x16:
			ISOException.throwIt((short) 0x6A82);
			return true;
		case 0x18: {
			byte cla = getCLA(apdu), ins = getINS(apdu), p1 = getP1(apdu), p2 = getP2(apdu);
			boolean before = isProcessed(apdu);

			b[5] = cla;
			b[6] = ins;
			b[7] = p1;
			b[8] = p2;
			b[9] = (byte) (before ? 1 : 0);
			setOutputLength(apdu, (short) 5);
			succeed(apdu);
			b[10] = (byte) getOutputLength(apdu);
			Util.setShort(b, (short) 11, getStatusWord(apdu));
			setOutputLength(apdu, (short) 8);
			return true;
		}
		case 0x1A:
			setOutputLength(apdu, (short) 257);
			return succeed(apdu);
		default:
			return false;
		}
	}
}
