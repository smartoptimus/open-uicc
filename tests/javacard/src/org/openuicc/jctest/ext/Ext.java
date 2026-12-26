// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.ext;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacardx.apdu.ExtendedLength;
import javacardx.apdu.util.APDUUtil;

/**
 * Extended length APDUs (javacardx.apdu.ExtendedLength, Runtime Environment
 * Specification 9.4.4): data received in parts, long responses, Ne, the
 * extended header; APDUUtil.
 */
public class Ext extends Applet implements ExtendedLength {
	private final byte[] data = new byte[2048];

	public static void install(byte[] b, short off, byte len) {
		new Ext().register(b, (short) (off + 1), b[off]);
	}

	/** All the data into data[]; its length. */
	private short receive(APDU apdu) {
		byte[] a = apdu.getBuffer();
		short n = apdu.setIncomingAndReceive(), got = 0;
		short off = apdu.getOffsetCdata();

		while (n > 0) {
			if ((short) (got + n) > (short) data.length)
				ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			Util.arrayCopyNonAtomic(a, off, data, got, n);
			got += n;
			n = apdu.receiveBytes(off);
		}
		return got;
	}

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();
		short n, i, sum, le;

		if (selectingApplet())
			return;
		switch (a[ISO7816.OFFSET_INS]) {
		case 0x50:
			/* the data received: length, sum, offset of the data, Nc, the
			 * header bytes 4 to 6 */
			byte h4 = a[4], h5 = a[5], h6 = a[6];
			n = receive(apdu);
			short off = apdu.getOffsetCdata();
			short inlen = apdu.getIncomingLength();
			for (i = 0, sum = 0; i < n; i++)
				sum += (short) (data[i] & 0xFF);
			Util.setShort(a, (short) 0, n);
			Util.setShort(a, (short) 2, sum);
			a[4] = (byte) off;
			Util.setShort(a, (short) 5, inlen);
			a[7] = h4;
			a[8] = h5;
			a[9] = h6;
			apdu.setOutgoingAndSend((short) 0, (short) 10);
			break;
		case 0x20:
			/* P1 P2 bytes of the pattern 00 01 02 ... in parts of 200 */
			n = Util.getShort(a, ISO7816.OFFSET_P1);
			for (i = 0; i < 256; i++)
				data[i] = (byte) i;
			apdu.setOutgoing();
			apdu.setOutgoingLength(n);
			for (i = 0; i < n; i += 200) {
				short part = (short) (n - i) < 200 ? (short) (n - i) : 200;
				apdu.sendBytesLong(data, (short) (i & 0x7F), part);
			}
			break;
		case 0x22:
			/* Ne as setOutgoing() gives it */
			le = apdu.setOutgoing();
			apdu.setOutgoingLength((short) 2);
			Util.setShort(a, (short) 0, le);
			apdu.sendBytes((short) 0, (short) 2);
			break;
		case 0x30:
			/* the data back, reversed */
			n = receive(apdu);
			for (i = 0; i < (short) (n / 2); i++) {
				byte t = data[i];
				data[i] = data[(short) (n - 1 - i)];
				data[(short) (n - 1 - i)] = t;
			}
			apdu.setOutgoing();
			apdu.setOutgoingLength(n);
			apdu.sendBytesLong(data, (short) 0, n);
			break;
		case 0x40:
			/* APDUUtil for the CLA in P1 */
			byte c = a[ISO7816.OFFSET_P1];
			a[0] = APDUUtil.getCLAChannel(c);
			a[1] = (byte) (APDUUtil.isCommandChainingCLA(c) ? 1 : 0);
			a[2] = (byte) (APDUUtil.isSecureMessagingCLA(c) ? 1 : 0);
			a[3] = (byte) (APDUUtil.isISOInterindustryCLA(c) ? 1 : 0);
			a[4] = (byte) (APDUUtil.isValidCLA(c) ? 1 : 0);
			apdu.setOutgoingAndSend((short) 0, (short) 5);
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
	}
}
