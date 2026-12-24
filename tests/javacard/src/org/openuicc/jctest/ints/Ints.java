// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.ints;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/** The int type: arithmetic, arrays, fields, switches. */
public class Ints extends Applet {
	private static int statInt = 0x12345678;
	private static final int[] PRIMES = { 2, 3, 5, 7, 1000000007 };
	private int field = -1;
	private int[] arr = new int[3];

	public static void install(byte[] b, short off, byte len) {
		new Ints().register(b, (short) (off + 1), b[off]);
	}

	private short pos;

	private void out(byte[] a, int v) {
		Util.setShort(a, pos, (short) (v >> 16));
		Util.setShort(a, (short) (pos + 2), (short) v);
		pos += 4;
	}

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();

		if (selectingApplet())
			return;
		pos = 0;
		int x = Util.getShort(a, ISO7816.OFFSET_P1);
		int y = 0x10001;
		switch (a[ISO7816.OFFSET_INS]) {
		case 0x60:
			out(a, x + y);
			out(a, x - y);
			out(a, x * y);
			out(a, x / 7);
			out(a, x % 7);
			out(a, -x);
			out(a, x << 20);
			out(a, (x << 20) >> 4);
			out(a, (x << 20) >>> 4);
			out(a, x & 0xF0F0F0F0);
			out(a, x | 0x0F0F0F0F);
			out(a, x ^ 0x7FFFFFFF);
			out(a, (short) (x * 1000));
			out(a, (byte) x);
			out(a, x < y ? 1 : 0);
			out(a, Integer_MIN() / -1);
			break;
		case 0x61:
			statInt += x;
			field -= 2;
			arr[1] = statInt ^ field;
			out(a, statInt);
			out(a, field);
			out(a, arr[1]);
			out(a, PRIMES[4]);
			out(a, PRIMES.length);
			break;
		case 0x62:
			switch (x) {
			case -100000:
				out(a, 1);
				break;
			case 3:
				out(a, 2);
				break;
			case 70000:
				out(a, 3);
				break;
			default:
				out(a, 4);
			}
			switch ((int) a[ISO7816.OFFSET_P1]) {
			case 0:
				out(a, 10);
				break;
			case 1:
				out(a, 11);
				break;
			case 2:
				out(a, 12);
				break;
			default:
				out(a, 13);
			}
			break;
		case 0x63: {
			int i = 0;
			int sum = 0;
			for (i = 0; i < 1000; i++)
				sum += i * i;
			out(a, sum);
			i += 100000;
			out(a, i);
			try {
				out(a, x / (x - x));
			} catch (ArithmeticException e) {
				out(a, -7);
			}
			break;
		}
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		apdu.setOutgoingAndSend((short) 0, pos);
	}

	private static int Integer_MIN() {
		return 0x80000000;
	}
}
