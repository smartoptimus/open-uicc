// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.basic;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.SystemException;
import javacard.framework.TransactionException;
import javacard.framework.Util;

/**
 * The virtual machine and javacard.framework, one instruction per area; each
 * answers what it found, so that a card and the reference implementation can
 * be compared response by response. The instructions ('30' to '3E') avoid
 * those a UICC keeps for itself with class '80' (TERMINAL PROFILE, FETCH,
 * TERMINAL RESPONSE, ENVELOPE, ...).
 */
public class Basic extends Applet {
	private static final byte[] TABLE = { 1, 2, 3, 5, 8, 13, 21 };
	private static final short[] SHORTS = { 1000, -1000, 32767 };
	private static short statCounter;
	private static byte statByte = 7;
	private static Object statRef;
	private static short deselects;

	private short counter;
	private byte[] persistent;
	private short[] shorts;
	private Object[] refs;
	private byte[] onReset;
	private byte[] onDeselect;
	private OwnerPIN pin;
	private Shape shape;
	private boolean selectFails;
	private short dataLen;

	private short pos;

	Basic(byte[] b, short off, byte len) {
		persistent = new byte[16];
		shorts = new short[4];
		refs = new Object[3];
		onReset = JCSystem.makeTransientByteArray((short) 2, JCSystem.CLEAR_ON_RESET);
		onDeselect = JCSystem.makeTransientByteArray((short) 2, JCSystem.CLEAR_ON_DESELECT);
		pin = new OwnerPIN((byte) 3, (byte) 8);
		shape = new Rect((short) 3, (short) 5);
		/* the application data of the install parameters */
		short ilen = b[off];
		short plen = b[(short) (off + ilen + 1)];
		short dlen = b[(short) (off + ilen + plen + 2)];
		Util.arrayCopyNonAtomic(b, (short) (off + ilen + plen + 3), persistent, (short) 0, dlen);
		dataLen = dlen;
	}

	public static void install(byte[] b, short off, byte len) {
		new Basic(b, off, len).register(b, (short) (off + 1), b[off]);
	}

	public boolean select() {
		return !selectFails;
	}

	public void deselect() {
		deselects++;
	}

	private void out(byte[] a, short v) {
		Util.setShort(a, pos, v);
		pos += 2;
	}

	private void outb(byte[] a, byte v) {
		a[pos++] = v;
	}

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();
		byte p1 = a[ISO7816.OFFSET_P1], p2 = a[ISO7816.OFFSET_P2];

		pos = 0;
		if (selectingApplet()) {
			/* the response to SELECT: the deselect count and a marker */
			out(a, deselects);
			outb(a, (byte) 0x5E);
			apdu.setOutgoingAndSend((short) 0, pos);
			return;
		}
		switch (a[ISO7816.OFFSET_INS]) {
		case 0x30:
			shortOps(a, (short) ((p1 << 8) | (p2 & 0xFF)));
			break;
		case 0x32:
			switches(a, p1);
			break;
		case 0x33:
			exceptions(a, p1, p2);
			break;
		case 0x34:
			statics(a);
			break;
		case 0x35:
			objects(a);
			break;
		case 0x36:
			arrays(a, p1);
			break;
		case 0x37:
			transients(a);
			break;
		case 0x38:
			transactions(a, p1);
			break;
		case 0x39:
			pins(apdu, a, p1);
			break;
		case 0x3A:
			aids(a);
			break;
		case 0x3B:
			apdus(apdu, a, p1);
			return;
		case 0x3C:
			system(a);
			break;
		case 0x3D:
			selectFails = p1 != 0;
			break;
		case 0x3E:
			/* the install parameters kept and the counter */
			Util.arrayCopyNonAtomic(persistent, (short) 0, a, (short) 0, dataLen);
			pos = dataLen;
			out(a, counter);
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		apdu.setOutgoingAndSend((short) 0, pos);
	}

	private void shortOps(byte[] a, short x) {
		short y = 7;

		out(a, (short) (x + y));
		out(a, (short) (x - y));
		out(a, (short) (x * y));
		out(a, (short) (x / y));
		out(a, (short) (x % y));
		out(a, (short) -x);
		out(a, (short) (x << 3));
		out(a, (short) (x >> 3));
		out(a, (short) (x >>> 3));
		out(a, (short) (x & 0x0F0F));
		out(a, (short) (x | 0x0F0F));
		out(a, (short) (x ^ 0x0F0F));
		out(a, (short) (byte) x);
		out(a, (short) (x < 0 ? 1 : 0));
		out(a, (short) ((x >>> 17) & 0x7FFF));
		x++;
		out(a, x);
		x += 300;
		out(a, x);
		x -= 1000;
		out(a, x);
	}

	private void switches(byte[] a, byte p) {
		switch (p) {
		case 0:
			out(a, (short) 100);
			break;
		case 1:
			out(a, (short) 101);
			/* falls through */
		case 2:
			out(a, (short) 102);
			break;
		case 3:
			out(a, (short) 103);
			break;
		default:
			out(a, (short) -1);
		}
		switch (p) {
		case -50:
			out(a, (short) 200);
			break;
		case 7:
			out(a, (short) 207);
			break;
		case 100:
			out(a, (short) 300);
			break;
		default:
			out(a, (short) -2);
		}
	}

	private void exceptions(byte[] a, byte p, byte q) {
		short zero = 0;
		byte[] none = null;

		switch (p) {
		case 0:
			ISOException.throwIt((short) (0x6A80 + q));
			break;
		case 1:
			try {
				out(a, (short) (5 / zero));
			} catch (ArithmeticException e) {
				out(a, (short) 0xA1);
			}
			break;
		case 2:
			try {
				out(a, none[0]);
			} catch (NullPointerException e) {
				out(a, (short) 0xA2);
			}
			break;
		case 3:
			try {
				out(a, TABLE[q]);
			} catch (ArrayIndexOutOfBoundsException e) {
				out(a, (short) 0xA3);
			}
			break;
		case 4:
			try {
				Object o = shape;
				out(a, ((byte[]) o)[0]);
			} catch (ClassCastException e) {
				out(a, (short) 0xA4);
			}
			break;
		case 5:
			out(a, (short) (5 / zero));
			break;
		case 6:
			try {
				out(a, (short) 1);
				if (q == 1)
					ISOException.throwIt((short) 0x6F01);
				out(a, (short) 2);
			} catch (ISOException e) {
				out(a, e.getReason());
			} finally {
				out(a, (short) 3);
			}
			break;
		case 7:
			try {
				try {
					throw new TestException((short) 0x77, q);
				} catch (TestException e) {
					out(a, e.getReason());
					out(a, e.extra);
					e.setReason((short) 0x78);
					throw e;
				}
			} catch (TestException e) {
				out(a, e.getReason());
			}
			break;
		case 8:
			ISOException.throwIt((short) 0x6985);
			break;
		case 9:
			SystemException.throwIt(SystemException.ILLEGAL_VALUE);
			break;
		case 10:
			try {
				byte[] b = new byte[(short) -q];
				out(a, (short) b.length);
			} catch (NegativeArraySizeException e) {
				out(a, (short) 0xAA);
			}
			break;
		case 11:
			try {
				Object[] shapes = new Shape[2];
				shapes[0] = TABLE;
			} catch (ArrayStoreException e) {
				out(a, (short) 0xAB);
			}
			break;
		case 12:
			/* a thrown exception keeps what was sent */
			out(a, (short) 0x1234);
			throw new TestException((short) 0x6A00, (short) 1);
		default:
			try {
				TransactionException.throwIt(TransactionException.BUFFER_FULL);
			} catch (TransactionException e) {
				out(a, e.getReason());
			} catch (Exception e) {
				out(a, (short) -1);
			}
		}
	}

	private void statics(byte[] a) {
		statCounter++;
		statByte += 2;
		out(a, statCounter);
		outb(a, statByte);
		short sum = 0;
		for (short i = 0; i < TABLE.length; i++)
			sum += TABLE[i];
		out(a, sum);
		out(a, (short) TABLE.length);
		out(a, SHORTS[1]);
		out(a, SHORTS[2]);
		if (statRef == null)
			statRef = new byte[3];
		out(a, (short) ((byte[]) statRef).length);
	}

	private void objects(byte[] a) {
		Shape s = shape;
		Square q = new Square((short) 4);
		Measured m = q;

		out(a, s.area());
		out(a, s.perimeter());
		out(a, s.kind());
		out(a, s.measure());
		out(a, q.area());
		out(a, q.perimeter());
		out(a, m.measure());
		out(a, (short) (s instanceof Square ? 1 : 0));
		out(a, (short) (q instanceof Rect ? 1 : 0));
		out(a, (short) (m instanceof Shape ? 1 : 0));
		Object o = persistent;
		out(a, (short) (o instanceof byte[] ? 1 : 0));
		out(a, (short) (o instanceof short[] ? 1 : 0));
		refs[0] = s;
		refs[1] = q;
		out(a, (short) (refs[0] == shape ? 1 : 0));
		out(a, (short) (refs[1].equals(q) ? 1 : 0));
		out(a, (short) (refs[2] == null ? 1 : 0));
	}

	private void arrays(byte[] a, byte p) {
		byte[] b = new byte[10];
		short[] s = new short[3];
		boolean[] z = new boolean[2];
		Object[] nested = new Object[2];

		for (short i = 0; i < 10; i++)
			b[i] = (byte) (i * 3);
		s[0] = -5;
		s[1] = 12345;
		s[2] = (short) (s[0] * s[1]);
		z[1] = true;
		Object[] inner = new Object[1];
		nested[0] = inner;
		inner[0] = s;
		out(a, (short) b.length);
		out(a, s[2]);
		out(a, (short) (z[0] ? 1 : 0));
		out(a, (short) (z[1] ? 1 : 0));
		out(a, ((short[]) ((Object[]) nested[0])[0])[1]);
		out(a, Util.arrayCopy(b, (short) 0, b, (short) 2, (short) 5));
		out(a, Util.arrayCompare(b, (short) 0, b, (short) 2, (short) 3));
		out(a, Util.arrayCompare(b, (short) 2, b, (short) 0, (short) 3));
		out(a, Util.arrayFillNonAtomic(b, (short) 7, (short) 3, p));
		out(a, Util.makeShort(b[8], b[9]));
		out(a, Util.getShort(b, (short) 2));
		Util.setShort(persistent, (short) 4, (short) 0x1357);
		out(a, Util.getShort(persistent, (short) 4));
		try {
			Util.arrayCopy(b, (short) 8, b, (short) 0, (short) 5);
		} catch (ArrayIndexOutOfBoundsException e) {
			out(a, (short) 0xA0);
		}
		short n = Util.arrayCopyNonAtomic(b, (short) 0, a, pos, (short) 10);
		pos = n;
	}

	private void transients(byte[] a) {
		onReset[0]++;
		onDeselect[0]++;
		outb(a, onReset[0]);
		outb(a, onDeselect[0]);
		outb(a, JCSystem.isTransient(onReset));
		outb(a, JCSystem.isTransient(onDeselect));
		outb(a, JCSystem.isTransient(persistent));
	}

	private void transactions(byte[] a, byte p) {
		short before = counter;

		JCSystem.beginTransaction();
		outb(a, JCSystem.getTransactionDepth());
		counter = (short) (counter + 10);
		persistent[0] = (byte) 0x55;
		shorts[1] = 99;
		/* an object made in an aborted transaction is the runtime's choice
		 * (RES 7.6.3): made only before a commit */
		if (p != 0)
			refs[2] = new byte[2];
		if (p == 0)
			JCSystem.abortTransaction();
		else
			JCSystem.commitTransaction();
		outb(a, JCSystem.getTransactionDepth());
		out(a, (short) (counter - before));
		outb(a, persistent[0]);
		out(a, shorts[1]);
		outb(a, (byte) (refs[2] == null ? 1 : 0));
		try {
			JCSystem.commitTransaction();
		} catch (TransactionException e) {
			out(a, e.getReason());
		}
		try {
			JCSystem.beginTransaction();
			JCSystem.beginTransaction();
		} catch (TransactionException e) {
			out(a, e.getReason());
		}
		JCSystem.abortTransaction();
		/* non-atomic updates are not undone */
		JCSystem.beginTransaction();
		Util.arrayFillNonAtomic(persistent, (short) 8, (short) 2, (byte) 0x66);
		JCSystem.abortTransaction();
		outb(a, persistent[8]);
		Util.arrayFillNonAtomic(persistent, (short) 8, (short) 2, (byte) 0);
		persistent[0] = 0;
		shorts[1] = 0;
		refs[2] = null;
		if (p == 2) {
			/* left open: the runtime aborts it, nothing is sent */
			pos = 0;
			JCSystem.beginTransaction();
		}
	}

	private void pins(APDU apdu, byte[] a, byte p) {
		switch (p) {
		case 0: {
			short n = apdu.setIncomingAndReceive();
			pin.update(a, ISO7816.OFFSET_CDATA, (byte) n);
			break;
		}
		case 1: {
			short n = apdu.setIncomingAndReceive();
			boolean ok = pin.check(a, ISO7816.OFFSET_CDATA, (byte) n);
			outb(a, (byte) (ok ? 1 : 0));
			break;
		}
		case 2:
			break;
		case 3:
			pin.reset();
			break;
		case 4:
			pin.resetAndUnblock();
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
		outb(a, pin.getTriesRemaining());
		outb(a, (byte) (pin.isValidated() ? 1 : 0));
	}

	private void aids(byte[] a) {
		AID me = JCSystem.getAID();
		byte n = me.getBytes(a, (short) 2);

		a[0] = n;
		a[1] = 0;
		pos = (short) (2 + n);
		outb(a, (byte) (me.equals(a, (short) 2, n) ? 1 : 0));
		outb(a, (byte) (me.partialEquals(a, (short) 2, (byte) 5) ? 1 : 0));
		AID found = JCSystem.lookupAID(a, (short) 2, n);
		outb(a, (byte) (found == me ? 1 : 0));
		outb(a, (byte) (me.RIDEquals(found) ? 1 : 0));
		a[2] ^= 1;
		outb(a, (byte) (JCSystem.lookupAID(a, (short) 2, n) == null ? 1 : 0));
		outb(a, me.getPartialBytes((short) 5, a, pos, (byte) 0));
		pos += (short) (n - 5);
		AID other = new AID(persistent, (short) 0, (byte) 5);
		/* the fields of the runtime's AID, from the applet's own AID */
		try {
			outb(a, (byte) (other.equals(me) ? 1 : 0));
		} catch (SecurityException e) {
			outb(a, (byte) 0xEE);
		}
		outb(a, (byte) (me.equals(other) ? 1 : 0));
		outb(a, (byte) (other.equals(persistent, (short) 0, (byte) 5) ? 1 : 0));
		outb(a, (byte) (JCSystem.isAppletActive(me) ? 1 : 0));
		outb(a, (byte) (JCSystem.getPreviousContextAID() == null ? 1 : 0));
	}

	private void apdus(APDU apdu, byte[] a, byte p) {
		switch (p) {
		case 0: {
			/* the command data back, with its length and offset */
			short n = apdu.setIncomingAndReceive();
			short lc = apdu.getIncomingLength();
			short off = apdu.getOffsetCdata();
			Util.arrayCopyNonAtomic(a, off, a, (short) 4, n);
			Util.setShort(a, (short) 0, lc);
			Util.setShort(a, (short) 2, off);
			apdu.setOutgoingAndSend((short) 0, (short) (n + 4));
			break;
		}
		case 1: {
			/* in three pieces */
			short le = apdu.setOutgoing();
			apdu.setOutgoingLength((short) 9);
			for (short i = 0; i < 9; i++)
				a[i] = (byte) (0x30 + i);
			apdu.sendBytes((short) 0, (short) 3);
			apdu.sendBytes((short) 3, (short) 3);
			apdu.sendBytesLong(TABLE, (short) 0, (short) 3);
			if (le == 0)
				ISOException.throwIt((short) 0x6F02);
			break;
		}
		case 2: {
			/* the states and the errors of misuse */
			byte s0 = apdu.getCurrentState();
			short r = 0;
			try {
				apdu.sendBytes((short) 0, (short) 1);
			} catch (APDUException e) {
				r = e.getReason();
			}
			apdu.setOutgoing();
			byte s1 = apdu.getCurrentState();
			short r2 = 0;
			try {
				apdu.setOutgoingLength((short) 300);
			} catch (APDUException e) {
				r2 = e.getReason();
			}
			apdu.setOutgoingLength((short) 6);
			a[0] = s0;
			a[1] = s1;
			a[2] = apdu.getCurrentState();
			a[3] = (byte) r;
			a[4] = (byte) r2;
			a[5] = (byte) (apdu.isISOInterindustryCLA() ? 1 : 0);
			apdu.sendBytes((short) 0, (short) 6);
			break;
		}
		case 3:
			/* nothing sent */
			break;
		default: {
			/* a long response */
			short le = apdu.setOutgoing();
			short n = le < 200 ? le : 200;
			for (short i = 0; i < n; i++)
				a[i] = (byte) i;
			apdu.setOutgoingLength(n);
			apdu.sendBytes((short) 0, n);
		}
		}
	}

	private void system(byte[] a) {
		outb(a, (byte) (JCSystem.isObjectDeletionSupported() ? 1 : 0));
		outb(a, JCSystem.getAssignedChannel());
		outb(a, (byte) (JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT) > 1000 ? 1 : 0));
		try {
			JCSystem.makeTransientByteArray((short) 1, (byte) 9);
		} catch (SystemException e) {
			out(a, e.getReason());
		}
		JCSystem.requestObjectDeletion();
	}
}
