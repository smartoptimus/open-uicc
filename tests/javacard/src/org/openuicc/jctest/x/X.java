// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.x;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.TransactionException;
import javacard.framework.Util;
import javacardx.framework.math.BCDUtil;
import javacardx.framework.math.BigNumber;
import javacardx.framework.math.ParityBit;
import javacardx.framework.time.DateTimeException;
import javacardx.framework.time.SysTime;
import javacardx.framework.time.TimeDuration;
import javacardx.framework.util.ArrayLogic;
import javacardx.framework.util.UtilException;
import javacardx.framework.util.intx.JCint;
import javacardx.security.util.MonotonicCounter;

/**
 * The optional packages of the Java Card platform: each instruction runs a
 * fixed series of calls and answers with their results; a call that throws
 * gives a marker byte of the exception's class and its reason.
 */
public class X extends Applet {
	private final byte[] out = new byte[300];
	private short pos;
	private final byte[] b = new byte[40];
	private final short[] s = new short[10];
	private final int[] n = new int[6];
	private final boolean[] z = new boolean[4];
	private final byte[] t = JCSystem.makeTransientByteArray((short) 16, JCSystem.CLEAR_ON_RESET);
	private final BigNumber big = new BigNumber((short) 8);
	private MonotonicCounter mc;
	private TimeDuration td;

	public static void install(byte[] a, short off, byte len) {
		new X().register(a, (short) (off + 1), a[off]);
	}

	private void put(byte v) {
		out[pos++] = v;
	}

	private void put(short v) {
		pos = Util.setShort(out, pos, v);
	}

	private void put(int v) {
		put((short) (v >> 16));
		put((short) v);
	}

	private void put(byte[] a, short off, short len) {
		pos = Util.arrayCopyNonAtomic(a, off, out, pos, len);
	}

	/** the marker of an exception: 'E' and a class number, the reason */
	private void ex(Throwable e) {
		put((byte) 0xEE);
		if (e instanceof UtilException)
			put((byte) 1);
		else if (e instanceof DateTimeException)
			put((byte) 2);
		else if (e instanceof SystemException)
			put((byte) 3);
		else if (e instanceof TransactionException)
			put((byte) 4);
		else if (e instanceof CardRuntimeException)
			put((byte) 5);
		else if (e instanceof ArithmeticException)
			put((byte) 6);
		else if (e instanceof ArrayIndexOutOfBoundsException)
			put((byte) 7);
		else if (e instanceof NullPointerException)
			put((byte) 8);
		else
			put((byte) 9);
		put(e instanceof CardRuntimeException ? ((CardRuntimeException) e).getReason() : (short) 0);
	}

	private void fill() {
		for (short i = 0; i < (short) b.length; i++)
			b[i] = (byte) (0x10 + i);
		for (short i = 0; i < (short) s.length; i++)
			s[i] = (short) (0x1000 * i + 0x0102);
		for (short i = 0; i < (short) n.length; i++)
			n[i] = 0x01020304 * (i + 1);
	}

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();

		if (selectingApplet())
			return;
		pos = 0;
		seq = (byte) 0xA0;
		switch (a[ISO7816.OFFSET_INS]) {
		case 0x01:
			arrayLogic();
			break;
		case 0x02:
			ints();
			break;
		case 0x03:
			bcd();
			break;
		case 0x04:
			bigNumber();
			break;
		case 0x05:
			counter();
			break;
		case 0x06:
			time();
			break;
		case 0x07:
			arrayLogic2();
			break;
		case 0x09:
			offsets();
			break;
		case 0x08:
			// the command data to BCD (P1 0) or from BCD (P1 1)
			short lc = apdu.setIncomingAndReceive();
			Util.arrayFillNonAtomic(b, (short) 0, (short) 40, (byte) 0x55);
			mark();
			try {
				short r = a[ISO7816.OFFSET_P1] == 0 ? BCDUtil.convertToBCD(a, ISO7816.OFFSET_CDATA, lc, b, (short) 0)
						: BCDUtil.convertToHex(a, ISO7816.OFFSET_CDATA, lc, b, (short) 0);
				put(r);
				put(b, (short) 0, (short) (r + 1));
			} catch (Throwable e) {
				ex(e);
			}
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		Util.arrayCopyNonAtomic(out, (short) 0, a, (short) 0, pos);
		apdu.setOutgoingAndSend((short) 0, pos);
	}

	private void arrayLogic() {
		fill();
		// repack: bytes into shorts, shorts into bytes, ints into shorts, the same type
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 0, (short) 6, s, (short) 1)); } catch (Throwable e) { ex(e); }
		put(s[0]); put(s[1]); put(s[2]); put(s[3]); put(s[4]);
		mark(); try { put(ArrayLogic.arrayCopyRepack(s, (short) 1, (short) 2, b, (short) 30)); } catch (Throwable e) { ex(e); }
		put(b, (short) 28, (short) 8);
		mark(); try { put(ArrayLogic.arrayCopyRepackNonAtomic(n, (short) 1, (short) 2, s, (short) 5)); } catch (Throwable e) { ex(e); }
		put(s[5]); put(s[6]); put(s[7]); put(s[8]); put(s[9]);
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 0, (short) 8, n, (short) 3)); } catch (Throwable e) { ex(e); }
		put(n[2]); put(n[3]); put(n[4]); put(n[5]);
		mark(); try { put(ArrayLogic.arrayCopyRepack(n, (short) 0, (short) 1, b, (short) 36)); } catch (Throwable e) { ex(e); }
		put(b, (short) 34, (short) 6);
		mark(); try { put(ArrayLogic.arrayCopyRepack(s, (short) 0, (short) 3, s, (short) 1)); } catch (Throwable e) { ex(e); }
		put(s[0]); put(s[1]); put(s[2]); put(s[3]);
		// a length that does not fill whole components, a boolean array, bounds, null
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 0, (short) 3, s, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(s, (short) 0, (short) 3, n, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(z, (short) 0, (short) 2, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 0, (short) 2, new Object(), (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 38, (short) 4, s, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 0, (short) 4, s, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 0, (short) -2, s, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(null, (short) 0, (short) 2, s, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCopyRepack(b, (short) 0, (short) 0, s, (short) 3)); } catch (Throwable e) { ex(e); }
		// fill
		byte[] v = { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF, 0x01 };
		short[] sv = { (short) 0x7766 };
		int[] iv = { 0x11223344 };
		mark(); try { put(ArrayLogic.arrayFillGeneric(s, (short) 2, (short) 3, sv, (short) 0)); } catch (Throwable e) { ex(e); }
		put(s[1]); put(s[2]); put(s[4]); put(s[5]);
		mark(); try { put(ArrayLogic.arrayFillGenericNonAtomic(n, (short) 4, (short) 2, iv, (short) 0)); } catch (Throwable e) { ex(e); }
		put(n[3]); put(n[4]); put(n[5]);
		mark(); try { put(ArrayLogic.arrayFillGeneric(b, (short) 0, (short) 2, v, (short) 1)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 3);
		mark(); try { put(ArrayLogic.arrayFillGeneric(s, (short) 0, (short) 2, v, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFillGeneric(s, (short) 9, (short) 2, sv, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFillGeneric(s, (short) 0, (short) 2, sv, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFillGeneric(z, (short) 0, (short) 2, z, (short) 1)); } catch (Throwable e) { ex(e); }
	}

	private void arrayLogic2() {
		fill();
		short[] s2 = { (short) 0x0102, (short) 0x1102, (short) 0x2000 };
		mark(); try { put(ArrayLogic.arrayCompareGeneric(s, (short) 0, s2, (short) 0, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCompareGeneric(s, (short) 0, s2, (short) 0, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCompareGeneric(s2, (short) 0, s, (short) 0, (short) 3)); } catch (Throwable e) { ex(e); }
		short[] s3 = { (short) 0x8000 };
		mark(); try { put(ArrayLogic.arrayCompareGeneric(s3, (short) 0, s, (short) 0, (short) 1)); } catch (Throwable e) { ex(e); }
		int[] n3 = { 0x01020304, (int) 0xF0000000 };
		mark(); try { put(ArrayLogic.arrayCompareGeneric(n, (short) 0, n3, (short) 0, (short) 2)); } catch (Throwable e) { ex(e); }
		byte[] b3 = { 0x10, (byte) 0x91 };
		mark(); try { put(ArrayLogic.arrayCompareGeneric(b, (short) 0, b3, (short) 0, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCompareGeneric(b, (short) 0, s, (short) 0, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCompareGeneric(s, (short) 8, s2, (short) 0, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCompareGeneric(s, (short) 0, s2, (short) 0, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayCompareGeneric(s, (short) 0, s2, (short) 0, (short) -1)); } catch (Throwable e) { ex(e); }
		// find
		byte[] k = { 0x30, 0x02, 0x01, 0x02, 0x03, 0x04, 0x0C, 0x18, 0x20, 0x13 };
		mark(); try { put(ArrayLogic.arrayFindGeneric(s, (short) 0, k, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(s, (short) 4, k, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(n, (short) 0, k, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(n, (short) 0, k, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(b, (short) 0, k, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(b, (short) 5, k, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(b, (short) 40, k, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(n, (short) 0, k, (short) 8)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ArrayLogic.arrayFindGeneric(z, (short) 0, k, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { UtilException.throwIt((short) 0x1234); } catch (Throwable e) { ex(e); }
		// the copy in a transaction
		JCSystem.beginTransaction();
		ArrayLogic.arrayCopyRepack(k, (short) 0, (short) 4, s, (short) 0);
		ArrayLogic.arrayCopyRepackNonAtomic(k, (short) 4, (short) 4, s, (short) 4);
		JCSystem.abortTransaction();
		put(s[0]); put(s[1]); put(s[4]); put(s[5]);
	}

	private void ints() {
		put(JCint.makeInt((byte) 0x81, (byte) 0x02, (byte) 0x03, (byte) 0xF4));
		put(JCint.makeInt((short) 0x8001, (short) 0xFFFE));
		b[0] = 0x12; b[1] = 0x34; b[2] = 0x56; b[3] = 0x78;
		put(JCint.getInt(b, (short) 0));
		mark(); try { put(JCint.getInt(b, (short) 38)); } catch (Throwable e) { ex(e); }
		mark(); try { put(JCint.getInt(null, (short) 0)); } catch (Throwable e) { ex(e); }
		put(JCint.setInt(b, (short) 4, 0xCAFEBABE));
		put(b, (short) 0, (short) 8);
		mark(); try { put(JCint.setInt(b, (short) 37, 1)); } catch (Throwable e) { ex(e); }
		JCSystem.beginTransaction();
		JCint.setInt(b, (short) 0, -1);
		JCSystem.abortTransaction();
		put(b, (short) 0, (short) 4);
		int[] tr = JCint.makeTransientIntArray((short) 3, JCSystem.CLEAR_ON_DESELECT);
		put((short) tr.length);
		put(JCSystem.isTransient(tr));
		tr[2] = 0x7FFFFFFF;
		put(tr[2]);
		mark(); try { JCint.makeTransientIntArray((short) -1, JCSystem.CLEAR_ON_RESET); } catch (Throwable e) { ex(e); }
		mark(); try { JCint.makeTransientIntArray((short) 2, (byte) 9); } catch (Throwable e) { ex(e); }
	}

	private void bcd() {
		put(BCDUtil.getMaxBytesSupported());
		byte[] h = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
		mark(); try { put(BCDUtil.convertToBCD(h, (short) 0, (short) 8, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 12);
		byte[] h2 = { 0x00, 0x00, (byte) 0x30, 0x39 };
		mark(); try { put(BCDUtil.convertToBCD(h2, (short) 0, (short) 4, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		byte[] h3 = { 0x00 };
		mark(); try { put(BCDUtil.convertToBCD(h3, (short) 0, (short) 1, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b[0]);
		byte[] h4 = { (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF };
		mark(); try { put(BCDUtil.convertToBCD(h4, (short) 0, (short) 8, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 10);
		mark(); try { put(BCDUtil.convertToBCD(h4, (short) 0, (short) 9, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BCDUtil.convertToBCD(h4, (short) 0, (short) 0, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BCDUtil.convertToBCD(h4, (short) 0, (short) 8, b, (short) 35)); } catch (Throwable e) { ex(e); }
		byte[] d = { 0x00, 0x01, 0x23, 0x45 };
		mark(); try { put(BCDUtil.convertToHex(d, (short) 0, (short) 4, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		byte[] d2 = { 0x18, 0x44, 0x67, 0x44, 0x07, 0x37, 0x09, 0x55, 0x16, 0x15 };
		mark(); try { put(BCDUtil.convertToHex(d2, (short) 0, (short) 10, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 8);
		byte[] d3 = { 0x18, 0x44, 0x67, 0x44, 0x07, 0x37, 0x09, 0x55, 0x16, 0x16 };
		mark(); try { put(BCDUtil.convertToHex(d3, (short) 0, (short) 10, b, (short) 0)); } catch (Throwable e) { ex(e); }
		byte[] d4 = { 0x12, 0x3A };
		mark(); try { put(BCDUtil.convertToHex(d4, (short) 0, (short) 2, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(BCDUtil.isBCDFormat(d, (short) 0, (short) 4));
		put(BCDUtil.isBCDFormat(d4, (short) 0, (short) 2));
		put(BCDUtil.isBCDFormat(d4, (short) 0, (short) 1));
		mark(); try { put(BCDUtil.isBCDFormat(d4, (short) 1, (short) 2)); } catch (Throwable e) { ex(e); }
		// parity
		byte[] p = { 0x00, 0x01, 0x02, 0x03, (byte) 0xFE, (byte) 0xFF, 0x7F };
		ParityBit.set(p, (short) 0, (short) 7, false);
		put(p, (short) 0, (short) 7);
		ParityBit.set(p, (short) 0, (short) 7, true);
		put(p, (short) 0, (short) 7);
		mark(); try { ParityBit.set(p, (short) 5, (short) 3, true); } catch (Throwable e) { ex(e); }
		mark(); try { ParityBit.set(p, (short) 0, (short) 0, true); } catch (Throwable e) { ex(e); }
		mark(); try { ParityBit.set(null, (short) 0, (short) 1, true); } catch (Throwable e) { ex(e); }
	}

	private void bigNumber() {
		put(BigNumber.getMaxBytesSupported());
		big.reset();
		byte[] one = { 0x01 };
		byte[] x = { 0x12, 0x34, 0x56, 0x78, (byte) 0x9A };
		byte[] dx = { 0x09, (byte) 0x99, (byte) 0x99 };
		mark(); try { big.init(x, (short) 0, (short) 5, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		put(big.getByteLength(BigNumber.FORMAT_HEX));
		put(big.getByteLength(BigNumber.FORMAT_BCD));
		mark(); try { big.toBytes(b, (short) 0, (short) 8, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 8);
		mark(); try { big.toBytes(b, (short) 0, (short) 7, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 7);
		mark(); try { big.toBytes(b, (short) 0, (short) 4, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { big.add(dx, (short) 0, (short) 3, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		big.toBytes(b, (short) 0, (short) 5, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 5);
		mark(); try { big.subtract(x, (short) 0, (short) 5, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		big.toBytes(b, (short) 0, (short) 5, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 5);
		mark(); try { big.subtract(x, (short) 0, (short) 5, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		big.toBytes(b, (short) 0, (short) 5, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 5);
		mark(); try { big.multiply(x, (short) 0, (short) 5, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		big.toBytes(b, (short) 0, (short) 8, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 8);
		mark(); try { big.multiply(x, (short) 0, (short) 5, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		big.toBytes(b, (short) 0, (short) 8, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 8);
		put(big.compareTo(x, (short) 0, (short) 5, BigNumber.FORMAT_HEX));
		put(big.compareTo(dx, (short) 0, (short) 3, BigNumber.FORMAT_BCD));
		BigNumber o = new BigNumber((short) 2);
		put(big.compareTo(o));
		put(o.compareTo(big));
		mark(); try { o.init(x, (short) 0, (short) 3, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { o.init(dx, (short) 0, (short) 3, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		o.toBytes(b, (short) 0, (short) 2, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 2);
		byte[] m = { 0x27, 0x10 };
		mark(); try { o.setMaximum(m, (short) 0, (short) 2, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { o.add(one, (short) 0, (short) 1, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		o.toBytes(b, (short) 0, (short) 2, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 2);
		mark(); try { o.multiply(m, (short) 0, (short) 1, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { o.setMaximum(one, (short) 0, (short) 1, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { o.init(one, (short) 0, (short) 1, (byte) 3); } catch (Throwable e) { ex(e); }
		mark(); try { o.init(d4(), (short) 0, (short) 2, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		mark(); try { o.init(one, (short) 0, (short) 0, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { o.getByteLength((byte) 0); } catch (Throwable e) { ex(e); }
		mark(); try { new BigNumber((short) 0); } catch (Throwable e) { ex(e); }
		mark(); try { new BigNumber((short) 300); } catch (Throwable e) { ex(e); }
		o.reset();
		put(o.getByteLength(BigNumber.FORMAT_HEX));
		put(o.getByteLength(BigNumber.FORMAT_BCD));
		mark(); try { o.toBytes(b, (short) 0, (short) 0, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { o.toBytes(b, (short) 0, (short) 3, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 3);
		byte[] zz = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05 };
		mark(); try { o.init(zz, (short) 0, (short) 10, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		put(o.getByteLength(BigNumber.FORMAT_HEX));
	}

	/** what the methods return with offsets and other lengths */
	private void offsets() {
		Util.arrayFillNonAtomic(b, (short) 0, (short) 40, (byte) 0);
		MonotonicCounter c = MonotonicCounter.getInstance((short) 4, JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
		b[5] = 0x01; b[6] = 0x02;
		mark(); try { put(c.setValue(b, (short) 3, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(c.incrementBy((short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(c.get(b, (short) 10)); } catch (Throwable e) { ex(e); }
		put(b, (short) 10, (short) 4);
		b[20] = 0x00; b[21] = 0x00; b[22] = 0x02; b[23] = 0x00;
		mark(); try { put(c.setValue(b, (short) 22, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(c.setValue(b, (short) 18, (short) 6)); } catch (Throwable e) { ex(e); }
		b[18] = 1;
		mark(); try { put(c.setValue(b, (short) 18, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(c.compareTo(b, (short) 18, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(c.setValue(b, (short) 22, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(c.incrementBy((short) 0)); } catch (Throwable e) { ex(e); }
		c.get(b, (short) 30);
		put(b, (short) 30, (short) 4);
		TimeDuration d = TimeDuration.getInstance(JCSystem.MEMORY_TYPE_TRANSIENT_RESET, (short) -2, TimeDuration.SECONDS);
		mark(); try { put(d.toBytes(b, (short) 3, (short) 3, TimeDuration.MILLIS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 3, (short) 3);
		mark(); try { put(d.getByteLength(TimeDuration.MILLIS)); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.getByteLength(TimeDuration.MINUTES)); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.toBytes(b, (short) 0, (short) 1, TimeDuration.MINUTES)); } catch (Throwable e) { ex(e); }
		put(b[0]);
		b[0] = (byte) 0xFF; b[1] = 0x38;
		mark(); try { d.set(b, (short) 0, (short) 2, TimeDuration.MILLIS); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.toBytes(b, (short) 4, (short) 4, TimeDuration.MICROS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 4, (short) 4);
		mark(); try { put(d.compareTo((short) -200, TimeDuration.MILLIS)); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.compareTo((short) -1, TimeDuration.SECONDS)); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.compareTo((short) -201, TimeDuration.MILLIS)); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.compareTo((short) 0, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.toBytes(b, (short) 0, (short) 9, TimeDuration.MILLIS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 9);
		mark(); try { put(d.toBytes(b, (short) 0, (short) 0, TimeDuration.MILLIS)); } catch (Throwable e) { ex(e); }
		mark(); try { d.minus((short) 0x7FFF, TimeDuration.DAYS); } catch (Throwable e) { ex(e); }
		mark(); try { put(d.toBytes(b, (short) 0, (short) 8, TimeDuration.SECONDS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 8);
		mark(); try { put(TimeDuration.getInstance(JCSystem.MEMORY_TYPE_PERSISTENT, (short) 1, (short) 0).isNegative()); } catch (Throwable e) { ex(e); }
		BigNumber x = new BigNumber((short) 2);
		byte[] l = { 0x00, 0x00, 0x00, 0x01, 0x23 };
		mark(); try { x.init(l, (short) 0, (short) 5, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		mark(); try { x.add(l, (short) 0, (short) 3, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { x.toBytes(b, (short) 0, (short) 3, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 3);
		mark(); try { x.add(l, (short) 1, (short) 4, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { put(x.compareTo(l, (short) 0, (short) 5, BigNumber.FORMAT_HEX)); } catch (Throwable e) { ex(e); }
		x.toBytes(b, (short) 0, (short) 2, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 2);
		mark(); try { x.setMaximum(l, (short) 0, (short) 5, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { x.multiply(l, (short) 0, (short) 4, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		x.toBytes(b, (short) 0, (short) 2, BigNumber.FORMAT_HEX);
		put(b, (short) 0, (short) 2);
		mark(); try { put(x.getByteLength(BigNumber.FORMAT_BCD)); } catch (Throwable e) { ex(e); }
		mark(); try { x.toBytes(b, (short) 0, (short) 1, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		BigNumber y = new BigNumber((short) 32);
		byte[] ff = new byte[32];
		Util.arrayFillNonAtomic(ff, (short) 0, (short) 32, (byte) 0xFF);
		mark(); try { y.init(ff, (short) 0, (short) 32, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { put(y.getByteLength(BigNumber.FORMAT_BCD)); } catch (Throwable e) { ex(e); }
		mark(); try { y.add(l, (short) 4, (short) 1, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { y.multiply(l, (short) 3, (short) 2, BigNumber.FORMAT_HEX); } catch (Throwable e) { ex(e); }
		mark(); try { y.toBytes(b, (short) 0, (short) 39, BigNumber.FORMAT_BCD); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
	}

	private static byte[] d4() {
		byte[] d = { 0x12, 0x3A };
		return d;
	}

	private void counter() {
		if (mc == null)
			mc = MonotonicCounter.getInstance((short) 4, JCSystem.MEMORY_TYPE_PERSISTENT);
		put(mc.getMemoryType());
		put(mc.getSize());
		mark(); try { put(mc.get(b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		byte[] v = { 0x00, 0x00, 0x01, 0x00 };
		mark(); try { put(mc.setValue(v, (short) 0, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(mc.incrementBy((short) 0x20)); } catch (Throwable e) { ex(e); }
		mc.get(b, (short) 0);
		put(b, (short) 0, (short) 4);
		mark(); try { put(mc.setValue(v, (short) 0, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(mc.incrementBy((short) -1)); } catch (Throwable e) { ex(e); }
		put(mc.compareTo(v, (short) 0, (short) 4));
		byte[] w = { 0x00, 0x00, 0x01, 0x20 };
		put(mc.compareTo(w, (short) 0, (short) 4));
		byte[] w2 = { 0x01, 0x20 };
		put(mc.compareTo(w2, (short) 0, (short) 2));
		byte[] w3 = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
		mark(); try { put(mc.compareTo(w3, (short) 0, (short) 6)); } catch (Throwable e) { ex(e); }
		MonotonicCounter m2 = MonotonicCounter.getInstance((short) 2, JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
		put(m2.getMemoryType());
		put(mc.compareTo(m2));
		put(m2.compareTo(mc));
		put(m2.equalsMax());
		mark(); try { put(m2.incrementBy((short) 0x7FFF)); } catch (Throwable e) { ex(e); }
		mark(); try { put(m2.incrementBy((short) 0x7FFF)); } catch (Throwable e) { ex(e); }
		mark(); try { put(m2.incrementBy((short) 1)); } catch (Throwable e) { ex(e); }
		put(m2.equalsMax());
		mark(); try { put(m2.incrementBy((short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(mc.get(b, (short) 38)); } catch (Throwable e) { ex(e); }
		mark(); try { put(mc.compareTo((MonotonicCounter) null)); } catch (Throwable e) { ex(e); }
		mark(); try { MonotonicCounter.getInstance((short) 0, JCSystem.MEMORY_TYPE_PERSISTENT); } catch (Throwable e) { ex(e); }
		mark(); try { MonotonicCounter.getInstance((short) 4, (byte) 9); } catch (Throwable e) { ex(e); }
	}

	private void time() {
		if (td == null)
			td = TimeDuration.getInstance(JCSystem.MEMORY_TYPE_PERSISTENT);
		td.reset();
		put(td.getMemoryType());
		put(td.isNegative());
		mark(); try { td.plus((short) 90, TimeDuration.MINUTES); } catch (Throwable e) { ex(e); }
		mark(); try { put(td.toBytes(b, (short) 0, (short) 4, TimeDuration.SECONDS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		mark(); try { put(td.toBytes(b, (short) 0, (short) 2, TimeDuration.HOURS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 2);
		mark(); try { put(td.getByteLength(TimeDuration.MICROS)); } catch (Throwable e) { ex(e); }
		mark(); try { put(td.toBytes(b, (short) 0, (short) 8, TimeDuration.MICROS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 8);
		put(td.compareTo((short) 5400, TimeDuration.SECONDS));
		put(td.compareTo((short) 2, TimeDuration.HOURS));
		TimeDuration o = TimeDuration.getInstance(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT, (short) 3, TimeDuration.HOURS);
		put(o.getMemoryType());
		put(td.compareTo(o));
		mark(); try { td.minus(o); } catch (Throwable e) { ex(e); }
		put(td.isNegative());
		mark(); try { put(td.toBytes(b, (short) 0, (short) 4, TimeDuration.SECONDS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		td.abs();
		put(td.isNegative());
		td.neg();
		mark(); try { put(td.toBytes(b, (short) 0, (short) 2, TimeDuration.MINUTES)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 2);
		byte[] v = { 0x00, 0x00, 0x03, (byte) 0xE8 };
		mark(); try { td.set(v, (short) 0, (short) 4, TimeDuration.MILLIS); } catch (Throwable e) { ex(e); }
		mark(); try { put(td.toBytes(b, (short) 0, (short) 4, TimeDuration.MICROS)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		mark(); try { put(td.toBytes(b, (short) 0, (short) 1, TimeDuration.SECONDS)); } catch (Throwable e) { ex(e); }
		put(b[0]);
		mark(); try { put(td.toBytes(b, (short) 0, (short) 1, TimeDuration.MINUTES)); } catch (Throwable e) { ex(e); }
		put(b[0]);
		mark(); try { put(td.toBytes(b, (short) 0, (short) 1, TimeDuration.MICROS)); } catch (Throwable e) { ex(e); }
		mark(); try { td.plus((short) 1, (short) 1); } catch (Throwable e) { ex(e); }
		mark(); try { td.plus((short) 1, (short) 8); } catch (Throwable e) { ex(e); }
		mark(); try { TimeDuration.getInstance((byte) 9); } catch (Throwable e) { ex(e); }
		mark(); try { td.set(v, (short) 0, (short) 0, TimeDuration.MILLIS); } catch (Throwable e) { ex(e); }
		byte[] huge = { (byte) 0x7F, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF };
		mark(); try { td.set(huge, (short) 0, (short) 8, TimeDuration.DAYS); } catch (Throwable e) { ex(e); }
		mark(); try { td.set(huge, (short) 0, (short) 8, TimeDuration.MICROS); } catch (Throwable e) { ex(e); }
		mark(); try { put(td.getByteLength(TimeDuration.MICROS)); } catch (Throwable e) { ex(e); }
		mark(); try { td.plus((short) 1, TimeDuration.MICROS); } catch (Throwable e) { ex(e); }
		mark(); try { td.neg(); } catch (Throwable e) { ex(e); }
		put(td.isNegative());
		TimeDuration up = TimeDuration.getInstance(JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
		SysTime.uptime(up);
		put(up.isNegative());
		put(up.compareTo((short) 0, TimeDuration.MICROS) >= 0);
		mark(); try { SysTime.uptime(null); } catch (Throwable e) { ex(e); }
	}

	private byte seq;

	/** the sequence number of the next call */
	private void mark() {
		put(seq++);
	}

	private void put(boolean v) {
		put((byte) (v ? 1 : 0));
	}
}
