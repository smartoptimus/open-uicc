// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.xt;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacardx.framework.string.StringException;
import javacardx.framework.string.StringUtil;
import javacardx.framework.tlv.BERTLV;
import javacardx.framework.tlv.BERTag;
import javacardx.framework.tlv.ConstructedBERTLV;
import javacardx.framework.tlv.ConstructedBERTag;
import javacardx.framework.tlv.PrimitiveBERTLV;
import javacardx.framework.tlv.PrimitiveBERTag;
import javacardx.framework.tlv.TLVException;

/**
 * javacardx.framework.tlv and javacardx.framework.string: as X, each call a
 * number from 'A0' and its result or 'EE', the class of the exception ('0A'
 * TLVException, '0B' StringException, '06' ArithmeticException, '07'
 * ArrayIndexOutOfBoundsException, '08' NullPointerException, '05' another
 * CardRuntimeException, '09' another) and its reason.
 */
public class XT extends Applet {
	private final byte[] out = new byte[300];
	private short pos;
	private byte seq;
	private final byte[] b = new byte[64];
	private final ConstructedBERTLV ct = new ConstructedBERTLV((short) 3);
	private final PrimitiveBERTLV pt = new PrimitiveBERTLV((short) 8);
	private final PrimitiveBERTLV pt2 = new PrimitiveBERTLV((short) 4);
	private final ConstructedBERTag ctag = new ConstructedBERTag();
	private final PrimitiveBERTag ptag = new PrimitiveBERTag();

	public static void install(byte[] a, short off, byte len) {
		new XT().register(a, (short) (off + 1), a[off]);
	}

	private void put(byte v) {
		out[pos++] = v;
	}

	private void put(short v) {
		pos = Util.setShort(out, pos, v);
	}

	private void put(boolean v) {
		put((byte) (v ? 1 : 0));
	}

	private void put(byte[] a, short off, short len) {
		pos = Util.arrayCopyNonAtomic(a, off, out, pos, len);
	}

	private void mark() {
		put(seq++);
	}

	private void ex(Throwable e) {
		put((byte) 0xEE);
		if (e instanceof TLVException)
			put((byte) 0x0A);
		else if (e instanceof StringException)
			put((byte) 0x0B);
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

	private static byte[] bytes(short n) {
		return new byte[n];
	}

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();

		if (selectingApplet())
			return;
		pos = 0;
		seq = (byte) 0xA0;
		switch (a[ISO7816.OFFSET_INS]) {
		case 0x10:
			tags();
			break;
		case 0x11:
			tlvStatic();
			break;
		case 0x12:
			primitive();
			break;
		case 0x13:
			constructed();
			break;
		case 0x14:
			strings1();
			break;
		case 0x15:
			strings2();
			break;
		case 0x16:
			strings3();
			break;
		case 0x17:
			lengths();
			break;
		case 0x18:
			strings4();
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		Util.arrayCopyNonAtomic(out, (short) 0, a, (short) 0, pos);
		apdu.setOutgoingAndSend((short) 0, pos);
	}

	private void tags() {
		byte[] t = { (byte) 0x9F, 0x70, 0x01, (byte) 0xBF, (byte) 0x81, 0x00, 0x30, 0x1F, 0x05, 0x5F, (byte) 0x80,
				(byte) 0x80, (byte) 0x80, 0x01, 0x1F };
		mark(); try { put(BERTag.size(t, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.tagNumber(t, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.tagClass(t, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.isConstructed(t, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.verifyFormat(t, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.size(t, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.tagNumber(t, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.tagClass(t, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.isConstructed(t, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.tagNumber(t, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.verifyFormat(t, (short) 7)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.tagNumber(t, (short) 7)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.verifyFormat(t, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.size(t, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.tagNumber(t, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.verifyFormat(t, (short) 14)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.size(t, (short) 14)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.size(t, (short) 15)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.toBytes((short) 2, true, (short) 0x100, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		mark(); try { put(BERTag.toBytes((short) 0, false, (short) 30, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 1);
		mark(); try { put(BERTag.toBytes((short) 3, false, (short) 31, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 2);
		mark(); try { put(BERTag.toBytes((short) 1, true, (short) 0x7FFF, b, (short) 0)); } catch (Throwable e) { ex(e); }
		put(b, (short) 0, (short) 4);
		mark(); try { put(BERTag.toBytes((short) 4, true, (short) 1, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.toBytes((short) 1, true, (short) -1, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTag.toBytes((short) 1, true, (short) 0x200, b, (short) 62)); } catch (Throwable e) { ex(e); }
		// objects
		mark(); try { BERTag g = BERTag.getInstance(t, (short) 0); put(g instanceof PrimitiveBERTag); put(g.size()); put(g.tagNumber()); } catch (Throwable e) { ex(e); }
		mark(); try { BERTag g = BERTag.getInstance(t, (short) 3); put(g instanceof ConstructedBERTag); put(g.toBytes(b, (short) 1)); put(b, (short) 1, (short) 3); } catch (Throwable e) { ex(e); }
		mark(); try { BERTag.getInstance(t, (short) 9); } catch (Throwable e) { ex(e); }
		mark(); try { put(ptag.size()); } catch (Throwable e) { ex(e); }
		mark(); try { put(ptag.tagNumber()); } catch (Throwable e) { ex(e); }
		mark(); try { put(ptag.isConstructed()); put(ptag.tagClass()); } catch (Throwable e) { ex(e); }
		mark(); try { ptag.init(t, (short) 3); } catch (Throwable e) { ex(e); }
		mark(); try { ptag.init(t, (short) 0); put(ptag.size()); put(ptag.tagClass()); } catch (Throwable e) { ex(e); }
		mark(); try { ctag.init((byte) 3, (short) 0x40); put(ctag.toBytes(b, (short) 0)); put(b, (short) 0, (short) 3); } catch (Throwable e) { ex(e); }
		mark(); try { ctag.init((byte) 5, (short) 1); } catch (Throwable e) { ex(e); }
		mark(); try { put(ctag.tagClass()); put(ctag.tagNumber()); } catch (Throwable e) { ex(e); }
		mark(); try { ptag.init((byte) 0, (short) 4); } catch (Throwable e) { ex(e); }
		PrimitiveBERTag p2 = new PrimitiveBERTag();
		mark(); try { p2.init(t, (short) 6); put(p2.equals(ptag)); p2.init((byte) 0, (short) 4); put(p2.equals(ptag)); put(p2.equals((BERTag) ctag)); put(p2.equals((Object) ptag)); } catch (Throwable e) { ex(e); }
		mark(); try { put(p2.equals((BERTag) null)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ptag.toBytes(b, (short) 63)); } catch (Throwable e) { ex(e); }
		mark(); try { TLVException.throwIt((short) 0x0B); } catch (Throwable e) { ex(e); }
	}

	private void tlvStatic() {
		byte[] v = { 0x70, 0x0B, (byte) 0x9F, 0x1F, 0x02, 0x11, 0x22, 0x5A, 0x02, 0x33, 0x44, (byte) 0x84, 0x00, 0x00,
				(byte) 0xA5, (byte) 0x81, 0x03, (byte) 0x88, 0x01, 0x07, 0x5F, 0x2D, (byte) 0x82, 0x00, 0x01, 0x41 };
		mark(); try { put(BERTLV.verifyFormat(v, (short) 0, (short) 13)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.verifyFormat(v, (short) 0, (short) 12)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.verifyFormat(v, (short) 0, (short) 14)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.verifyFormat(v, (short) 2, (short) 5)); } catch (Throwable e) { ex(e); }
		byte[] w = { 0x70, 0x04, (byte) 0x9F, 0x02, 0x01, 0x00 };
		mark(); try { put(BERTLV.verifyFormat(w, (short) 0, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.verifyFormat(w, (short) 2, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.verifyFormat(v, (short) 14, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.verifyFormat(v, (short) 20, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getLength(v, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getLength(v, (short) 14)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getLength(v, (short) 20)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getLength(v, (short) 11)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getTag(v, (short) 2, b, (short) 0)); put(b, (short) 0, (short) 2); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getTag(v, (short) 0, null, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.find(v, (short) 0, v, (short) 7)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.find(v, (short) 0, null, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.find(v, (short) 0, v, (short) 17)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.findNext(v, (short) 0, (short) 2, null, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.findNext(v, (short) 0, (short) 2, v, (short) 11)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.findNext(v, (short) 0, (short) 11, null, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.findNext(v, (short) 0, (short) 3, null, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.find(v, (short) 7, null, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(PrimitiveBERTLV.getValueOffset(v, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(PrimitiveBERTLV.getValueOffset(v, (short) 20)); } catch (Throwable e) { ex(e); }
		mark(); try { put(PrimitiveBERTLV.getValueOffset(v, (short) 0)); } catch (Throwable e) { ex(e); }
		Util.arrayCopyNonAtomic(v, (short) 0, b, (short) 0, (short) 13);
		mark(); try { put(ConstructedBERTLV.append(v, (short) 7, b, (short) 0)); put(b, (short) 0, (short) 18); } catch (Throwable e) { ex(e); }
		mark(); try { put(ConstructedBERTLV.append(v, (short) 7, v, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(PrimitiveBERTLV.appendValue(b, (short) 2, v, (short) 23, (short) 3)); put(b, (short) 0, (short) 12); } catch (Throwable e) { ex(e); }
		mark(); try { put(PrimitiveBERTLV.appendValue(b, (short) 0, v, (short) 23, (short) 1)); } catch (Throwable e) { ex(e); }
		byte[] tg = { 0x5F, 0x20 };
		mark(); try { put(PrimitiveBERTLV.toBytes(tg, (short) 0, v, (short) 2, (short) 5, b, (short) 30)); put(b, (short) 30, (short) 8); } catch (Throwable e) { ex(e); }
		mark(); try { put(PrimitiveBERTLV.toBytes(tg, (short) 0, v, (short) 0, (short) 0, b, (short) 30)); put(b, (short) 30, (short) 3); } catch (Throwable e) { ex(e); }
		byte[] big = new byte[200];
		mark(); try { put(PrimitiveBERTLV.toBytes(tg, (short) 0, big, (short) 0, (short) 200, big, (short) 0)); } catch (Throwable e) { ex(e); }
		put(big, (short) 0, (short) 5);
		mark(); try { put(PrimitiveBERTLV.toBytes(v, (short) 0, v, (short) 0, (short) 1, b, (short) 0)); } catch (Throwable e) { ex(e); }
	}

	private void primitive() {
		byte[] v = { 0x5A, 0x03, 0x01, 0x02, 0x03, (byte) 0x9F, 0x1F, 0x02, 0x11, 0x22 };
		mark(); try { put(pt.size()); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.getLength()); } catch (Throwable e) { ex(e); }
		mark(); try { pt.getTag(); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.toBytes(b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.init(v, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.getLength()); put(pt.size()); put(pt.getTag().tagNumber()); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.getValue(b, (short) 0)); put(b, (short) 0, (short) 3); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.appendValue(v, (short) 8, (short) 2)); put(pt.toBytes(b, (short) 0)); put(b, (short) 0, (short) 7); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.appendValue(v, (short) 0, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.getLength()); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.replaceValue(v, (short) 5, (short) 5)); put(pt.toBytes(b, (short) 0)); put(b, (short) 0, (short) 7); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.replaceValue(v, (short) 0, (short) 9)); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.init(v, (short) 0, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.getLength()); } catch (Throwable e) { ex(e); }
		byte[] c = { 0x70, 0x03, 0x5A, 0x01, 0x00 };
		mark(); try { put(pt.init(c, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { ptag.init((byte) 2, (short) 5); put(pt2.init(ptag, v, (short) 2, (short) 3)); put(pt2.toBytes(b, (short) 0)); put(b, (short) 0, (short) 5); } catch (Throwable e) { ex(e); }
		mark(); try { ptag.init((byte) 2, (short) 6); put(pt2.toBytes(b, (short) 0)); put(b, (short) 0, (short) 2); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt2.init(ptag, v, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt2.init((PrimitiveBERTag) null, v, (short) 0, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { BERTLV g = BERTLV.getInstance(v, (short) 5, (short) 5); put(g instanceof PrimitiveBERTLV); put(g.size()); put(((PrimitiveBERTLV) g).getValue(b, (short) 0)); put(b, (short) 0, (short) 2); } catch (Throwable e) { ex(e); }
		mark(); try { BERTLV.getInstance(v, (short) 5, (short) 4); } catch (Throwable e) { ex(e); }
		mark(); try { new PrimitiveBERTLV((short) -1); } catch (Throwable e) { ex(e); }
		mark(); try { put(new PrimitiveBERTLV((short) 0).size()); } catch (Throwable e) { ex(e); }
		mark(); try { put(pt.getValue(b, (short) 63)); } catch (Throwable e) { ex(e); }
		PrimitiveBERTLV p3 = new PrimitiveBERTLV((short) 2);
		byte[] l = new byte[140];
		l[0] = (byte) 0xC1; l[1] = (byte) 0x81; l[2] = (byte) 0x89;
		mark(); try { put(p3.init(l, (short) 0, (short) 140)); put(p3.getLength()); put(p3.toBytes(b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(p3.toBytes(l, (short) 0)); put(l, (short) 0, (short) 4); } catch (Throwable e) { ex(e); }
	}

	private void strings4() {
		byte[] s = { 'A', (byte) 0xC3, (byte) 0xA9, (byte) 0xE2, (byte) 0x82, (byte) 0xAC };
		mark(); try { short k = StringUtil.convertTo(s, (short) 0, (short) 6, b, (short) 0, StringUtil.UCS_2); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		byte[] u = { 0x00, 0x41, 0x00, (byte) 0xE9, 0x20, (byte) 0xAC, (byte) 0xD8, 0x3D };
		mark(); try { short k = StringUtil.convertFrom(u, (short) 0, (short) 6, b, (short) 0, StringUtil.UCS_2); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.convertFrom(u, (short) 0, (short) 5, b, (short) 0, StringUtil.UCS_2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.convertFrom(u, (short) 0, (short) 8, b, (short) 0, StringUtil.UCS_2)); } catch (Throwable e) { ex(e); }
		byte[] bad = { 'a', (byte) 0xC3 };
		mark(); try { put(StringUtil.convertTo(bad, (short) 0, (short) 2, b, (short) 0, StringUtil.UTF_8)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.convertTo(bad, (short) 0, (short) 2, b, (short) 0, StringUtil.UCS_2)); } catch (Throwable e) { ex(e); }
		byte[] n = { '0', 'x', '1', 'F', '#', '1', 'f', '-', '0', 'x', '1', '0', '0', '1', '0', '0' };
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 0, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 4, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 7, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 12, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 12, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 0, (short) 2)); } catch (Throwable e) { ex(e); }
		byte[] m = { '-', '1', '0', 'x', '7', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F', 'F' };
		short[] r = { 0x1111, 0x1111, 0x1111, 0x1111, 0x1111 };
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 0, (short) 2, r, (short) 0)); put(r[0]); put(r[1]); put(r[2]); put(r[3]); put(r[4]); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 2, (short) 18, r, (short) 0)); put(r[0]); put(r[1]); put(r[2]); put(r[3]); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 2, (short) 7, r, (short) 0)); put(r[0]); put(r[1]); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 2, (short) 18, r, (short) 2)); } catch (Throwable e) { ex(e); }
		byte[] w = { ' ', '\t', ' ' };
		mark(); try { put(StringUtil.trim(w, (short) 0, (short) 3, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.trim(w, (short) 0, (short) 0, b, (short) 0)); } catch (Throwable e) { ex(e); }
		byte[] x = { 'a', (byte) 0xC3, 'b', (byte) 0x80, 'c' };
		mark(); try { short k = StringUtil.toUpperCase(x, (short) 0, (short) 5, b, (short) 0); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		byte[] y = { 'a', 'b', 'c', 'd', 'e' };
		mark(); try { short k = StringUtil.substring(y, (short) 0, (short) 5, (short) 2, (short) -1, b, (short) 0); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.substring(y, (short) 0, (short) 5, (short) 5, (short) 5, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.substring(y, (short) 0, (short) 5, (short) 0, (short) 5, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.offsetByCodePoints(y, (short) 0, (short) 5, (short) 5, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointAt(y, (short) 0, (short) 5, (short) 5, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointBefore(y, (short) 0, (short) 5, (short) 5, b, (short) 0)); put(b[0]); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.compare(true, y, (short) 1, (short) 2, s, (short) 0, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.startsWith(y, (short) 0, (short) 5, y, (short) 0, (short) 2, (short) -1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.endsWith(y, (short) 0, (short) 5, y, (short) 3, (short) 2, (short) -1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.endsWith(y, (short) 0, (short) 5, y, (short) 3, (short) 2, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.indexOf(y, (short) 1, (short) 4, y, (short) 3, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.check(y, (short) 0, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointCount(y, (short) 0, (short) 0)); } catch (Throwable e) { ex(e); }
	}

	/** the length octets of long values */
	private void lengths() {
		byte[] tg = { 0x5A };
		byte[] big = new byte[300];
		short[] ls = { 127, 128, 255, 256 };
		for (short i = 0; i < 4; i++) {
			mark(); try { put(PrimitiveBERTLV.toBytes(tg, (short) 0, big, (short) 0, ls[i], big, (short) 0)); put(big, (short) 0, (short) 4); } catch (Throwable e) { ex(e); }
			mark(); try { put(BERTLV.getLength(big, (short) 0)); put(PrimitiveBERTLV.getValueOffset(big, (short) 0)); } catch (Throwable e) { ex(e); }
			mark(); try { PrimitiveBERTLV p = new PrimitiveBERTLV((short) 4); put(p.init(tg[0] == 0x5A ? (PrimitiveBERTag) BERTag.getInstance(tg, (short) 0) : null, big, (short) 0, ls[i])); put(p.toBytes(big, (short) 0)); put(big, (short) 0, (short) 4); } catch (Throwable e) { ex(e); }
		}
		big[0] = 0x5A; big[1] = (byte) 0x82; big[2] = 0x00; big[3] = 0x05;
		mark(); try { PrimitiveBERTLV p = new PrimitiveBERTLV((short) 4); put(p.init(big, (short) 0, (short) 9)); put(p.toBytes(big, (short) 10)); put(big, (short) 10, (short) 4); } catch (Throwable e) { ex(e); }
		big[1] = (byte) 0x83; big[2] = 0x00; big[3] = 0x00; big[4] = 0x05;
		mark(); try { put(BERTLV.verifyFormat(big, (short) 0, (short) 10)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getLength(big, (short) 0)); } catch (Throwable e) { ex(e); }
		big[1] = (byte) 0x80;
		mark(); try { put(BERTLV.verifyFormat(big, (short) 0, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(BERTLV.getLength(big, (short) 0)); } catch (Throwable e) { ex(e); }
		big[1] = (byte) 0x82; big[2] = (byte) 0x80; big[3] = 0x00;
		mark(); try { put(BERTLV.getLength(big, (short) 0)); } catch (Throwable e) { ex(e); }
	}

	private void constructed() {
		byte[] v = { 0x70, 0x0A, 0x5A, 0x01, 0x01, (byte) 0xA1, 0x05, 0x5A, 0x01, 0x02, 0x5B, 0x00, 0x5A, 0x01, 0x03 };
		mark(); try { put(ct.size()); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.init(v, (short) 0, (short) 12)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.getLength()); put(ct.getTag().tagNumber()); put(ct.getTag().isConstructed()); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.toBytes(b, (short) 0)); put(b, (short) 0, (short) 12); } catch (Throwable e) { ex(e); }
		BERTLV first = ct.find(null);
		mark(); try { put(first instanceof PrimitiveBERTLV); put(first.size()); } catch (Throwable e) { ex(e); }
		mark(); try { ptag.init(v, (short) 2); BERTLV f = ct.find(ptag); put(f == first); } catch (Throwable e) { ex(e); }
		BERTLV inner = null;
		mark(); try { inner = ct.findNext(null, first, (short) 1); put(inner instanceof ConstructedBERTLV); put(inner.size()); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.findNext(null, inner, (short) 1) == null); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.findNext(ptag, inner, (short) 1) == null); } catch (Throwable e) { ex(e); }
		mark(); try { ct.findNext(null, inner, (short) 2); } catch (Throwable e) { ex(e); }
		mark(); try { ct.findNext(null, pt, (short) 1); } catch (Throwable e) { ex(e); }
		mark(); try { put(((ConstructedBERTLV) inner).find(ptag).size()); } catch (Throwable e) { ex(e); }
		// append, the capacity, delete
		PrimitiveBERTLV x = new PrimitiveBERTLV((short) 2);
		mark(); try { x.init(v, (short) 12, (short) 3); put(ct.append(x)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.append(x)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.toBytes(b, (short) 0)); put(b, (short) 0, (short) 18); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.append(ct)); } catch (Throwable e) { ex(e); }
		mark(); try { ((ConstructedBERTLV) inner).append(ct); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.delete(x, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.delete(x, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.delete(x, (short) 1)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.delete(first, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.delete(inner, (short) 1)); put(ct.getLength()); } catch (Throwable e) { ex(e); }
		// the references: a change of x shows
		mark(); try { put(ct.append(x)); x.replaceValue(v, (short) 0, (short) 2); put(ct.size()); put(ct.toBytes(b, (short) 0)); put(b, (short) 0, (short) 9); } catch (Throwable e) { ex(e); }
		mark(); try { ctag.init((byte) 1, (short) 2); ConstructedBERTLV y = new ConstructedBERTLV((short) 1); put(y.init(ctag, x)); put(y.toBytes(b, (short) 0)); put(b, (short) 0, (short) 6); } catch (Throwable e) { ex(e); }
		mark(); try { ConstructedBERTLV y = new ConstructedBERTLV((short) 2); put(y.init(ctag, v, (short) 2, (short) 3)); put(y.getLength()); } catch (Throwable e) { ex(e); }
		mark(); try { ConstructedBERTLV y = new ConstructedBERTLV((short) 2); put(y.init(ctag, v, (short) 2, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(ct.init(v, (short) 2, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { BERTLV g = BERTLV.getInstance(v, (short) 0, (short) 12); put(g instanceof ConstructedBERTLV); put(g.size()); } catch (Throwable e) { ex(e); }
		mark(); try { new ConstructedBERTLV((short) -1); } catch (Throwable e) { ex(e); }
		mark(); try { ConstructedBERTLV z = new ConstructedBERTLV((short) 1); put(z.init(v, (short) 0, (short) 12)); put(z.getLength()); } catch (Throwable e) { ex(e); }
	}

	private void strings1() {
		byte[] s = { 'H', 'e', 'l', 'l', 'o', ' ', 'W', (byte) 0xC3, (byte) 0xB6, 'r', 'l', 'd', ' ', (byte) 0xE2, (byte) 0x82,
				(byte) 0xAC, ' ', (byte) 0xF0, (byte) 0x9F, (byte) 0x98, (byte) 0x80, '!' };
		mark(); try { put(StringUtil.check(s, (short) 0, (short) 22)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.check(s, (short) 0, (short) 8)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointCount(s, (short) 0, (short) 22)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointCount(s, (short) 0, (short) 8)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointAt(s, (short) 0, (short) 22, (short) 7, b, (short) 0)); put(b, (short) 0, (short) 2); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointAt(s, (short) 0, (short) 22, (short) 12, b, (short) 0)); put(b, (short) 0, (short) 4); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointAt(s, (short) 0, (short) 22, (short) 20, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointBefore(s, (short) 0, (short) 22, (short) 8, b, (short) 0)); put(b, (short) 0, (short) 2); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointBefore(s, (short) 0, (short) 22, (short) 0, b, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.offsetByCodePoints(s, (short) 0, (short) 22, (short) 0, (short) 8)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.offsetByCodePoints(s, (short) 0, (short) 22, (short) 21, (short) -3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.offsetByCodePoints(s, (short) 0, (short) 22, (short) 0, (short) 30)); } catch (Throwable e) { ex(e); }
		byte[] u = { 'h', 'e', 'L', 'L', 'O' };
		mark(); try { put(StringUtil.compare(true, s, (short) 0, (short) 5, u, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.compare(false, s, (short) 0, (short) 5, u, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.compare(false, s, (short) 0, (short) 5, s, (short) 0, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.compare(false, s, (short) 0, (short) 4, s, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		byte[] l = { 'l' };
		mark(); try { put(StringUtil.indexOf(s, (short) 0, (short) 22, l, (short) 0, (short) 1)); } catch (Throwable e) { ex(e); }
		byte[] eu = { (byte) 0xE2, (byte) 0x82, (byte) 0xAC };
		mark(); try { put(StringUtil.indexOf(s, (short) 0, (short) 22, eu, (short) 0, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.indexOf(s, (short) 0, (short) 22, u, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.indexOf(s, (short) 0, (short) 22, u, (short) 0, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.startsWith(s, (short) 0, (short) 22, s, (short) 0, (short) 5, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.startsWith(s, (short) 0, (short) 22, l, (short) 0, (short) 1, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.startsWith(s, (short) 0, (short) 22, l, (short) 0, (short) 1, (short) 3)); } catch (Throwable e) { ex(e); }
		byte[] ex2 = { '!' };
		mark(); try { put(StringUtil.endsWith(s, (short) 0, (short) 22, ex2, (short) 0, (short) 1, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.endsWith(s, (short) 0, (short) 22, l, (short) 0, (short) 1, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.endsWith(s, (short) 0, (short) 22, l, (short) 0, (short) 1, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.substring(s, (short) 0, (short) 22, (short) 6, (short) 5, b, (short) 0)); put(b, (short) 0, (short) 6); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.substring(s, (short) 0, (short) 22, (short) 9, (short) 3, b, (short) 0)); put(b, (short) 0, (short) 6); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.substring(s, (short) 0, (short) 22, (short) 9, (short) 30, b, (short) 0)); } catch (Throwable e) { ex(e); }
		byte[] bad = { 'a', (byte) 0xC3, 'b' };
		mark(); try { put(StringUtil.codePointCount(bad, (short) 0, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.check(bad, (short) 0, (short) 3)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.codePointCount(s, (short) 20, (short) 3)); } catch (Throwable e) { ex(e); }
	}

	private void strings2() {
		byte[] s = { ' ', ' ', 'A', 'b', 'C', (byte) 0xC3, (byte) 0x96, (byte) 0xC3, (byte) 0xB6, ' ', 'z', '\t', '\n' };
		mark(); try { put(StringUtil.toUpperCase(s, (short) 0, (short) 13, b, (short) 0)); put(b, (short) 0, (short) 13); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.toLowerCase(s, (short) 0, (short) 13, b, (short) 0)); put(b, (short) 0, (short) 13); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.trim(s, (short) 0, (short) 13, b, (short) 0)); put(b, (short) 0, (short) 8); } catch (Throwable e) { ex(e); }
		byte[] h = { 'a', 'b', 'a', 'b', 'a' };
		byte[] f = { 'a', 'b' };
		byte[] t = { 'X', 'Y', 'Z' };
		mark(); try { put(StringUtil.replace(h, (short) 0, (short) 5, f, (short) 0, (short) 2, t, (short) 0, (short) 3, b, (short) 0)); put(b, (short) 0, (short) 7); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.replace(h, (short) 0, (short) 5, f, (short) 0, (short) 2, t, (short) 0, (short) 0, b, (short) 0)); put(b, (short) 0, (short) 1); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.replace(h, (short) 0, (short) 5, t, (short) 0, (short) 3, f, (short) 0, (short) 2, b, (short) 0)); put(b, (short) 0, (short) 5); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.valueOf(true, b, (short) 0)); put(b, (short) 0, (short) 4); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.valueOf(false, b, (short) 0)); put(b, (short) 0, (short) 5); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.valueOf((short) -1234, b, (short) 0)); put(b, (short) 0, (short) 5); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.valueOf((short) 0, b, (short) 0)); put(b, (short) 0, (short) 1); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.valueOf((short) -32768, b, (short) 0)); put(b, (short) 0, (short) 6); } catch (Throwable e) { ex(e); }
		short[] lg = { 0x7FFF, (short) 0xFFFF, (short) 0xFFFF, (short) 0xFFFF };
		mark(); try { put(StringUtil.valueOf(lg, b, (short) 0)); put(b, (short) 0, (short) 19); } catch (Throwable e) { ex(e); }
		short[] lg2 = { (short) 0x8000, 0, 0, 0 };
		mark(); try { put(StringUtil.valueOf(lg2, b, (short) 0)); put(b, (short) 0, (short) 20); } catch (Throwable e) { ex(e); }
		short[] lg3 = { 0, 0, 1 };
		mark(); try { put(StringUtil.valueOf(lg3, b, (short) 0)); } catch (Throwable e) { ex(e); }
	}

	private void strings3() {
		byte[] tr = { 't', 'r', 'u', 'e', 'T', 'R', 'U', 'E', 'f', 'a', 'l', 's', 'e', 'x' };
		mark(); try { put(StringUtil.parseBoolean(tr, (short) 0, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseBoolean(tr, (short) 4, (short) 4)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseBoolean(tr, (short) 8, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseBoolean(tr, (short) 9, (short) 5)); } catch (Throwable e) { ex(e); }
		byte[] n = { '-', '1', '2', '3', '4', '+', '5', '6', '3', '2', '7', '6', '8', 'x' };
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 0, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 5, (short) 2)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 8, (short) 5)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 8, (short) 6)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 0, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseShortInteger(n, (short) 0, (short) 1)); } catch (Throwable e) { ex(e); }
		byte[] m = { '9', '2', '2', '3', '3', '7', '2', '0', '3', '6', '8', '5', '4', '7', '7', '5', '8', '0', '7' };
		short[] r = new short[5];
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 0, (short) 19, r, (short) 1)); put(r[1]); put(r[2]); put(r[3]); put(r[4]); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 0, (short) 3, r, (short) 0)); put(r[0]); put(r[3]); } catch (Throwable e) { ex(e); }
		m[18] = '8';
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 0, (short) 19, r, (short) 0)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.parseLongInteger(m, (short) 0, (short) 3, r, (short) 2)); } catch (Throwable e) { ex(e); }
		// encodings
		byte[] s = { 'A', (byte) 0xC3, (byte) 0xA9, (byte) 0xE2, (byte) 0x82, (byte) 0xAC, (byte) 0xF0, (byte) 0x9F, (byte) 0x98, (byte) 0x80 };
		for (byte enc = 1; enc <= 7; enc++) {
			mark(); try { short k = StringUtil.convertTo(s, (short) 0, (short) 10, b, (short) 0, enc); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		}
		mark(); try { put(StringUtil.convertTo(s, (short) 0, (short) 6, b, (short) 0, StringUtil.ISO_8859_1)); put(b, (short) 0, (short) 2); } catch (Throwable e) { ex(e); }
		byte[] u16 = { (byte) 0xFE, (byte) 0xFF, 0x00, 0x41, (byte) 0xD8, 0x3D, (byte) 0xDE, 0x00 };
		mark(); try { short k = StringUtil.convertFrom(u16, (short) 0, (short) 8, b, (short) 0, StringUtil.UTF_16); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		byte[] le = { 0x41, 0x00, (byte) 0xE9, 0x00 };
		mark(); try { short k = StringUtil.convertFrom(le, (short) 0, (short) 4, b, (short) 0, StringUtil.UTF_16_LE); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		byte[] l1 = { 0x41, (byte) 0xE9, (byte) 0xFF };
		mark(); try { short k = StringUtil.convertFrom(l1, (short) 0, (short) 3, b, (short) 0, StringUtil.ISO_8859_1); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		byte[] g7 = { 0x41, 0x00, 0x1B, 0x65, 0x7F };
		mark(); try { short k = StringUtil.convertFrom(g7, (short) 0, (short) 5, b, (short) 0, StringUtil.GSM_7); put(k); put(b, (short) 0, k); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.convertFrom(u16, (short) 0, (short) 3, b, (short) 0, StringUtil.UTF_16_BE)); } catch (Throwable e) { ex(e); }
		mark(); try { put(StringUtil.convertFrom(u16, (short) 0, (short) 4, b, (short) 0, (byte) 9)); } catch (Throwable e) { ex(e); }
	}
}
