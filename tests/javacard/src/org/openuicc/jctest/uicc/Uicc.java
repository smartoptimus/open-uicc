// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.uicc;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import uicc.access.FileView;
import uicc.access.UICCException;
import uicc.access.UICCSystem;
import uicc.access.bertlvfile.BERTLVFileView;
import uicc.access.fileadministration.AdminException;
import uicc.access.fileadministration.AdminFileView;
import uicc.access.fileadministration.AdminFileViewBuilder;
import uicc.system.HandlerBuilder;
import uicc.system.UICCPlatform;
import uicc.toolkit.BERTLVEditHandler;
import uicc.toolkit.BERTLVViewHandler;
import uicc.toolkit.EditHandler;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ViewHandler;

/**
 * The file access API of ETSI TS 102 241 (uicc.access): FileView objects in
 * numbered slots, one operation per command (INS '50' to '67', away from
 * the commands of the UICC toolkit). The answers are data and 9000,
 * or a status word for an exception: 64xx UICCException (xx the reason),
 * 65xx AdminException, 66xx ToolkitException, 6Bxx another CardRuntimeException, 6F01..6FFF other
 * exceptions.
 */
public class Uicc extends Applet {
	private final Object[] views = new Object[8];
	private final Object[] handlers = new Object[4];
	private final byte[] tmp = new byte[300];
	private final short[] found = new short[32];
	private final int[] tags = new int[8];

	public static void install(byte[] b, short o, byte l) {
		new Uicc().register();
	}

	public void process(APDU apdu) {
		if (selectingApplet())
			return;
		byte[] buf = apdu.getBuffer();
		short lc = apdu.setIncomingAndReceive();
		short n = 0;
		try {
			n = run(buf, buf[ISO7816.OFFSET_INS], buf[ISO7816.OFFSET_P1], buf[ISO7816.OFFSET_P2], ISO7816.OFFSET_CDATA, lc);
		} catch (UICCException e) {
			ISOException.throwIt((short) (0x6400 | (e.getReason() & 0xFF)));
		} catch (AdminException e) {
			ISOException.throwIt((short) (0x6500 | (e.getReason() & 0xFF)));
		} catch (ToolkitException e) {
			ISOException.throwIt((short) (0x6600 | (e.getReason() & 0xFF)));
		} catch (ISOException e) {
			throw e;
		} catch (CardRuntimeException e) {
			ISOException.throwIt((short) (0x6B00 | (e.getReason() & 0xFF)));
		} catch (NullPointerException e) {
			ISOException.throwIt((short) 0x6F01);
		} catch (ArrayIndexOutOfBoundsException e) {
			ISOException.throwIt((short) 0x6F02);
		} catch (ClassCastException e) {
			ISOException.throwIt((short) 0x6F03);
		} catch (SecurityException e) {
			ISOException.throwIt((short) 0x6F04);
		} catch (RuntimeException e) {
			ISOException.throwIt((short) 0x6FFF);
		}
		apdu.setOutgoingAndSend((short) 0, n);
	}

	private short run(byte[] buf, byte ins, byte p1, byte p2, short d, short lc) {
		FileView v = (FileView) views[p1 & 7];
		short s0 = Util.getShort(buf, d);
		switch (ins) {
		case 0x50: { /* a view into slot p1: p2 = 0 UICC, 1 ADF by AID object, 2 ADF by bytes, 3 admin UICC, 4 admin ADF; data: event, AID */
			byte ev = buf[d];
			Object o = null;
			switch (p2) {
			case 0: o = UICCSystem.getTheUICCView(ev); break;
			case 1: o = UICCSystem.getTheFileView(new AID(buf, (short) (d + 1), (byte) (lc - 1)), ev); break;
			case 2: o = UICCSystem.getTheFileView(buf, (short) (d + 1), (byte) (lc - 1), ev); break;
			case 3: o = AdminFileViewBuilder.getTheUICCAdminFileView(ev); break;
			case 4: o = AdminFileViewBuilder.getTheAdminFileView(buf, (short) (d + 1), (byte) (lc - 1), ev); break;
			}
			views[p1 & 7] = o;
			buf[0] = o == null ? 0 : (byte) 1;
			buf[1] = o instanceof BERTLVFileView ? (byte) 1 : 0;
			buf[2] = o instanceof AdminFileView ? (byte) 1 : 0;
			return 3;
		}
		case 0x51: /* select(fid); p2 = 1 with the FCP, its length in data[2] */
			if (p2 == 0) {
				v.select(s0);
				return 0;
			}
			return v.select(s0, buf, (short) 0, (short) (buf[(short) (d + 2)] & 0xFF));
		case 0x52: v.select(buf[d]); return 0;
		case 0x53: return v.status(buf, (short) 0, (short) (buf[d] & 0xFF));
		case 0x54: /* readBinary(offset, length) */
			return v.readBinary(s0, buf, (short) 0, (short) (buf[(short) (d + 2)] & 0xFF));
		case 0x55: /* updateBinary(offset, data) */
			Util.arrayCopyNonAtomic(buf, (short) (d + 2), tmp, (short) 0, (short) (lc - 2));
			v.updateBinary(s0, tmp, (short) 0, (short) (lc - 2));
			return 0;
		case 0x56: /* readRecord(rec, mode, recOffset, length) */
			return v.readRecord(s0, buf[(short) (d + 2)], Util.getShort(buf, (short) (d + 3)), buf, (short) 0, (short) (buf[(short) (d + 5)] & 0xFF));
		case 0x57: /* updateRecord(rec, mode, recOffset, data) */
			Util.arrayCopyNonAtomic(buf, (short) (d + 5), tmp, (short) 0, (short) (lc - 5));
			v.updateRecord(s0, buf[(short) (d + 2)], Util.getShort(buf, (short) (d + 3)), tmp, (short) 0, (short) (lc - 5));
			return 0;
		case 0x58: { /* searchRecord(mode, rec, indication, count, pattern): the count, the records */
			Util.arrayCopyNonAtomic(buf, (short) (d + 6), tmp, (short) 0, (short) (lc - 6));
			short k = v.searchRecord(buf[d], Util.getShort(buf, (short) (d + 1)), Util.getShort(buf, (short) (d + 3)), tmp, (short) 0, (short) (lc - 6), found, (short) 1, (short) (buf[(short) (d + 5)] & 0xFF));
			buf[0] = (byte) k;
			for (short i = 0; i < k; i++)
				buf[(short) (i + 1)] = (byte) found[(short) (i + 1)];
			return (short) (k + 1);
		}
		case 0x59: /* increase(value): the new record */
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
			return v.increase(tmp, (short) 0, lc, buf, (short) 0);
		case 0x5A: v.activateFile(); return 0;
		case 0x5B: v.deactivateFile(); return 0;
		case 0x5C: { /* retrieveData(tag, offset, length): the data and the bytes left */
			short len = (short) (buf[(short) (d + 8)] & 0xFF);
			int left = ((BERTLVFileView) v).retrieveData(getInt(buf, d), getInt(buf, (short) (d + 4)), tmp, (short) 0, len);
			Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 0, len);
			putInt(buf, len, left);
			return (short) (len + 4);
		}
		case 0x5D: { /* setData(tag, mode, valueLength, data): the bytes left */
			Util.arrayCopyNonAtomic(buf, (short) (d + 9), tmp, (short) 0, (short) (lc - 9));
			int left = ((BERTLVFileView) v).setData(getInt(buf, d), buf[(short) (d + 4)], getInt(buf, (short) (d + 5)), tmp, (short) 0, (short) (lc - 9));
			putInt(buf, (short) 0, left);
			return 4;
		}
		case 0x5E: ((BERTLVFileView) v).deleteData(getInt(buf, d)); return 0;
		case 0x5F: ((AdminFileView) v).deleteFile(s0); return 0;
		case 0x60: /* the slot's object again (a transient context test): its class */
			return 0;
		case 0x61: views[p1 & 7] = null; JCSystem.requestObjectDeletion(); return 0;
		case 0x62: { /* HandlerBuilder: slot p1, type p2; data: capacity, the content */
			Object h;
			if (lc > 2) {
				Util.arrayCopyNonAtomic(buf, (short) (d + 2), tmp, (short) 0, (short) (lc - 2));
				h = HandlerBuilder.buildTLVHandler(p2, s0, tmp, (short) 0, (short) (lc - 2));
			} else {
				h = HandlerBuilder.buildTLVHandler(p2, s0);
			}
			handlers[p1 & 3] = h;
			buf[0] = h instanceof EditHandler ? (byte) 1 : 0;
			buf[1] = h instanceof BERTLVEditHandler ? (byte) 1 : 0;
			return 2;
		}
		case 0x63: return handler((ViewHandler) handlers[p1 & 3], p2, buf, d, lc);
		case 0x64: ((AdminFileView) v).createFile((ViewHandler) handlers[buf[d] & 3]); return 0;
		case 0x65: ((AdminFileView) v).resizeFile((ViewHandler) handlers[buf[d] & 3]); return 0;
		case 0x66: { /* the volatile byte array: data into it, then its length and the data */
			byte[] vb = UICCPlatform.getTheVolatileByteArray();
			Util.arrayCopyNonAtomic(buf, d, vb, (short) 0, lc);
			Util.setShort(buf, (short) 0, (short) vb.length);
			Util.arrayCopyNonAtomic(vb, (short) 0, buf, (short) 2, lc);
			return (short) (lc + 2);
		}
		case 0x67: { /* getTAGList(mode p2, count data[0]): the tags (4 bytes each), the tags left */
			short k = (short) (buf[d] & 7);
			for (short i = 0; i < k; i++)
				tags[i] = 0;
			int left = ((BERTLVFileView) v).getTAGList(p2, tags, (short) 0, k);
			for (short i = 0; i < k; i++)
				putInt(buf, (short) (4 * i), tags[i]);
			putInt(buf, (short) (4 * k), left);
			return (short) (4 * k + 4);
		}
		}
		ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		return 0;
	}

	/* one method of a TLV handler (p2), its arguments in the data */
	private short handler(ViewHandler h, byte op, byte[] buf, short d, short lc) {
		byte b0 = buf[d], b1 = buf[(short) (d + 1)];
		short s1 = Util.getShort(buf, (short) (d + 1)), s2 = Util.getShort(buf, (short) (d + 3));
		EditHandler e = op >= 13 && op <= 22 ? (EditHandler) h : null;
		switch (op) {
		case 0: return Util.setShort(buf, (short) 0, h.getLength());
		case 1: return Util.setShort(buf, (short) 0, h.getCapacity());
		case 2: return h.copy(buf, (short) 0, Util.getShort(buf, d));
		case 3: buf[0] = h.findTLV(b0, b1); return 1;
		case 4: return Util.setShort(buf, (short) 0, h.getValueLength());
		case 5: buf[0] = h.getValueByte(Util.getShort(buf, d)); return 1;
		case 6: return Util.setShort(buf, (short) 0, h.getValueShort(Util.getShort(buf, d)));
		case 7: { /* copyValue(valueOffset, length) into tmp at 1: the result */
			short n = h.copyValue(Util.getShort(buf, d), tmp, (short) 1, Util.getShort(buf, (short) (d + 2)));
			Util.arrayCopyNonAtomic(tmp, (short) 1, buf, (short) 1, (short) (n - 1));
			buf[0] = (byte) n;
			return n;
		}
		case 8: /* compareValue(valueOffset, bytes) */
			Util.arrayCopyNonAtomic(buf, (short) (d + 2), tmp, (short) 0, (short) (lc - 2));
			buf[0] = h.compareValue(Util.getShort(buf, d), tmp, (short) 0, (short) (lc - 2));
			return 1;
		case 9: { /* findAndCopyValue(tag) into tmp at 2: the result */
			short n = h.findAndCopyValue(b0, tmp, (short) 2);
			Util.arrayCopyNonAtomic(tmp, (short) 2, buf, (short) 1, (short) (n - 2));
			buf[0] = (byte) n;
			return (short) (n - 1);
		}
		case 10: { /* findAndCopyValue(tag, occurrence, valueOffset, length) */
			short n = h.findAndCopyValue(b0, b1, Util.getShort(buf, (short) (d + 2)), tmp, (short) 0, Util.getShort(buf, (short) (d + 4)));
			Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 1, n);
			buf[0] = (byte) n;
			return (short) (n + 1);
		}
		case 11: /* findAndCompareValue(tag, bytes) */
			Util.arrayCopyNonAtomic(buf, (short) (d + 1), tmp, (short) 0, (short) (lc - 1));
			buf[0] = h.findAndCompareValue(b0, tmp, (short) 0);
			return 1;
		case 12: /* findAndCompareValue(tag, occurrence, valueOffset, bytes) */
			Util.arrayCopyNonAtomic(buf, (short) (d + 4), tmp, (short) 0, (short) (lc - 4));
			buf[0] = h.findAndCompareValue(b0, b1, Util.getShort(buf, (short) (d + 2)), tmp, (short) 0, (short) (lc - 4));
			return 1;
		case 13: e.clear(); return 0;
		case 14:
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
			e.appendArray(tmp, (short) 0, lc);
			return 0;
		case 15:
			Util.arrayCopyNonAtomic(buf, (short) (d + 1), tmp, (short) 0, (short) (lc - 1));
			e.appendTLV(b0, tmp, (short) 0, (short) (lc - 1));
			return 0;
		case 16: e.appendTLV(b0, b1); return 0;
		case 17: e.appendTLV(b0, s1); return 0;
		case 18: e.appendTLV(b0, b1, buf[(short) (d + 2)]); return 0;
		case 19: e.appendTLV(b0, b1, Util.getShort(buf, (short) (d + 2))); return 0;
		case 20: e.appendTLV(b0, s1, s2); return 0;
		case 21:
			Util.arrayCopyNonAtomic(buf, (short) (d + 2), tmp, (short) 0, (short) (lc - 2));
			e.appendTLV(b0, b1, tmp, (short) 0, (short) (lc - 2));
			return 0;
		case 22: /* appendTLV(tag, bytes 1 with their length first, bytes 2) */
			Util.arrayCopyNonAtomic(buf, (short) (d + 2), tmp, (short) 0, (short) (lc - 2));
			e.appendTLV(b0, tmp, (short) 0, b1, tmp, b1, (short) (lc - 2 - b1));
			return 0;
		case 23: buf[0] = ((BERTLVViewHandler) h).getTag(); return 1;
		case 24: return Util.setShort(buf, (short) 0, ((BERTLVViewHandler) h).getSize());
		case 25: ((BERTLVEditHandler) h).setTag(b0); return 0;
		}
		ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		return 0;
	}

	private static int getInt(byte[] b, short o) {
		return ((int) Util.getShort(b, o) << 16) | (Util.getShort(b, (short) (o + 2)) & 0xFFFF);
	}

	private static void putInt(byte[] b, short o, int v) {
		Util.setShort(b, o, (short) (v >> 16));
		Util.setShort(b, (short) (o + 2), (short) v);
	}
}
