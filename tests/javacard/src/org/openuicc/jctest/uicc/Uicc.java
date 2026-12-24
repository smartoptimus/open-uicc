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

/**
 * The file access API of ETSI TS 102 241 (uicc.access): FileView objects in
 * numbered slots, one operation per command (INS '50' to '61', away from
 * the commands of the UICC toolkit). The answers are data and 9000,
 * or a status word for an exception: 64xx UICCException (xx the reason),
 * 65xx AdminException, 6Bxx another CardRuntimeException, 6F01..6FFF other
 * exceptions.
 */
public class Uicc extends Applet {
	private final Object[] views = new Object[8];
	private final byte[] tmp = new byte[300];
	private final short[] found = new short[32];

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
		}
		ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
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
