// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.gp;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.framework.Shareable;
import org.globalplatform.CVM;
import org.globalplatform.GPRegistryEntry;
import org.globalplatform.GPSystem;
import org.globalplatform.GlobalService;
import org.globalplatform.Personalization;
import org.globalplatform.SecureChannel;
import org.globalplatform.SecureChannelx;
import uicc.services.highupdatearray.HighUpdateArrayBuilder;

/**
 * The GlobalPlatform Card API (org.globalplatform): GPSystem and
 * GPRegistryEntry in commands, and the personalization data of its
 * Security Domain through Personalization.processData(), which answers
 * with the command it got, its length first, and keeps it for '58'.
 *
 *   30: card state, content state
 *   31 P1: setCardContentState(P1), then the content state
 *   32 P2 [AID]: getRegistryEntry() (the own one without AID): state,
 *      privileges, isPrivileged(P2), isAssociated(ISD), the AID; 6A88 null;
 *      P1 '01': isAssociated() of the Supplementary Security Domain
 *      A00000015153443101 in place of the ISD
 *   33 P1 [AID]: setState(P1) of the entry
 *   34: lockCard(); 35: terminateCard()
 *   36 [bytes]: setATRHistBytes()
 *   37 P1P2: getCardInfoLength(), getCardInfo() of info P1P2
 *   38: the last personalization data
 *   39: registerService() of the own entry
 *
 * and the SecureChannel of the ISD:
 *
 *   50, 82 (INITIALIZE UPDATE, EXTERNAL AUTHENTICATE): processSecurity()
 *   3A: unwrap() of the command, answered with the unwrapped command and
 *       '9000' through wrap()
 *   3B: getSecurityLevel(); 3E: resetSecurity(); 3F P1: setSecurityLevel()
 *   3C, 3D [data]: decryptData(), encryptData()
 *
 * and the CVM instances of GPSystem.getCVM(P1), answered with the result
 * and the state (isActive, isSubmitted, isVerified, isBlocked,
 * getTriesRemaining); '6A88' when there is none:
 *
 *   40: the state
 *   41 P2 [value]: verify() in format P2 (2 bytes)
 *   42 P2 [value]: update() in format P2
 *   43: resetState(); 44: blockState(); 45: resetAndUnblockState()
 *   46 P2: setTryLimit(P2)
 *   47 P2 [value]: update() in a transaction that is aborted
 *   48 P2: setTryLimit(P2) in a transaction that is committed
 *   49: verify() of a value in an array that is not global
 *
 * and the Global Services:
 *
 *   4D P1P2 [AID]: getService(AID, P1P2), getServiceInterface() for the
 *      own entry: a HighUpdateArrayBuilder ('A1', the JX property, the
 *      lengths of arrays made of each type), a CVM ('C', the state) or an
 *      Echo ('E', echo(0x1234)); '6A88' for no service, '6A83' for no
 *      interface
 *   4E P1P2: registerService(P1P2), 4F P1P2: deregisterService(P1P2) of
 *      the own entry
 *   4C P1P2: a high update byte array of P1P2 bytes, kept, with the data
 *      written to it; its length and its first byte
 */
public class Gp extends Applet implements Personalization {
	private static final byte[] ISD = { (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00 };
	private static final byte[] SSD1 = { (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x44, 0x31, 0x01 };
	private final byte[] perso = new byte[64];
	private short persoLen;
	private final byte[] tmp = JCSystem.makeTransientByteArray((short) 128, JCSystem.CLEAR_ON_DESELECT);
	private byte[] high;

	public static void install(byte[] b, short o, byte l) {
		new Gp().register();
	}

	public short processData(byte[] in, short inOff, short inLen, byte[] out, short outOff) {
		short n = inLen > (short) perso.length ? (short) perso.length : inLen;
		Util.arrayCopy(in, inOff, perso, (short) 0, n);
		persoLen = n;
		/* an error in the data: a status word */
		if (in[(short) (inOff + 5)] == (byte) 0xEE)
			ISOException.throwIt((short) 0x6A80);
		out[outOff] = (byte) inLen;
		Util.arrayCopyNonAtomic(in, inOff, out, (short) (outOff + 1), inLen);
		return (short) (inLen + 1);
	}

	public void process(APDU apdu) {
		if (selectingApplet())
			return;
		byte[] buf = apdu.getBuffer();
		short lc = apdu.setIncomingAndReceive();
		byte p1 = buf[ISO7816.OFFSET_P1], p2 = buf[ISO7816.OFFSET_P2];
		short d = ISO7816.OFFSET_CDATA, n = 0;
		GPRegistryEntry e;

		switch (buf[ISO7816.OFFSET_INS]) {
		case 0x30:
			buf[0] = GPSystem.getCardState();
			buf[1] = GPSystem.getCardContentState();
			n = 2;
			break;
		case 0x31:
			buf[0] = GPSystem.setCardContentState(p1) ? (byte) 1 : (byte) 0;
			buf[1] = GPSystem.getCardContentState();
			n = 2;
			break;
		case 0x32:
			e = entry(buf, d, lc);
			buf[0] = e.getState();
			e.getPrivileges(buf, (short) 1);
			buf[4] = e.isPrivileged(p2) ? (byte) 1 : (byte) 0;
			buf[5] = e.isAssociated(p1 == 1 ? new AID(SSD1, (short) 0, (byte) SSD1.length)
					: new AID(ISD, (short) 0, (byte) ISD.length)) ? (byte) 1 : (byte) 0;
			n = (short) (6 + e.getAID().getBytes(buf, (short) 6));
			break;
		case 0x33:
			e = entry(buf, d, lc);
			buf[0] = e.setState(p1) ? (byte) 1 : (byte) 0;
			buf[1] = e.getState();
			n = 2;
			break;
		case 0x34:
			buf[0] = GPSystem.lockCard() ? (byte) 1 : (byte) 0;
			buf[1] = GPSystem.getCardState();
			n = 2;
			break;
		case 0x35:
			buf[0] = GPSystem.terminateCard() ? (byte) 1 : (byte) 0;
			buf[1] = GPSystem.getCardState();
			n = 2;
			break;
		case 0x36:
			buf[0] = GPSystem.setATRHistBytes(buf, d, (byte) lc) ? (byte) 1 : (byte) 0;
			n = 1;
			break;
		case 0x37: {
			short info = Util.getShort(buf, ISO7816.OFFSET_P1);
			buf[0] = (byte) GPSystem.getCardInfoLength(info);
			n = GPSystem.getCardInfo(tmp, (short) 0, info);
			Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 1, n);
			n++;
			break;
		}
		case 0x50:
		case (byte) 0x82:
			n = GPSystem.getSecureChannel().processSecurity(apdu);
			apdu.setOutgoingAndSend(ISO7816.OFFSET_CDATA, n);
			return;
		case 0x3A: {
			SecureChannel sc = GPSystem.getSecureChannel();
			n = sc.unwrap(buf, (short) 0, (short) (5 + lc));
			Util.setShort(buf, n, ISO7816.SW_NO_ERROR);
			n = sc.wrap(buf, (short) 0, (short) (n + 2));
			break;
		}
		case 0x3B:
			buf[0] = GPSystem.getSecureChannel().getSecurityLevel();
			n = 1;
			break;
		case 0x3C:
			n = GPSystem.getSecureChannel().decryptData(buf, d, lc);
			Util.arrayCopyNonAtomic(buf, d, buf, (short) 0, n);
			break;
		case 0x3D:
			n = GPSystem.getSecureChannel().encryptData(buf, d, lc);
			Util.arrayCopyNonAtomic(buf, d, buf, (short) 0, n);
			break;
		case 0x3E:
			GPSystem.getSecureChannel().resetSecurity();
			break;
		case 0x3F:
			((SecureChannelx) GPSystem.getSecureChannel()).setSecurityLevel(p1);
			break;
		case 0x38:
			Util.arrayCopyNonAtomic(perso, (short) 0, buf, (short) 0, persoLen);
			n = persoLen;
			break;
		case 0x39:
			GPSystem.getRegistryEntry(null).registerService((short) 0x8011);
			break;
		case 0x40:
		case 0x41:
		case 0x42:
		case 0x43:
		case 0x44:
		case 0x45:
		case 0x46:
		case 0x47:
		case 0x48:
		case 0x49:
			n = cvm(buf, p1, p2, d, lc);
			break;
		case 0x4C: {
			short len = Util.getShort(buf, ISO7816.OFFSET_P1);
			HighUpdateArrayBuilder b = (HighUpdateArrayBuilder) GPSystem
					.getService(null, (short) 0xA101)
					.getServiceInterface(GPSystem.getRegistryEntry(null), (short) 0xA101, null, (short) 0, (short) 0);
			try {
				high = b.makeHighUpdateByteArray(len);
			} catch (NegativeArraySizeException x) {
				ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
			}
			if (lc > 0 && high.length > 0)
				Util.arrayCopy(buf, d, high, (short) 0, lc < high.length ? lc : (short) high.length);
			Util.setShort(buf, (short) 0, (short) high.length);
			buf[2] = high.length > 0 ? high[0] : 0;
			n = 3;
			break;
		}
		case 0x4D:
			n = service(buf, Util.getShort(buf, ISO7816.OFFSET_P1), d, lc);
			break;
		case 0x4E:
			GPSystem.getRegistryEntry(null).registerService(Util.getShort(buf, ISO7816.OFFSET_P1));
			break;
		case 0x4F:
			GPSystem.getRegistryEntry(null).deregisterService(Util.getShort(buf, ISO7816.OFFSET_P1));
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		apdu.setOutgoingAndSend((short) 0, n);
	}

	/* the state of a CVM at buf[off], 5 bytes */
	private static short state(CVM c, byte[] buf, short off) {
		buf[off] = c.isActive() ? (byte) 1 : (byte) 0;
		buf[(short) (off + 1)] = c.isSubmitted() ? (byte) 1 : (byte) 0;
		buf[(short) (off + 2)] = c.isVerified() ? (byte) 1 : (byte) 0;
		buf[(short) (off + 3)] = c.isBlocked() ? (byte) 1 : (byte) 0;
		buf[(short) (off + 4)] = c.getTriesRemaining();
		return (short) (off + 5);
	}

	private static byte bool(boolean b) {
		return b ? (byte) 1 : (byte) 0;
	}

	private short cvm(byte[] buf, byte id, byte p2, short d, short lc) {
		CVM c = GPSystem.getCVM(id);
		if (c == null)
			ISOException.throwIt((short) 0x6A88);
		byte ins = buf[ISO7816.OFFSET_INS];
		short n = 1;
		switch (ins) {
		case 0x40:
			n = 0;
			break;
		case 0x41:
			Util.setShort(buf, (short) 0, c.verify(buf, d, (byte) lc, p2));
			n = 2;
			break;
		case 0x42:
			buf[0] = bool(c.update(buf, d, (byte) lc, p2));
			break;
		case 0x43:
			buf[0] = bool(c.resetState());
			break;
		case 0x44:
			buf[0] = bool(c.blockState());
			break;
		case 0x45:
			buf[0] = bool(c.resetAndUnblockState());
			break;
		case 0x46:
			buf[0] = bool(c.setTryLimit(p2));
			break;
		case 0x47:
			JCSystem.beginTransaction();
			buf[0] = bool(c.update(buf, d, (byte) lc, p2));
			JCSystem.abortTransaction();
			break;
		case 0x48:
			JCSystem.beginTransaction();
			buf[0] = bool(c.setTryLimit(p2));
			JCSystem.commitTransaction();
			break;
		default:
			/* not a global array */
			Util.arrayCopy(buf, d, perso, (short) 0, lc);
			try {
				c.verify(perso, (short) 0, (byte) lc, CVM.FORMAT_ASCII);
			} catch (SecurityException x) {
				ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			}
			break;
		}
		return state(c, buf, n);
	}

	private short service(byte[] buf, short name, short d, short lc) {
		GlobalService g = GPSystem.getService(lc == 0 ? null : new AID(buf, d, (byte) lc), name);
		if (g == null)
			ISOException.throwIt((short) 0x6A88);
		Shareable s = g.getServiceInterface(GPSystem.getRegistryEntry(null), name, null, (short) 0, (short) 0);
		if (s instanceof HighUpdateArrayBuilder) {
			HighUpdateArrayBuilder b = (HighUpdateArrayBuilder) s;
			buf[0] = (byte) 0xA1;
			Util.setShort(buf, (short) 1, b.getHighUpdateMinimumUpdateProperty());
			buf[3] = (byte) b.makeHighUpdateBooleanArray((short) 2).length;
			buf[4] = (byte) b.makeHighUpdateByteArray((short) 5).length;
			buf[5] = (byte) b.makeHighUpdateShortArray((short) 3).length;
			buf[6] = (byte) b.makeHighUpdateObjectArray((short) 4).length;
			return 7;
		}
		if (s instanceof CVM) {
			buf[0] = 'C';
			return state((CVM) s, buf, (short) 1);
		}
		if (s instanceof Echo) {
			buf[0] = 'E';
			Util.setShort(buf, (short) 1, ((Echo) s).echo((short) 0x1234));
			return 3;
		}
		ISOException.throwIt((short) 0x6A83);
		return 0;
	}

	private static GPRegistryEntry entry(byte[] buf, short d, short lc) {
		GPRegistryEntry e = GPSystem.getRegistryEntry(lc == 0 ? null : new AID(buf, d, (byte) lc));
		if (e == null)
			ISOException.throwIt((short) 0x6A88);
		return e;
	}
}
