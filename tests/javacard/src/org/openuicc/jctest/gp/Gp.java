// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.gp;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import org.globalplatform.GPRegistryEntry;
import org.globalplatform.GPSystem;
import org.globalplatform.Personalization;

/**
 * The GlobalPlatform Card API (org.globalplatform): GPSystem and
 * GPRegistryEntry in commands, and the personalization data of its
 * Security Domain through Personalization.processData(), which answers
 * with the command it got, its length first, and keeps it for '58'.
 *
 *   50: card state, content state
 *   51 P1: setCardContentState(P1), then the content state
 *   52 P2 [AID]: getRegistryEntry() (the own one without AID): state,
 *      privileges, isPrivileged(P2), isAssociated(ISD), the AID; 6A88 null
 *   53 P1 [AID]: setState(P1) of the entry
 *   54: lockCard(); 55: terminateCard()
 *   56 [bytes]: setATRHistBytes()
 *   57 P1P2: getCardInfoLength(), getCardInfo() of info P1P2
 *   58: the last personalization data
 *   59: registerService() of the own entry
 */
public class Gp extends Applet implements Personalization {
	private static final byte[] ISD = { (byte) 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00 };
	private final byte[] perso = new byte[64];
	private short persoLen;
	private final byte[] tmp = JCSystem.makeTransientByteArray((short) 64, JCSystem.CLEAR_ON_DESELECT);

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
		case 0x50:
			buf[0] = GPSystem.getCardState();
			buf[1] = GPSystem.getCardContentState();
			n = 2;
			break;
		case 0x51:
			buf[0] = GPSystem.setCardContentState(p1) ? (byte) 1 : (byte) 0;
			buf[1] = GPSystem.getCardContentState();
			n = 2;
			break;
		case 0x52:
			e = entry(buf, d, lc);
			buf[0] = e.getState();
			e.getPrivileges(buf, (short) 1);
			buf[4] = e.isPrivileged(p2) ? (byte) 1 : (byte) 0;
			buf[5] = e.isAssociated(new AID(ISD, (short) 0, (byte) ISD.length)) ? (byte) 1 : (byte) 0;
			n = (short) (6 + e.getAID().getBytes(buf, (short) 6));
			break;
		case 0x53:
			e = entry(buf, d, lc);
			buf[0] = e.setState(p1) ? (byte) 1 : (byte) 0;
			buf[1] = e.getState();
			n = 2;
			break;
		case 0x54:
			buf[0] = GPSystem.lockCard() ? (byte) 1 : (byte) 0;
			buf[1] = GPSystem.getCardState();
			n = 2;
			break;
		case 0x55:
			buf[0] = GPSystem.terminateCard() ? (byte) 1 : (byte) 0;
			buf[1] = GPSystem.getCardState();
			n = 2;
			break;
		case 0x56:
			buf[0] = GPSystem.setATRHistBytes(buf, d, (byte) lc) ? (byte) 1 : (byte) 0;
			n = 1;
			break;
		case 0x57: {
			short info = Util.getShort(buf, ISO7816.OFFSET_P1);
			buf[0] = (byte) GPSystem.getCardInfoLength(info);
			n = GPSystem.getCardInfo(tmp, (short) 0, info);
			Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 1, n);
			n++;
			break;
		}
		case 0x58:
			Util.arrayCopyNonAtomic(perso, (short) 0, buf, (short) 0, persoLen);
			n = persoLen;
			break;
		case 0x59:
			GPSystem.getRegistryEntry(null).registerService((short) 0x8011);
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		apdu.setOutgoingAndSend((short) 0, n);
	}

	private static GPRegistryEntry entry(byte[] buf, short d, short lc) {
		GPRegistryEntry e = GPSystem.getRegistryEntry(lc == 0 ? null : new AID(buf, d, (byte) lc));
		if (e == null)
			ISOException.throwIt((short) 0x6A88);
		return e;
	}
}
