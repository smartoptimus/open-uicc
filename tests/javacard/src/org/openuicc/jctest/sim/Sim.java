// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.sim;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import sim.access.SIMSystem;
import sim.access.SIMView;
import sim.access.SIMViewException;
import sim.toolkit.EnvelopeHandler;
import sim.toolkit.EnvelopeResponseHandler;
import sim.toolkit.MEProfile;
import sim.toolkit.ProactiveHandler;
import sim.toolkit.ProactiveResponseHandler;
import sim.toolkit.ToolkitConstants;
import sim.toolkit.ToolkitException;
import sim.toolkit.ToolkitInterface;
import sim.toolkit.ToolkitRegistry;

/**
 * An applet of the SIM API for Java Card (3GPP TS 43.019) for the tests of
 * sim.toolkit and sim.access. Its constructor takes its ToolkitRegistry
 * entry before Applet.register(), as the examples of TS 43.019 do, with a
 * menu entry and events, and the SIMView. On each event it writes a record
 * to a log that the command '30' reads:
 *
 *   event, then what the event gives: the envelope tag and the length of the
 *   list, of a short message getTPUDLOffset() and getUserDataLength(), of a
 *   command packet getSecuredDataOffset(), getSecuredDataLength() and the
 *   first byte of the secured data; of a menu selection the item, the
 *   general result of DISPLAY TEXT, of GET INPUT its result and text; of a
 *   timer expiration the timer
 *
 * '31' works with the SIMView, whose current file is the MF at each
 * activation: the data are the number of FIDs to select first, the FIDs,
 * then the parameters of P1 (0 select, 1 select with the FCI, 2 status, 3
 * readBinary, 4 updateBinary, 5 readRecord, 6 updateRecord, 7 seek, 8
 * increase, 9 invalidate, 'A' rehabilitate; P2 a length), '32' with the registry
 * (P1: 0 setEvent, 1 clearEvent, 2 isEventSet, 3 setEventList, 4
 * allocateTimer, 5 releaseTimer, 6 requestPollInterval, 7 getPollInterval, 8
 * enableMenuEntry, 9 disableMenuEntry, 'A' changeMenuEntry, 'B'
 * initMenuEntry), '33' with MEProfile (P1: 0 check(byte), 1 check(short), 2
 * check(byte[]), 3 getValue, 4 copy), '34' asks for each system handler
 * outside processToolkit(), '35' throws ToolkitException.throwIt(P2) and
 * SIMViewException.throwIt(P2) as P1 says, '36' gives the results of the
 * constructor. An exception answers 64xx (SIMViewException xx), 66xx
 * (ToolkitException xx), 6Bxx (another CardRuntimeException), 6F01..6F03
 * (NullPointerException, ArrayIndexOutOfBoundsException, another).
 */
public class Sim extends Applet implements ToolkitInterface, ToolkitConstants {
	private static final byte[] MENU = { 'S', 'I', 'M', ' ', 't', 'e', 's', 't' };
	private static final byte[] HELLO = { 'H', 'e', 'l', 'l', 'o' };
	private static final byte[] NAME = { 'N', 'a', 'm', 'e', '?' };
	private static final byte[] REPLY = { (byte) 0xCA, (byte) 0xFE };
	/* the user data that asks for the answer with SW1_RP_ERROR */
	private static final byte RP_ERROR = (byte) 0x9E;
	private static final byte ASK_ERROR = (byte) 0xEE;

	private final byte[] log = new byte[200];
	private short logLen;
	private final byte[] tmp = new byte[64];
	private final byte[] built = new byte[8];
	private final ToolkitRegistry reg;
	private final SIMView view;
	private byte item;

	private Sim() {
		/* before register(): the entry of the applet being installed */
		reg = ToolkitRegistry.getEntry();
		built[0] = reg == ToolkitRegistry.getEntry() ? (byte) 1 : (byte) 0;
		item = reg.initMenuEntry(MENU, (short) 0, (short) MENU.length, PRO_CMD_DISPLAY_TEXT, false, (byte) 0,
				(short) 0);
		built[1] = item;
		reg.setEvent(EVENT_UNFORMATTED_SMS_PP_ENV);
		reg.setEvent(EVENT_FORMATTED_SMS_PP_ENV);
		reg.setEvent(EVENT_PROFILE_DOWNLOAD);
		try {
			reg.setEvent(EVENT_MENU_SELECTION);
		} catch (ToolkitException e) {
			built[2] = (byte) e.getReason();
		}
		view = SIMSystem.getTheSIMView();
		built[3] = view == SIMSystem.getTheSIMView() ? (byte) 1 : (byte) 0;
		register();
	}

	public static void install(byte[] b, short o, byte l) {
		new Sim();
	}

	private void put(byte b) {
		if (logLen < log.length)
			log[logLen++] = b;
	}

	private void putShort(short s) {
		put((byte) (s >> 8));
		put((byte) s);
	}

	/* a ToolkitException as its reason with b8 set */
	private void putReason(ToolkitException e) {
		putShort((short) (e.getReason() | (short) 0x8000));
	}

	public void processToolkit(byte event) throws ToolkitException {
		put(event);
		switch (event) {
		case EVENT_UNFORMATTED_SMS_PP_ENV:
			sms(false);
			break;
		case EVENT_FORMATTED_SMS_PP_ENV:
			sms(true);
			break;
		case EVENT_MENU_SELECTION:
			menu();
			break;
		case EVENT_TIMER_EXPIRATION: {
			EnvelopeHandler eh = EnvelopeHandler.getTheHandler();
			if (eh.findTLV(TAG_TIMER_IDENTIFIER, (byte) 1) != TLV_NOT_FOUND)
				put(eh.getValueByte((short) 0));
			break;
		}
		case EVENT_PROFILE_DOWNLOAD:
			put(MEProfile.check((byte) 0) ? (byte) 1 : (byte) 0);
			break;
		default:
			break;
		}
	}

	private void sms(boolean formatted) {
		EnvelopeHandler eh = EnvelopeHandler.getTheHandler();
		put(eh.getEnvelopeTag());
		put((byte) eh.getLength());
		if (formatted) {
			try {
				short off = eh.getSecuredDataOffset();
				short len = eh.getSecuredDataLength();
				putShort(off);
				putShort(len);
				put(len > 0 ? eh.getValueByte(off) : (byte) 0);
			} catch (ToolkitException e) {
				putReason(e);
			}
			return;
		}
		boolean error = false;
		try {
			short off = eh.getTPUDLOffset();
			short udl = eh.getUserDataLength();
			putShort(off);
			putShort(udl);
			error = udl > 0 && eh.getValueByte((short) (off + 1)) == ASK_ERROR;
		} catch (ToolkitException e) {
			putReason(e);
		}
		EnvelopeResponseHandler erh = EnvelopeResponseHandler.getTheHandler();
		erh.appendArray(REPLY, (short) 0, (short) REPLY.length);
		erh.post(error ? RP_ERROR : (byte) 0x9F);
		/* the handler is gone after post() */
		try {
			EnvelopeResponseHandler.getTheHandler();
			put((byte) 0);
		} catch (ToolkitException e) {
			putReason(e);
		}
	}

	private void menu() {
		EnvelopeHandler eh = EnvelopeHandler.getTheHandler();
		put(eh.getItemIdentifier());
		ProactiveHandler ph = ProactiveHandler.getTheHandler();
		ph.initDisplayText((byte) 0x80, DCS_8_BIT_DATA, HELLO, (short) 0, (short) HELLO.length);
		put(ph.send());
		ph.init(PRO_CMD_GET_INPUT, (byte) 0x00, DEV_ID_ME);
		ph.appendTLV(TAG_TEXT_STRING, DCS_8_BIT_DATA, NAME, (short) 0, (short) NAME.length);
		tmp[0] = 1;
		tmp[1] = 8;
		ph.appendTLV(TAG_RESPONSE_LENGTH, tmp, (short) 0, (short) 2);
		put(ph.send());
		ProactiveResponseHandler prh = ProactiveResponseHandler.getTheHandler();
		put(prh.getGeneralResult());
		short n = prh.getTextStringLength();
		put((byte) n);
		put(prh.getTextStringCodingScheme());
		short end = prh.copyTextString(tmp, (short) 0);
		for (short i = 0; i < end; i++)
			put(tmp[i]);
	}

	public void process(APDU apdu) {
		byte[] buf = apdu.getBuffer();
		if (selectingApplet())
			return;
		if (buf[ISO7816.OFFSET_CLA] != (byte) 0x80)
			ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
		short lc = apdu.setIncomingAndReceive();
		short out = 0;
		try {
			switch (buf[ISO7816.OFFSET_INS]) {
			case 0x30:
				out = Util.arrayCopyNonAtomic(log, (short) 0, buf, (short) 0, logLen);
				logLen = 0;
				break;
			case 0x31:
				out = file(buf, lc);
				break;
			case 0x32:
				out = registry(buf, lc);
				break;
			case 0x33:
				out = profile(buf, lc);
				break;
			case 0x34:
				out = handlers(buf);
				break;
			case 0x35:
				if (buf[ISO7816.OFFSET_P1] == 0)
					ToolkitException.throwIt(buf[ISO7816.OFFSET_P2]);
				SIMViewException.throwIt(buf[ISO7816.OFFSET_P2]);
				break;
			case 0x36:
				out = Util.arrayCopyNonAtomic(built, (short) 0, buf, (short) 0, (short) 4);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
			}
		} catch (SIMViewException e) {
			ISOException.throwIt((short) (0x6400 | e.getReason()));
		} catch (ToolkitException e) {
			ISOException.throwIt((short) (0x6600 | e.getReason()));
		} catch (ISOException e) {
			throw e;
		} catch (CardRuntimeException e) {
			ISOException.throwIt((short) (0x6B00 | e.getReason()));
		} catch (NullPointerException e) {
			ISOException.throwIt((short) 0x6F01);
		} catch (ArrayIndexOutOfBoundsException e) {
			ISOException.throwIt((short) 0x6F02);
		} catch (RuntimeException e) {
			ISOException.throwIt((short) 0x6F03);
		}
		apdu.setOutgoingAndSend((short) 0, out);
	}

	/* the SIMView: the FIDs to select, then the parameters */
	private short file(byte[] buf, short lc) {
		short d = ISO7816.OFFSET_CDATA;
		byte p2 = buf[ISO7816.OFFSET_P2];
		short fids = buf[d++];
		lc--;
		for (short i = 0; i < fids; i++) {
			view.select(Util.getShort(buf, d));
			d += 2;
			lc -= 2;
		}
		switch (buf[ISO7816.OFFSET_P1]) {
		case 0:
			view.select(Util.getShort(buf, d));
			return 0;
		case 1:
			return view.select(Util.getShort(buf, d), tmp, (short) 0, p2) == 0 ? 0 : copy(buf, p2);
		case 2:
			return copy(buf, view.status(tmp, (short) 0, p2));
		case 3:
			return copy(buf, view.readBinary(Util.getShort(buf, d), tmp, (short) 0, p2));
		case 4:
			Util.arrayCopyNonAtomic(buf, (short) (d + 2), tmp, (short) 0, (short) (lc - 2));
			view.updateBinary(Util.getShort(buf, d), tmp, (short) 0, (short) (lc - 2));
			return 0;
		case 5:
			return copy(buf, view.readRecord((short) (buf[d] & 0xFF), buf[(short) (d + 1)], buf[(short) (d + 2)],
					tmp, (short) 0, p2));
		case 6:
			Util.arrayCopyNonAtomic(buf, (short) (d + 3), tmp, (short) 0, (short) (lc - 3));
			view.updateRecord((short) (buf[d] & 0xFF), buf[(short) (d + 1)], buf[(short) (d + 2)], tmp, (short) 0,
					(short) (lc - 3));
			return 0;
		case 7:
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
			buf[0] = (byte) view.seek(p2, tmp, (short) 0, lc);
			return 1;
		case 8:
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, (short) 3);
			return copy(buf, view.increase(tmp, (short) 0, tmp, (short) 3));
		case 9:
			view.invalidate();
			return 0;
		case 0x0A:
			view.rehabilitate();
			return 0;
		default:
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return 0;
		}
	}

	/* the first n bytes of tmp as the answer (after increase from 3) */
	private short copy(byte[] buf, short n) {
		if (buf[ISO7816.OFFSET_INS] == 0x31 && buf[ISO7816.OFFSET_P1] == 8)
			return Util.arrayCopyNonAtomic(tmp, (short) 3, buf, (short) 0, n);
		return Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 0, n);
	}

	private short registry(byte[] buf, short lc) {
		short d = ISO7816.OFFSET_CDATA;
		byte p2 = buf[ISO7816.OFFSET_P2];
		switch (buf[ISO7816.OFFSET_P1]) {
		case 0:
			reg.setEvent(p2);
			return 0;
		case 1:
			reg.clearEvent(p2);
			return 0;
		case 2:
			buf[0] = reg.isEventSet(p2) ? (byte) 1 : (byte) 0;
			return 1;
		case 3:
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
			reg.setEventList(tmp, (short) 0, lc);
			return 0;
		case 4:
			buf[0] = reg.allocateTimer();
			return 1;
		case 5:
			reg.releaseTimer(p2);
			return 0;
		case 6:
			reg.requestPollInterval(Util.getShort(buf, d));
			return 0;
		case 7:
			Util.setShort(buf, (short) 0, reg.getPollInterval());
			return 2;
		case 8:
			reg.enableMenuEntry(p2);
			return 0;
		case 9:
			reg.disableMenuEntry(p2);
			return 0;
		case 0x0A:
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
			reg.changeMenuEntry(p2, tmp, (short) 0, lc, PRO_CMD_DISPLAY_TEXT, false, (byte) 0, (short) 0);
			return 0;
		case 0x0B:
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
			buf[0] = reg.initMenuEntry(tmp, (short) 0, lc, PRO_CMD_DISPLAY_TEXT, false, (byte) 0, (short) 0);
			return 1;
		default:
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return 0;
		}
	}

	private short profile(byte[] buf, short lc) {
		short d = ISO7816.OFFSET_CDATA;
		switch (buf[ISO7816.OFFSET_P1]) {
		case 0:
			buf[0] = MEProfile.check(buf[ISO7816.OFFSET_P2]) ? (byte) 1 : (byte) 0;
			return 1;
		case 1:
			buf[0] = MEProfile.check(Util.getShort(buf, d)) ? (byte) 1 : (byte) 0;
			return 1;
		case 2:
			Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
			buf[0] = MEProfile.check(tmp, (short) 0, lc) ? (byte) 1 : (byte) 0;
			return 1;
		case 3:
			Util.setShort(buf, (short) 0,
					MEProfile.getValue(Util.getShort(buf, d), Util.getShort(buf, (short) (d + 2))));
			return 2;
		case 4:
			return copy(buf, (short) (MEProfile.copy(Util.getShort(buf, d), tmp, (short) 0,
					Util.getShort(buf, (short) (d + 2)))));
		default:
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return 0;
		}
	}

	/* each system handler outside processToolkit(): its exception */
	private short handlers(byte[] buf) {
		short n = 0;
		for (byte i = 0; i < 4; i++) {
			try {
				switch (i) {
				case 0:
					ProactiveHandler.getTheHandler();
					break;
				case 1:
					ProactiveResponseHandler.getTheHandler();
					break;
				case 2:
					EnvelopeHandler.getTheHandler();
					break;
				default:
					EnvelopeResponseHandler.getTheHandler();
					break;
				}
				buf[n++] = 0;
			} catch (ToolkitException e) {
				buf[n++] = (byte) e.getReason();
			}
		}
		return n;
	}
}
