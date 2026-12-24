// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.toolkit;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.toolkit.EnvelopeHandler;
import uicc.toolkit.EnvelopeHandlerSystem;
import uicc.toolkit.EnvelopeResponseHandler;
import uicc.toolkit.EnvelopeResponseHandlerSystem;
import uicc.toolkit.ProactiveHandler;
import uicc.toolkit.ProactiveHandlerSystem;
import uicc.toolkit.ProactiveResponseHandler;
import uicc.toolkit.ProactiveResponseHandlerSystem;
import uicc.toolkit.TerminalProfile;
import uicc.system.TerminalCapabilityHandler;
import uicc.system.UICCSystemException;
import uicc.toolkit.BERTLVViewHandler;
import uicc.suspendresume.SuspendException;
import uicc.suspendresume.SuspendMechanism;
import uicc.suspendresume.SuspendUtil;
import uicc.toolkit.ToolkitConstants;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;
import uicc.toolkit.ToolkitRegistrySystem;

/**
 * A toolkit applet of ETSI TS 102 241 for the tests of the CAT Runtime
 * Environment: it registers a menu entry and events at its installation,
 * and on each event writes a record to a log that the command '70' reads:
 *
 *   event (2), then what the event gives: the item identifier of a menu
 *   selection, the tag of the envelope, the results of the proactive
 *   commands sent, the text of GET INPUT
 *
 * The other commands (INS '71' to '73', clear of the CAT commands) work on
 * the registry and the handlers outside processToolkit(); an exception
 * answers 66xx (ToolkitException xx), 6Bxx (other CardRuntimeException
 * xx), 6F01..6F04 (NullPointerException, ArrayIndexOutOfBoundsException,
 * ClassCastException, SecurityException), 67xx UICCSystemException; '74'
 * calls TerminalProfile, '75' TerminalCapabilityHandler, '77' to '79' the
 * suspension (SuspendMechanism, transient memory, SuspendUtil; 68xx
 * SuspendException). '72' sets what the applet does
 * on a menu selection (P1: 0 DISPLAY TEXT, 1 DISPLAY TEXT and GET INPUT, 2
 * a system command, 3 a TIMER MANAGEMENT of a timer it does not own, 4
 * send twice in a transaction, 5 an exception).
 */
public class Toolkit extends Applet implements ToolkitInterface, ToolkitConstants, SuspendMechanism {
	private static final byte[] MENU = { 'O', 'p', 'e', 'n', 'U', 'I', 'C', 'C' };
	private static final byte[] HELLO = { 'H', 'e', 'l', 'l', 'o' };
	private static final byte[] PIN = { 'P', 'I', 'N', '?' };

	private final byte[] log = new byte[200];
	private short logLen;
	private byte mode;
	private byte item;
	private final byte[] tmp = new byte[64];
	private final short[] events = new short[4];
	private byte suspendMode;
	private short suspendReply = (short) 0x0105;
	private final byte[] reset = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_RESET);
	private final byte[] deselect = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);

	private Toolkit() {
		register();
		ToolkitRegistry reg = ToolkitRegistrySystem.getEntry();
		item = reg.initMenuEntry(MENU, (short) 0, (short) MENU.length, (byte) 0, false, (byte) 0, (short) 0);
		reg.setEvent(EVENT_PROFILE_DOWNLOAD);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_USER_ACTIVITY);
		reg.setEvent(EVENT_UNRECOGNIZED_ENVELOPE);
	}

	public static void install(byte[] b, short o, byte l) {
		new Toolkit();
	}

	public Shareable getShareableInterfaceObject(AID client, byte parameter) {
		if (client == null && parameter == (byte) 1)
			return this;
		return null;
	}

	private void put(byte b) {
		if (logLen < log.length)
			log[logLen++] = b;
	}

	private void putShort(short s) {
		put((byte) (s >> 8));
		put((byte) s);
	}

	public void processToolkit(short event) {
		putShort(event);
		switch (event) {
		case EVENT_MENU_SELECTION:
			menu();
			break;
		case EVENT_EVENT_DOWNLOAD_USER_ACTIVITY: {
			EnvelopeHandler eh = EnvelopeHandlerSystem.getTheHandler();
			put(eh.getTag());
			put((byte) eh.getLength());
			break;
		}
		case EVENT_UNRECOGNIZED_ENVELOPE: {
			EnvelopeHandler eh = EnvelopeHandlerSystem.getTheHandler();
			put(eh.getTag());
			EnvelopeResponseHandler erh = EnvelopeResponseHandlerSystem.getTheHandler();
			erh.appendTLV((byte) 0x81, (byte) 0x42);
			erh.post(true);
			/* the handler is gone after post() */
			try {
				erh.post(true);
			} catch (ToolkitException e) {
				put((byte) e.getReason());
			}
			break;
		}
		case EVENT_TIMER_EXPIRATION: {
			EnvelopeHandler eh = EnvelopeHandlerSystem.getTheHandler();
			if (eh.findTLV(TAG_TIMER_IDENTIFIER, (byte) 1) != TLV_NOT_FOUND)
				put(eh.getValueByte((short) 0));
			break;
		}
		default:
			break;
		}
	}

	/* SuspendMechanism: the calls go to the log as events 0100 to 0102 */
	public short suspendRequest(byte minUnit, short minValue, byte maxUnit, short maxValue) {
		putShort((short) 0x0100);
		put(minUnit);
		put((byte) minValue);
		put(maxUnit);
		put((byte) maxValue);
		if (suspendMode == 1)
			return (short) -1;
		if (suspendMode == 2)
			ISOException.throwIt((short) 0x6F00);
		return suspendReply;
	}

	public void suspendOperation(byte unit, short value) {
		putShort((short) 0x0101);
		put(unit);
		put((byte) value);
	}

	public void resumeIndication() {
		putShort((short) 0x0102);
	}

	private void menu() {
		EnvelopeHandler eh = EnvelopeHandlerSystem.getTheHandler();
		put(eh.getItemIdentifier());
		ProactiveHandler ph = ProactiveHandlerSystem.getTheHandler();
		try {
			switch (mode) {
			case 2:
				/* a system proactive command is refused */
				ph.init((byte) 0x25, (byte) 0, DEV_ID_TERMINAL);
				ph.send();
				return;
			case 3:
				/* a timer that is not allocated to the applet */
				ph.init(PRO_CMD_TIMER_MANAGEMENT, (byte) 0, DEV_ID_TERMINAL);
				ph.appendTLV((byte) (TAG_TIMER_IDENTIFIER | TAG_SET_CR), (byte) 8);
				ph.send();
				return;
			case 5:
				ISOException.throwIt((short) 0x6A82);
				return;
			default:
				break;
			}
			if (mode == 4)
				JCSystem.beginTransaction();
			ph.initDisplayText((byte) 0x80, (byte) 0x04, HELLO, (short) 0, (short) HELLO.length);
			put(ph.send());
			/* a transaction is aborted by send() */
			put(JCSystem.getTransactionDepth());
			ProactiveResponseHandler prh = ProactiveResponseHandlerSystem.getTheHandler();
			put(prh.getGeneralResult());
			put((byte) prh.getLength());
			if (mode == 1) {
				ph.initGetInput((byte) 0, (byte) 0x04, PIN, (short) 0, (short) PIN.length, (short) 1, (short) 8);
				put(ph.send());
				short n = prh.getTextStringLength();
				put((byte) n);
				put(prh.getTextStringCodingScheme());
				short end = prh.copyTextString(tmp, (short) 0);
				Util.arrayCopyNonAtomic(tmp, (short) 0, log, logLen, end);
				logLen += end;
			}
		} catch (ToolkitException e) {
			put((byte) 0xEE);
			put((byte) e.getReason());
		}
	}

	public void process(APDU apdu) {
		if (selectingApplet())
			return;
		byte[] buf = apdu.getBuffer();
		short lc = apdu.setIncomingAndReceive();
		short n = 0;
		try {
			n = run(buf, buf[ISO7816.OFFSET_INS], buf[ISO7816.OFFSET_P1], buf[ISO7816.OFFSET_P2],
					ISO7816.OFFSET_CDATA, lc);
		} catch (ToolkitException e) {
			ISOException.throwIt((short) (0x6600 | (e.getReason() & 0xFF)));
		} catch (SuspendException e) {
			ISOException.throwIt((short) (0x6800 | (e.getReason() & 0xFF)));
		} catch (UICCSystemException e) {
			ISOException.throwIt((short) (0x6700 | (e.getReason() & 0xFF)));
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
		}
		apdu.setOutgoingAndSend((short) 0, n);
	}

	private short run(byte[] buf, byte ins, byte p1, byte p2, short d, short lc) {
		ToolkitRegistry reg = ToolkitRegistrySystem.getEntry();
		short s = Util.getShort(buf, d);
		switch (ins) {
		case 0x70:
			/* the log, cleared */
			Util.arrayCopyNonAtomic(log, (short) 0, buf, (short) 0, logLen);
			s = logLen;
			logLen = 0;
			return s;
		case 0x71:
			switch (p1) {
			case 0:
				reg.setEvent(s);
				return 0;
			case 1:
				reg.clearEvent(s);
				return 0;
			case 2:
				buf[0] = reg.isEventSet(s) ? (byte) 1 : (byte) 0;
				return 1;
			case 3:
				reg.disableMenuEntry(buf[d]);
				return 0;
			case 4:
				reg.enableMenuEntry(buf[d]);
				return 0;
			case 5:
				/* data: item identifier, text */
				reg.changeMenuEntry(buf[d], buf, (short) (d + 1), (short) (lc - 1), (byte) 0, true, (byte) 0,
						(short) 0);
				return 0;
			case 6:
				buf[0] = reg.initMenuEntry(buf, d, lc, (byte) 0, false, (byte) 0, (short) 0);
				return 1;
			case 7:
				buf[0] = reg.allocateTimer();
				return 1;
			case 8:
				reg.releaseTimer(buf[d]);
				return 0;
			case 9:
				reg.requestPollInterval(s);
				return 0;
			case 10:
				Util.setShort(buf, (short) 0, reg.getPollInterval());
				return 2;
			case 11:
				buf[0] = reg.allocateServiceIdentifier();
				return 1;
			case 12:
				reg.releaseServiceIdentifier(buf[d]);
				return 0;
			case 13:
				/* data: the value of a File List, P2 the length of an
				 * AID that follows it */
				if (p2 == 0)
					reg.registerFileEvent(s == 0 ? EVENT_EXTERNAL_FILE_UPDATE : EVENT_REMOTE_FILE_UPDATE, buf,
							(short) (d + 2), (short) (lc - 2), null, (short) 0, (byte) 0);
				else
					reg.registerFileEvent(s == 0 ? EVENT_EXTERNAL_FILE_UPDATE : EVENT_REMOTE_FILE_UPDATE, buf,
							(short) (d + 2), (short) (lc - 2 - p2), buf, (short) (d + lc - p2), p2);
				return 0;
			case 14:
				reg.deregisterFileEvent(s == 0 ? EVENT_EXTERNAL_FILE_UPDATE : EVENT_REMOTE_FILE_UPDATE, buf,
						(short) (d + 2), (short) (lc - 2), null, (short) 0, (byte) 0);
				return 0;
			case 15: {
				/* data: events */
				short k = (short) (lc / 2);
				for (short i = 0; i < k && i < (short) events.length; i++)
					events[i] = Util.getShort(buf, (short) (d + 2 * i));
				reg.setEventList(events, (short) 0, k);
				return 0;
			}
			case 16:
				reg.setMenuEntryTextAttribute(buf[d], buf, (short) (d + 1), (short) (lc - 1));
				return 0;
			case 17:
				buf[0] = ToolkitRegistrySystem.isPrioritizedProactiveHandlerAvailableEventSet() ? (byte) 1
						: (byte) 0;
				return 1;
			case 18:
				buf[0] = item;
				return 1;
			case 19:
				/* data: item identifier, icon qualifier, icon, text */
				reg.changeMenuEntry(buf[d], buf, (short) (d + 3), (short) (lc - 3), (byte) 0, false, buf[(short) (d + 1)],
						(short) (buf[(short) (d + 2)] & 0xFF));
				return 0;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			}
			return 0;
		case 0x72:
			mode = p1;
			return 0;
		case 0x74:
			/* TerminalProfile */
			switch (p1) {
			case 0:
				buf[0] = TerminalProfile.check(p2) ? (byte) 1 : (byte) 0;
				return 1;
			case 1:
				buf[0] = TerminalProfile.check(s) ? (byte) 1 : (byte) 0;
				return 1;
			case 2:
				buf[0] = TerminalProfile.check(buf, d, lc) ? (byte) 1 : (byte) 0;
				return 1;
			case 3:
				Util.setShort(buf, (short) 0, TerminalProfile.getValue(s, Util.getShort(buf, (short) (d + 2))));
				return 2;
			default:
				return (short) (TerminalProfile.copy(s, buf, (short) 0, p2));
			}
		case 0x79:
			/* the answer to suspendRequest(): P1 0 the duration of the data,
			 * 1 SUSPEND_REQUEST_REJECTED, 2 an exception */
			suspendMode = p1;
			if (lc >= 2)
				suspendReply = s;
			return 0;
		case 0x77:
			/* P1 0: set the CLEAR_ON_RESET and CLEAR_ON_DESELECT bytes to
			 * P2; 1: read them */
			if (p1 == 0) {
				reset[0] = p2;
				deselect[0] = p2;
				return 0;
			}
			buf[0] = reset[0];
			buf[1] = deselect[0];
			return 2;
		case 0x78:
			/* SuspendUtil: P1 0 timeCompare(unit1, value1 (2), operation
			 * (2), unit2, value2 (2)), 1 timeToSeconds(unit, value (2)), 2
			 * secondsToTime(data) */
			switch (p1) {
			case 0:
				buf[0] = SuspendUtil.timeCompare(buf[d], Util.getShort(buf, (short) (d + 1)),
						Util.getShort(buf, (short) (d + 3)), buf[(short) (d + 5)],
						Util.getShort(buf, (short) (d + 6))) ? (byte) 1 : (byte) 0;
				return 1;
			case 1: {
				short end = SuspendUtil.timeToSeconds(buf[d], Util.getShort(buf, (short) (d + 1)), tmp, (short) 0);
				Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 0, end);
				return end;
			}
			default:
				Util.setShort(buf, (short) 0, SuspendUtil.secondsToTime(buf, d, lc));
				return 2;
			}
		case 0x75: {
			/* TerminalCapabilityHandler: tag, length, the first TLV of tag P1
			 * and its value */
			BERTLVViewHandler h = TerminalCapabilityHandler.getTheHandler();
			tmp[0] = h.getTag();
			tmp[1] = (byte) h.getLength();
			tmp[2] = h.findTLV(p1, (byte) 1);
			short n = 3;
			if (tmp[2] != TLV_NOT_FOUND)
				n = h.copyValue((short) 0, tmp, (short) 3, h.getValueLength());
			Util.arrayCopyNonAtomic(tmp, (short) 0, buf, (short) 0, n);
			return n;
		}
		case 0x73:
			/* the system handlers outside processToolkit() */
			switch (p1) {
			case 0:
				ProactiveHandlerSystem.getTheHandler();
				break;
			case 1:
				ProactiveResponseHandlerSystem.getTheHandler();
				break;
			case 2:
				EnvelopeHandlerSystem.getTheHandler();
				break;
			default:
				EnvelopeResponseHandlerSystem.getTheHandler();
				break;
			}
			return 0;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		return 0;
	}
}
