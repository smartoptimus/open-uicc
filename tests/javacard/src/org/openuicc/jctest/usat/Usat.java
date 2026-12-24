// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.usat;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import javacard.framework.Util;
import uicc.toolkit.EnvelopeResponseHandler;
import uicc.toolkit.EnvelopeResponseHandlerSystem;
import uicc.toolkit.ToolkitException;
import uicc.toolkit.ToolkitInterface;
import uicc.toolkit.ToolkitRegistry;
import uicc.toolkit.ToolkitRegistrySystem;
import uicc.usim.geolocation.GeoLocation;
import uicc.usim.geolocation.GeoLocationBuilder;
import uicc.usim.geolocation.GeoLocationEventListener;
import uicc.usim.geolocation.GeoLocationException;
import uicc.usim.geolocation.GeoLocationInfo;
import uicc.usim.suci.SUCICalculator;
import uicc.usim.suci.SUCIException;
import uicc.usim.suci.SUCIRegistry;
import uicc.usim.toolkit.ToolkitConstants;
import uicc.usim.toolkit.USATEnvelopeHandler;
import uicc.usim.toolkit.USATEnvelopeHandlerSystem;

/**
 * A toolkit applet of 3GPP TS 31.130: it registers the (U)SAT events at its
 * installation (its TAR comes with INSTALL) and on each event keeps a
 * record that the command '30' reads:
 *
 *   event (2), the BER tag of the envelope, then the result of each method
 *   of the USATEnvelopeHandler (getTPUDLOffset, getUserDataLength,
 *   getShortMessageOffset, getShortMessageLength, getSecuredDataOffset,
 *   getSecuredDataLength; 2 bytes, '8Rxx'... '80' and the reason of a
 *   ToolkitException), the first 8 bytes of the secured data or of the
 *   short message
 *
 * On a short message, Cell Broadcast message or USSD string it posts
 * 'BEEF' when the EnvelopeResponseHandler is there. '31' asks for the
 * handler outside a trigger: '66xx' with the reason.
 *
 * The applet is a SUCICalculator of uicc.usim.suci: '32' registers it to
 * the USIM (with the AID of the data, if any), '33' deregisters it, '34' P1
 * sets what getSUCI() does (0: the SUCI 'A1' with the null scheme, 1: an
 * exception, 2: a length past the buffer). Status words '69xx'
 * SUCIException, '6Bxx' another CardRuntimeException, '6F01'
 * NullPointerException.
 *
 * uicc.usim.geolocation: '35' P1 sets a parameter of its GeoLocation (0
 * horizontal accuracy, 1 vertical coordinate, 2 velocity, 3 GAD shapes, 4
 * NMEA sentences, 5 maximum response time: P2; 6 the icon: the data, 2
 * bytes; 7 the alpha identifier: the data, none without), '6Axx'
 * GeoLocationException. On EVENT_DOWNLOAD_USER_ACTIVITY it asks for the
 * location; the log: event, '0000' or the status word of the exception.
 * The listener logs '0000', then getLatitude, getLongitude, getAltitude,
 * getVelocity of each field (4 bytes, 'EEEE00xx' for a GeoLocationException
 * xx), the length of getResponseBuffer and its first 4 bytes.
 */
public class Usat extends Applet
		implements ToolkitInterface, ToolkitConstants, SUCICalculator, GeoLocationEventListener {
	/* SUCI: IMSI, MCC 001 MNC 01, routing indicator 0, null scheme, MSIN */
	private static final byte[] SUCI = { (byte) 0xA1, 0x0D, 0x01, 0x00, (byte) 0xF1, 0x10, (byte) 0xFF, (byte) 0xFF,
			0x00, 0x00, 0x21, 0x43, 0x65, (byte) 0x87, (byte) 0xF9 };
	private byte suciMode;
	private static final byte[] BEEF = { (byte) 0xBE, (byte) 0xEF };
	private final byte[] log = new byte[64];
	private final byte[] tmp = new byte[64];
	private final GeoLocation geo;
	private short logLen;

	private Usat() {
		register();
		ToolkitRegistry reg = ToolkitRegistrySystem.getEntry();
		reg.setEvent(EVENT_FORMATTED_SMS_PP_ENV);
		reg.setEvent(EVENT_UNFORMATTED_SMS_PP_ENV);
		reg.setEvent(EVENT_FORMATTED_SMS_CB);
		reg.setEvent(EVENT_UNFORMATTED_SMS_CB);
		reg.setEvent(EVENT_FORMATTED_USSD);
		reg.setEvent(EVENT_UNFORMATTED_USSD);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_NETWORK_REJECTION);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_CSG_CELL_SELECTION_EVENT);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_DATA_CONNECTION_STATUS_CHANGE);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_CAG_CELL_SELECTION);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_IMS_REGISTRATION);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_INCOMING_IMS_DATA);
		reg.setEvent(EVENT_EVENT_DOWNLOAD_USER_ACTIVITY);
		geo = GeoLocationBuilder.buildGeoLocation();
	}

	public static void install(byte[] b, short o, byte l) {
		new Usat();
	}

	public short getSUCI(byte[] buffer, short off, short len) {
		if (suciMode == 1)
			throw new ArithmeticException();
		if (suciMode == 2)
			return (short) (len + 1);
		return Util.arrayCopyNonAtomic(SUCI, (short) 0, buffer, off, (short) SUCI.length);
	}

	private void suci(byte[] buf, byte ins, short lc) {
		AID aid = lc == 0 ? null : new AID(buf, ISO7816.OFFSET_CDATA, (byte) lc);
		try {
			if (ins == 0x32) {
				if (aid == null)
					SUCIRegistry.registerSUCICalculator(this);
				else
					SUCIRegistry.registerSUCICalculator(aid, this);
			} else if (aid == null) {
				SUCIRegistry.deregisterSUCICalculator(this);
			} else {
				SUCIRegistry.deregisterSUCICalculator(aid, this);
			}
		} catch (SUCIException e) {
			ISOException.throwIt((short) (0x6900 | e.getReason()));
		} catch (CardRuntimeException e) {
			ISOException.throwIt((short) (0x6B00 | e.getReason()));
		} catch (NullPointerException e) {
			ISOException.throwIt((short) 0x6F01);
		}
	}

	/* the toolkit interface for the CAT Runtime Environment (TS 102 241
	 * 6.1) */
	public Shareable getShareableInterfaceObject(AID client, byte parameter) {
		return client == null && parameter == (byte) 1 ? this : null;
	}

	private short put(short at, short v) {
		return Util.setShort(log, at, v);
	}

	/* method m of the handler: its result, or '80' and the reason */
	private static short call(USATEnvelopeHandler h, byte m) {
		try {
			switch (m) {
			case 0:
				return h.getTPUDLOffset();
			case 1:
				return h.getUserDataLength();
			case 2:
				return h.getShortMessageOffset();
			case 3:
				return h.getShortMessageLength();
			case 4:
				return h.getSecuredDataOffset();
			default:
				return h.getSecuredDataLength();
			}
		} catch (ToolkitException e) {
			return (short) (e.getReason() | (short) 0x8000);
		}
	}

	private short putInt(short at, int v) {
		at = put(at, (short) (v >> 16));
		return put(at, (short) v);
	}

	public void processGeoLocationEventListener(GeoLocationInfo info) {
		short at = put((short) 0, (short) 0);
		byte m;
		for (m = 0; m < 7; m++) {
			int v;
			try {
				switch (m) {
				case 0:
					v = info.getLatitude();
					break;
				case 1:
					v = info.getLongitude();
					break;
				case 2:
					v = info.getAltitude();
					break;
				default:
					v = info.getVelocity((byte) (m - 3));
					break;
				}
			} catch (GeoLocationException e) {
				v = (int) 0xEEEE0000 | e.getReason();
			}
			at = putInt(at, v);
		}
		short n = info.getResponseBuffer(tmp, (short) 0, (short) tmp.length);
		at = put(at, n);
		at = Util.arrayCopyNonAtomic(tmp, (short) 0, log, at, n < 4 ? n : (short) 4);
		logLen = at;
	}

	private void request() {
		short sw = 0;
		try {
			geo.performGeoLocationRequest(this);
		} catch (GeoLocationException e) {
			sw = (short) (0x6A00 | e.getReason());
		} catch (ToolkitException e) {
			sw = (short) (0x6600 | e.getReason());
		}
		logLen = put(put((short) 0, EVENT_EVENT_DOWNLOAD_USER_ACTIVITY), sw);
	}

	private void parameter(byte[] buf, byte p1, byte p2, short lc) {
		try {
			switch (p1) {
			case 0:
				geo.setHorizontalAccuracy(p2);
				break;
			case 1:
				geo.setVerticalCoordinate(p2);
				break;
			case 2:
				geo.setVelocity(p2);
				break;
			case 3:
				geo.setAcceptedGADShapes(p2);
				break;
			case 4:
				geo.setPreferredNMEASentences(p2);
				break;
			case 5:
				geo.setPreferredMaximumResponseTime(p2);
				break;
			case 6:
				geo.setIconIdentifier(Util.getShort(buf, ISO7816.OFFSET_CDATA));
				break;
			default:
				if (lc == 0) {
					geo.setAlphaIdentifier(null);
				} else {
					byte[] alpha = new byte[lc];
					Util.arrayCopy(buf, ISO7816.OFFSET_CDATA, alpha, (short) 0, lc);
					geo.setAlphaIdentifier(alpha);
				}
				break;
			}
		} catch (GeoLocationException e) {
			ISOException.throwIt((short) (0x6A00 | e.getReason()));
		}
	}

	public void processToolkit(short event) {
		if (event == EVENT_EVENT_DOWNLOAD_USER_ACTIVITY) {
			request();
			return;
		}
		USATEnvelopeHandler h = USATEnvelopeHandlerSystem.getTheHandler();
		short at = put((short) 0, event), off = -1, len = 0;
		byte m;

		log[at++] = h.getTag();
		for (m = 0; m < 6; m++)
			at = put(at, call(h, m));
		/* the secured data, else the short message */
		off = call(h, (byte) 4);
		if (off < 0) {
			off = call(h, (byte) 2);
			len = call(h, (byte) 3);
		} else {
			len = call(h, (byte) 5);
		}
		if (off >= 0 && len > 0) {
			if (len > 8)
				len = 8;
			at = h.copyValue(off, log, at, len);
		}
		logLen = at;
		if (event > EVENT_UNFORMATTED_SMS_CB && event != EVENT_FORMATTED_SMS_CB && event != EVENT_FORMATTED_USSD &&
				event != EVENT_UNFORMATTED_USSD)
			return;
		try {
			EnvelopeResponseHandler r = EnvelopeResponseHandlerSystem.getTheHandler();
			r.appendArray(BEEF, (short) 0, (short) BEEF.length);
			r.post(true);
		} catch (ToolkitException e) {
			/* not there for this event */
		}
	}

	public void process(APDU apdu) {
		if (selectingApplet())
			return;
		byte[] buf = apdu.getBuffer();
		switch (buf[ISO7816.OFFSET_INS]) {
		case 0x30:
			Util.arrayCopyNonAtomic(log, (short) 0, buf, (short) 0, logLen);
			apdu.setOutgoingAndSend((short) 0, logLen);
			return;
		case 0x32:
		case 0x33:
			suci(buf, buf[ISO7816.OFFSET_INS], apdu.setIncomingAndReceive());
			return;
		case 0x34:
			suciMode = buf[ISO7816.OFFSET_P1];
			return;
		case 0x35:
			parameter(buf, buf[ISO7816.OFFSET_P1], buf[ISO7816.OFFSET_P2], apdu.setIncomingAndReceive());
			return;
		case 0x31:
			try {
				USATEnvelopeHandlerSystem.getTheHandler();
			} catch (ToolkitException e) {
				ISOException.throwIt((short) (0x6600 | e.getReason()));
			}
			return;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
	}
}
