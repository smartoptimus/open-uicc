// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;
import javacard.framework.Util;
import org.openuicc.jctest.lib.Counter;
import org.openuicc.jctest.lib.Service;
import org.openuicc.jctest.lib.Shared;

/** A client of the server applet across the firewall. */
public class Client extends Applet {
	private static final byte[] SERVER = { (byte) 0xF0, 0x55, 0x49, 0x43, 0x43, 0x21, 0x00, 0x01, 0x01 };
	private byte[] own = new byte[4];
	private Object kept;
	private Counter counter;
	private Fast fast;

	Client() {
		counter = Shared.make();
		fast = new Fast();
	}

	public static void install(byte[] b, short off, byte len) {
		new Client().register(b, (short) (off + 1), b[off]);
	}

	private static final byte OK = 1, NULL = 2, SECURITY = 3, OTHER = 4;

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();
		byte p1 = a[ISO7816.OFFSET_P1];

		if (selectingApplet())
			return;
		short n = 0;
		switch (a[ISO7816.OFFSET_INS]) {
		case 0x50: {
			AID server = JCSystem.lookupAID(SERVER, (short) 0, (byte) SERVER.length);
			if (server == null)
				ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
			Shareable s = JCSystem.getAppletShareableInterfaceObject(server, p1);
			if (s == null) {
				a[n++] = NULL;
				break;
			}
			Service svc = (Service) s;
			Util.setShort(a, n, svc.add((short) 1000, (short) 234));
			n += 2;
			a[n++] = svc.caller();
			/* an array of this applet: not for the server */
			try {
				svc.fill(own, (short) 0, (byte) 7);
				a[n++] = OK;
			} catch (SecurityException e) {
				a[n++] = SECURITY;
			}
			/* the APDU buffer is global */
			try {
				svc.fill(a, (short) 10, (byte) 9);
				a[n++] = a[10];
			} catch (SecurityException e) {
				a[n++] = SECURITY;
			}
			/* the object is the server's: its class only through the
			 * interface */
			try {
				kept = s;
				a[n++] = OK;
			} catch (SecurityException e) {
				a[n++] = SECURITY;
			}
			try {
				Object o = s;
				a[n++] = (byte) (o.equals(s) ? OK : OTHER);
			} catch (SecurityException e) {
				a[n++] = SECURITY;
			}
			break;
		}
		case 0x51:
			/* the library's statics and objects */
			Shared.init();
			Util.setShort(a, n, Shared.twice((short) 21));
			n += 2;
			Util.setShort(a, n, Shared.calls);
			n += 2;
			/* made by the server's install: an array of its context */
			try {
				a[n++] = Shared.table[1];
			} catch (SecurityException e) {
				a[(short) (n - 1)] = SECURITY;
			}
			Util.setShort(a, n, counter.next());
			n += 2;
			Util.setShort(a, n, fast.advance());
			n += 2;
			Util.setShort(a, n, fast.next());
			n += 2;
			try {
				Shared.table[0] = 1;
				a[n++] = OK;
			} catch (SecurityException e) {
				a[n++] = SECURITY;
			}
			break;
		case 0x52:
			/* the APDU object may not be kept */
			try {
				kept = apdu;
				a[n++] = OK;
			} catch (SecurityException e) {
				a[n++] = SECURITY;
			}
			try {
				kept = a;
				a[n++] = OK;
			} catch (SecurityException e) {
				a[n++] = SECURITY;
			}
			kept = null;
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		apdu.setOutgoingAndSend((short) 0, n);
	}
}
