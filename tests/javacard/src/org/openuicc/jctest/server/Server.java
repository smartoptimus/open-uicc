// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.server;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.AppletEvent;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.MultiSelectable;
import javacard.framework.Shareable;
import javacard.framework.Util;
import org.openuicc.jctest.lib.Service;
import org.openuicc.jctest.lib.Shared;

/** A server of a shareable interface, selectable on several channels. */
public class Server extends Applet implements Service, MultiSelectable, AppletEvent {
	private byte[] secret = new byte[16];
	private byte[] onDeselect;
	private short selects, multiSelects, deselects, multiDeselects;
	private byte lastActive;
	static short uninstalls;

	Server() {
		onDeselect = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
		Shared.init();
	}

	public static void install(byte[] b, short off, byte len) {
		new Server().register(b, (short) (off + 1), b[off]);
	}

	public Shareable getShareableInterfaceObject(AID client, byte parameter) {
		if (parameter != 1 || client == null)
			return null;
		return this;
	}

	public short add(short a, short b) {
		return (short) (a + b);
	}

	public void fill(byte[] buf, short off, byte v) {
		buf[off] = v;
	}

	public byte caller() {
		AID prev = JCSystem.getPreviousContextAID();
		return prev == null ? 0 : prev.getBytes(secret, (short) 0) > 0 ? (byte) 1 : 0;
	}

	public boolean select() {
		selects++;
		return true;
	}

	public void deselect() {
		deselects++;
	}

	public boolean select(boolean appInstAlreadyActive) {
		multiSelects++;
		lastActive = (byte) (appInstAlreadyActive ? 1 : 0);
		return true;
	}

	public void deselect(boolean appInstStillActive) {
		multiDeselects++;
		lastActive = (byte) (appInstStillActive ? 3 : 2);
	}

	public void uninstall() {
		uninstalls++;
	}

	public void process(APDU apdu) {
		byte[] a = apdu.getBuffer();

		if (selectingApplet()) {
			a[0] = (byte) selects;
			a[1] = (byte) multiSelects;
			a[2] = (byte) deselects;
			a[3] = (byte) multiDeselects;
			a[4] = lastActive;
			a[5] = JCSystem.getAssignedChannel();
			apdu.setOutgoingAndSend((short) 0, (short) 6);
			return;
		}
		switch (a[ISO7816.OFFSET_INS]) {
		case 0x40:
			onDeselect[0]++;
			a[0] = onDeselect[0];
			a[1] = JCSystem.getAssignedChannel();
			Util.setShort(a, (short) 2, Shared.calls);
			apdu.setOutgoingAndSend((short) 0, (short) 4);
			return;
		case 0x41:
			Util.setShort(a, (short) 0, uninstalls);
			apdu.setOutgoingAndSend((short) 0, (short) 2);
			return;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
	}
}
