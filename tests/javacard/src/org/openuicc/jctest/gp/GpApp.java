// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.gp;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Shareable;
import javacard.framework.Util;
import org.globalplatform.Application;
import org.globalplatform.CVM;
import org.globalplatform.GPRegistryEntry;
import org.globalplatform.GPSystem;
import org.globalplatform.GlobalService;

/**
 * Personalization data through Application.processData() (no response
 * data); '38' answers with the last data it got.
 *
 * A Global Services Application: its GlobalService (the Shareable object
 * for GPSystem.GLOBAL_SERVICE_IDENTIFIER) gives the CVM GpCvm for the
 * service name '82F1' and an Echo for the family '7A', to clients with a
 * registry entry.
 *
 *   49 P1P2: registerService(P1P2), 4A P1P2: deregisterService(P1P2)
 *   4B P1: update() of GPSystem.getCVM(P1) with "1111" (no CVM Management
 *      privilege)
 */
public class GpApp extends Applet implements Application, GlobalService, Echo {
	private final byte[] perso = new byte[64];
	private short persoLen;
	private final GpCvm cvm = new GpCvm();

	public static void install(byte[] b, short o, byte l) {
		new GpApp().register();
	}

	public void processData(byte[] buf, short off, short len) {
		short n = len > (short) perso.length ? (short) perso.length : len;
		/* the data with a runtime exception: '6F00' */
		if (buf[(short) (off + 5)] == (byte) 0xEE)
			throw new ArithmeticException();
		Util.arrayCopy(buf, off, perso, (short) 0, n);
		persoLen = n;
	}

	public Shareable getShareableInterfaceObject(AID client, byte parameter) {
		return parameter == GPSystem.GLOBAL_SERVICE_IDENTIFIER ? this : null;
	}

	public Shareable getServiceInterface(GPRegistryEntry client, short name, byte[] buf, short off, short len) {
		if (client == null)
			return null;
		if (name == (short) 0x82F1)
			return cvm;
		return (byte) (name >> 8) == 0x7A ? this : null;
	}

	public short echo(short v) {
		return (short) ((v << 8) | ((v >> 8) & 0xFF));
	}

	public void process(APDU apdu) {
		if (selectingApplet())
			return;
		byte[] buf = apdu.getBuffer();
		short name = Util.getShort(buf, ISO7816.OFFSET_P1);
		short n = 0;
		switch (buf[ISO7816.OFFSET_INS]) {
		case 0x38:
			Util.arrayCopyNonAtomic(perso, (short) 0, buf, (short) 0, persoLen);
			n = persoLen;
			break;
		case 0x49:
			GPSystem.getRegistryEntry(null).registerService(name);
			break;
		case 0x4A:
			GPSystem.getRegistryEntry(null).deregisterService(name);
			break;
		case 0x4B: {
			CVM c = GPSystem.getCVM(buf[ISO7816.OFFSET_P1]);
			buf[0] = '1';
			buf[1] = '1';
			buf[2] = '1';
			buf[3] = '1';
			buf[0] = c.update(buf, (short) 0, (byte) 4, CVM.FORMAT_ASCII) ? (byte) 1 : (byte) 0;
			n = 1;
			break;
		}
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
		apdu.setOutgoingAndSend((short) 0, n);
	}
}
