// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

/**
 * Java Card RMI (Runtime Environment Specification chapter 8) through the
 * Dispatcher: the RMIService with the purse as initial reference, then a
 * service of its own for other commands (Plain); a second instance uses
 * another INVOKE instruction byte.
 */
public class Rmi extends Applet {
	private final Dispatcher dispatcher;

	private Rmi(byte ins) {
		RMIService rmi = new RMIService(new PurseImpl());

		if (ins != 0)
			rmi.setInvokeInstructionByte(ins);
		dispatcher = new Dispatcher((short) 3);
		dispatcher.addService(new Logger(), Dispatcher.PROCESS_INPUT_DATA);
		dispatcher.addService(rmi, Dispatcher.PROCESS_COMMAND);
		dispatcher.addService(new Plain(), Dispatcher.PROCESS_COMMAND);
	}

	public static void install(byte[] b, short off, byte len) {
		short p = (short) (off + 1 + b[off]);
		short c = (short) (p + 1 + b[p]);
		/* the install parameters: 'C9' 01 and the INVOKE instruction */
		byte ins = b[c] >= 3 ? b[(short) (c + 3)] : 0;

		new Rmi(ins).register(b, (short) (off + 1), b[off]);
	}

	public void process(APDU apdu) {
		dispatcher.process(apdu);
	}
}
