// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import java.rmi.RemoteException;
import javacard.framework.service.CardRemoteObject;

/** A counter as remote object. */
public class CounterImpl extends CardRemoteObject implements Counter {
	private short n;

	public short next() throws RemoteException {
		return ++n;
	}
}
