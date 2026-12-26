// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import java.rmi.Remote;
import java.rmi.RemoteException;

/** A second remote interface. */
public interface Counter extends Remote {
	short next() throws RemoteException;
}
