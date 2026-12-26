// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import java.rmi.Remote;
import java.rmi.RemoteException;
import javacard.framework.UserException;

/** The remote interface of the test purse. */
public interface Purse extends Remote {
	short getBalance() throws RemoteException;

	void credit(short amount) throws RemoteException;

	void debit(short amount) throws RemoteException, UserException;

	int add(int a, int b) throws RemoteException;

	boolean not(boolean b) throws RemoteException;

	byte neg(byte b) throws RemoteException;

	short sum(short[] values) throws RemoteException;

	byte[] reverse(byte[] data) throws RemoteException;

	int[] pair(int a) throws RemoteException;

	boolean[] flags(boolean[] f) throws RemoteException;

	byte[] nothing() throws RemoteException;

	Counter counter() throws RemoteException;

	Counter hidden() throws RemoteException;

	Purse self() throws RemoteException;

	void fail(byte kind, short reason) throws RemoteException;
}
