// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.rmi;

import java.rmi.RemoteException;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.UserException;
import javacard.framework.service.CardRemoteObject;

/** The purse: remote methods with each kind of parameter and result. */
public class PurseImpl extends CardRemoteObject implements Purse {
	private short balance;
	private final Counter counter = new CounterImpl();
	private final CounterImpl hiddenCounter = new CounterImpl();

	PurseImpl() {
		CardRemoteObject.unexport(hiddenCounter);
	}

	public short getBalance() throws RemoteException {
		return balance;
	}

	public void credit(short amount) throws RemoteException {
		balance += amount;
	}

	public void debit(short amount) throws RemoteException, UserException {
		if (amount > balance)
			UserException.throwIt((short) 0x1234);
		balance -= amount;
	}

	public int add(int a, int b) throws RemoteException {
		return a + b;
	}

	public boolean not(boolean b) throws RemoteException {
		return !b;
	}

	public byte neg(byte b) throws RemoteException {
		return (byte) -b;
	}

	public short sum(short[] values) throws RemoteException {
		short s = 0;

		for (short i = 0; i < values.length; i++)
			s += values[i];
		return s;
	}

	public byte[] reverse(byte[] data) throws RemoteException {
		byte[] r = JCSystem.makeTransientByteArray((short) data.length, JCSystem.CLEAR_ON_DESELECT);

		for (short i = 0; i < data.length; i++)
			r[i] = data[(short) (data.length - 1 - i)];
		return r;
	}

	public int[] pair(int a) throws RemoteException {
		int[] r = new int[2];

		r[0] = a;
		r[1] = a * 2;
		return r;
	}

	public boolean[] flags(boolean[] f) throws RemoteException {
		for (short i = 0; i < f.length; i++)
			f[i] = !f[i];
		return f;
	}

	public byte[] nothing() throws RemoteException {
		return null;
	}

	public Counter counter() throws RemoteException {
		return counter;
	}

	public Counter hidden() throws RemoteException {
		return hiddenCounter;
	}

	public Purse self() throws RemoteException {
		return this;
	}

	public void fail(byte kind, short reason) throws RemoteException {
		switch (kind) {
		case 0:
			ISOException.throwIt(reason);
			break;
		case 1:
			SystemException.throwIt(reason);
			break;
		case 2:
			throw new TestException(reason);
		case 3:
			throw new RemoteException();
		case 4: {
			byte[] b = new byte[1];
			b[reason] = 0;
			break;
		}
		default:
			throw new ArithmeticException();
		}
	}
}
