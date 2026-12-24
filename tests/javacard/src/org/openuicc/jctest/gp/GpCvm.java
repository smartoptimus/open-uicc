// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.gp;

import javacard.framework.Util;
import org.globalplatform.CVM;

/**
 * A CVM of GpApp (CVM identifier 'F1'): the ASCII value "0000", three
 * tries; enough of the interface for GPSystem.getCVM() through a Global
 * Service.
 */
public class GpCvm implements CVM {
	private static final byte[] VALUE = { '0', '0', '0', '0' };
	private byte tries = 3;
	private boolean verified, submitted;

	public boolean isActive() {
		return true;
	}

	public boolean isSubmitted() {
		return submitted || verified;
	}

	public boolean isVerified() {
		return verified;
	}

	public boolean isBlocked() {
		return tries == 0;
	}

	public byte getTriesRemaining() {
		return tries;
	}

	public boolean update(byte[] buf, short off, byte len, byte format) {
		return false;
	}

	public boolean resetState() {
		if (tries == 0)
			return false;
		verified = submitted = false;
		return true;
	}

	public boolean blockState() {
		return false;
	}

	public boolean resetAndUnblockState() {
		return false;
	}

	public boolean setTryLimit(byte limit) {
		return false;
	}

	public short verify(byte[] buf, short off, byte len, byte format) {
		if (tries == 0)
			return CVM_FAILURE;
		if (format == FORMAT_ASCII && len == (byte) VALUE.length &&
				Util.arrayCompare(buf, off, VALUE, (short) 0, len) == 0) {
			tries = 3;
			verified = true;
			return CVM_SUCCESS;
		}
		tries--;
		verified = false;
		submitted = true;
		return CVM_FAILURE;
	}
}
