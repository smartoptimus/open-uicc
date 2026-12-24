// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.basic;

class Rect extends Square {
	private short other;

	Rect(short a, short b) {
		super(a);
		other = b;
	}

	public short area() {
		return (short) (side * other);
	}

	public short perimeter() {
		return (short) (super.perimeter() / 2 + 2 * other);
	}

	short kind() {
		return (short) (super.kind() + 1);
	}
}
