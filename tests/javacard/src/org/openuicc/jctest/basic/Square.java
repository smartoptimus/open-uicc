// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.basic;

class Square extends Shape {
	Square(short side) {
		super(side);
	}

	public short area() {
		return (short) (side * side);
	}

	short kind() {
		return 2;
	}
}
