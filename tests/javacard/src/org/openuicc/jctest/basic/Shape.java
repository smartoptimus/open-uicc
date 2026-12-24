// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.basic;

/** Virtual and package-visible methods, overriding, super calls. */
abstract class Shape implements Measured {
	protected short side;

	Shape(short side) {
		this.side = side;
	}

	public abstract short area();

	public short perimeter() {
		return (short) (4 * side);
	}

	short kind() {
		return 1;
	}

	public short measure() {
		return (short) (area() + kind());
	}
}
