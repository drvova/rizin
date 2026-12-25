// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only
package rz_arch

// What the lifters and the ESIL of the 32 and the 64 bit ARM architecture share

import il "rz:il/odin"

// Fields of the CPSR or SPSR that an MSR writes, as in the mask of its encoding
Arm_Psr_Field :: enum u32 {
	Control, // bits [7:0]
	Extension, // bits [15:8]
	Status, // bits [23:16]
	Flags, // bits [31:24]
}
Arm_Psr_Fields :: bit_set[Arm_Psr_Field;u32]

// Carry resulting from a + b (+ cf). Owns a and b.
arm_add_carry :: proc "contextless" (a, b: ^il.Pure, with_carry: bool, bits: u32) -> ^il.Pure {
	sum := il_add(il_unsigned(bits + 1, a), il_unsigned(bits + 1, b))
	if with_carry {
		sum = il_add(sum, il_ite(il_varg("cf"), il_un(bits + 1, 1), il_un(bits + 1, 0)))
	}
	return il_msb(sum)
}

// Carry resulting from a - b, which is the inverse of the borrow. Owns a and b.
arm_sub_carry :: proc "contextless" (a, b: ^il.Pure, with_carry: bool, bits: u32) -> ^il.Pure {
	if with_carry {
		return arm_add_carry(a, il_lognot(b), true, bits)
	}
	return il_ule(b, a)
}

// Overflow (V) resulting from a + b. Owns its arguments.
arm_add_overflow :: proc "contextless" (a, b, result: ^il.Pure) -> ^il.Pure {
	other_a := il_dup(a)
	return il_and(il_inv(il_xor(il_msb(a), il_msb(b))), il_xor(il_msb(other_a), il_msb(result)))
}

// Overflow (V) resulting from a - b. Owns its arguments.
arm_sub_overflow :: proc "contextless" (a, b, result: ^il.Pure) -> ^il.Pure {
	other_a := il_dup(a)
	return il_and(il_xor(il_msb(a), il_msb(b)), il_xor(il_msb(other_a), il_msb(result)))
}
