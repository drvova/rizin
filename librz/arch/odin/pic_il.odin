// SPDX-FileCopyrightText: 2023 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL which the families of the PIC have in common.
package rz_arch

import il "rz:il/odin"

// Whether a bit of a value with 8 bits is set.
pic_il_bit :: proc "contextless" (value: ^il.Pure, bit: u8) -> ^il.Pure {
	return il_non_zero(il_logand(value, il_u8(1 << bit)))
}

// Add two values with 8 bits and a carry with 16 bits.
//
// Sets the local variable `_res` to the result and `_c`, `_dc` and `_ov` to the
// carry, the carry out of bit 3 and the signed overflow. A subtraction is the
// addition of the complement and a carry of 1, so the carries are inverted borrows,
// as in the status register.
pic_il_add :: proc "contextless" (a, b, carry: ^il.Pure) -> ^il.Effect {
	sum := il_add(il_unsigned(16, il_varl("_a")), il_unsigned(16, il_varl("_b")))
	changed := il_logxor(il_logxor(il_varl("_a"), il_varl("_b")), il_varl("_res"))
	return il_seq(
		il_setl("_a", a),
		il_setl("_b", b),
		il_setl("_sum", il_add(sum, carry)),
		il_setl("_res", il_unsigned(8, il_varl("_sum"))),
		il_setl("_c", il_non_zero(il_logand(il_varl("_sum"), il_u16(0x100)))),
		il_setl("_dc", pic_il_bit(changed, 4)),
		il_setl(
			"_ov",
			il_msb(
				il_logand(
					il_logxor(il_varl("_a"), il_varl("_res")),
					il_logxor(il_varl("_b"), il_varl("_res")),
				),
			),
		),
	)
}

// A condition as the value of a bit in 8 bits.
pic_il_flag :: proc "contextless" (condition: ^il.Pure, bit: u8) -> ^il.Pure {
	return il_ite(condition, il_u8(1 << bit), il_u8(0))
}

// Change a bit of a value with 8 bits.
pic_il_bit_set :: proc "contextless" (value: ^il.Pure, bit: u8, set: bool) -> ^il.Pure {
	flag := u8(1) << bit
	return il_logor(value, il_u8(u64(flag))) if set else il_logand(value, il_u8(u64(~flag)))
}
