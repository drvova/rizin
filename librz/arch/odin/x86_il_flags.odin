// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The status flags in the RzIL of x86.
package rz_arch

import il "rz:il/odin"

@(private = "file")
is_add_carry :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	x_msb, y_msb, no_result_msb := il_msb(x), il_msb(y), il_inv(il_msb(result))
	both := il_and(x_msb, y_msb)
	only_y := il_and(no_result_msb, il_dup(y_msb))
	only_x := il_and(il_dup(x_msb), il_dup(no_result_msb))
	return il_or(il_or(both, only_y), only_x)
}

x86_il_is_borrow :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	no_x_msb, y_msb, result_msb := il_inv(il_msb(x)), il_msb(y), il_msb(result)
	only_y := il_and(no_x_msb, y_msb)
	y_and_result := il_and(il_dup(y_msb), result_msb)
	only_result := il_and(il_dup(result_msb), il_dup(no_x_msb))
	return il_or(il_or(only_y, y_and_result), only_result)
}

@(private = "file")
is_add_overflow :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	x_msb, y_msb, result_msb := il_msb(x), il_msb(y), il_msb(result)
	positive := il_and(il_and(il_inv(result_msb), x_msb), y_msb)
	negative := il_and(il_and(il_dup(result_msb), il_inv(il_dup(x_msb))), il_inv(il_dup(y_msb)))
	return il_or(positive, negative)
}

@(private = "file")
is_sub_overflow :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	x_msb, y_msb, result_msb := il_msb(x), il_msb(y), il_msb(result)
	positive := il_and(il_and(il_inv(result_msb), x_msb), il_inv(y_msb))
	negative := il_and(il_and(il_dup(result_msb), il_inv(il_dup(x_msb))), il_dup(y_msb))
	return il_or(positive, negative)
}

// Whether the number of ones in a byte is even.
@(private = "file")
is_parity_even :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	fold :: proc "contextless" (name: cstring, distance: u64) -> ^il.Pure {
		return il_logxor(il_varlp(name), il_shiftr0(il_varlp(name), il_u8(distance)))
	}
	return il_inv(il_lsb(il_let("_val", value, il_let("_c4", fold("_val", 4), il_let("_c2", fold("_c4", 2), fold("_c2", 1))))))
}

// Set PF, ZF and SF.
x86_il_set_result_flags :: proc "contextless" (result: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("_result", result),
		il_setg("pf", is_parity_even(il_unsigned(8, il_varl("_result")))),
		il_setg("zf", il_is_zero(il_varl("_result"))),
		il_setg("sf", il_msb(il_varl("_result"))),
	)
}

X86_Il_Operation :: enum {
	Add,
	Subtract,
}

// Set OF, AF and with `with_carry` also CF, for the result of x + y or x - y.
x86_il_set_arithmetic_flags :: proc "contextless" (
	operation: X86_Il_Operation,
	result, x, y: ^il.Pure,
	with_carry := true,
) -> ^il.Effect {
	nibble :: proc "contextless" (name: cstring) -> ^il.Pure {
		return il_unsigned(4, il_varl(name))
	}
	is_carry, is_overflow := is_add_carry, is_add_overflow
	if operation == .Subtract {
		is_carry, is_overflow = x86_il_is_borrow, is_sub_overflow
	}
	set_result, set_x, set_y := il_setl("_result", result), il_setl("_x", x), il_setl("_y", y)
	set_of := il_setg("of", is_overflow(il_varl("_result"), il_varl("_x"), il_varl("_y")))
	set_af := il_setg("af", is_carry(nibble("_result"), nibble("_x"), nibble("_y")))
	if !with_carry {
		return il_seq(set_result, set_x, set_y, set_of, set_af)
	}
	set_cf := il_setg("cf", is_carry(il_varl("_result"), il_varl("_x"), il_varl("_y")))
	return il_seq(set_result, set_x, set_y, set_cf, set_of, set_af)
}

// The FLAGS register, or the lower byte of it. The bits above 15 are 0.
x86_il_get_flags :: proc "contextless" (size: u32) -> ^il.Pure {
	append :: proc "contextless" (value: ^il.Pure, distance: u64, size: u32, bits: ^il.Pure) -> ^il.Pure {
		return il_logor(il_shiftl0(value, il_un(size, distance)), bits)
	}
	flag :: proc "contextless" (name: cstring, size: u32) -> ^il.Pure {
		return il_bool_to_bv(il_varg(name), size)
	}
	value: ^il.Pure
	if size == 8 {
		value = flag("sf", size)
	} else {
		// The bit 15 is reserved and 0 since the 286. The I/O privilege level is
		// assumed to be 3.
		value = append(il_bool_to_bv(il_false(), size), 1, size, flag("nt", size))
		value = append(value, 2, size, il_un(size, 3))
		value = append(value, 1, size, flag("of", size))
		value = append(value, 1, size, flag("df", size))
		value = append(value, 1, size, flag("if", size))
		value = append(value, 1, size, flag("tf", size))
		value = append(value, 1, size, flag("sf", size))
	}
	value = append(value, 1, size, flag("zf", size))
	value = append(value, 2, size, flag("af", size))
	value = append(value, 2, size, flag("pf", size))
	value = append(value, 1, size, il_un(size, 1))
	return append(value, 1, size, flag("cf", size))
}

@(private = "file")
Flag_Position :: struct {
	name:     cstring,
	// Distance to the flag before it
	distance: u64,
}

@(rodata, private = "file")
FLAG_POSITIONS := [9]Flag_Position {
	{"pf", 2},
	{"af", 2},
	{"zf", 2},
	{"sf", 1},
	{"tf", 1},
	{"if", 1},
	{"df", 1},
	{"of", 1},
	{"nt", 3},
}

// Set the flags from the FLAGS register, or with 8 bits from the lower byte of
// it. The I/O privilege level and the bits above 15 are ignored.
x86_il_set_flags :: proc "contextless" (value: ^il.Pure, size: u32) -> ^il.Effect {
	effect := il_setg("cf", il_lsb(il_varl("_flags")))
	for position in FLAG_POSITIONS[:4 if size == 8 else len(FLAG_POSITIONS)] {
		effect = il_seq(effect, il_setl("_flags", il_shiftr0(il_varl("_flags"), il_u8(position.distance))))
		effect = il_seq(effect, il_setg(position.name, il_lsb(il_varl("_flags"))))
	}
	return il_seq(il_setl("_flags", value), effect)
}
