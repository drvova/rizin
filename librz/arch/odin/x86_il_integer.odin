// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The integer instructions in the RzIL of x86, without the ones which change
// the control flow or use the stack.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

@(private = "file")
constant :: proc "contextless" (value: bool) -> ^il.Pure {
	return il_true() if value else il_false()
}

@(private = "file")
set_two_flags :: proc "contextless" (first, second: cstring, value: bool) -> ^il.Effect {
	return il_seq(il_setg(first, constant(value)), il_setg(second, constant(value)))
}

// The registers with the halves of a value of twice `width` bits, which is a
// product or a dividend.
@(private = "file")
double_width_registers :: proc "contextless" (width: u32) -> (low, high: zydis.ZydisRegister) {
	switch width {
	case 8:
		return zydis.ZYDIS_REGISTER_AL, zydis.ZYDIS_REGISTER_AH
	case 16:
		return zydis.ZYDIS_REGISTER_AX, zydis.ZYDIS_REGISTER_DX
	case 32:
		return zydis.ZYDIS_REGISTER_EAX, zydis.ZYDIS_REGISTER_EDX
	}
	return zydis.ZYDIS_REGISTER_RAX, zydis.ZYDIS_REGISTER_RDX
}

x86_il_unimplemented :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_empty()
}

x86_il_invalid :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return nil
}

x86_il_nop :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_nop()
}

// Decimal arithmetic

// AAA, AAS
x86_il_ascii_adjust :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	low_nibble :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Pure {
		return il_logand(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL), il_u8(0x0f))
	}
	set_flags := set_two_flags("af", "cf", true)
	ax := x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AX)
	adjust: ^il.Effect
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_AAA {
		adjust = il_seq(x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AX, il_add(ax, il_u16(0x106))), set_flags)
	} else {
		ah := il_sub(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AH), il_u8(1))
		adjust = il_seq(
			x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AX, il_sub(ax, il_u16(6))),
			x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AH, ah),
			set_flags,
		)
	}
	is_adjusting := il_or(il_ugt(low_nibble(lift), il_u8(9)), il_varg("af"))
	return il_seq(
		il_branch(is_adjusting, adjust, set_two_flags("af", "cf", false)),
		x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AL, low_nibble(lift)),
	)
}

// The base of AAD and AAM, which is 10 without an operand.
@(private = "file")
number_base :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Pure {
	return il_s8(10) if lift.structure.operand_count_visible == 0 else x86_il_get_operand(lift, 0)
}

// AAD
x86_il_adjust_before_division :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	adjusted := il_add(il_varl("temp_al"), il_mul(il_varl("temp_ah"), number_base(lift)))
	return il_seq(
		il_setl("temp_al", x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL)),
		il_setl("temp_ah", x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AH)),
		il_setl("adjusted", il_logand(adjusted, il_u8(0xff))),
		x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AL, il_varl("adjusted")),
		x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AH, il_u8(0)),
		x86_il_set_result_flags(il_varl("adjusted")),
	)
}

// AAM
x86_il_adjust_after_multiply :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(
		il_setl("temp_al", x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL)),
		x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AH, il_div(il_varl("temp_al"), number_base(lift))),
		il_setl("adjusted", il_mod(il_varl("temp_al"), number_base(lift))),
		x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AL, il_varl("adjusted")),
		x86_il_set_result_flags(il_varl("adjusted")),
	)
}

// DAA, DAS
x86_il_decimal_adjust :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	adjust :: proc "contextless" (lift: ^X86_Il_Lift, value: u64) -> ^il.Effect {
		operation := il_add if lift.mnemonic == zydis.ZYDIS_MNEMONIC_DAA else il_sub
		return il_seq(
			il_setl("_al", x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL)),
			il_setl("_sum", operation(il_varl("_al"), il_u8(value))),
			x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AL, il_varl("_sum")),
		)
	}
	al := x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL)
	is_low_adjusting := il_or(il_ugt(il_logand(al, il_u8(0xf)), il_u8(9)), il_varg("af"))
	carry := il_or(il_varl("old_cf"), x86_il_is_borrow(il_varl("_sum"), il_varl("_al"), il_u8(6)))
	low := il_seq(
		il_setl("old_al", x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL)),
		il_setl("old_cf", il_varg("cf")),
		il_setl("cf", il_false()),
		il_branch(
			is_low_adjusting,
			il_seq(adjust(lift, 6), il_setg("cf", carry), il_setg("af", il_true())),
			il_setg("af", il_false()),
		),
	)
	is_high_adjusting := il_or(il_ugt(il_varl("old_al"), il_u8(0x99)), il_varl("old_cf"))
	return il_seq(
		low,
		il_branch(
			is_high_adjusting,
			il_seq(adjust(lift, 0x60), il_setg("cf", il_true())),
			il_setg("cf", il_false()) if lift.mnemonic == zydis.ZYDIS_MNEMONIC_DAA else il_nop(),
		),
		x86_il_set_result_flags(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL)),
	)
}

// Binary arithmetic

// ADC, SBB
x86_il_add_with_carry :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	operation, build, result := X86_Il_Operation.Add, il_add, cstring("sum")
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_SBB {
		operation, build, result = .Subtract, il_sub, "_diff"
	}
	carry := il_bool_to_bv(il_varg("cf"), x86_il_get_width(lift, 0))
	return il_seq(
		il_setl("_op1", x86_il_get_operand(lift, 0)),
		il_setl("_op2", x86_il_get_source(lift)),
		il_setl(result, build(build(il_varl("_op1"), il_varl("_op2")), carry)),
		x86_il_set_operand(lift, 0, il_varl(result)),
		x86_il_set_result_flags(il_varl(result)),
		x86_il_set_arithmetic_flags(operation, il_varl(result), il_varl("_op1"), il_varl("_op2")),
	)
}

// ADD, SUB
x86_il_add :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	operation, build, result := X86_Il_Operation.Add, il_add, cstring("sum")
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_SUB {
		operation, build, result = .Subtract, il_sub, "sub"
	}
	return il_seq(
		il_setl("op1", x86_il_get_operand(lift, 0)),
		il_setl("op2", x86_il_get_operand(lift, 1)),
		il_setl(result, build(il_varl("op1"), il_varl("op2"))),
		x86_il_set_operand(lift, 0, il_varl(result)),
		x86_il_set_result_flags(il_varl(result)),
		x86_il_set_arithmetic_flags(operation, il_varl(result), il_varl("op1"), il_varl("op2")),
	)
}

x86_il_compare :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(
		il_setl("op1", x86_il_get_operand(lift, 0)),
		il_setl("op2", x86_il_get_operand(lift, 1)),
		il_setl("sub", il_sub(il_varl("op1"), il_varl("op2"))),
		x86_il_set_arithmetic_flags(.Subtract, il_varl("sub"), il_varl("op1"), il_varl("op2")),
		x86_il_set_result_flags(il_varl("sub")),
	)
}

x86_il_increment :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	return il_seq(
		il_setl("_op", x86_il_get_operand(lift, 0)),
		il_setl("_result", il_add(il_varl("_op"), il_un(width, 1))),
		x86_il_set_operand(lift, 0, il_varl("_result")),
		x86_il_set_arithmetic_flags(.Add, il_varl("_result"), il_varl("_op"), il_un(width, 1), with_carry = false),
		x86_il_set_result_flags(il_varl("_result")),
	)
}

x86_il_decrement :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	return il_seq(
		il_setl("_op", x86_il_get_operand(lift, 0)),
		il_setl("_dec", il_sub(il_varl("_op"), il_un(width, 1))),
		x86_il_set_operand(lift, 0, il_varl("_dec")),
		x86_il_set_result_flags(il_varl("_dec")),
		x86_il_set_arithmetic_flags(.Subtract, il_varl("_dec"), il_varl("_op"), il_un(width, 1), with_carry = false),
	)
}

x86_il_negate :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	zero := il_un(x86_il_get_width(lift, 0), 0)
	return il_seq(
		il_setl("_op", x86_il_get_operand(lift, 0)),
		il_setl("_neg", il_neg(il_varl("_op"))),
		x86_il_set_operand(lift, 0, il_varl("_neg")),
		x86_il_set_result_flags(il_varl("_neg")),
		x86_il_set_arithmetic_flags(.Subtract, il_varl("_neg"), zero, il_varl("_op")),
	)
}

// DIV, IDIV
//
// The CPU raises an exception if the divisor is zero or the quotient does not
// fit, which is a no-op here.
x86_il_divide :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	low, high := double_width_registers(width)
	is_signed := lift.mnemonic == zydis.ZYDIS_MNEMONIC_IDIV
	divide, extend := il_div, il_unsigned
	remainder: ^il.Pure
	if is_signed {
		divide, extend = il_sdiv, il_signed
		// The remainder has the sign of the dividend, unlike the one of il_smod().
		remainder = il_sub(il_varl("_dividend"), il_mul(il_varl("_quotient"), il_varl("_src")))
	} else {
		remainder = il_mod(il_varl("_dividend"), il_varl("_src"))
	}
	// The divisor and the dividend need to have the same width.
	divisor := il_setl("_src", extend(width * 2, x86_il_get_operand(lift, 0)))
	dividend := il_append(x86_il_get_register(lift, high), x86_il_get_register(lift, low))
	fits := il_eq(extend(width * 2, il_unsigned(width, il_varl("_quotient"))), il_varl("_quotient"))
	set_results := il_seq(
		x86_il_set_register(lift, low, il_unsigned(width, il_varl("_quotient"))),
		x86_il_set_register(lift, high, il_unsigned(width, remainder)),
	)
	return il_seq(
		divisor,
		il_branch(
			il_is_zero(il_varl("_src")),
			il_nop(),
			il_seq(
				il_setl("_dividend", dividend),
				il_setl("_quotient", divide(il_varl("_dividend"), il_varl("_src"))),
				il_branch(fits, set_results, il_nop()),
			),
		),
	)
}

x86_il_multiply :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	low, high := double_width_registers(width)
	upper_half :: proc "contextless" (width: u32) -> ^il.Pure {
		return il_shiftr0(il_varl("_mul"), il_u8(u64(width)))
	}
	factor := il_unsigned(width * 2, x86_il_get_operand(lift, 0))
	product := il_setl("_mul", il_mul(il_unsigned(width * 2, x86_il_get_register(lift, low)), factor))
	flags := il_branch(il_is_zero(upper_half(width)), set_two_flags("of", "cf", false), set_two_flags("of", "cf", true))
	if width == 8 {
		return il_seq(product, x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AX, il_varl("_mul")), flags)
	}
	return il_seq(
		product,
		x86_il_set_register(lift, high, il_unsigned(width, upper_half(width))),
		x86_il_set_register(lift, low, il_unsigned(width, il_varl("_mul"))),
		flags,
	)
}

// IMUL with one, two or three operands
x86_il_multiply_signed :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	// CF and OF are set if the product does not fit into the destination.
	set_flags :: proc "contextless" (width: u32, result: ^il.Pure) -> ^il.Effect {
		fits := il_eq(il_signed(width * 2, result), il_varl("_tmp_xp"))
		return il_branch(fits, set_two_flags("cf", "of", false), set_two_flags("cf", "of", true))
	}
	multiply :: proc "contextless" (width: u32, x, y: ^il.Pure) -> ^il.Effect {
		return il_setl("_tmp_xp", il_mul(il_signed(width * 2, x), il_signed(width * 2, y)))
	}
	switch lift.structure.operand_count_visible {
	case 1:
		low, high := double_width_registers(width)
		product := multiply(width, x86_il_get_register(lift, low), x86_il_get_operand(lift, 0))
		flags := set_flags(width, il_unsigned(width, il_varl("_tmp_xp")))
		if width == 8 {
			return il_seq(product, x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AX, il_varl("_tmp_xp")), flags)
		}
		upper_half := il_shiftr0(il_varl("_tmp_xp"), il_u8(u64(width)))
		return il_seq(
			product,
			x86_il_set_register(lift, low, il_unsigned(width, il_varl("_tmp_xp"))),
			x86_il_set_register(lift, high, il_unsigned(width, upper_half)),
			flags,
		)
	case 2:
		return il_seq(
			il_setl("_dest", x86_il_get_operand(lift, 0)),
			multiply(width, il_varl("_dest"), x86_il_get_operand(lift, 1)),
			il_setl("_dest", il_unsigned(width, il_varl("_tmp_xp"))),
			x86_il_set_operand(lift, 0, il_varl("_dest")),
			set_flags(width, il_varl("_dest")),
		)
	case 3:
		return il_seq(
			multiply(width, x86_il_get_operand(lift, 1), x86_il_get_operand(lift, 2)),
			il_setl("_dest", il_unsigned(width, il_varl("_tmp_xp"))),
			x86_il_set_operand(lift, 0, il_varl("_dest")),
			set_flags(width, il_varl("_dest")),
		)
	}
	util.warn_if_reached()
	return nil
}

// Logic

// AND, OR, XOR
x86_il_logic :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	build, result := il_logand, cstring("and_")
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_OR:
		build, result = il_logor, "_or"
	case zydis.ZYDIS_MNEMONIC_XOR:
		build, result = il_logxor, "_xor"
	}
	return il_seq(
		il_setl(result, build(x86_il_get_operand(lift, 0), x86_il_get_source(lift))),
		x86_il_set_operand(lift, 0, il_varl(result)),
		il_setg("of", il_false()),
		il_setg("cf", il_false()),
		x86_il_set_result_flags(il_varl(result)),
	)
}

x86_il_test :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	result := il_logand(x86_il_get_operand(lift, 0), x86_il_get_operand(lift, 1))
	return il_seq(x86_il_set_result_flags(result), set_two_flags("cf", "of", false))
}

x86_il_not :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_operand(lift, 0, il_lognot(x86_il_get_operand(lift, 0)))
}

// BSF
x86_il_scan_forward :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	is_zero_bit := il_inv(il_lsb(il_shiftr0(x86_il_get_operand(lift, 1), il_varl("tmpvar"))))
	scan := il_seq(
		il_setg("zf", il_false()),
		il_setl("tmpvar", il_un(width, 0)),
		il_repeat(is_zero_bit, il_setl("tmpvar", il_add(il_varl("tmpvar"), il_un(width, 1)))),
	)
	return il_branch(
		il_is_zero(x86_il_get_operand(lift, 1)),
		il_setg("zf", il_true()),
		il_seq(scan, x86_il_set_operand(lift, 0, il_varl("tmpvar"))),
	)
}

// Shifts and rotations

// The distance of a shift or a rotation, which the CPU masks.
@(private = "file")
set_distance :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	mask: u64 = 0x3f if x86_il_get_width(lift, 0) == 64 else 0x1f
	return il_setl("_shift", il_logand(x86_il_get_operand(lift, 1), il_u8(mask)))
}

// RCL, RCR, ROL, ROR
//
// Nothing but the clearing of the upper half of a 64 bit register happens if the
// masked distance is 0.
x86_il_rotate :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	is_left := lift.mnemonic == zydis.ZYDIS_MNEMONIC_RCL || lift.mnemonic == zydis.ZYDIS_MNEMONIC_ROL
	is_with_carry := lift.mnemonic == zydis.ZYDIS_MNEMONIC_RCL || lift.mnemonic == zydis.ZYDIS_MNEMONIC_RCR
	rotated_width := width
	value := il_varl("_pre_dest")
	if is_with_carry {
		rotated_width += 1
		value = il_append(il_bool_to_bv(il_varg("cf"), 1), value)
	}
	there, back := il_shiftr0, il_shiftl0
	if is_left {
		there, back = back, there
	}
	rotated := il_logor(
		there(il_varl("_value"), il_varl("_distance")),
		back(il_varl("_value"), il_sub(il_u8(u64(rotated_width)), il_varl("_distance"))),
	)
	// CF is the highest bit of the rotated value with carry, else the last bit
	// which was rotated.
	carry := il_lsb if is_left && !is_with_carry else il_msb
	// OF is only defined for a distance of 1: whether the sign changed.
	overflow := il_xor(il_msb(il_varl("_pre_dest")), il_msb(il_varl("_dest")))
	return il_seq(
		il_setl("_pre_dest", x86_il_get_operand(lift, 0)),
		set_distance(lift),
		il_setl("_value", value),
		il_setl("_distance", il_mod(il_varl("_shift"), il_u8(u64(rotated_width)))),
		il_setl("_rotated", rotated),
		il_setl("_dest", il_unsigned(width, il_varl("_rotated"))),
		il_branch(
			il_is_zero(il_varl("_shift")),
			il_nop(),
			il_seq(il_setg("cf", carry(il_varl("_rotated"))), il_setg("of", overflow)),
		),
		x86_il_set_operand(lift, 0, il_varl("_dest")),
	)
}

// SAR, SHL, SHR
//
// The local variable _shifted has one bit more than the operand, which is the
// last bit that was shifted out. No flag changes if the distance is 0, but the
// upper half of a 64 bit register is cleared.
x86_il_shift :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	// OF is only defined for a distance of 1.
	shifted, result, carry, overflow: ^il.Pure
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_SHL {
		shifted = il_shiftl0(il_unsigned(width + 1, il_varl("_pre_dest")), il_varl("_shift"))
		result = il_varl("_shifted")
		carry = il_msb(il_varl("_shifted"))
		overflow = il_xor(il_msb(il_varl("_shifted")), il_msb(il_varl("_dest")))
	} else {
		value := il_append(il_varl("_pre_dest"), il_un(1, 0))
		if lift.mnemonic == zydis.ZYDIS_MNEMONIC_SAR {
			shifted = il_shiftr(il_msb(il_varl("_pre_dest")), value, il_varl("_shift"))
			overflow = il_false()
		} else {
			shifted = il_shiftr0(value, il_varl("_shift"))
			overflow = il_msb(il_varl("_pre_dest"))
		}
		result = il_shiftr0(il_varl("_shifted"), il_u8(1))
		carry = il_lsb(il_varl("_shifted"))
	}
	flags := il_seq(il_setg("cf", carry), il_setg("of", overflow), x86_il_set_result_flags(il_varl("_dest")))
	return il_seq(
		il_setl("_pre_dest", x86_il_get_operand(lift, 0)),
		set_distance(lift),
		il_setl("_shifted", shifted),
		il_setl("_dest", il_unsigned(width, result)),
		il_branch(il_is_zero(il_varl("_shift")), il_nop(), flags),
		x86_il_set_operand(lift, 0, il_varl("_dest")),
	)
}

// Moves

x86_il_move :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	source := x86_il_get_operand(lift, 1)
	if lift.operands[0].size != lift.operands[1].size {
		// The operand which is not a segment register can be wider.
		source = il_unsigned(x86_il_get_width(lift, 0), source)
	}
	return x86_il_set_operand(lift, 0, source)
}

// MOVSX, MOVSXD
x86_il_move_sign_extended :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_operand(lift, 0, il_signed(x86_il_get_width(lift, 0), x86_il_get_operand(lift, 1)))
}

// MOVZX
x86_il_move_zero_extended :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_operand(lift, 0, il_unsigned(x86_il_get_width(lift, 0), x86_il_get_operand(lift, 1)))
}

// CMOVcc
x86_il_move_conditional :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	keep: ^il.Effect
	if lift.bits == 64 && x86_il_get_width(lift, 0) == 32 {
		// The upper half of a 64 bit register is cleared even if nothing is moved.
		keep = x86_il_set_operand(lift, 0, x86_il_get_operand(lift, 0))
	} else {
		keep = il_nop()
	}
	return il_branch(x86_il_condition(lift), x86_il_set_operand(lift, 0, x86_il_get_operand(lift, 1)), keep)
}

// CBW
x86_il_convert_byte :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	al := x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AL)
	return x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AX, il_signed(16, al))
}

x86_il_exchange :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(
		il_setl("_temp", x86_il_get_operand(lift, 0)),
		x86_il_set_operand(lift, 0, x86_il_get_operand(lift, 1)),
		x86_il_set_operand(lift, 1, il_varl("_temp")),
	)
}

// LEA
x86_il_load_address :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	offset := x86_il_get_offset(lift, &lift.operands[1].mem)
	return x86_il_set_operand(lift, 0, il_unsigned(x86_il_get_width(lift, 0), offset))
}

// LDS, LES: the offset goes to the first operand, and the selector behind it to
// the segment register.
x86_il_load_far_pointer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	segment: zydis.ZydisRegister = zydis.ZYDIS_REGISTER_ES
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_LDS {
		segment = zydis.ZYDIS_REGISTER_DS
	}
	memory := &lift.operands[1].mem
	selector := il_add(x86_il_get_address(lift, memory), il_un(lift.bits, u64(lift.operands[0].size)))
	return il_seq(
		il_setl("_selector", il_loadw(16, selector)),
		x86_il_set_operand(lift, 0, il_loadw(x86_il_get_width(lift, 0), x86_il_get_address(lift, memory))),
		x86_il_set_register(lift, segment, il_varl("_selector")),
	)
}

// XLAT
x86_il_translate_byte :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	memory := zydis.ZydisDecodedOperandMem {
		segment = zydis.ZYDIS_REGISTER_DS,
		index   = zydis.ZYDIS_REGISTER_AL,
		scale   = 1,
	}
	switch lift.structure.address_width {
	case 16:
		memory.base = zydis.ZYDIS_REGISTER_BX
	case 32:
		memory.base = zydis.ZYDIS_REGISTER_EBX
	case:
		memory.base = zydis.ZYDIS_REGISTER_RBX
	}
	for operand in lift.operands[:lift.structure.operand_count] {
		if operand.type == zydis.ZYDIS_OPERAND_TYPE_MEMORY {
			memory.segment = operand.mem.segment
		}
	}
	return x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AL, il_loadw(8, x86_il_get_address(lift, &memory)))
}

// Flags

// CLC, CLD, CLI, STAC, STC, STD, STI, CMC
x86_il_change_flag :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_CLC:
		return il_setg("cf", il_false())
	case zydis.ZYDIS_MNEMONIC_CLD:
		return il_setg("df", il_false())
	case zydis.ZYDIS_MNEMONIC_CLI:
		return il_setg("if", il_false())
	case zydis.ZYDIS_MNEMONIC_STAC:
		return il_setg("ac", il_true())
	case zydis.ZYDIS_MNEMONIC_STC:
		return il_setg("cf", il_true())
	case zydis.ZYDIS_MNEMONIC_STD:
		return il_setg("df", il_true())
	case zydis.ZYDIS_MNEMONIC_STI:
		return il_setg("if", il_true())
	}
	return il_setg("cf", il_inv(il_varg("cf")))
}

// LAHF
x86_il_load_flags :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_register(lift, zydis.ZYDIS_REGISTER_AH, x86_il_get_flags(8))
}

// SAHF
x86_il_store_flags :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_flags(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_AH), 8)
}
