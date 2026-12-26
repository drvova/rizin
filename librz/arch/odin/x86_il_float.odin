// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The conversions between floats and integers and the rounding mode of the FPU
// in the RzIL of x86.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// The operations which use the rounding mode of the FPU, with the local
// variables they read.
X86_Il_Rounded_Operation :: enum {
	Add, // x_rm + y_rm
	Multiply, // x_rm * y_rm
	Subtract, // y_rm - x_rm
	Divide, // y_rm / x_rm
	Square_Root, // x_rm
	Round, // f_val_rm
	Convert_Float, // f_val_rm
	Convert_Integer, // i_val_rm
}

@(private = "file")
rounded_operation :: proc "contextless" (
	operation: X86_Il_Rounded_Operation,
	format: util.Float_Format,
	mode: util.Float_Rounding_Mode,
) -> ^il.Pure {
	switch operation {
	case .Add:
		return il_fadd(mode, il_varl("x_rm"), il_varl("y_rm"))
	case .Multiply:
		return il_fmul(mode, il_varl("x_rm"), il_varl("y_rm"))
	case .Subtract:
		return il_fsub(mode, il_varl("y_rm"), il_varl("x_rm"))
	case .Divide:
		return il_fdiv(mode, il_varl("y_rm"), il_varl("x_rm"))
	case .Square_Root:
		return il_fsqrt(mode, il_varl("x_rm"))
	case .Round:
		return il_fround(mode, il_varl("f_val_rm"))
	case .Convert_Float:
		return il_fconvert(format, mode, il_varl("f_val_rm"))
	case .Convert_Integer:
		return il_sint2f(format, mode, il_varl("i_val_rm"))
	}
	return nil
}

// Do the operation in the rounding mode of the control word. An expression has a
// constant mode, so there is one for each of the four.
@(private = "file")
round_by_mode :: proc "contextless" (
	lift: ^X86_Il_Lift,
	operation: X86_Il_Rounded_Operation,
	format := util.Float_Format.Binary80,
) -> ^il.Pure {
	@(static, rodata)
	modes := [?]util.Float_Rounding_Mode{.Nearest_Even, .Down, .Up}
	lift.uses_rounding_mode = true
	result := rounded_operation(operation, format, .To_Zero)
	#reverse for mode, i in modes {
		is_mode := il_eq(il_varl("_rmode"), il_un(2, u64(i)))
		result = il_ite(is_mode, rounded_operation(operation, format, mode), result)
	}
	return result
}

// Set _rmode to the bits 10 and 11 of the control word.
x86_il_set_rounding_mode :: proc "contextless" () -> ^il.Effect {
	return il_setl("_rmode", il_unsigned(2, il_shiftr0(il_varg("cwd"), il_u8(10))))
}

// The procedures below return the value and the effect which has to come before
// its use.

x86_il_resize_float :: proc "contextless" (
	lift: ^X86_Il_Lift,
	value: ^il.Pure,
	format: util.Float_Format,
) -> (^il.Pure, ^il.Effect) {
	return round_by_mode(lift, .Convert_Float, format), il_setl("f_val_rm", value)
}

x86_il_float_from_integer :: proc "contextless" (lift: ^X86_Il_Lift, value: ^il.Pure) -> (^il.Pure, ^il.Effect) {
	return round_by_mode(lift, .Convert_Integer), il_setl("i_val_rm", value)
}

x86_il_round_float :: proc "contextless" (lift: ^X86_Il_Lift, value: ^il.Pure) -> (^il.Pure, ^il.Effect) {
	return round_by_mode(lift, .Round), il_setl("f_val_rm", value)
}

x86_il_square_root :: proc "contextless" (lift: ^X86_Il_Lift, value: ^il.Pure) -> (^il.Pure, ^il.Effect) {
	return round_by_mode(lift, .Square_Root), il_setl("x_rm", value)
}

// See X86_Il_Rounded_Operation for the order of the operands.
x86_il_float_arithmetic :: proc "contextless" (
	lift: ^X86_Il_Lift,
	operation: X86_Il_Rounded_Operation,
	x, y: ^il.Pure,
) -> (^il.Pure, ^il.Effect) {
	return round_by_mode(lift, operation), il_seq(il_setl("x_rm", x), il_setl("y_rm", y))
}

// 2^exponent, or with `is_negative` -2^exponent.
x86_il_power_of_two :: proc "contextless" (
	format: util.Float_Format,
	exponent: u32,
	is_negative := false,
) -> ^il.Pure {
	integer := util.rz_bv_new(exponent + 1)
	if integer == nil {
		return nil
	}
	defer util.rz_bv_free(integer)
	util.rz_bv_set(integer, exponent, true)
	value := util.rz_float_cast_float(integer, format, .Nearest_Even)
	if value == nil {
		return nil
	}
	if is_negative {
		util.rz_float_set_sign(value, true)
	}
	return il.rz_il_op_new_float_from_rz_float(value)
}

// Convert the local variable f_rnd_rm, which is rounded already, to a signed
// integer of 16, 32 or 64 bits. The result is the lowest integer if the value
// is not a number or does not fit.
@(private = "file")
rounded_to_integer :: proc "contextless" (format: util.Float_Format, width: u32) -> ^il.Pure {
	fits := il_and(
		il_is_finite(il_varl("f_rnd_rm")),
		il_and(
			il_fge(il_varl("f_rnd_rm"), x86_il_power_of_two(format, width - 1, is_negative = true)),
			il_flt(il_varl("f_rnd_rm"), x86_il_power_of_two(format, width - 1)),
		),
	)
	indefinite := il_shiftl0(il_un(width, 1), il_un(width, u64(width - 1)))
	return il_ite(fits, il_f2sint(width, .To_Zero, il_varl("f_rnd_rm")), indefinite)
}

// Convert a float with 80 bits in the rounding mode of the control word. The
// sign goes to the local variable `sign` if there is one, because an integer
// has no -0.
x86_il_integer_from_float :: proc "contextless" (
	lift: ^X86_Il_Lift,
	value: ^il.Pure,
	width: u32,
	sign: cstring = nil,
) -> (^il.Pure, ^il.Effect) {
	rounded, set_value := x86_il_round_float(lift, value)
	set_rounded := il_setl("f_rnd_rm", rounded)
	result := rounded_to_integer(.Binary80, width)
	if sign == nil {
		return result, il_seq(set_value, set_rounded)
	}
	return result, il_seq(set_value, set_rounded, il_setl(sign, il_is_fneg(il_varl("f_rnd_rm"))))
}

// Convert a float in a constant rounding mode.
x86_il_integer_from_float_with_mode :: proc "contextless" (
	value: ^il.Pure,
	format: util.Float_Format,
	width: u32,
	mode: util.Float_Rounding_Mode,
) -> (^il.Pure, ^il.Effect) {
	return rounded_to_integer(format, width), il_setl("f_rnd_rm", il_fround(mode, value))
}
