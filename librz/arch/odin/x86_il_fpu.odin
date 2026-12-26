// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the FPU in the RzIL of x86.
//
// The registers st0 to st7 have the numbers relative to the top of the stack, so
// they move if a value is pushed or popped.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

// Bits of the status word
@(private = "file")
Condition_Bit :: enum u64 {
	C0 = 8,
	C1 = 9,
	C2 = 10,
	C3 = 14,
}

@(private = "file")
STACK_TOP_SHIFT :: 11

@(private = "file")
STACK_TOP_MASK :: 0x3800

@(rodata, private = "file")
STACK := [8]cstring{"st0", "st1", "st2", "st3", "st4", "st5", "st6", "st7"}

@(private = "file")
is_stack_register :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> bool {
	return operand.type == zydis.ZYDIS_OPERAND_TYPE_REGISTER && zydis.ZydisRegisterGetClass(operand.reg.value) == zydis.ZYDIS_REGCLASS_X87
}

@(private = "file")
stack_index :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> int {
	return int(zydis.ZydisRegisterGetId(operand.reg.value)) & 7
}

@(private = "file")
get_stack :: proc "contextless" (index: int) -> ^il.Pure {
	return il_bv2f(.Binary80, il_varg(STACK[index]))
}

@(private = "file")
set_stack :: proc "contextless" (index: int, value: ^il.Pure) -> ^il.Effect {
	return il_setg(STACK[index], il_f2bv(value))
}

// The format of an operand in the memory, which has 32, 64 or 80 bits.
@(private = "file")
operand_format :: proc "contextless" (width: u32) -> util.Float_Format {
	switch width {
	case 32:
		return .Binary32
	case 64:
		return .Binary64
	}
	return .Binary80
}

@(private = "file")
get_operand :: proc "contextless" (lift: ^X86_Il_Lift, index: int) -> ^il.Pure {
	operand := &lift.operands[index]
	if is_stack_register(operand) {
		return get_stack(stack_index(operand))
	}
	return il_bv2f(operand_format(x86_il_get_width(lift, index)), x86_il_get_operand(lift, index))
}

// Store a float with 80 bits.
@(private = "file")
set_operand :: proc "contextless" (lift: ^X86_Il_Lift, index: int, value: ^il.Pure) -> ^il.Effect {
	operand := &lift.operands[index]
	if is_stack_register(operand) {
		return set_stack(stack_index(operand), value)
	}
	format := operand_format(x86_il_get_width(lift, index))
	if format == .Binary80 {
		return x86_il_set_operand(lift, index, il_f2bv(value))
	}
	resized, setup := x86_il_resize_float(lift, value, format)
	return il_seq(setup, x86_il_set_operand(lift, index, il_f2bv(resized)))
}

// Replace the bits of the status word which are not in `mask`.
@(private = "file")
merge_status :: proc "contextless" (bits: ^il.Pure, mask: u64) -> ^il.Effect {
	return il_setg("swd", il_logor(bits, il_logand(il_u16(mask), il_varg("swd"))))
}

@(private = "file")
set_condition :: proc "contextless" (bit: Condition_Bit, value: ^il.Pure) -> ^il.Effect {
	return merge_status(il_shiftl0(il_bool_to_bv(value, 16), il_u8(u64(bit))), 0xffff &~ (1 << u64(bit)))
}

@(private = "file")
get_stack_top :: proc "contextless" () -> ^il.Pure {
	return il_unsigned(3, il_shiftr0(il_varg("swd"), il_u8(STACK_TOP_SHIFT)))
}

@(private = "file")
set_stack_top :: proc "contextless" (top: ^il.Pure) -> ^il.Effect {
	return merge_status(il_shiftl0(il_unsigned(16, top), il_u8(STACK_TOP_SHIFT)), 0xffff &~ STACK_TOP_MASK)
}

// Push a float with 80 bits, or with `setup` a value which needs that effect
// before its use.
@(private = "file")
push :: proc "contextless" (value: ^il.Pure, setup: ^il.Effect = nil) -> ^il.Effect {
	// The width of the top is 3 bits, so it wraps around.
	set_top := set_stack_top(il_sub(get_stack_top(), il_un(3, 1)))
	move := set_stack(0, value)
	if setup != nil {
		move = il_seq(setup, move)
	}
	for i in 1 ..< len(STACK) {
		move = il_seq(set_stack(i, get_stack(i - 1)), move)
	}
	// The top is 7 after an overflow.
	return il_seq(set_top, move, set_condition(.C1, il_eq(get_stack_top(), il_un(3, 7))))
}

@(private = "file")
pop :: proc "contextless" () -> ^il.Effect {
	set_top := set_stack_top(il_add(get_stack_top(), il_un(3, 1)))
	move := set_stack(6, get_stack(7))
	#reverse for _, i in STACK[:6] {
		move = il_seq(set_stack(i, get_stack(i + 1)), move)
	}
	// The top is 0 after an underflow.
	return il_seq(set_top, move, set_condition(.C1, il_eq(get_stack_top(), il_un(3, 0))))
}

// Control

// FNINIT
x86_il_fpu_reset :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(
		il_setg("cwd", il_u16(0x37f)),
		il_setg("swd", il_u16(0)),
		il_setg("ftw", il_u16(0xffff)),
		il_setg("frip", il_u64(0)),
		il_setg("frdp", il_u64(0)),
	)
}

// FLDCW
x86_il_fpu_load_control :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	// The reserved bits are 0, except the bit 6 which is always 1.
	return il_setg("cwd", il_logor(il_logand(x86_il_get_operand(lift, 0), il_u16(0x1f3f)), il_u16(0x40)))
}

// FNSTCW
x86_il_fpu_store_control :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_operand(lift, 0, il_varg("cwd"))
}

// FNSTSW
x86_il_fpu_store_status :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_operand(lift, 0, il_varg("swd"))
}

// FNCLEX
x86_il_fpu_clear_exceptions :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(
		il_setg("swd", il_logand(il_varg("swd"), il_u16(0x7f00))),
		il_setg("swd", il_logand(il_varg("swd"), il_u16(0x3f80))),
	)
}

// Moves

x86_il_fpu_load :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value := get_operand(lift, 0)
	if is_stack_register(&lift.operands[0]) {
		// Read st(i) before the registers are moved.
		return il_seq(il_setl("_val", value), push(il_varl("_val")))
	}
	if x86_il_get_width(lift, 0) == 80 {
		return push(value)
	}
	return push(x86_il_resize_float(lift, value, .Binary80))
}

// FST
x86_il_fpu_store :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return set_operand(lift, 0, get_stack(0))
}

// FSTP
x86_il_fpu_store_and_pop :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(x86_il_fpu_store(lift), pop())
}

// FXCH
x86_il_fpu_exchange :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	index := 1 if lift.structure.operand_count_visible == 0 else stack_index(&lift.operands[0])
	return il_seq(
		il_setl("tmp", get_stack(0)),
		set_stack(0, get_stack(index)),
		set_stack(index, il_varl("tmp")),
		set_condition(.C1, il_false()),
	)
}

// Constants

@(private = "file")
zero :: proc "contextless" () -> ^il.Pure {
	return il.rz_il_op_new_float_from_rz_float(util.rz_float_new_zero(.Binary80, false))
}

// FLD1
x86_il_fpu_load_one :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return push(x86_il_power_of_two(.Binary80, 0))
}

// FLDZ
x86_il_fpu_load_zero :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return push(zero())
}

// FLDL2T, FLDL2E, FLDPI, FLDLG2, FLDLN2
//
// The FPU has these constants with a higher precision and rounds them to the 64
// bits of the mantissa in the registers according to the rounding mode. Here
// are the binary128 values.
x86_il_fpu_load_constant :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	upper, lower: u64
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_FLDL2T: // log2(10)
		upper, lower = 0x4000a934f0979a37, 0x15fc9257edfe9b60
	case zydis.ZYDIS_MNEMONIC_FLDL2E: // log2(e)
		upper, lower = 0x3fff71547652b82f, 0xe1777d0ffda0d23a
	case zydis.ZYDIS_MNEMONIC_FLDPI: // pi
		upper, lower = 0x4000921fb54442d1, 0x8469898cc51701b8
	case zydis.ZYDIS_MNEMONIC_FLDLG2: // log10(2)
		upper, lower = 0x3ffd34413509f79f, 0xef311f12b35816f9
	case zydis.ZYDIS_MNEMONIC_FLDLN2: // ln(2)
		upper, lower = 0x3ffe62e42fefa39e, 0xf35793c7673007e6
	}
	bits := il_logor(il_shiftl0(il_un(128, upper), il_u8(64)), il_un(128, lower))
	value, setup := x86_il_resize_float(lift, il_floatv128(bits), .Binary80)
	return il_seq(setup, push(value))
}

// Integers

// FILD
x86_il_fpu_load_integer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value, setup := x86_il_float_from_integer(lift, x86_il_get_operand(lift, 0))
	return il_seq(setup, push(value))
}

// FIST
x86_il_fpu_store_integer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value, setup := x86_il_integer_from_float(lift, get_stack(0), x86_il_get_width(lift, 0))
	return il_seq(setup, x86_il_set_operand(lift, 0, value))
}

// FISTP, FISTTP
x86_il_fpu_store_integer_and_pop :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	value: ^il.Pure
	setup: ^il.Effect
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_FISTTP {
		value, setup = x86_il_integer_from_float_with_mode(get_stack(0), .Binary80, width, .To_Zero)
	} else {
		value, setup = x86_il_integer_from_float(lift, get_stack(0), width)
	}
	return il_seq(setup, x86_il_set_operand(lift, 0, value), pop())
}

// The packed decimals of FBLD and FBSTP have 18 digits in 9 bytes, and the sign
// in the highest bit of the byte behind them.
@(private = "file")
DECIMAL_BYTES :: 9

// FBLD
x86_il_fpu_load_decimal :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	address := x86_il_get_address(lift, &lift.operands[0].mem)
	tens := il_mul(il_shiftr0(il_varl("byte"), il_u8(4)), il_u8(10))
	digits := il_add(tens, il_logand(il_varl("byte"), il_u8(0xf)))
	decode := il_repeat(
		il_inv(il_msb(il_varl("i"))),
		il_seq(
			il_setl("byte", il_loadw(8, il_add(il_varl("mem"), il_varl("i")))),
			il_setl("val", il_add(il_mul(il_varl("val"), il_u64(100)), il_unsigned(64, digits))),
			il_setl("i", il_sub(il_varl("i"), il_un(lift.bits, 1))),
		),
	)
	value, setup := x86_il_float_from_integer(lift, il_varl("val"))
	sign_byte := il_loadw(8, il_add(il_varl("mem"), il_un(lift.bits, DECIMAL_BYTES)))
	return il_seq(
		il_setl("mem", address),
		il_setl("i", il_un(lift.bits, DECIMAL_BYTES - 1)),
		il_setl("val", il_u64(0)),
		decode,
		il_seq(setup, il_setl("f", value)),
		push(il_ite(il_msb(sign_byte), il_fneg(il_varl("f")), il_varl("f"))),
	)
}

// FBSTP
x86_il_fpu_store_decimal :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	byte_address :: proc "contextless" () -> ^il.Pure {
		return il_add(il_varl("mem"), il_varl("i"))
	}
	value, setup := x86_il_integer_from_float(lift, get_stack(0), 64, "sgn")
	absolute := il_ite(il_msb(il_varl("val")), il_neg(il_varl("val")), il_varl("val"))

	tens := il_div(il_mod(il_varl("val"), il_u64(100)), il_u64(10))
	digits := il_logor(il_shiftl0(tens, il_u8(4)), il_mod(il_varl("val"), il_u64(10)))
	encode := il_repeat(
		il_ult(il_varl("i"), il_un(lift.bits, DECIMAL_BYTES)),
		il_seq(
			il_storew(byte_address(), il_unsigned(8, digits)),
			il_setl("val", il_div(il_varl("val"), il_u64(100))),
			il_setl("i", il_add(il_varl("i"), il_un(lift.bits, 1))),
		),
	)
	store := il_seq(
		il_setl("i", il_un(lift.bits, 0)),
		encode,
		il_setl("mem", byte_address()),
		il_branch(il_varl("sgn"), il_storew(il_varl("mem"), il_u8(0x80)), il_storew(il_varl("mem"), il_u8(0))),
	)
	store_indefinite := il_seq(
		il_storew(il_varl("mem"), il_u64(0xc000000000000000)),
		il_storew(il_add(il_varl("mem"), il_un(lift.bits, 8)), il_u16(0xffff)),
	)
	return il_seq(
		il_seq(setup, il_setl("val", value)),
		pop(),
		il_setl("val", absolute),
		il_setl("mem", x86_il_get_address(lift, &lift.operands[0].mem)),
		il_branch(il_uge(il_varl("val"), il_u64(1_000_000_000_000_000_000)), store_indefinite, store),
	)
}

// Arithmetic

// Set st(index) to its value combined with the source.
@(private = "file")
combine :: proc "contextless" (lift: ^X86_Il_Lift, index: int, source: ^il.Pure) -> (setup, set: ^il.Effect) {
	operation: X86_Il_Rounded_Operation
	is_reversed := false
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_FADD, zydis.ZYDIS_MNEMONIC_FADDP, zydis.ZYDIS_MNEMONIC_FIADD:
		operation = .Add
	case zydis.ZYDIS_MNEMONIC_FMUL, zydis.ZYDIS_MNEMONIC_FMULP, zydis.ZYDIS_MNEMONIC_FIMUL:
		operation = .Multiply
	case zydis.ZYDIS_MNEMONIC_FSUB, zydis.ZYDIS_MNEMONIC_FSUBP, zydis.ZYDIS_MNEMONIC_FISUB:
		operation = .Subtract
	case zydis.ZYDIS_MNEMONIC_FSUBR, zydis.ZYDIS_MNEMONIC_FSUBRP, zydis.ZYDIS_MNEMONIC_FISUBR:
		operation, is_reversed = .Subtract, true
	case zydis.ZYDIS_MNEMONIC_FDIV, zydis.ZYDIS_MNEMONIC_FDIVP, zydis.ZYDIS_MNEMONIC_FIDIV:
		operation = .Divide
	case zydis.ZYDIS_MNEMONIC_FDIVR, zydis.ZYDIS_MNEMONIC_FDIVRP, zydis.ZYDIS_MNEMONIC_FIDIVR:
		operation, is_reversed = .Divide, true
	}
	x, y := source, get_stack(index)
	if is_reversed {
		x, y = y, x
	}
	result: ^il.Pure
	result, setup = x86_il_float_arithmetic(lift, operation, x, y)
	return setup, set_stack(index, result)
}

// FADD, FMUL, FSUB, FSUBR, FDIV, FDIVR with a source in the memory or two
// registers
x86_il_fpu_arithmetic :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	index, source := 0, 0
	if lift.structure.operand_count_visible == 2 {
		index, source = stack_index(&lift.operands[0]), 1
	}
	value, resize := x86_il_resize_float(lift, get_operand(lift, source), .Binary80)
	return il_seq(resize, il_seq(combine(lift, index, value)))
}

// The arithmetic instructions which combine a register with st0 and pop it
x86_il_fpu_arithmetic_and_pop :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	index := stack_index(&lift.operands[0]) if lift.structure.operand_count_visible == 2 else 1
	setup, set := combine(lift, index, get_stack(0))
	return il_seq(setup, set, pop())
}

// The arithmetic instructions with an integer in the memory
x86_il_fpu_integer_arithmetic :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value, convert := x86_il_float_from_integer(lift, x86_il_get_operand(lift, 0))
	setup, set := combine(lift, 0, value)
	return il_seq(convert, setup, set)
}

// FABS
x86_il_fpu_absolute :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(set_stack(0, il_fabs(get_stack(0))), set_condition(.C1, il_false()))
}

// FCHS
x86_il_fpu_negate :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(set_stack(0, il_fneg(get_stack(0))), set_condition(.C1, il_false()))
}

// FRNDINT
x86_il_fpu_round :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value, setup := x86_il_round_float(lift, get_stack(0))
	return il_seq(setup, set_stack(0, value))
}

// FSQRT
x86_il_fpu_square_root :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value, setup := x86_il_square_root(lift, get_stack(0))
	return il_seq(setup, set_stack(0, value))
}

// Comparisons

// Compare st0 with a float of 80 bits. The results are the local variables
// _unordered, _less and _equal, which are all true if one of the operands is not
// a number.
@(private = "file")
compare :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	is_unordered := il_or(il_is_fnan(il_varl("_cmp_x")), il_is_fnan(il_varl("_cmp_y")))
	return il_seq(
		il_setl("_cmp_x", get_stack(0)),
		il_setl("_cmp_y", value),
		il_setl("_unordered", is_unordered),
		il_setl("_less", il_or(il_varl("_unordered"), il_flt(il_varl("_cmp_x"), il_varl("_cmp_y")))),
		il_setl("_equal", il_or(il_varl("_unordered"), il_feq(il_varl("_cmp_x"), il_varl("_cmp_y")))),
	)
}

@(private = "file")
compare_to_status :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		compare(value),
		set_condition(.C0, il_varl("_less")),
		set_condition(.C1, il_false()),
		set_condition(.C2, il_varl("_unordered")),
		set_condition(.C3, il_varl("_equal")),
	)
}

// FCOM, FCOMP, FCOMPP, FUCOM, FUCOMP, FUCOMPP
//
// The exception for the operands which are not a number is not implemented, so
// the unordered comparisons are the same as the others.
x86_il_fpu_compare :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value: ^il.Pure
	if lift.structure.operand_count_visible == 0 {
		value = get_stack(1)
	} else {
		operand := int(lift.structure.operand_count_visible) - 1
		value = get_operand(lift, operand)
		if x86_il_get_width(lift, operand) != 80 {
			// No rounding happens for the wider format.
			value = il_fconvert(.Binary80, .Nearest_Even, value)
		}
	}
	effect := compare_to_status(value)
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_FCOMP, zydis.ZYDIS_MNEMONIC_FUCOMP:
		return il_seq(effect, pop())
	case zydis.ZYDIS_MNEMONIC_FCOMPP, zydis.ZYDIS_MNEMONIC_FUCOMPP:
		return il_seq(effect, pop(), pop())
	}
	return effect
}

// FICOM, FICOMP
x86_il_fpu_compare_integer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value, setup := x86_il_float_from_integer(lift, x86_il_get_operand(lift, 0))
	effect := compare_to_status(value)
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_FICOMP {
		effect = il_seq(effect, pop())
	}
	return il_seq(setup, effect)
}

// FCOMI, FUCOMI
x86_il_fpu_compare_to_flags :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_seq(
		compare(get_operand(lift, int(lift.structure.operand_count_visible) - 1)),
		set_condition(.C1, il_false()),
		il_setg("zf", il_varl("_equal")),
		il_setg("pf", il_varl("_unordered")),
		il_setg("cf", il_varl("_less")),
		il_setg("of", il_false()),
		il_setg("sf", il_false()),
		il_setg("af", il_false()),
	)
}

// FTST
x86_il_fpu_compare_with_zero :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return compare_to_status(zero())
}
