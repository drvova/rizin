// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The IL of the extensions F and D of RISC-V, for operands in the floating
// point registers. These have 64 bits. A narrower value in them is boxed: all
// upper bits are set.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
REGISTER_BITS :: 64

// The flags of fcsr
@(private = "file")
INEXACT :: 0x01
@(private = "file")
UNDERFLOW :: 0x02
@(private = "file")
OVERFLOW :: 0x04
@(private = "file")
DIVISION_BY_ZERO :: 0x08
@(private = "file")
INVALID_OPERATION :: 0x10

// The rounding mode of the IL for each value of the field frm of fcsr, 4 bits
// each. The reserved values 5 to 7 round to the nearest even value.
@(private = "file")
DYNAMIC_ROUNDING_MODES ::
	u64(util.Float_Rounding_Mode.Nearest_Even) << 0 |
	u64(util.Float_Rounding_Mode.To_Zero) << 4 |
	u64(util.Float_Rounding_Mode.Down) << 8 |
	u64(util.Float_Rounding_Mode.Up) << 12 |
	u64(util.Float_Rounding_Mode.Nearest_Away) << 16

@(private = "file")
Format :: struct {
	kind:          util.Float_Format,
	bits:          u32,
	mantissa_bits: u32,
	exponent_bits: u32,
	exponent_bias: u32,
}

@(private = "file")
SINGLE :: Format{.Binary32, 32, 23, 8, 127}
@(private = "file")
DOUBLE :: Format{.Binary64, 64, 52, 11, 1023}

@(private = "file")
Sign_Source :: enum {
	Copy,
	Negate,
	Xor,
}

// Accepts the registers of F and D.
@(private = "file")
float_register_name :: proc "contextless" (operand: ^cs.cs_riscv_op) -> (name: cstring, ok: bool) {
	if operand.type != cs.RISCV_OP_REG {
		return
	}
	switch operand.reg {
	case cs.RISCV_REG_F0_D ..= cs.RISCV_REG_F31_D:
		return RISCV_REGISTERS[RISCV_INTEGER_REGISTERS + operand.reg - cs.RISCV_REG_F0_D], true
	case cs.RISCV_REG_F0_F ..= cs.RISCV_REG_F31_F:
		return RISCV_REGISTERS[RISCV_INTEGER_REGISTERS + operand.reg - cs.RISCV_REG_F0_F], true
	}
	return
}

// The names of the first operands, which must be floating point registers. The
// extensions Zfinx and Zdinx use the integer registers, and have no IL.
@(private = "file")
float_operands :: proc "contextless" (lifter: ^Riscv_Lifter, $COUNT: int) -> (names: [COUNT]cstring, ok: bool) {
	if len(lifter.operands) < COUNT {
		return
	}
	for &name, i in names {
		name = float_register_name(&lifter.operands[i]) or_return
	}
	return names, true
}

@(private = "file")
constant :: #force_inline proc "contextless" (format: Format, value: u64) -> ^il.Pure {
	return il_un(format.bits, value)
}

// 2^exponent
@(private = "file")
power_of_two :: proc "contextless" (format: Format, exponent: i32) -> ^il.Pure {
	biased := u64(i32(format.exponent_bias) + exponent)
	return il_bv2f(format.kind, constant(format, biased << format.mantissa_bits))
}

// Every NaN result is this one, whatever the operands are.
@(private = "file")
canonical_nan :: proc "contextless" (format: Format) -> ^il.Pure {
	QUIET_EXPONENT_BITS :: 1
	ones := u64(1) << (format.exponent_bits + QUIET_EXPONENT_BITS) - 1
	return constant(format, ones << (format.mantissa_bits - QUIET_EXPONENT_BITS))
}

// The lower bits of a register, for the instructions which only move values.
@(private = "file")
read_unchecked :: proc "contextless" (format: Format, name: cstring) -> ^il.Pure {
	value := il_varg(name)
	return il_cast(format.bits, il_false(), value) if format.bits < REGISTER_BITS else value
}

// The bits of the value in a register, which is NaN if it is not boxed.
@(private = "file")
read_bits :: proc "contextless" (format: Format, name: cstring) -> ^il.Pure {
	if format.bits == REGISTER_BITS {
		return il_varg(name)
	}
	upper := REGISTER_BITS - format.bits
	box := il_extract64(il_varg(name), il_un(64, u64(format.bits)), il_un(32, u64(upper)))
	is_boxed := il_eq(box, il_un(64, u64(1) << upper - 1))
	return il_ite(is_boxed, read_unchecked(format, name), canonical_nan(format))
}

@(private = "file")
read_float :: proc "contextless" (format: Format, name: cstring) -> ^il.Pure {
	return il_bv2f(format.kind, read_bits(format, name))
}

@(private = "file")
write_bits :: proc "contextless" (format: Format, name: cstring, value: ^il.Pure) -> ^il.Effect {
	if format.bits < REGISTER_BITS {
		return il_setg(name, il_append(il_un(REGISTER_BITS - format.bits, max(u64)), value))
	}
	return il_setg(name, value)
}

// Writes the variable _r. The value of a NaN is not the one of the IL.
@(private = "file")
write_result :: proc "contextless" (format: Format, name: cstring) -> ^il.Effect {
	return write_bits(format, name, il_ite(il_is_fnan(il_varl("_r")), canonical_nan(format), il_f2bv(il_varl("_r"))))
}

// The highest bit of the mantissa of a signaling NaN is 0.
@(private = "file")
is_signaling_nan :: proc "contextless" (format: Format, variable: cstring) -> ^il.Pure {
	bits := il_f2bv(il_varl(variable))
	position := u64(format.mantissa_bits - 1)
	quiet: ^il.Pure
	if format.bits == 32 {
		quiet = il_extract32(bits, il_un(32, position), il_un(32, 1))
	} else {
		quiet = il_extract64(bits, il_un(64, position), il_un(32, 1))
	}
	return il_and(il_is_fnan(il_varl(variable)), il_is_zero(quiet))
}

@(private = "file")
raise_flag :: proc "contextless" (flag: u64, condition: ^il.Pure) -> ^il.Pure {
	return il_ite(condition, il_un(32, flag), il_un(32, 0))
}

@(private = "file")
raise_invalid_operation :: proc "contextless" (condition: ^il.Pure) -> ^il.Effect {
	return il_setg("fcsr", il_logor(il_varg("fcsr"), raise_flag(INVALID_OPERATION, condition)))
}

// Adds the exceptions of the computation of _r to the flags.
@(private = "file")
update_flags :: proc "contextless" () -> ^il.Effect {
	add :: #force_inline proc "contextless" (flags: ^il.Pure, flag: u64, exceptions: util.Float_Exceptions) -> ^il.Pure {
		// RzFloatException has the values of the set, although the binding takes an element
		exception := transmute(util.Float_Exception)exceptions
		return il_logor(flags, raise_flag(flag, il_fexcept(exception, il_varl("_r"))))
	}
	flags := il_varg("fcsr")
	flags = add(flags, INEXACT, {.Inexact})
	flags = add(flags, UNDERFLOW, {.Underflow})
	flags = add(flags, OVERFLOW, {.Overflow})
	flags = add(flags, DIVISION_BY_ZERO, {.Division_By_Zero})
	flags = add(flags, INVALID_OPERATION, {.Invalid_Operation})
	return il_setg("fcsr", flags)
}

// The rounding mode of an instruction: a constant, or the one of fcsr.
@(private = "file")
Rounding :: struct {
	is_dynamic: bool,
	mode:       util.Float_Rounding_Mode,
}

@(private = "file")
find_rounding :: proc "contextless" (lifter: ^Riscv_Lifter) -> Rounding {
	switch lifter.rounding_mode {
	case cs.RISCV_RM_DYN:
		return {true, .Nearest_Even}
	case cs.RISCV_RM_RNE:
		return {false, .Nearest_Even}
	case cs.RISCV_RM_RTZ:
		return {false, .To_Zero}
	case cs.RISCV_RM_RDN:
		return {false, .Down}
	case cs.RISCV_RM_RUP:
		return {false, .Up}
	case cs.RISCV_RM_RMM:
		return {false, .Nearest_Away}
	}
	util.warn_if_reached()
	return {false, .Nearest_Even}
}

// Sets the variable _rmode for the effect if the mode is dynamic.
@(private = "file")
with_rounding :: proc "contextless" (rounding: Rounding, effect: ^il.Effect) -> ^il.Effect {
	if !rounding.is_dynamic {
		return effect
	}
	field := il_extract32(il_varg("fcsr"), il_un(32, 5), il_un(32, 3))
	mode := il_extract32(il_un(32, DYNAMIC_ROUNDING_MODES), il_shiftl0(field, il_un(32, 2)), il_un(32, 4))
	return il_seq(il_setl("_rmode", mode), effect)
}

@(private = "file")
commit :: proc "contextless" (format: Format, rounding: Rounding, destination: cstring, result: ^il.Pure) -> ^il.Effect {
	return with_rounding(
		rounding,
		il_seq(il_setl("_r", result), write_result(format, destination), update_flags()),
	)
}

@(private = "file")
Operation :: enum {
	Add,
	Subtract,
	Multiply,
	Divide,
}

@(private = "file")
lift_computation :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format, operation: Operation) -> ^il.Effect {
	names, ok := float_operands(lifter, 3)
	if !ok {
		return nil
	}
	a, b := read_float(format, names[1]), read_float(format, names[2])
	rounding := find_rounding(lifter)
	result: ^il.Pure
	switch operation {
	case .Add:
		result = il_fadd_dyn_rmode(il_varl("_rmode"), a, b) if rounding.is_dynamic else il_fadd(rounding.mode, a, b)
	case .Subtract:
		result = il_fsub_dyn_rmode(il_varl("_rmode"), a, b) if rounding.is_dynamic else il_fsub(rounding.mode, a, b)
	case .Multiply:
		result = il_fmul_dyn_rmode(il_varl("_rmode"), a, b) if rounding.is_dynamic else il_fmul(rounding.mode, a, b)
	case .Divide:
		result = il_fdiv_dyn_rmode(il_varl("_rmode"), a, b) if rounding.is_dynamic else il_fdiv(rounding.mode, a, b)
	}
	return commit(format, rounding, names[0], result)
}

@(private = "file")
lift_square_root :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format) -> ^il.Effect {
	names, ok := float_operands(lifter, 2)
	if !ok {
		return nil
	}
	rounding := find_rounding(lifter)
	value := read_float(format, names[1])
	result := il_fsqrt_dyn_rmode(il_varl("_rmode"), value) if rounding.is_dynamic else il_fsqrt(rounding.mode, value)
	return commit(format, rounding, names[0], result)
}

// (+-a * b) +- c. The operands are negated and not the result, because the
// latter has another sign if it is 0, and another value if it is rounded.
@(private = "file")
lift_multiply_add :: proc "contextless" (
	lifter: ^Riscv_Lifter,
	format: Format,
	negates_product := false,
	negates_addend := false,
) -> ^il.Effect {
	names, ok := float_operands(lifter, 4)
	if !ok {
		return nil
	}
	a, b, addend := read_float(format, names[1]), read_float(format, names[2]), read_float(format, names[3])
	if negates_product {
		a = il_fneg(a)
	}
	if negates_addend {
		addend = il_fneg(addend)
	}
	rounding := find_rounding(lifter)
	result :=
		il_fmad_dyn_rmode(il_varl("_rmode"), a, b, addend) if rounding.is_dynamic else il_fmad(rounding.mode, a, b, addend)
	return commit(format, rounding, names[0], result)
}

@(private = "file")
lift_sign_injection :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format, source: Sign_Source) -> ^il.Effect {
	names, ok := float_operands(lifter, 3)
	if !ok {
		return nil
	}
	sign_bit := u64(1) << (format.bits - 1)
	sign := read_bits(format, names[2])
	switch source {
	case .Copy:
	case .Negate:
		sign = il_lognot(sign)
	case .Xor:
		sign = il_logxor(read_bits(format, names[1]), sign)
	}
	magnitude := il_logand(read_bits(format, names[1]), constant(format, ~sign_bit))
	return write_bits(format, names[0], il_logor(magnitude, il_logand(sign, constant(format, sign_bit))))
}

// -0 is less than +0 here. A single NaN is not the result, but both raise an
// exception if they are signaling.
@(private = "file")
lift_extremum :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format, is_maximum: bool) -> ^il.Effect {
	names, ok := float_operands(lifter, 3)
	if !ok {
		return nil
	}
	are_zero := il_and(il_is_fzero(il_varl("_a")), il_is_fzero(il_varl("_b")))
	a_wins: ^il.Pure
	if is_maximum {
		a_wins = il_or(il_fgt(il_varl("_a"), il_varl("_b")), il_and(are_zero, il_is_fpos(il_varl("_a"))))
	} else {
		a_wins = il_or(il_flt(il_varl("_a"), il_varl("_b")), il_and(are_zero, il_is_fneg(il_varl("_a"))))
	}
	return il_seq(
		il_setl("_a", read_float(format, names[1])),
		il_setl("_b", read_float(format, names[2])),
		raise_invalid_operation(il_or(is_signaling_nan(format, "_a"), is_signaling_nan(format, "_b"))),
		il_setl("_r", il_ite(il_or(il_is_fnan(il_varl("_b")), a_wins), il_varl("_a"), il_varl("_b"))),
		write_result(format, names[0]),
	)
}

// The comparisons with NaN are false. Quiet NaNs raise an exception only if the
// comparison is signaling.
@(private = "file")
lift_comparison :: proc "contextless" (
	lifter: ^Riscv_Lifter,
	format: Format,
	compare: proc "c" (a, b: ^il.Pure) -> ^il.Pure,
	is_signaling: bool,
) -> ^il.Effect {
	operands := lifter.operands
	if !riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG, cs.RISCV_OP_REG) {
		return nil
	}
	a, a_ok := float_register_name(&operands[1])
	b, b_ok := float_register_name(&operands[2])
	if !a_ok || !b_ok {
		return nil
	}
	invalid: ^il.Pure
	if is_signaling {
		invalid = il_or(il_is_fnan(il_varl("_a")), il_is_fnan(il_varl("_b")))
	} else {
		invalid = il_or(is_signaling_nan(format, "_a"), is_signaling_nan(format, "_b"))
	}
	return il_seq(
		il_setl("_a", read_float(format, a)),
		il_setl("_b", read_float(format, b)),
		raise_invalid_operation(invalid),
		riscv_write_register(operands[0].reg, il_bool_to_bv(compare(il_varl("_a"), il_varl("_b")), lifter.bits)),
	)
}

// The operands of an instruction with an integer destination.
@(private = "file")
integer_result_operands :: proc "contextless" (lifter: ^Riscv_Lifter) -> (register: u32, name: cstring, ok: bool) {
	operands := lifter.operands
	if !riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG) {
		return
	}
	name = float_register_name(&operands[1]) or_return
	return operands[0].reg, name, true
}

// The operands of an instruction with an integer source.
@(private = "file")
integer_source_operands :: proc "contextless" (lifter: ^Riscv_Lifter) -> (name: cstring, register: u32, ok: bool) {
	operands := lifter.operands
	if !riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG) {
		return
	}
	name = float_register_name(&operands[0]) or_return
	return name, operands[1].reg, true
}

// Sets one bit for the class of the value.
@(private = "file")
lift_classification :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format) -> ^il.Effect {
	register, name, ok := integer_result_operands(lifter)
	if !ok {
		return nil
	}
	is_negative :: #force_inline proc "contextless" (condition: ^il.Pure) -> ^il.Pure {
		return il_and(il_varl("_neg"), condition)
	}
	is_positive :: #force_inline proc "contextless" (condition: ^il.Pure) -> ^il.Pure {
		return il_and(il_inv(il_varl("_neg")), condition)
	}
	classes := [?]^il.Pure {
		is_negative(il_is_finf(il_varl("_f"))),
		is_negative(il_varl("_normal")),
		is_negative(il_varl("_subnormal")),
		is_negative(il_is_fzero(il_varl("_f"))),
		is_positive(il_is_fzero(il_varl("_f"))),
		is_positive(il_varl("_subnormal")),
		is_positive(il_varl("_normal")),
		is_positive(il_is_finf(il_varl("_f"))),
		is_signaling_nan(format, "_f"),
		il_and(il_is_fnan(il_varl("_f")), il_inv(is_signaling_nan(format, "_f"))),
	}
	result: ^il.Pure
	for class, i in classes {
		bit := il_shiftl0(il_bool_to_bv(class, lifter.bits), il_un(lifter.bits, u64(i)))
		result = il_logor(result, bit) if i > 0 else bit
	}
	smallest_normal := power_of_two(format, 1 - i32(format.exponent_bias))
	is_special := il_or(il_is_finf(il_varl("_f")), il_is_fnan(il_varl("_f")))
	return il_seq(
		il_setl("_f", read_float(format, name)),
		il_setl("_neg", il_is_fneg(il_varl("_f"))),
		il_setl("_tiny", il_flt(il_fabs(il_varl("_f")), smallest_normal)),
		il_setl("_subnormal", il_and(il_varl("_tiny"), il_inv(il_is_fzero(il_varl("_f"))))),
		il_setl("_normal", il_inv(il_or(il_varl("_tiny"), is_special))),
		riscv_write_register(register, result),
	)
}

// Converts to an integer of 32 or 64 bits. A value outside of the range of the
// result becomes the nearest limit and NaN the upper one; both are invalid.
@(private = "file")
lift_to_integer :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format, bits: u32, is_signed: bool) -> ^il.Effect {
	if bits > lifter.bits {
		return nil
	}
	register, name, ok := integer_result_operands(lifter)
	if !ok {
		return nil
	}
	rounding := find_rounding(lifter)
	// The rounded value has an integer in lower ..< upper. Both are exact.
	lower, upper: ^il.Pure
	minimum, maximum: u64
	if is_signed {
		lower = il_fneg(power_of_two(format, i32(bits) - 1))
		upper = power_of_two(format, i32(bits) - 1)
		minimum = 1 << (bits - 1)
		maximum = minimum - 1
	} else {
		lower = il_bv2f(format.kind, constant(format, 0))
		upper = power_of_two(format, i32(bits))
		maximum = max(u64) >> (64 - bits)
	}
	rounded, converted: ^il.Pure
	if rounding.is_dynamic {
		convert := il_f2sint_dyn_rmode if is_signed else il_f2int_dyn_rmode
		rounded = il_fround_dyn_rmode(il_varl("_rmode"), il_varl("_f"))
		converted = convert(bits, il_varl("_rmode"), il_varl("_rounded"))
	} else {
		convert := il_f2sint if is_signed else il_f2int
		rounded = il_fround(rounding.mode, il_varl("_f"))
		converted = convert(bits, rounding.mode, il_varl("_rounded"))
	}
	limit := il_ite(il_flt(il_varl("_rounded"), il_dup(lower)), il_un(bits, minimum), il_un(bits, maximum))
	in_range := il_and(il_fge(il_varl("_rounded"), lower), il_flt(il_varl("_rounded"), upper))
	result := il_varl("_int")
	if bits == 32 {
		result = il_signed(lifter.bits, result)
	}
	inexact := raise_flag(INEXACT, il_fne(il_varl("_rounded"), il_varl("_f")))
	return with_rounding(
		rounding,
		il_seq(
			il_setl("_f", read_float(format, name)),
			il_setl("_rounded", rounded),
			il_setl("_nv", il_inv(in_range)),
			il_setl("_int", il_ite(il_varl("_nv"), limit, converted)),
			riscv_write_register(register, result),
			il_setg("fcsr", il_logor(il_varg("fcsr"), il_ite(il_varl("_nv"), il_un(32, INVALID_OPERATION), inexact))),
		),
	)
}

// Converts from an integer of 32 or 64 bits.
@(private = "file")
lift_from_integer :: proc "contextless" (
	lifter: ^Riscv_Lifter,
	format: Format,
	bits: u32,
	is_signed: bool,
) -> ^il.Effect {
	if bits > lifter.bits {
		return nil
	}
	name, register, ok := integer_source_operands(lifter)
	if !ok {
		return nil
	}
	value := riscv_read_register(lifter, register)
	if bits == 32 {
		value = il_cast(32, il_false(), value)
		if format.bits == 64 {
			value = il_signed(64, value) if is_signed else il_cast(64, il_false(), value)
		}
	}
	rounding := find_rounding(lifter)
	result: ^il.Pure
	if rounding.is_dynamic {
		convert := il_sint2f_dyn_rmode if is_signed else il_int2f_dyn_rmode
		result = convert(format.kind, il_varl("_rmode"), value)
	} else {
		convert := il_sint2f if is_signed else il_int2f
		result = convert(format.kind, rounding.mode, value)
	}
	return commit(format, rounding, name, result)
}

@(private = "file")
lift_format_conversion :: proc "contextless" (lifter: ^Riscv_Lifter, destination, source: Format) -> ^il.Effect {
	names, ok := float_operands(lifter, 2)
	if !ok {
		return nil
	}
	rounding := find_rounding(lifter)
	value := read_float(source, names[1])
	result: ^il.Pure
	if rounding.is_dynamic {
		result = il_fconvert_dyn_rmode(destination.kind, il_varl("_rmode"), value)
	} else {
		result = il_fconvert(destination.kind, rounding.mode, value)
	}
	return commit(destination, rounding, names[0], result)
}

@(private = "file")
lift_move_to_integer :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format) -> ^il.Effect {
	register, name, ok := integer_result_operands(lifter)
	if !ok || format.bits > lifter.bits {
		return nil
	}
	value := read_unchecked(format, name)
	return riscv_write_register(register, il_signed(lifter.bits, value) if format.bits == 32 else value)
}

@(private = "file")
lift_move_from_integer :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format) -> ^il.Effect {
	name, register, ok := integer_source_operands(lifter)
	if !ok || format.bits > lifter.bits {
		return nil
	}
	value := riscv_read_register(lifter, register)
	return write_bits(format, name, il_cast(32, il_false(), value) if format.bits == 32 else value)
}

@(private = "file")
lift_transfer :: proc "contextless" (lifter: ^Riscv_Lifter, format: Format, is_load: bool) -> ^il.Effect {
	if !riscv_operands_are(lifter.operands, cs.RISCV_OP_REG, cs.RISCV_OP_MEM) {
		return nil
	}
	name, ok := float_register_name(&lifter.operands[0])
	if !ok {
		return nil
	}
	memory := lifter.operands[1].mem
	address := il_add(riscv_read_register(lifter, memory.base), il_sn(lifter.bits, memory.disp))
	if is_load {
		return write_bits(format, name, il_loadw(format.bits, address))
	}
	return il_storew(address, read_unchecked(format, name))
}

// nil if the instruction is none of these extensions.
riscv_lift_float :: proc "contextless" (lifter: ^Riscv_Lifter) -> ^il.Effect {
	switch lifter.id {
	case cs.RISCV_INS_FLW:
		return lift_transfer(lifter, SINGLE, is_load = true)
	case cs.RISCV_INS_FLD, cs.RISCV_INS_C_FLD, cs.RISCV_INS_C_FLDSP:
		return lift_transfer(lifter, DOUBLE, is_load = true)
	case cs.RISCV_INS_FSW:
		return lift_transfer(lifter, SINGLE, is_load = false)
	case cs.RISCV_INS_FSD, cs.RISCV_INS_C_FSD, cs.RISCV_INS_C_FSDSP:
		return lift_transfer(lifter, DOUBLE, is_load = false)
	case cs.RISCV_INS_FADD_S:
		return lift_computation(lifter, SINGLE, .Add)
	case cs.RISCV_INS_FADD_D:
		return lift_computation(lifter, DOUBLE, .Add)
	case cs.RISCV_INS_FSUB_S:
		return lift_computation(lifter, SINGLE, .Subtract)
	case cs.RISCV_INS_FSUB_D:
		return lift_computation(lifter, DOUBLE, .Subtract)
	case cs.RISCV_INS_FMUL_S:
		return lift_computation(lifter, SINGLE, .Multiply)
	case cs.RISCV_INS_FMUL_D:
		return lift_computation(lifter, DOUBLE, .Multiply)
	case cs.RISCV_INS_FDIV_S:
		return lift_computation(lifter, SINGLE, .Divide)
	case cs.RISCV_INS_FDIV_D:
		return lift_computation(lifter, DOUBLE, .Divide)
	case cs.RISCV_INS_FSQRT_S:
		return lift_square_root(lifter, SINGLE)
	case cs.RISCV_INS_FSQRT_D:
		return lift_square_root(lifter, DOUBLE)
	case cs.RISCV_INS_FMADD_S:
		return lift_multiply_add(lifter, SINGLE)
	case cs.RISCV_INS_FMADD_D:
		return lift_multiply_add(lifter, DOUBLE)
	case cs.RISCV_INS_FMSUB_S:
		return lift_multiply_add(lifter, SINGLE, negates_addend = true)
	case cs.RISCV_INS_FMSUB_D:
		return lift_multiply_add(lifter, DOUBLE, negates_addend = true)
	case cs.RISCV_INS_FNMADD_S:
		return lift_multiply_add(lifter, SINGLE, negates_product = true, negates_addend = true)
	case cs.RISCV_INS_FNMADD_D:
		return lift_multiply_add(lifter, DOUBLE, negates_product = true, negates_addend = true)
	case cs.RISCV_INS_FNMSUB_S:
		return lift_multiply_add(lifter, SINGLE, negates_product = true)
	case cs.RISCV_INS_FNMSUB_D:
		return lift_multiply_add(lifter, DOUBLE, negates_product = true)
	case cs.RISCV_INS_FSGNJ_S:
		return lift_sign_injection(lifter, SINGLE, .Copy)
	case cs.RISCV_INS_FSGNJ_D:
		return lift_sign_injection(lifter, DOUBLE, .Copy)
	case cs.RISCV_INS_FSGNJN_S:
		return lift_sign_injection(lifter, SINGLE, .Negate)
	case cs.RISCV_INS_FSGNJN_D:
		return lift_sign_injection(lifter, DOUBLE, .Negate)
	case cs.RISCV_INS_FSGNJX_S:
		return lift_sign_injection(lifter, SINGLE, .Xor)
	case cs.RISCV_INS_FSGNJX_D:
		return lift_sign_injection(lifter, DOUBLE, .Xor)
	case cs.RISCV_INS_FMIN_S:
		return lift_extremum(lifter, SINGLE, is_maximum = false)
	case cs.RISCV_INS_FMIN_D:
		return lift_extremum(lifter, DOUBLE, is_maximum = false)
	case cs.RISCV_INS_FMAX_S:
		return lift_extremum(lifter, SINGLE, is_maximum = true)
	case cs.RISCV_INS_FMAX_D:
		return lift_extremum(lifter, DOUBLE, is_maximum = true)
	case cs.RISCV_INS_FEQ_S:
		return lift_comparison(lifter, SINGLE, il_feq, is_signaling = false)
	case cs.RISCV_INS_FEQ_D:
		return lift_comparison(lifter, DOUBLE, il_feq, is_signaling = false)
	case cs.RISCV_INS_FLT_S:
		return lift_comparison(lifter, SINGLE, il_flt, is_signaling = true)
	case cs.RISCV_INS_FLT_D:
		return lift_comparison(lifter, DOUBLE, il_flt, is_signaling = true)
	case cs.RISCV_INS_FLE_S:
		return lift_comparison(lifter, SINGLE, il_fle, is_signaling = true)
	case cs.RISCV_INS_FLE_D:
		return lift_comparison(lifter, DOUBLE, il_fle, is_signaling = true)
	case cs.RISCV_INS_FCLASS_S:
		return lift_classification(lifter, SINGLE)
	case cs.RISCV_INS_FCLASS_D:
		return lift_classification(lifter, DOUBLE)
	case cs.RISCV_INS_FCVT_W_S:
		return lift_to_integer(lifter, SINGLE, 32, is_signed = true)
	case cs.RISCV_INS_FCVT_W_D:
		return lift_to_integer(lifter, DOUBLE, 32, is_signed = true)
	case cs.RISCV_INS_FCVT_S_W:
		return lift_from_integer(lifter, SINGLE, 32, is_signed = true)
	case cs.RISCV_INS_FCVT_D_W:
		return lift_from_integer(lifter, DOUBLE, 32, is_signed = true)
	case cs.RISCV_INS_FCVT_WU_S:
		return lift_to_integer(lifter, SINGLE, 32, is_signed = false)
	case cs.RISCV_INS_FCVT_WU_D:
		return lift_to_integer(lifter, DOUBLE, 32, is_signed = false)
	case cs.RISCV_INS_FCVT_S_WU:
		return lift_from_integer(lifter, SINGLE, 32, is_signed = false)
	case cs.RISCV_INS_FCVT_D_WU:
		return lift_from_integer(lifter, DOUBLE, 32, is_signed = false)
	case cs.RISCV_INS_FCVT_L_S:
		return lift_to_integer(lifter, SINGLE, 64, is_signed = true)
	case cs.RISCV_INS_FCVT_L_D:
		return lift_to_integer(lifter, DOUBLE, 64, is_signed = true)
	case cs.RISCV_INS_FCVT_S_L:
		return lift_from_integer(lifter, SINGLE, 64, is_signed = true)
	case cs.RISCV_INS_FCVT_D_L:
		return lift_from_integer(lifter, DOUBLE, 64, is_signed = true)
	case cs.RISCV_INS_FCVT_LU_S:
		return lift_to_integer(lifter, SINGLE, 64, is_signed = false)
	case cs.RISCV_INS_FCVT_LU_D:
		return lift_to_integer(lifter, DOUBLE, 64, is_signed = false)
	case cs.RISCV_INS_FCVT_S_LU:
		return lift_from_integer(lifter, SINGLE, 64, is_signed = false)
	case cs.RISCV_INS_FCVT_D_LU:
		return lift_from_integer(lifter, DOUBLE, 64, is_signed = false)
	case cs.RISCV_INS_FMV_X_W:
		return lift_move_to_integer(lifter, SINGLE)
	case cs.RISCV_INS_FMV_X_D:
		return lift_move_to_integer(lifter, DOUBLE)
	case cs.RISCV_INS_FMV_W_X:
		return lift_move_from_integer(lifter, SINGLE)
	case cs.RISCV_INS_FMV_D_X:
		return lift_move_from_integer(lifter, DOUBLE)
	case cs.RISCV_INS_FCVT_D_S:
		return lift_format_conversion(lifter, DOUBLE, SINGLE)
	case cs.RISCV_INS_FCVT_S_D:
		return lift_format_conversion(lifter, SINGLE, DOUBLE)
	}
	return nil
}
