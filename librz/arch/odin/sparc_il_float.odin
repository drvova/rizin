// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the float instructions of SPARC. The exceptions in the FSR are not modeled.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
Rounded_Operation :: proc "c" (mode: util.Float_Rounding_Mode, a, b: ^il.Pure) -> ^il.Pure

@(private = "file")
convert :: #force_inline proc "contextless" (width: u32, value: ^il.Pure) -> ^il.Pure {
	return il_fconvert(sparc_float_format(width), SPARC_ROUNDING, value)
}

// FADD, FSUB, FMUL, FDIV and their variants with the three widths.
sparc_lift_float_arithmetic :: proc "contextless" (
	l: ^Sparc_Lifter,
	operation: Rounded_Operation,
	width: u32,
) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	a := sparc_float_operand(l, 0, width)
	b := sparc_float_operand(l, 1, width)
	register := l.operands[2].reg
	switch l.id {
	case cs.SPARC_INS_FNADDS, cs.SPARC_INS_FNADDD:
		// The sum is negated before it is rounded, so x + -x gives +0.0.
		return sparc_set_float(l, register, il_fsub(SPARC_ROUNDING, il_fneg(a), b), width)
	case cs.SPARC_INS_FSMULD, cs.SPARC_INS_FDMULQ:
		product := operation(SPARC_ROUNDING, convert(2 * width, a), convert(2 * width, b))
		return sparc_set_float(l, register, product, 2 * width)
	case cs.SPARC_INS_FHADDS,
	     cs.SPARC_INS_FHADDD,
	     cs.SPARC_INS_FHSUBS,
	     cs.SPARC_INS_FHSUBD,
	     cs.SPARC_INS_FNHADDS,
	     cs.SPARC_INS_FNHADDD:
		// The sum can't overflow and is rounded only once. So calculate in the next
		// wider format.
		a, b = convert(2 * width, a), convert(2 * width, b)
		is_negated := l.id == cs.SPARC_INS_FNHADDS || l.id == cs.SPARC_INS_FNHADDD
		sum := il_fsub(SPARC_ROUNDING, il_fneg(a), b) if is_negated else operation(SPARC_ROUNDING, a, b)
		two := il_int2f(sparc_float_format(2 * width), SPARC_ROUNDING, il_u64(2))
		half := convert(width, il_fdiv(SPARC_ROUNDING, sum, two))
		return sparc_set_float(l, register, half, width)
	}
	return sparc_set_float(l, register, operation(SPARC_ROUNDING, a, b), width)
}

// Moves, FNEG, FABS and FSQRT.
sparc_lift_float_unary :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	value := sparc_float_operand(l, 0, width)
	switch l.id {
	case cs.SPARC_INS_FNEGS, cs.SPARC_INS_FNEGD, cs.SPARC_INS_FNEGQ:
		value = il_fneg(value)
	case cs.SPARC_INS_FABSS, cs.SPARC_INS_FABSD, cs.SPARC_INS_FABSQ:
		value = il_fabs(value)
	case cs.SPARC_INS_FSQRTS, cs.SPARC_INS_FSQRTD, cs.SPARC_INS_FSQRTQ:
		value = il_fsqrt(SPARC_ROUNDING, value)
	}
	return sparc_set_float(l, l.operands[1].reg, value, width)
}

// FMOV and FMOVcc, which have the same id.
sparc_lift_float_move :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	if l.op_count < 2 || l.cc == cs.SPARC_CC_UNDEF {
		return sparc_lift_float_unary(l, width)
	}
	condition := sparc_code_condition(l)
	if condition == nil {
		return nil
	}
	return il_branch(condition, sparc_lift_float_unary(l, width), il_nop())
}

// FMOVr compares an integer register with zero.
sparc_lift_float_move_register :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	condition := sparc_register_condition(l, 0)
	if condition == nil {
		return nil
	}
	move := sparc_set_float(l, l.operands[2].reg, sparc_float_operand(l, 1, width), width)
	return il_branch(condition, move, il_nop())
}

// FZERO and FONE.
sparc_lift_float_constant :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	if l.op_count < 1 {
		return nil
	}
	is_one := l.id == cs.SPARC_INS_FONE || l.id == cs.SPARC_INS_FONES
	return sparc_set_float_bits(l, l.operands[0].reg, il_un(width, max(u64) >> (64 - width) if is_one else 0), width)
}

// Converts a float to a signed integer. The fraction is dropped, whatever the
// rounding mode is. Values out of range and NaN are replaced by the smallest or the
// largest integer, depending on their sign.
sparc_lift_float_to_integer :: proc "contextless" (l: ^Sparc_Lifter, float_width, width: u32) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	smallest := u64(1) << (width - 1)
	limit := il_int2f(sparc_float_format(float_width), SPARC_ROUNDING, il_u64(smallest))
	is_in_range := il_flt(il_fabs(il_varl("float")), limit)
	nearest := il_ite(il_msb(il_f2bv(il_varl("float"))), il_un(width, smallest), il_un(width, smallest - 1))
	value := il_ite(is_in_range, il_f2sint(width, .To_Zero, il_varl("float")), nearest)
	return il_seq(
		il_setl("float", sparc_float_operand(l, 0, float_width)),
		sparc_set_float_bits(l, l.operands[1].reg, value, width),
	)
}

sparc_lift_integer_to_float :: proc "contextless" (l: ^Sparc_Lifter, width, float_width: u32) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	value := il_f2bv(sparc_float_operand(l, 0, width))
	float := il_sint2f(sparc_float_format(float_width), SPARC_ROUNDING, value)
	return sparc_set_float(l, l.operands[1].reg, float, float_width)
}

sparc_lift_float_to_float :: proc "contextless" (l: ^Sparc_Lifter, from, to: u32) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	return sparc_set_float(l, l.operands[1].reg, convert(to, sparc_float_operand(l, 0, from)), to)
}

@(private = "file")
Comparison :: enum u8 {
	Quiet,
	// NaN causes an exception
	Signaling,
	Lexicographic,
}

// Sets a float condition code in the FSR.
@(private = "file")
set_float_code :: proc "contextless" (field: cs.sparc_cc_field, value: ^il.Pure) -> ^il.Effect {
	cleared := il_logand(il_varg("fsr"), il_lognot(il_shiftl0(il_u64(3), il_varl("sh"))))
	return il_seq(
		il_setl("sh", il_u8(sparc_float_field_bit(field))),
		il_setg("fsr", il_logor(cleared, il_shiftl0(value, il_varl("sh")))),
	)
}

@(private = "file")
compare_floats :: proc "contextless" (l: ^Sparc_Lifter, kind: Comparison, width: u32) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	field := l.cc_field
	switch field {
	case cs.SPARC_CC_FIELD_NONE:
		field = cs.SPARC_CC_FIELD_FCC0
	case cs.SPARC_CC_FIELD_FCC0 ..= cs.SPARC_CC_FIELD_FCC3:
	case:
		util.warn_if_reached()
		return nil
	}
	relation :: #force_inline proc "contextless" (value: Sparc_Float_Relation) -> ^il.Pure {
		return il_u64(u64(value))
	}
	is_nan :: #force_inline proc "contextless" (name: cstring) -> ^il.Pure {
		return il_is_fnan(il_varl(name))
	}
	x :: #force_inline proc "contextless" () -> ^il.Pure {
		return il_varl("flx")
	}
	y :: #force_inline proc "contextless" () -> ^il.Pure {
		return il_varl("fly")
	}
	value: ^il.Pure
	if kind == .Lexicographic {
		// -0.0 is less than +0.0.
		are_zero := il_and(il_is_fzero(x()), il_is_fzero(y()))
		has_less_sign := il_and(il_msb(il_f2bv(x())), il_inv(il_msb(il_f2bv(y()))))
		is_less := il_or(il_flt(x(), y()), il_and(are_zero, has_less_sign))
		value = il_ite(is_less, relation(.Less), relation(.Equal))
		value = il_ite(is_nan("flx"), relation(.Greater), value)
		value = il_ite(is_nan("fly"), relation(.Unordered), value)
	} else {
		value = il_ite(il_flt(x(), y()), relation(.Less), relation(.Greater))
		value = il_ite(il_feq(x(), y()), relation(.Equal), value)
	}
	if kind == .Quiet {
		value = il_ite(il_or(is_nan("flx"), is_nan("fly")), relation(.Unordered), value)
	}
	result := il_seq(il_setl("fcc_v", value), set_float_code(field, il_varl("fcc_v")))
	if kind == .Signaling {
		raise := il_seq(set_float_code(field, relation(.Unordered)), il_goto("fp_exception"))
		result = il_branch(il_or(is_nan("flx"), is_nan("fly")), raise, result)
	}
	return il_seq(
		il_setl("flx", sparc_float_operand(l, 0, width)),
		il_setl("fly", sparc_float_operand(l, 1, width)),
		result,
	)
}

sparc_lift_float_compare :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	return compare_floats(l, .Quiet, width)
}

sparc_lift_float_compare_signaling :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	return compare_floats(l, .Signaling, width)
}

sparc_lift_float_compare_lexicographic :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	return compare_floats(l, .Lexicographic, width)
}

// Bitwise operations on the float registers.
sparc_lift_float_logic :: proc "contextless" (l: ^Sparc_Lifter, width: u32) -> ^il.Effect {
	is_unary: bool
	switch l.id {
	case cs.SPARC_INS_FNOT1, cs.SPARC_INS_FNOT1S, cs.SPARC_INS_FNOT2, cs.SPARC_INS_FNOT2S:
		is_unary = true
	}
	if l.op_count < (2 if is_unary else 3) {
		return nil
	}
	a := il_f2bv(sparc_float_operand(l, 0, width))
	if is_unary {
		return sparc_set_float_bits(l, l.operands[1].reg, il_lognot(a), width)
	}
	b := il_f2bv(sparc_float_operand(l, 1, width))
	result: ^il.Pure
	switch l.id {
	case cs.SPARC_INS_FAND, cs.SPARC_INS_FANDS:
		result = il_logand(a, b)
	case cs.SPARC_INS_FNAND, cs.SPARC_INS_FNANDS:
		result = il_lognot(il_logand(a, b))
	case cs.SPARC_INS_FOR, cs.SPARC_INS_FORS:
		result = il_logor(a, b)
	case cs.SPARC_INS_FNOR, cs.SPARC_INS_FNORS:
		result = il_lognot(il_logor(a, b))
	case cs.SPARC_INS_FXOR, cs.SPARC_INS_FXORS:
		result = il_logxor(a, b)
	case cs.SPARC_INS_FXNOR, cs.SPARC_INS_FXNORS:
		result = il_lognot(il_logxor(a, b))
	case cs.SPARC_INS_FANDNOT1, cs.SPARC_INS_FANDNOT1S:
		result = il_logand(il_lognot(a), b)
	case cs.SPARC_INS_FANDNOT2, cs.SPARC_INS_FANDNOT2S:
		result = il_logand(a, il_lognot(b))
	case cs.SPARC_INS_FORNOT1, cs.SPARC_INS_FORNOT1S:
		result = il_logor(il_lognot(a), b)
	case cs.SPARC_INS_FORNOT2, cs.SPARC_INS_FORNOT2S:
		result = il_logor(a, il_lognot(b))
	}
	return sparc_set_float_bits(l, l.operands[2].reg, result, width)
}

// MOVdTOx, MOVsTOsw and MOVsTOuw copy the bits of a float register to an integer
// register.
sparc_lift_move_float_to_integer :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	width: u32 = 64 if l.id == cs.SPARC_INS_MOVDTOX else 32
	value := il_f2bv(sparc_float_operand(l, 0, width))
	switch l.id {
	case cs.SPARC_INS_MOVDTOX:
		value = sparc_from_64(l, value)
	case cs.SPARC_INS_MOVSTOSW:
		value = il_signed(l.bits, value)
	case cs.SPARC_INS_MOVSTOUW:
		value = sparc_unsigned(l, value)
	}
	return sparc_set_operand(l, 1, value)
}
