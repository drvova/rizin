// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the SPARC instructions which work on integer registers.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

Sparc_Flag_Operation :: enum u8 {
	Add,
	Sub,
	Mul,
	And,
	Or,
	Xor,
}

@(private = "file")
Binary_Operation :: proc "c" (a, b: ^il.Pure) -> ^il.Pure

// Whether a + b = result overflows as a signed operation.
@(private = "file")
add_overflows :: proc "contextless" (a, b, result: ^il.Pure) -> ^il.Pure {
	return il_and(il_inv(il_xor(il_msb(a), il_msb(b))), il_xor(il_msb(il_dup(a)), il_msb(result)))
}

// Whether a - b = result overflows as a signed operation.
@(private = "file")
sub_overflows :: proc "contextless" (a, b, result: ^il.Pure) -> ^il.Pure {
	return il_and(il_xor(il_msb(a), il_msb(b)), il_xor(il_msb(il_dup(a)), il_msb(result)))
}

// The new values of the condition codes for 32 or for 64 bits.
@(private = "file")
Flags :: struct {
	carry, overflow, is_zero, is_negative: ^il.Pure,
}

@(private = "file")
set_flags :: proc "contextless" (icc, xcc: Flags) -> ^il.Effect {
	flag :: #force_inline proc "contextless" (value: ^il.Pure, index: u64) -> ^il.Pure {
		return il_shiftl0(il_bool_to_bv(value, 8), il_u8(index))
	}
	result := flag(xcc.is_negative, 7)
	result = il_logor(flag(xcc.is_zero, 6), result)
	result = il_logor(flag(xcc.overflow, 5), result)
	result = il_logor(flag(xcc.carry, 4), result)
	result = il_logor(flag(icc.is_negative, 3), result)
	result = il_logor(flag(icc.is_zero, 2), result)
	result = il_logor(flag(icc.overflow, 1), result)
	result = il_logor(il_bool_to_bv(icc.carry, 8), result)
	return il_setg("ccr", result)
}

// Calculates a value with 128 bits, writes it to the local variable res128 and sets
// the condition codes. Only Add and Sub can have a carry.
sparc_operation_with_flags :: proc "contextless" (
	operation: Sparc_Flag_Operation,
	a, b: ^il.Pure,
	carry: ^il.Pure = nil,
) -> ^il.Effect {
	part :: #force_inline proc "contextless" (bits: u32, name: cstring) -> ^il.Pure {
		return il_unsigned(bits, il_varl(name))
	}
	borrows :: proc "contextless" (bits: u32, has_carry: bool) -> ^il.Pure {
		is_less := il_ult(part(bits, "arg0"), part(bits, "arg1"))
		return il_or(is_less, il_ult(part(bits, "res128_mid"), part(bits, "carry_bit")) if has_carry else il_false())
	}
	has_carry := carry != nil
	extend := il_signed if operation == .Mul else il_unsigned
	arguments := il_seq(il_setl("arg0", extend(128, a)), il_setl("arg1", extend(128, b)))
	if has_carry {
		arguments = il_seq(arguments, il_setl("carry_bit", il_bool_to_bv(carry, 128)))
	}
	calculate: Binary_Operation
	overflow_32, overflow_64, carry_32, carry_64: ^il.Effect
	switch operation {
	case .Add:
		calculate = il_add
		carry_bits := il_xor(sparc_bit(32, il_varl("arg0")), sparc_bit(32, il_varl("arg1")))
		carry_32 = il_setl("carry32", il_xor(carry_bits, sparc_bit(32, il_varl("res128"))))
		carry_64 = il_setl("carry64", sparc_bit(64, il_varl("res128")))
		overflow_32 = il_setl("overflow32", add_overflows(part(32, "arg0"), part(32, "arg1"), part(32, "res128")))
		overflow_64 = il_setl("overflow64", add_overflows(part(64, "arg0"), part(64, "arg1"), part(64, "res128")))
	case .Sub:
		calculate = il_sub
		carry_32 = il_setl("carry32", borrows(32, has_carry))
		carry_64 = il_setl("carry64", borrows(64, has_carry))
		overflow_32 = il_setl("overflow32", sub_overflows(part(32, "arg0"), part(32, "arg1"), part(32, "res128")))
		overflow_64 = il_setl("overflow64", sub_overflows(part(64, "arg0"), part(64, "arg1"), part(64, "res128")))
	case .Mul, .And, .Or, .Xor:
		#partial switch operation {
		case .Mul:
			calculate = il_mul
		case .And:
			calculate = il_logand
		case .Or:
			calculate = il_logor
		case .Xor:
			calculate = il_logxor
		}
		carry_32, carry_64, overflow_32, overflow_64 = il_empty(), il_empty(), il_empty(), il_empty()
	}
	icc := Flags{nil, nil, il_varl("is_zero32"), il_varl("is_neg32")}
	xcc := Flags{nil, nil, il_varl("is_zero64"), il_varl("is_neg64")}
	if operation == .Add || operation == .Sub {
		icc.carry, icc.overflow = il_varl("carry32"), il_varl("overflow32")
		xcc.carry, xcc.overflow = il_varl("carry64"), il_varl("overflow64")
	} else {
		icc.carry, icc.overflow = il_false(), il_false()
		xcc.carry, xcc.overflow = il_false(), il_false()
	}
	result := il_varl("res128_mid")
	if has_carry {
		result = calculate(result, il_varl("carry_bit"))
	}
	return il_seq(
		arguments,
		il_seq(
			il_setl("res128_mid", calculate(il_varl("arg0"), il_varl("arg1"))),
			il_setl("res128", result),
		),
		il_seq(
			il_setl("is_zero32", il_is_zero(part(32, "res128"))),
			il_setl("is_zero64", il_is_zero(part(64, "res128"))),
			il_setl("is_neg32", sparc_bit(31, il_varl("res128"))),
			il_setl("is_neg64", sparc_bit(63, il_varl("res128"))),
			overflow_32,
			overflow_64,
			carry_32,
			carry_64,
			set_flags(icc, xcc),
		),
	)
}

// Writes the local variable res128 to the destination register.
@(private = "file")
write_result :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	return sparc_set_operand(l, 2, sparc_unsigned(l, il_varl("res128")))
}

// Divides the 64 bit value Y:a by the lower 32 bits of b. A quotient which doesn't
// fit into 32 bits is replaced by the nearest value which does. The flags describe
// the written value.
@(private = "file")
divide_32 :: proc "contextless" (l: ^Sparc_Lifter, a, b: ^il.Pure) -> ^il.Effect {
	dividend := il_append(il_unsigned(32, il_varg("y")), il_unsigned(32, a))
	divisor := il_unsigned(32, b)
	quotient, overflows, limit: ^il.Pure
	switch l.id {
	case cs.SPARC_INS_UDIV, cs.SPARC_INS_UDIVCC:
		quotient = il_div(dividend, il_unsigned(64, divisor))
		overflows = il_ugt(il_varl("quotient"), il_u64(u64(max(u32))))
		limit = il_u64(u64(max(u32)))
	case:
		// The quotient of the smallest dividend and -1 needs more than 64 bits.
		quotient = il_sdiv(il_signed(128, dividend), il_signed(128, divisor))
		overflows = il_inv(il_eq(il_varl("quotient"), il_signed(128, il_unsigned(32, il_varl("quotient")))))
		limit = il_ite(il_msb(il_varl("quotient")), il_s64(i64(min(i32))), il_s64(i64(max(i32))))
	}
	divide := il_seq(
		il_setl("quotient", quotient),
		il_setl("overflow32", overflows),
		il_setl("res", il_ite(il_varl("overflow32"), limit, il_unsigned(64, il_varl("quotient")))),
		sparc_set_operand(l, 2, sparc_from_64(l, il_varl("res"))),
	)
	if l.id == cs.SPARC_INS_UDIV || l.id == cs.SPARC_INS_SDIV {
		return divide
	}
	icc := Flags {
		il_false(),
		il_varl("overflow32"),
		il_is_zero(il_unsigned(32, il_varl("res"))),
		sparc_bit(31, il_varl("res")),
	}
	xcc := Flags{il_false(), il_false(), il_is_zero(il_varl("res")), il_msb(il_varl("res"))}
	return il_seq(divide, set_flags(icc, xcc))
}

// Multiplies 32 bit values. Y gets the upper half of the product.
@(private = "file")
multiply_32 :: proc "contextless" (l: ^Sparc_Lifter, a, b: ^il.Pure) -> ^il.Effect {
	extend := il_signed
	switch l.id {
	case cs.SPARC_INS_UMUL, cs.SPARC_INS_UMULCC:
		extend = il_unsigned
	}
	factor_a := extend(64, extend(32, a))
	factor_b := extend(64, extend(32, b))
	product: ^il.Effect
	switch l.id {
	case cs.SPARC_INS_UMULCC, cs.SPARC_INS_SMULCC:
		product = sparc_operation_with_flags(.Mul, factor_a, factor_b)
	case:
		product = il_setl("res128", il_mul(factor_a, factor_b))
	}
	// Y has 32 bits, the others are always zero.
	upper := il_unsigned(32, il_shiftr0(il_varl("res128"), il_u8(32)))
	return il_seq(product, write_result(l), il_setg("y", sparc_unsigned(l, upper)))
}

// MULScc does one step of a multiplication.
@(private = "file")
multiply_step :: proc "contextless" (l: ^Sparc_Lifter, a, b: ^il.Pure) -> ^il.Effect {
	is_negative := il_xor(sparc_negative(), sparc_overflow())
	partial_product := il_shiftr(is_negative, il_varl("rs1"), il_u8(1))
	addend := il_ite(il_lsb(il_varg("y")), il_unsigned(32, b), il_u32(0))
	y := il_shiftr(il_lsb(il_varl("rs1")), il_unsigned(32, il_varg("y")), il_u8(1))
	return il_seq(
		il_setl("rs1", il_unsigned(32, a)),
		il_seq(sparc_operation_with_flags(.Add, addend, partial_product), write_result(l)),
		il_setg("y", sparc_unsigned(l, y)),
	)
}

// Multiplies without carries between the bits.
@(private = "file")
multiply_carryless :: proc "contextless" (l: ^Sparc_Lifter, a, b: ^il.Pure) -> ^il.Effect {
	addend := il_ite(
		il_lsb(il_shiftr0(il_varl("rs2"), il_varl("i"))),
		il_shiftl0(il_varl("rs1"), il_varl("i")),
		il_un(128, 0),
	)
	step := il_seq(il_setl("res128", il_logxor(il_varl("res128"), addend)), sparc_increment("i"))
	result := il_varl("res128")
	if l.id == cs.SPARC_INS_XMULXHI {
		result = il_shiftr0(result, il_u8(64))
	}
	return il_seq(
		il_seq(
			il_setl("res128", il_un(128, 0)),
			il_setl("rs1", il_unsigned(128, a)),
			il_setl("rs2", il_unsigned(128, b)),
			il_setl("i", il_u8(0)),
		),
		il_repeat(il_ult(il_varl("i"), il_u8(64)), step),
		sparc_set_operand(l, 2, sparc_unsigned(l, result)),
	)
}

// The two lowest bits of both operands are a tag, which has to be zero.
@(private = "file")
tagged_operation :: proc "contextless" (l: ^Sparc_Lifter, a, b: ^il.Pure, is_add: bool) -> ^il.Effect {
	calculate := il_seq(sparc_operation_with_flags(.Add if is_add else .Sub, a, b), write_result(l))
	is_tagged := il_non_zero(il_logand(il_logor(il_dup(a), il_dup(b)), sparc_constant(l, 3)))
	if l.id == cs.SPARC_INS_TADDCC || l.id == cs.SPARC_INS_TSUBCC {
		// The destination can be one of the operands, so test the tag before.
		overflows := il_or(il_varl("is_tagged"), sparc_overflow())
		set := il_logor(il_varg("ccr"), il_u8(2))
		unset := il_logand(il_varg("ccr"), il_lognot(il_u8(2)))
		return il_seq(il_setl("is_tagged", is_tagged), calculate, il_setg("ccr", il_ite(overflows, set, unset)))
	}
	low_a := il_unsigned(32, il_dup(a))
	low_b := il_unsigned(32, il_dup(b))
	overflows: ^il.Pure
	if is_add {
		overflows = add_overflows(low_a, low_b, il_add(il_dup(low_a), il_dup(low_b)))
	} else {
		overflows = sub_overflows(low_a, low_b, il_sub(il_dup(low_a), il_dup(low_b)))
	}
	return il_branch(il_or(is_tagged, overflows), il_goto("trap"), calculate)
}

sparc_lift_arithmetic :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	a := sparc_unsigned(l, sparc_operand(l, 0))
	b := sparc_unsigned(l, sparc_operand(l, 1))
	with_carry :: #force_inline proc "contextless" (
		l: ^Sparc_Lifter,
		value, carry: ^il.Pure,
		operation: Binary_Operation,
	) -> ^il.Effect {
		return sparc_set_operand(l, 2, operation(value, il_ite(carry, sparc_constant(l, 1), sparc_constant(l, 0))))
	}
	switch l.id {
	case cs.SPARC_INS_ADD:
		return sparc_set_operand(l, 2, il_add(a, b))
	case cs.SPARC_INS_SUB:
		return sparc_set_operand(l, 2, il_sub(a, b))
	case cs.SPARC_INS_ADDCC:
		return il_seq(sparc_operation_with_flags(.Add, a, b), write_result(l))
	case cs.SPARC_INS_SUBCC:
		return il_seq(sparc_operation_with_flags(.Sub, a, b), write_result(l))
	case cs.SPARC_INS_TADDCC, cs.SPARC_INS_TADDCCTV:
		return tagged_operation(l, a, b, true)
	case cs.SPARC_INS_TSUBCC, cs.SPARC_INS_TSUBCCTV:
		return tagged_operation(l, a, b, false)
	case cs.SPARC_INS_ADDX:
		return with_carry(l, il_add(a, b), sparc_carry(), il_add)
	case cs.SPARC_INS_SUBX:
		return with_carry(l, il_sub(a, b), sparc_carry(), il_sub)
	case cs.SPARC_INS_ADDXC:
		return with_carry(l, il_add(a, b), sparc_carry_64(), il_add)
	case cs.SPARC_INS_ADDXCC:
		return il_seq(sparc_operation_with_flags(.Add, a, b, sparc_carry()), write_result(l))
	case cs.SPARC_INS_SUBXCC:
		return il_seq(sparc_operation_with_flags(.Sub, a, b, sparc_carry()), write_result(l))
	case cs.SPARC_INS_ADDXCCC:
		return il_seq(sparc_operation_with_flags(.Add, a, b, sparc_carry_64()), write_result(l))
	case cs.SPARC_INS_UDIV, cs.SPARC_INS_UDIVCC, cs.SPARC_INS_SDIV, cs.SPARC_INS_SDIVCC:
		return divide_32(l, a, b)
	case cs.SPARC_INS_UMUL, cs.SPARC_INS_UMULCC, cs.SPARC_INS_SMUL, cs.SPARC_INS_SMULCC:
		return multiply_32(l, a, b)
	case cs.SPARC_INS_MULSCC:
		return multiply_step(l, a, b)
	case cs.SPARC_INS_UMULXHI:
		upper := il_shiftr0(il_varl("res128"), il_u8(64))
		return il_seq(
			il_setl("res128", il_mul(il_unsigned(128, a), il_unsigned(128, b))),
			sparc_set_operand(l, 2, sparc_unsigned(l, upper)),
		)
	case cs.SPARC_INS_UDIVX:
		return sparc_set_operand(l, 2, sparc_unsigned(l, il_div(a, b)))
	case cs.SPARC_INS_SDIVX:
		return sparc_set_operand(l, 2, sparc_unsigned(l, il_sdiv(a, b)))
	case cs.SPARC_INS_MULX:
		return sparc_set_operand(l, 2, sparc_unsigned(l, il_mul(a, b)))
	case:
		return multiply_carryless(l, a, b)
	}
}

sparc_lift_logic :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	a := sparc_unsigned(l, sparc_operand(l, 0))
	b := sparc_unsigned(l, sparc_operand(l, 1))
	switch l.id {
	case cs.SPARC_INS_ANDCC:
		return il_seq(sparc_operation_with_flags(.And, a, b), write_result(l))
	case cs.SPARC_INS_ANDNCC:
		return il_seq(sparc_operation_with_flags(.And, a, il_lognot(b)), write_result(l))
	case cs.SPARC_INS_ORCC:
		return il_seq(sparc_operation_with_flags(.Or, a, b), write_result(l))
	case cs.SPARC_INS_ORNCC:
		return il_seq(sparc_operation_with_flags(.Or, a, il_lognot(b)), write_result(l))
	case cs.SPARC_INS_XORCC:
		return il_seq(sparc_operation_with_flags(.Xor, a, b), write_result(l))
	case cs.SPARC_INS_XNORCC:
		return il_seq(sparc_operation_with_flags(.Xor, a, il_lognot(b)), write_result(l))
	}
	result: ^il.Pure
	switch l.id {
	case cs.SPARC_INS_AND:
		result = il_logand(a, b)
	case cs.SPARC_INS_ANDN:
		result = il_logand(a, il_lognot(b))
	case cs.SPARC_INS_OR:
		result = il_logor(a, b)
	case cs.SPARC_INS_ORN:
		result = il_logor(a, il_lognot(b))
	case cs.SPARC_INS_XOR:
		result = il_logxor(a, b)
	case cs.SPARC_INS_XNOR:
		result = il_lognot(il_logxor(a, b))
	}
	return sparc_set_operand(l, 2, sparc_unsigned(l, result))
}

sparc_lift_shift :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	value := sparc_unsigned(l, sparc_operand(l, 0))
	distance := sparc_operand(l, 1)
	if value == nil || distance == nil {
		il.rz_il_op_pure_free(value)
		il.rz_il_op_pure_free(distance)
		return nil
	}
	result: ^il.Pure
	switch l.id {
	case cs.SPARC_INS_SLL:
		// The upper 32 bits are shifted as well.
		result = sparc_unsigned(l, il_shiftl0(value, il_unsigned(5, distance)))
	case cs.SPARC_INS_SRL:
		result = sparc_unsigned(l, il_shiftr0(il_unsigned(32, value), il_unsigned(5, distance)))
	case cs.SPARC_INS_SRA:
		result = il_signed(l.bits, il_shiftra(il_unsigned(32, value), il_unsigned(5, distance)))
	case cs.SPARC_INS_SLLX:
		result = sparc_unsigned(l, il_shiftl0(value, il_unsigned(6, distance)))
	case cs.SPARC_INS_SRLX:
		result = sparc_unsigned(l, il_shiftr0(value, il_unsigned(6, distance)))
	case cs.SPARC_INS_SRAX:
		result = sparc_unsigned(l, il_shiftra(value, il_unsigned(6, distance)))
	}
	return sparc_set_operand(l, 2, result)
}

sparc_lift_sethi :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	if l.operands[1].reg == cs.SPARC_REG_G0 {
		return il_nop()
	}
	return sparc_set_operand(l, 1, sparc_unsigned(l, il_shiftl0(sparc_operand(l, 0), il_u8(10))))
}

// LZCNT and POPC.
sparc_lift_count :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	value := il_unsigned(64, sparc_operand(l, 0))
	set_result := sparc_set_operand(l, 1, sparc_unsigned(l, il_varl("c")))
	if l.id == cs.SPARC_INS_LZCNT {
		is_counting := il_and(il_inv(il_msb(il_varl("rs1"))), il_ult(il_varl("c"), il_u64(64)))
		step := il_seq(
			il_setl("c", il_add(il_varl("c"), il_u64(1))),
			il_setl("rs1", il_shiftl0(il_varl("rs1"), il_u8(1))),
		)
		return il_seq(il_setl("c", il_u64(0)), il_setl("rs1", value), il_repeat(is_counting, step), set_result)
	}
	step := il_seq(
		sparc_increment("i"),
		il_setl("c", il_add(il_varl("c"), il_bool_to_bv(il_lsb(il_varl("rs1")), 64))),
		il_setl("rs1", il_shiftr0(il_varl("rs1"), il_u8(1))),
	)
	return il_seq(
		il_setl("i", il_u8(0)),
		il_setl("c", il_u64(0)),
		il_setl("rs1", value),
		il_repeat(il_ult(il_varl("i"), il_u8(64)), step),
		set_result,
	)
}

// MOVcc and MOVr. The MOV of V8 is only an alias for OR.
sparc_lift_conditional_move :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	compares_register := l.id == cs.SPARC_INS_MOVR
	source: u8 = 1 if compares_register else 0
	if l.op_count < source + 2 {
		return nil
	}
	condition := sparc_register_condition(l, 0) if compares_register else sparc_code_condition(l)
	if condition == nil {
		return nil
	}
	// Immediates have 64 bits.
	value := sparc_operand(l, source)
	if l.bits == 32 {
		value = il_unsigned(32, value)
	}
	return il_branch(condition, sparc_set_operand(l, source + 1, value), il_nop())
}

// The state registers of V8 which V9 replaced by several others. Capstone also
// decodes the instructions which access them for V9.
@(private = "file")
is_v8_state_register :: proc "contextless" (register: cs.sparc_reg) -> bool {
	return register == cs.SPARC_REG_PSR || register == cs.SPARC_REG_WIM || register == cs.SPARC_REG_TBR
}

sparc_lift_read_state :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 || l.bits == 64 && is_v8_state_register(l.operands[0].reg) {
		return nil
	}
	value := sparc_operand(l, 0)
	if value == nil {
		util.warn_if_reached()
		return nil
	}
	switch l.operands[0].reg {
	case cs.SPARC_REG_ASR2, cs.SPARC_REG_ASR6:
		// CCR and FPRS
		value = sparc_unsigned(l, value)
	case cs.SPARC_REG_ASR19:
		// GSR
		value = sparc_from_64(l, value)
	}
	return sparc_set_operand(l, 1, value)
}

sparc_lift_write_state :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	register := l.operands[2].reg
	// ASR5 is the PC, which can't be written.
	if register == cs.SPARC_REG_ASR5 || l.bits == 64 && is_v8_state_register(register) {
		return nil
	}
	a := sparc_operand(l, 0)
	b := sparc_operand(l, 1)
	if a == nil || b == nil {
		util.warn_if_reached()
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		return nil
	}
	if l.bits == 32 {
		// Immediates have 64 bits.
		b = il_unsigned(32, b)
	}
	value := il_logxor(a, b)
	switch register {
	case cs.SPARC_REG_Y:
		// Only the lower 32 bits exist.
		if l.bits == 64 {
			value = il_unsigned(64, il_unsigned(32, value))
		}
	case cs.SPARC_REG_ASR2:
		// CCR
		value = il_unsigned(8, value)
	case cs.SPARC_REG_ASR3:
		// ASI
		if l.bits == 64 || l.is_v9 {
			value = sparc_unsigned(l, il_unsigned(8, value))
		}
	case cs.SPARC_REG_ASR6:
		// FPRS
		value = il_unsigned(3, value)
	case cs.SPARC_REG_ASR19:
		// GSR
		value = sparc_to_64(l, value)
	}
	return sparc_set_operand(l, 2, value)
}
