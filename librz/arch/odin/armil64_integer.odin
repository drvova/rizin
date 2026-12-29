// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the arithmetic, logic, moves and conditional operations of
// AArch64.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
is_negated_compare :: proc "contextless" (instruction: ^cs.cs_insn) -> bool {
	return instruction.alias_id == cs.AARCH64_INS_ALIAS_CMN || instruction.id == cs.AARCH64_INS_CCMN
}

// Sets the flags to the ones of a - b, or of a + b for the negated comparisons.
// Owns its operands.
@(private = "file")
compare :: proc "contextless" (instruction: ^cs.cs_insn, a, b: ^il.Pure, bits: u32) -> ^il.Effect {
	left, right, result := il_varl("a"), il_varl("b"), il_varl("r")
	operation, carry, overflow := il_sub, arm_sub_carry, arm_sub_overflow
	if is_negated_compare(instruction) {
		operation, carry, overflow = il_add, arm_add_carry, arm_add_overflow
	}
	return il_seq(
		il_setl("a", a),
		il_setl("b", b),
		il_setl("r", operation(il_varl("a"), il_varl("b"))),
		il_setg("cf", carry(il_varl("a"), il_varl("b"), false, bits)),
		il_setg("vf", overflow(left, right, result)),
		armil64_set_zn(il_varl("r")),
	)
}

armil64_lift_conditional_compare :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	a, b := armil64_values(instruction, 0, 1, bits)
	if a == nil {
		return nil
	}
	flags := compare(instruction, a, b, bits)
	condition := armil64_condition(instruction.detail.aarch64.cc)
	if condition == nil {
		return flags
	}
	return il_branch(condition, flags, armil64_set_nzcv(armil64_immediate(instruction, 2)))
}

// CMP and CMN, whose operand 0 is the zero register
@(private = "file")
lift_compare :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 1).bits
	if bits == 0 {
		return nil
	}
	a, b := armil64_values(instruction, 1, 2, bits)
	return compare(instruction, a, b, bits) if a != nil else nil
}

// Sets the result which the flags are computed from. It is a local variable if the
// register is the zero register.
@(private = "file")
set_result :: proc "contextless" (register: Armil64_Register, value: ^il.Pure) -> ^il.Effect {
	return il_setl("r", value) if armil64_is_zero_register(register) else armil64_write(register, value)
}

@(private = "file")
read_result :: proc "contextless" (register: Armil64_Register) -> ^il.Pure {
	return il_varl("r") if armil64_is_zero_register(register) else armil64_read(register)
}

// NEG, NEGS, NGC and NGCS, whose operand 1 is the zero register
@(private = "file")
lift_negation :: proc "contextless" (instruction: ^cs.cs_insn, with_carry: bool) -> ^il.Effect {
	register := armil64_register(instruction, 0)
	bits := armil64_register(instruction, 2).bits
	if register.bits == 0 || bits == 0 {
		return nil
	}
	value := armil64_value(instruction, 2)
	zero :: proc "contextless" (bits: u32) -> ^il.Pure {
		return il_un(bits, 0)
	}
	saved := il_dup(value)
	if with_carry {
		value = il_add(value, il_ite(il_varg("cf"), zero(bits), il_un(bits, 1)))
	}
	if !instruction.detail.aarch64.update_flags {
		il.rz_il_op_pure_free(saved)
		return armil64_write(register, il_neg(value))
	}
	return il_seq(
		il_setl("b", saved),
		set_result(register, il_neg(value)),
		il_setg("cf", arm_sub_carry(zero(bits), il_varl("b"), with_carry, bits)),
		il_setg("vf", arm_sub_overflow(zero(bits), il_varl("b"), read_result(register))),
		armil64_set_zn(read_result(register)),
	)
}

// Additions and subtractions, with and without carry and flags
armil64_lift_addition :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_MOV:
		return armil64_lift_move(instruction)
	case cs.AARCH64_INS_ALIAS_CMP, cs.AARCH64_INS_ALIAS_CMN:
		return lift_compare(instruction)
	case cs.AARCH64_INS_ALIAS_NEG, cs.AARCH64_INS_ALIAS_NEGS:
		return lift_negation(instruction, false)
	case cs.AARCH64_INS_ALIAS_NGC, cs.AARCH64_INS_ALIAS_NGCS:
		return lift_negation(instruction, true)
	}
	is_subtraction, with_carry := false, false
	switch instruction.id {
	case cs.AARCH64_INS_ADC, cs.AARCH64_INS_ADCS:
		with_carry = true
	case cs.AARCH64_INS_SUB, cs.AARCH64_INS_SUBS:
		is_subtraction = true
	case cs.AARCH64_INS_SBC, cs.AARCH64_INS_SBCS:
		is_subtraction, with_carry = true, true
	}
	register := armil64_register(instruction, 0)
	bits := register.bits
	if bits == 0 {
		return nil
	}
	a, b := armil64_values(instruction, 1, 2, bits)
	if a == nil {
		return nil
	}
	update_flags := instruction.detail.aarch64.update_flags
	set_a, set_b: ^il.Effect
	if update_flags {
		set_a, set_b = il_setl("a", il_dup(a)), il_setl("b", il_dup(b))
	}
	value: ^il.Pure
	if is_subtraction {
		value = il_sub(a, b)
		if with_carry {
			value = il_sub(value, il_ite(il_varg("cf"), il_un(bits, 0), il_un(bits, 1)))
		}
	} else {
		value = il_add(a, b)
		if with_carry {
			value = il_add(value, il_ite(il_varg("cf"), il_un(bits, 1), il_un(bits, 0)))
		}
	}
	if !update_flags {
		return armil64_write(register, value)
	}
	carry, overflow := arm_add_carry, arm_add_overflow
	if is_subtraction {
		carry, overflow = arm_sub_carry, arm_sub_overflow
	}
	return il_seq(
		set_a,
		set_b,
		set_result(register, value),
		il_setg("cf", carry(il_varl("a"), il_varl("b"), with_carry, bits)),
		il_setg("vf", overflow(il_varl("a"), il_varl("b"), read_result(register))),
		armil64_set_zn(read_result(register)),
	)
}

armil64_lift_logic :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_MOV:
		return armil64_lift_move(instruction)
	case cs.AARCH64_INS_ALIAS_MVN:
		// Operand 1 is the zero register
		value := armil64_value(instruction, 2)
		return armil64_write_result(instruction, il_lognot(value)) if value != nil else nil
	}
	register := armil64_register(instruction, 0)
	if register.bits == 0 {
		return nil
	}
	a, b := armil64_values(instruction, 1, 2, register.bits)
	if a == nil {
		return nil
	}
	value: ^il.Pure
	switch instruction.id {
	case cs.AARCH64_INS_EOR:
		value = il_logxor(a, b)
	case cs.AARCH64_INS_EON:
		value = il_logxor(a, il_lognot(b))
	case cs.AARCH64_INS_ORR:
		value = il_logor(a, b)
	case cs.AARCH64_INS_ORN:
		value = il_logor(a, il_lognot(b))
	case cs.AARCH64_INS_BIC, cs.AARCH64_INS_BICS:
		value = il_logand(a, il_lognot(b))
	case:
		value = il_logand(a, b)
	}
	if !instruction.detail.aarch64.update_flags {
		return armil64_write(register, value)
	}
	if armil64_is_zero_register(register) {
		// TST, or BICS which has no such alias
		return armil64_set_zn00(value)
	}
	return il_seq(armil64_write(register, value), armil64_set_zn00(armil64_read(register)))
}

// MOV and MOVZ
armil64_lift_move :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	// MOV is also an alias of ORR with the zero register as the first source
	source := 2 if armil64_is_zero_register(armil64_register(instruction, 1)) else 1
	value := armil64_value(instruction, source, bits)
	return armil64_write_result(instruction, value) if value != nil else nil
}

// Returns the shifted immediate of MOVK and MOVN and its shift.
@(private = "file")
wide_immediate :: proc "contextless" (instruction: ^cs.cs_insn) -> (value: u64, distance: u32) {
	operand := armil64_operand(instruction, 1)
	if operand.shift.type == cs.AARCH64_SFT_LSL {
		distance = operand.shift.value
	}
	return u64(operand.imm) << distance, distance
}

// MOVK: replaces 16 bits of the register.
armil64_lift_move_keep :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 || !armil64_is_immediate(instruction, 1) {
		return nil
	}
	value := armil64_value(instruction, 0)
	immediate, distance := wide_immediate(instruction)
	kept := il_logand(value, il_un(bits, ~(u64(0xffff) << distance)))
	return armil64_write_result(instruction, il_logor(kept, il_un(bits, immediate)))
}

armil64_lift_move_not :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 || !armil64_is_immediate(instruction, 1) {
		return nil
	}
	immediate, _ := wide_immediate(instruction)
	return armil64_write_result(instruction, il_un(bits, ~immediate))
}

// MADD, MSUB and their aliases MUL and MNEG
armil64_lift_multiply :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	a, b := armil64_values(instruction, 1, 2, bits)
	if a == nil {
		return nil
	}
	product := il_mul(a, b)
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_MUL:
		return armil64_write_result(instruction, product)
	case cs.AARCH64_INS_ALIAS_MNEG:
		return armil64_write_result(instruction, il_neg(product))
	}
	addend := armil64_value(instruction, 3, bits)
	if addend == nil {
		il.rz_il_op_pure_free(product)
		return nil
	}
	if instruction.id == cs.AARCH64_INS_MSUB {
		return armil64_write_result(instruction, il_sub(addend, product))
	}
	return armil64_write_result(instruction, il_add(product, addend))
}

// Multiplies the 32 bit registers in the operands 1 and 2, with an optional
// addend: SMADDL, SMULL, SMNEGL and so on.
armil64_lift_multiply_long :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	if armil64_register(instruction, 0).bits != 64 {
		return nil
	}
	a, b := armil64_values(instruction, 1, 2, 32)
	if a == nil {
		return nil
	}
	is_signed := instruction.id == cs.AARCH64_INS_SMADDL || instruction.id == cs.AARCH64_INS_SMSUBL
	extend := il_signed if is_signed else il_unsigned
	product := il_mul(extend(64, a), extend(64, b))
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_SMULL, cs.AARCH64_INS_ALIAS_UMULL:
		return armil64_write_result(instruction, product)
	case cs.AARCH64_INS_ALIAS_SMNEGL, cs.AARCH64_INS_ALIAS_UMNEGL:
		return armil64_write_result(instruction, il_neg(product))
	}
	addend := armil64_value(instruction, 3, 64)
	if addend == nil {
		il.rz_il_op_pure_free(product)
		return nil
	}
	if instruction.id == cs.AARCH64_INS_SMSUBL || instruction.id == cs.AARCH64_INS_UMSUBL {
		return armil64_write_result(instruction, il_sub(addend, product))
	}
	return armil64_write_result(instruction, il_add(addend, product))
}

// SMULH and UMULH: the upper half of the product
armil64_lift_multiply_high :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	if armil64_register(instruction, 0).bits != 64 {
		return nil
	}
	a, b := armil64_values(instruction, 1, 2, 64)
	if a == nil {
		return nil
	}
	extend := il_signed if instruction.id == cs.AARCH64_INS_SMULH else il_unsigned
	product := il_mul(extend(128, a), extend(128, b))
	return armil64_write_result(instruction, il_unsigned(64, il_shiftr0(product, il_un(7, 64))))
}

// SDIV and UDIV. A division by zero gives 0, and the one that overflows gives
// the dividend.
armil64_lift_division :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	a, b := armil64_values(instruction, 1, 2, bits)
	if a == nil {
		return nil
	}
	quotient: ^il.Pure
	if instruction.id == cs.AARCH64_INS_UDIV {
		quotient = il_div(a, il_dup(b))
	} else {
		smallest := u64(1) << (bits - 1)
		overflows := il_and(
			il_eq(a, il_un(bits, smallest)),
			il_eq(il_dup(b), il_un(bits, max(u64))),
		)
		quotient = il_ite(overflows, il_un(bits, smallest), il_sdiv(il_dup(a), il_dup(b)))
	}
	value := il_ite(il_eq(b, il_un(bits, 0)), il_un(bits, 0), quotient)
	return armil64_write_result(instruction, value)
}

// CSET and CSETM. Their condition is the inverted one of the instruction.
@(private = "file")
lift_conditional_set :: proc "contextless" (instruction: ^cs.cs_insn, value: i64) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	condition := armil64_condition(instruction.detail.aarch64.cc ~ 1)
	if condition == nil {
		return nil
	}
	return armil64_write_result(instruction, il_ite(condition, il_sn(bits, value), il_sn(bits, 0)))
}

armil64_lift_conditional_select :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	is_inverted := false
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_CSET:
		return lift_conditional_set(instruction, 1)
	case cs.AARCH64_INS_ALIAS_CSETM:
		return lift_conditional_set(instruction, -1)
	case cs.AARCH64_INS_ALIAS_CINC, cs.AARCH64_INS_ALIAS_CINV, cs.AARCH64_INS_ALIAS_CNEG:
		is_inverted = true
	}
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	selected := armil64_value(instruction, 1, bits)
	if selected == nil {
		return nil
	}
	// The lowest bit inverts a condition
	code := instruction.detail.aarch64.cc ~ (1 if is_inverted else 0)
	condition := armil64_condition(code)
	if condition == nil {
		return armil64_write_result(instruction, selected)
	}
	other := armil64_value(instruction, 2, bits)
	if other == nil {
		il.rz_il_op_pure_free(selected)
		il.rz_il_op_pure_free(condition)
		return nil
	}
	switch instruction.id {
	case cs.AARCH64_INS_CSINC:
		other = il_add(other, il_un(bits, 1))
	case cs.AARCH64_INS_CSINV:
		other = il_lognot(other)
	case cs.AARCH64_INS_CSNEG:
		other = il_neg(other)
	}
	if is_inverted {
		return armil64_write_result(instruction, il_ite(condition, other, selected))
	}
	return armil64_write_result(instruction, il_ite(condition, selected, other))
}
