// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the 32 bit ARM: moves, arithmetic, logic, comparisons and bit fields
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
is_target_or_pc :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return armil32_is_target(i, n) || armil32_is_pc(i, n)
}

@(private = "file")
low_bits :: proc "contextless" (count: u32) -> u64 {
	return max(u64) if count >= 64 else 1 << count - 1
}

// mov, movs, movw, mvn, lsl, lsr, asr, ror, rrx. The shifts are moves, of which
// Capstone gives the distance as another operand or as a part of the source.
armil32_lift_move :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !is_target_or_pc(i, 0) || i.op_count < 2 || !(armil32_is_immediate(i, 1) || armil32_is_register(i, 1)) {
		return nil
	}
	source := 1
	shift: cs.arm_shifter = cs.ARM_SFT_INVALID
	if i.operands[1].shift.type == cs.ARM_SFT_INVALID {
		switch i.raw.id {
		case cs.ARM_INS_LSL:
			shift = cs.ARM_SFT_LSL
		case cs.ARM_INS_LSR:
			shift = cs.ARM_SFT_LSR
		case cs.ARM_INS_ASR:
			shift = cs.ARM_SFT_ASR
		case cs.ARM_INS_ROR:
			shift = cs.ARM_SFT_ROR
		case cs.ARM_INS_RRX:
			shift = cs.ARM_SFT_RRX
		}
		if shift != cs.ARM_SFT_INVALID && shift != cs.ARM_SFT_RRX && i.op_count < 3 {
			source = 0
		}
	}
	value, carry := armil32_operand_carry(i, source, i.update_flags && shift == cs.ARM_SFT_INVALID)
	if value == nil {
		return nil
	}
	if shift != cs.ARM_SFT_INVALID {
		distance: Armil32_Distance
		if shift != cs.ARM_SFT_RRX {
			register := armil32_operand(i, source + 1)
			if register == nil {
				il.rz_il_op_pure_free(value)
				return nil
			}
			distance = register
		}
		value, carry = armil32_shift(value, shift, distance, i.update_flags)
	}
	if i.raw.id == cs.ARM_INS_MVN {
		value = il_lognot(value)
	}
	return armil32_write_logical(i, value, carry)
}

armil32_lift_movt :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !armil32_is_immediate(i, 1) {
		return nil
	}
	low := il_unsigned(16, armil32_read_register(armil32_register(i, 0)))
	return armil32_write(i, 0, il_append(il_u16(u64(armil32_immediate(i, 1))), low))
}

// adr, also as add or sub with the PC, whose offset is the last operand
armil32_lift_adr :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	offset: u32
	switch i.raw.id {
	case cs.ARM_INS_ADR:
		offset = armil32_immediate(i, 1)
	case cs.ARM_INS_ADD, cs.ARM_INS_ADDW:
		offset = armil32_immediate(i, 2)
	case: // sub, subw
		offset = -armil32_immediate(i, 2)
	}
	return armil32_write(i, 0, il_u32(u64(armil32_aligned_pc(i) + offset)))
}

// Capstone is wrong about the flags of adc, rsc and sbc: only adcs, ... set them.
@(private = "file")
sets_flags :: proc "contextless" (i: ^Armil32_Instruction) -> bool {
	switch string(cstring(&i.raw.mnemonic[0])) {
	case "adc", "rsc", "sbc", "adc.w", "sbc.w":
		return false
	}
	return i.update_flags
}

// add, adc, sub, sbc, rsb, rsc
armil32_lift_add_sub :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !is_target_or_pc(i, 0) {
		return nil
	}
	is_subtraction, is_reversed, with_carry, can_be_adr: bool
	switch i.raw.id {
	case cs.ARM_INS_ADD, cs.ARM_INS_ADDW:
		can_be_adr = true
	case cs.ARM_INS_ADC:
		with_carry = true
	case cs.ARM_INS_SUB, cs.ARM_INS_SUBW:
		is_subtraction, can_be_adr = true, true
	case cs.ARM_INS_SBC:
		is_subtraction, with_carry = true, true
	case cs.ARM_INS_RSB:
		is_subtraction, is_reversed = true, true
	case cs.ARM_INS_RSC:
		is_subtraction, is_reversed, with_carry = true, true, true
	}
	to_pc := armil32_is_pc(i, 0)
	if can_be_adr && !i.update_flags && !to_pc && i.op_count == 3 && armil32_is_pc(i, 1) && armil32_is_immediate(i, 2) {
		return armil32_lift_adr(i)
	}
	a, b, ok := armil32_sources(i)
	if !ok {
		return nil
	}
	if is_reversed {
		a, b = b, a
	}
	result := il_sub(a, b) if is_subtraction else il_add(a, b)
	if with_carry {
		if is_subtraction {
			result = il_sub(result, il_ite(il_varg("cf"), il_u32(0), il_u32(1)))
		} else {
			result = il_add(result, il_ite(il_varg("cf"), il_u32(1), il_u32(0)))
		}
	}
	if to_pc {
		if i.update_flags {
			// ALUExceptionReturn()
			il.rz_il_op_pure_free(result)
			return nil
		}
		return armil32_jump(result)
	}
	if !sets_flags(i) {
		return armil32_write(i, 0, result)
	}
	carry_of, overflow_of := arm_add_carry, arm_add_overflow
	if is_subtraction {
		carry_of, overflow_of = arm_sub_carry, arm_sub_overflow
	}
	target := armil32_register(i, 0)
	return il_seq(
		il_setl("a", il_dup(a)),
		il_setl("b", il_dup(b)),
		armil32_write(i, 0, result),
		il_setg("cf", carry_of(il_varl("a"), il_varl("b"), with_carry, 32)),
		il_setg("vf", overflow_of(il_varl("a"), il_varl("b"), armil32_read_register(target))),
		armil32_set_zn(armil32_read_register(target)),
	)
}

// cmp, cmn
armil32_lift_compare :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_register(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 0, 2)
	if !ok {
		return nil
	}
	combine, carry_of, overflow_of := il_add, arm_add_carry, arm_add_overflow
	if i.raw.id == cs.ARM_INS_CMP {
		combine, carry_of, overflow_of = il_sub, arm_sub_carry, arm_sub_overflow
	}
	return il_seq(
		il_setl("a", values[0]),
		il_setl("b", values[1]),
		il_setl("res", combine(il_varl("a"), il_varl("b"))),
		il_setg("cf", carry_of(il_varl("a"), il_varl("b"), false, 32)),
		il_setg("vf", overflow_of(il_varl("a"), il_varl("b"), il_varl("res"))),
		armil32_set_zn(il_varl("res")),
	)
}

// and, orr, orn, eor, bic
armil32_lift_bitwise :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !is_target_or_pc(i, 0) || i.op_count < 2 {
		return nil
	}
	// The last operand can have its rotation as another one
	first := 1 if i.op_count > 2 && armil32_is_register(i, 1) else 0
	a := armil32_operand(i, first)
	b, carry := armil32_operand_carry(i, first + 1, i.update_flags)
	if a == nil || b == nil {
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		il.rz_il_op_pure_free(carry)
		return nil
	}
	result: ^il.Pure
	switch i.raw.id {
	case cs.ARM_INS_AND:
		result = il_logand(a, b)
	case cs.ARM_INS_ORR:
		result = il_logor(a, b)
	case cs.ARM_INS_ORN:
		result = il_logor(a, il_lognot(b))
	case cs.ARM_INS_EOR:
		result = il_logxor(a, b)
	case: // bic
		result = il_logand(a, il_lognot(b))
	}
	return armil32_write_logical(i, result, carry)
}

// tst, teq
armil32_lift_test :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	a := armil32_operand(i, 0)
	b, carry := armil32_operand_carry(i, 1, true)
	if a == nil || b == nil {
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		il.rz_il_op_pure_free(carry)
		return nil
	}
	zn := armil32_set_zn(il_logand(a, b) if i.raw.id == cs.ARM_INS_TST else il_logxor(a, b))
	// With rrx the result depends on the old carry
	return il_seq(zn, il_setg("cf", carry)) if carry != nil else zn
}

// uxtb, uxth, sxtb, sxth, and uxtab, uxtah, sxtab, sxtah, which add it to a register
armil32_lift_extend :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	bits: u32 = 8
	is_signed, adds: bool
	switch i.raw.id {
	case cs.ARM_INS_UXTAB:
		adds = true
	case cs.ARM_INS_UXTH:
		bits = 16
	case cs.ARM_INS_UXTAH:
		bits, adds = 16, true
	case cs.ARM_INS_SXTB:
		is_signed = true
	case cs.ARM_INS_SXTAB:
		is_signed, adds = true, true
	case cs.ARM_INS_SXTH:
		bits, is_signed = 16, true
	case cs.ARM_INS_SXTAH:
		bits, is_signed, adds = 16, true, true
	}
	extend := il_signed if is_signed else il_unsigned
	if !adds {
		source := armil32_operand(i, 1)
		return armil32_write(i, 0, extend(32, il_unsigned(bits, source))) if source != nil else nil
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	return armil32_write(i, 0, il_add(values[0], extend(32, il_unsigned(bits, values[1]))))
}

// uxtb16, sxtb16, and uxtab16, sxtab16, which add it to a register
armil32_lift_extend_halves :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	adds := i.raw.id == cs.ARM_INS_UXTAB16 || i.raw.id == cs.ARM_INS_SXTAB16
	addend: ^il.Pure
	source := armil32_operand(i, 2 if adds else 1)
	if source == nil {
		return nil
	}
	if adds {
		addend = armil32_operand(i, 1)
		if addend == nil {
			il.rz_il_op_pure_free(source)
			return nil
		}
	}
	extend := il_signed if i.raw.id == cs.ARM_INS_SXTB16 || i.raw.id == cs.ARM_INS_SXTAB16 else il_unsigned
	low := extend(16, il_unsigned(8, il_varlp("x")))
	high := extend(16, il_unsigned(8, il_shiftr0(il_varlp("x"), il_un(5, 16))))
	if adds {
		low = il_add(il_unsigned(16, addend), low)
		high = il_add(armil32_high_half(il_dup(addend)), high)
	}
	return armil32_write(i, 0, il_let("x", source, il_append(high, low)))
}

// Returns the bits [31:16] of a word, which it owns.
armil32_high_half :: proc "contextless" (word: ^il.Pure) -> ^il.Pure {
	return il_unsigned(16, il_shiftr0(word, il_un(5, 16)))
}

// Returns the byte n of a word, which it owns.
armil32_byte :: proc "contextless" (word: ^il.Pure, n: u32) -> ^il.Pure {
	return il_unsigned(8, il_shiftr0(word, il_un(5, u64(n * 8))) if n != 0 else word)
}

// pkhbt, pkhtb. The top half is the one of the shifted operand in pkhbt and of
// the first one in pkhtb.
armil32_lift_pack :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	top, bottom := values[1], values[0]
	if i.raw.id == cs.ARM_INS_PKHTB {
		top, bottom = bottom, top
	}
	return armil32_write(i, 0, il_append(armil32_high_half(top), il_unsigned(16, bottom)))
}

armil32_lift_clz :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	value := armil32_operand(i, 1)
	if value == nil {
		return nil
	}
	return il_seq(
		il_setl("v", value),
		il_setl("i", il_u32(32)),
		il_repeat(
			il_inv(il_is_zero(il_varl("v"))),
			il_seq(
				il_setl("v", il_shiftr0(il_varl("v"), il_un(5, 1))),
				il_setl("i", il_sub(il_varl("i"), il_u32(1))),
			),
		),
		armil32_write(i, 0, il_varl("i")),
	)
}

armil32_lift_rbit :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	value := armil32_operand(i, 1)
	if value == nil {
		return nil
	}
	reversed_bit := il_ite(il_lsb(il_varl("v")), il_shiftl0(il_u32(1), il_varl("i")), il_u32(0))
	return il_seq(
		il_setl("v", value),
		il_setl("i", il_u32(32)),
		il_setl("r", il_u32(0)),
		il_repeat(
			il_inv(il_is_zero(il_varl("v"))),
			il_seq(
				il_setl("i", il_sub(il_varl("i"), il_u32(1))),
				il_setl("r", il_logor(il_varl("r"), reversed_bit)),
				il_setl("v", il_shiftr0(il_varl("v"), il_un(5, 1))),
			),
		),
		armil32_write(i, 0, il_varl("r")),
	)
}

// rev, rev16, revsh
armil32_lift_reverse_bytes :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	value := armil32_operand(i, 1)
	if value == nil {
		return nil
	}
	low := il_append(armil32_byte(value, 0), armil32_byte(il_dup(value), 1))
	if i.raw.id == cs.ARM_INS_REVSH {
		return armil32_write(i, 0, il_let("r", low, il_signed(32, il_varlp("r"))))
	}
	high := il_append(armil32_byte(il_dup(value), 2), armil32_byte(il_dup(value), 3))
	return armil32_write(i, 0, il_append(low, high) if i.raw.id == cs.ARM_INS_REV else il_append(high, low))
}

// Returns whether a field of a word can be as the operands n and n + 1 say
@(private = "file")
has_field :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return armil32_is_immediate(i, n) && armil32_is_immediate(i, n + 1)
}

armil32_lift_bfc :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !has_field(i, 1) {
		return nil
	}
	mask := low_bits(armil32_immediate(i, 2)) << armil32_immediate(i, 1)
	value := armil32_read_register(armil32_register(i, 0))
	return armil32_write(i, 0, il_logand(value, il_u32(u64(~u32(mask)))))
}

armil32_lift_bfi :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !has_field(i, 2) {
		return nil
	}
	field := armil32_operand(i, 1)
	if field == nil {
		return nil
	}
	lsb := armil32_immediate(i, 2)
	mask := u32(low_bits(armil32_immediate(i, 3)))
	value := armil32_read_register(armil32_register(i, 0))
	return armil32_write(
		i,
		0,
		il_logor(
			il_logand(value, il_u32(u64(~(mask << lsb)))),
			il_shiftl0(il_logand(field, il_u32(u64(mask))), il_un(5, u64(lsb))),
		),
	)
}

// sbfx, ubfx
armil32_lift_extract :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !has_field(i, 2) {
		return nil
	}
	value := armil32_read_any(i, armil32_register(i, 1))
	if value == nil {
		return nil
	}
	extend := il_signed if i.raw.id == cs.ARM_INS_SBFX else il_unsigned
	field := il_unsigned(armil32_immediate(i, 3), il_shiftr0(value, il_un(5, u64(armil32_immediate(i, 2)))))
	return armil32_write(i, 0, extend(32, field))
}

// Selects each byte of one of two registers by GE
armil32_lift_sel :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	defer for value in values {
		il.rz_il_op_pure_free(value)
	}
	select :: proc "contextless" (values: [2]^il.Pure, n: u32) -> ^il.Pure {
		is_clear := il_is_zero(il_logand(il_varg("gef"), il_un(4, 1 << n)))
		return armil32_byte(il_ite(is_clear, il_dup(values[1]), il_dup(values[0])), n)
	}
	high := il_append(select(values, 3), select(values, 2))
	return armil32_write(i, 0, il_append(high, il_append(select(values, 1), select(values, 0))))
}
