// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the shifts, bit fields, and of the instructions which count or
// reverse the bits of AArch64.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

// Returns the value rotated to the right. Owns its operands.
@(private = "file")
rotate_right :: proc "contextless" (value, distance: ^il.Pure) -> ^il.Pure {
	right := il_shiftr0(value, distance)
	return il_logor(right, il_shiftl0(il_dup(value), il_neg(il_dup(distance))))
}

// Size of a distance which gives exactly its value modulo the register size
@(private = "file")
distance_bits :: proc "contextless" (bits: u32) -> u32 {
	return 5 if bits == 32 else 6
}

// ASR, LSL, LSR and ROR by a register. Capstone gives it as the shift of the
// operand 1.
armil64_lift_variable_shift :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	register := armil64_register_of(armil64_operand(instruction, 1).shift.value)
	value := armil64_value(instruction, 1, bits)
	if value == nil || register.bits == 0 {
		il.rz_il_op_pure_free(value)
		return nil
	}
	distance := armil64_resize(distance_bits(bits), armil64_read(register))
	switch instruction.id {
	case cs.AARCH64_INS_ASR:
		return armil64_write_result(instruction, il_shiftra(value, distance))
	case cs.AARCH64_INS_LSR:
		return armil64_write_result(instruction, il_shiftr0(value, distance))
	case cs.AARCH64_INS_ROR:
		return armil64_write_result(instruction, rotate_right(value, distance))
	}
	return armil64_write_result(instruction, il_shiftl0(value, distance))
}

// EXTR: takes a register out of the concatenation of two, and its alias ROR.
armil64_lift_extract :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	is_rotation := instruction.alias_id == cs.AARCH64_INS_ALIAS_ROR
	high, low := armil64_values(instruction, 1, 2, bits)
	distance := armil64_value(instruction, 3, distance_bits(bits) if is_rotation else 6)
	if high == nil || distance == nil {
		il.rz_il_op_pure_free(high)
		il.rz_il_op_pure_free(low)
		il.rz_il_op_pure_free(distance)
		return nil
	}
	if is_rotation {
		il.rz_il_op_pure_free(low)
		return armil64_write_result(instruction, rotate_right(high, distance))
	}
	value := il_unsigned(bits, il_shiftr0(il_append(high, low), distance))
	return armil64_write_result(instruction, value)
}

// BFM: copies a bit field and keeps the other bits.
armil64_lift_bitfield_insert :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	bits := armil64_register(instruction, 0).bits
	if bits == 0 {
		return nil
	}
	target, source := armil64_values(instruction, 0, 1, bits)
	if target == nil {
		return nil
	}
	rotation, last := armil64_immediate(instruction, 2), armil64_immediate(instruction, 3)
	value: ^il.Pure
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_BFI:
		position := (u64(bits) - rotation) % u64(bits)
		mask := util.bv_mask(u32(last + 1))
		field := il_logand(source, il_un(bits, mask))
		value = il_logor(
			il_logand(target, il_un(bits, ~(mask << position))),
			il_shiftl0(field, il_un(6, position)),
		)
	case cs.AARCH64_INS_ALIAS_BFC:
		il.rz_il_op_pure_free(source)
		position := (u64(bits) - rotation) % u64(bits)
		value = il_logand(target, il_un(bits, ~(util.bv_mask(u32(last + 1)) << position)))
	case cs.AARCH64_INS_ALIAS_BFXIL:
		mask := util.bv_mask(u32(last + 1 - rotation))
		field := il_logand(source, il_un(bits, mask << rotation))
		value = il_logor(
			il_logand(target, il_un(bits, ~mask)),
			il_shiftr0(field, il_un(6, rotation)),
		)
	case:
		il.rz_il_op_pure_free(target)
		il.rz_il_op_pure_free(source)
		return nil
	}
	return armil64_write_result(instruction, value)
}

// Extends the lowest bits of the register in the operand 1.
@(private = "file")
lift_extension :: proc "contextless" (instruction: ^cs.cs_insn, source_bits: u32, is_signed: bool) -> ^il.Effect {
	register := armil64_register(instruction, 0)
	source := armil64_value(instruction, 1, source_bits)
	if register.bits == 0 || source == nil {
		il.rz_il_op_pure_free(source)
		return nil
	}
	extend := il_signed if is_signed else il_unsigned
	return armil64_write(register, extend(register.bits, source))
}

// SBFM and UBFM, which always have one of the aliases: moves a bit field and
// extends it.
armil64_lift_bitfield_move :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_UXTB:
		return lift_extension(instruction, 8, false)
	case cs.AARCH64_INS_ALIAS_UXTH:
		return lift_extension(instruction, 16, false)
	case cs.AARCH64_INS_ALIAS_SXTB:
		return lift_extension(instruction, 8, true)
	case cs.AARCH64_INS_ALIAS_SXTH:
		return lift_extension(instruction, 16, true)
	case cs.AARCH64_INS_ALIAS_SXTW:
		return lift_extension(instruction, 32, true)
	}
	bits := armil64_register(instruction, 0).bits
	if bits == 0 || !armil64_is_immediate(instruction, 2) || !armil64_is_immediate(instruction, 3) {
		return nil
	}
	source := armil64_value(instruction, 1, bits)
	if source == nil {
		return nil
	}
	rotation, last := armil64_immediate(instruction, 2), armil64_immediate(instruction, 3)
	// The position of a field which is shifted to the left
	position := (u64(bits) - rotation) % u64(bits)
	extend := il_unsigned
	field: ^il.Pure
	switch instruction.alias_id {
	case cs.AARCH64_INS_ALIAS_LSL:
		return armil64_write_result(instruction, il_shiftl0(source, il_un(6, position)))
	case cs.AARCH64_INS_ALIAS_LSR:
		return armil64_write_result(instruction, il_shiftr0(source, il_un(6, rotation)))
	case cs.AARCH64_INS_ALIAS_ASR:
		return armil64_write_result(instruction, il_shiftra(source, il_un(6, rotation)))
	case cs.AARCH64_INS_ALIAS_SBFIZ, cs.AARCH64_INS_ALIAS_UBFIZ:
		field = il_shiftl0(il_unsigned(u32(last + 1 + position), source), il_un(6, position))
	case cs.AARCH64_INS_ALIAS_SBFX, cs.AARCH64_INS_ALIAS_UBFX:
		field = il_unsigned(u32(last + 1 - rotation), il_shiftr0(source, il_un(6, rotation)))
	case:
		il.rz_il_op_pure_free(source)
		return nil
	}
	if instruction.id == cs.AARCH64_INS_SBFM {
		extend = il_signed
	}
	return armil64_write_result(instruction, il_let("res", field, extend(bits, il_varlp("res"))))
}

// CLS: counts the bits after the sign bit which are equal to it.
armil64_lift_count_sign_bits :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	register, bits := armil64_register(instruction, 0), armil64_register(instruction, 1).bits
	if register.name == nil || bits == 0 {
		return nil
	}
	is_equal := il_inv(il_xor(il_msb(il_varl("v")), il_varl("msb")))
	// Shifts in the opposite of the sign, so that the loop ends
	shift := il_shiftl(il_inv(il_varl("msb")), il_varl("v"), il_un(6, 1))
	return il_seq(
		il_setl("v", armil64_value(instruction, 1)),
		il_setl("i", il_sn(bits, -1)),
		il_setl("msb", il_msb(il_varl("v"))),
		il_repeat(
			is_equal,
			il_seq(il_setl("v", shift), il_setl("i", il_add(il_varl("i"), il_un(bits, 1)))),
		),
		armil64_write(register, il_varl("i")),
	)
}

// CLZ: counts the highest bits which are zero.
armil64_lift_count_zero_bits :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	register, bits := armil64_register(instruction, 0), armil64_register(instruction, 1).bits
	if register.name == nil || bits == 0 {
		return nil
	}
	return il_seq(
		il_setl("v", armil64_value(instruction, 1)),
		il_setl("i", il_un(bits, u64(bits))),
		il_repeat(
			il_inv(il_is_zero(il_varl("v"))),
			il_seq(
				il_setl("v", il_shiftr0(il_varl("v"), il_un(6, 1))),
				il_setl("i", il_sub(il_varl("i"), il_un(bits, 1))),
			),
		),
		armil64_write(register, il_varl("i")),
	)
}

armil64_lift_reverse_bits :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	register, bits := armil64_register(instruction, 0), armil64_register(instruction, 1).bits
	if register.name == nil || bits == 0 {
		return nil
	}
	bit := il_ite(
		il_lsb(il_varl("v")),
		il_shiftl0(il_un(bits, 1), il_varl("i")),
		il_un(bits, 0),
	)
	return il_seq(
		il_setl("v", armil64_value(instruction, 1)),
		// 64 is 0 in 6 bits, and the first subtraction gives 63
		il_setl("i", il_un(6, u64(bits))),
		il_setl("r", il_un(bits, 0)),
		il_repeat(
			il_inv(il_is_zero(il_varl("v"))),
			il_seq(
				il_setl("i", il_sub(il_varl("i"), il_un(6, 1))),
				il_setl("r", il_logor(il_varl("r"), bit)),
				il_setl("v", il_shiftr0(il_varl("v"), il_un(6, 1))),
			),
		),
		armil64_write(register, il_varl("r")),
	)
}

// Appends count bytes of a register, a power of two, so that the byte i of the
// result is the byte i ~ flip of the register.
@(private = "file")
permute_bytes :: proc "contextless" (register: Armil64_Register, first, count, flip: u32) -> ^il.Pure {
	if count == 1 {
		value := armil64_read(register)
		if position := (first ~ flip) * 8; position != 0 {
			value = il_shiftr0(value, il_un(6, u64(position)))
		}
		return il_unsigned(8, value)
	}
	half := count / 2
	high := permute_bytes(register, first + half, half, flip)
	return il_append(high, permute_bytes(register, first, half, flip))
}

// REV, REV32 and REV16: reverses the bytes in each container of the given size.
armil64_lift_reverse_bytes :: proc "contextless" (instruction: ^cs.cs_insn, container_bits: u32) -> ^il.Effect {
	register, source := armil64_register(instruction, 0), armil64_register(instruction, 1)
	if register.bits == 0 || source.bits == 0 {
		return nil
	}
	flip := container_bits / 8 - 1
	value := permute_bytes(armil64_full_register(source), 0, register.bits / 8, flip)
	return armil64_write(register, value)
}
