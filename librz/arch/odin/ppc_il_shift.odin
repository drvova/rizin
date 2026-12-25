// SPDX-FileCopyrightText: 2022 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the shifts and rotations of the PowerPC. The manual defines the
// shifts with rotations, here they are shifts.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

// The effects of a shift or rotation. The effects which an instruction does not
// have are nil.
@(private = "file")
Shift :: struct {
	set_mask:  ^il.Effect,
	set_carry: ^il.Effect,
	result:    ^il.Pure,
}

// Rotates a value of 64 bits to the left.
@(private = "file")
rotate_left_64 :: proc "contextless" (value, amount: ^il.Pure) -> ^il.Pure {
	rest := il_sub(il_u8(64), il_unsigned(8, il_varlp("rotl64_y")))
	rotated := il_logor(
		il_shiftl0(il_varlp("rotl64_x"), il_varlp("rotl64_y")),
		il_shiftr0(il_varlp("rotl64_x"), rest),
	)
	return il_let("rotl64_x", value, il_let("rotl64_y", amount, rotated))
}

// Rotates a value of 32 bits to the left. In the mode of 64 bits both halves of
// the result are the rotated value.
@(private = "file")
rotate_left_32 :: proc "contextless" (is_64: bool, value, amount: ^il.Pure) -> ^il.Pure {
	rotated: ^il.Pure
	if is_64 {
		rotated = rotate_left_64(il_append(il_varlp("rotl32_x"), il_varlp("rotl32_x")), il_varlp("rotl32_y"))
	} else {
		rest := il_sub(il_u8(32), il_unsigned(8, il_varlp("rotl32_y")))
		rotated = il_logor(
			il_shiftl0(il_varlp("rotl32_x"), il_varlp("rotl32_y")),
			il_shiftr0(il_varlp("rotl32_x"), rest),
		)
	}
	return il_let("rotl32_x", value, il_let("rotl32_y", amount, rotated))
}

// Sets the local variable mask to the bits from first to last of a value of 64
// bits. The mask wraps around if last is before first.
@(private = "file")
set_mask :: proc "contextless" (instruction: ^Ppc_Instruction, first, last: u8) -> ^il.Effect {
	add_bit :: proc "contextless" (position: cstring) -> ^il.Effect {
		return il_setl("m", il_logor(il_varl("m"), ppc_il_bit(64, il_varl(position))))
	}
	next := il_mod(il_add(il_varl("mstart"), il_u8(1)), il_u8(64))
	is_open := il_inv(il_eq(il_varl("mstart"), il_varl("mstop")))
	return il_seq(
		il_setl("mstart", il_u8(u64(first))),
		il_setl("mstop", il_u8(u64(last))),
		il_setl("m", il_u64(0)),
		il_repeat(is_open, il_seq(add_bit("mstart"), il_setl("mstart", next))),
		add_bit("mstop"),
		il_setl("mask", il_cast(instruction.bits, il_false(), il_varl("m"))),
	)
}

// Applies the mask to the result. The other bits come from the target if the
// instruction inserts into it.
@(private = "file")
apply_mask :: proc "contextless" (
	instruction: ^Ppc_Instruction,
	value: ^il.Pure,
	first, last: u8,
	inserts := false,
) -> Shift {
	if (first - 1) & 0x3f == last {
		// All bits are selected
		return {result = value}
	}
	result := il_logand(value, il_varl("mask"))
	if inserts {
		target := il_varg(ppc_register(instruction, 0))
		result = il_logor(result, il_logand(target, il_lognot(il_varl("mask"))))
	}
	return {set_mask = set_mask(instruction, first, last), result = result}
}

@(private = "file")
lift_word_rotation :: proc "contextless" (instruction: ^Ppc_Instruction) -> Shift {
	id := instruction.id
	first, last := u8(ppc_immediate(instruction, 3)) + 32, u8(ppc_immediate(instruction, 4)) + 32
	amount: ^il.Pure
	if id == cs.PPC_INS_RLWNM {
		register := il_varg(ppc_register(instruction, 2))
		amount = il_cast(6, il_false(), il_logand(register, ppc_il_word(instruction, 0x1f)))
	} else {
		amount = il_u8(u64(ppc_immediate(instruction, 2)))
	}
	source := il_unsigned(32, il_varg(ppc_register(instruction, 1)))
	rotated := rotate_left_32(instruction.is_64, source, amount)
	return apply_mask(instruction, rotated, first, last, id == cs.PPC_INS_RLWIMI)
}

@(private = "file")
lift_double_word_rotation :: proc "contextless" (instruction: ^Ppc_Instruction) -> Shift {
	id := instruction.id
	shift := u64(ppc_immediate(instruction, 2))
	// The operand is the first or the last bit of the mask
	limit := u8(ppc_immediate(instruction, 3))
	amount: ^il.Pure
	if id == cs.PPC_INS_RLDCL || id == cs.PPC_INS_RLDCR {
		amount = il_unsigned(8, il_varg(ppc_register(instruction, 2)))
	} else {
		amount = il_u8(shift)
	}
	first, last := limit, u8(63)
	switch id {
	case cs.PPC_INS_RLDICR, cs.PPC_INS_RLDCR:
		first, last = 0, limit
	case cs.PPC_INS_RLDIC, cs.PPC_INS_RLDIMI:
		last = u8(63 - shift) & 0x3f
	}
	amount = il_logand(il_u8(0x3f), amount)
	rotated := rotate_left_64(il_varg(ppc_register(instruction, 1)), amount)
	return apply_mask(instruction, rotated, first, last, id == cs.PPC_INS_RLDIMI)
}

// Clears the bits on the left.
@(private = "file")
lift_clear :: proc "contextless" (instruction: ^Ppc_Instruction, is_word: bool) -> Shift {
	first := u8(ppc_immediate(instruction, 3))
	if is_word {
		first += 32
	}
	return apply_mask(instruction, il_varg(ppc_register(instruction, 1)), first, 63)
}

@(private = "file")
lift_shift_by_immediate :: proc "contextless" (instruction: ^Ppc_Instruction, id: u32, shift: u64) -> Shift {
	LOW_WORD :: 0xffffffff
	amount := il_logand(ppc_il_word(instruction, 0x3f), ppc_il_word(instruction, shift))
	source := il_varg(ppc_register(instruction, 1))
	switch id {
	case cs.PPC_INS_SRWI:
		low := il_logand(source, ppc_il_word(instruction, LOW_WORD))
		return {result = il_logand(il_shiftr0(low, amount), ppc_il_word(instruction, LOW_WORD))}
	case cs.PPC_INS_SLWI:
		return {result = il_logand(il_shiftl0(source, amount), ppc_il_word(instruction, LOW_WORD))}
	}
	return {result = il_shiftl0(source, amount)}
}

@(private = "file")
lift_shift_by_register :: proc "contextless" (instruction: ^Ppc_Instruction) -> Shift {
	id := instruction.id
	is_left := id == cs.PPC_INS_SLD || id == cs.PPC_INS_SLW
	is_word := id == cs.PPC_INS_SLW || id == cs.PPC_INS_SRW
	// The amount has one bit more than needed: it shifts all bits out
	amount_mask: u64 = 0x3f if is_word else 0x7f
	amount := il_logand(ppc_il_word(instruction, amount_mask), il_varg(ppc_register(instruction, 2)))
	source := il_varg(ppc_register(instruction, 1))
	if is_word {
		source = il_unsigned(32, source)
	}
	result := il_shiftl0(source, amount) if is_left else il_shiftr0(source, amount)
	if is_word && instruction.is_64 {
		result = il_append(il_u32(0), result)
	}
	return {result = result}
}

// Lifts the shifts to the right which keep the sign. They set ca if the source is
// negative and 1s were shifted out.
@(private = "file")
lift_arithmetic_shift :: proc "contextless" (instruction: ^Ppc_Instruction) -> Shift {
	id := instruction.id
	register :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Pure {
		return il_varg(ppc_register(instruction, 1))
	}
	is_word := id == cs.PPC_INS_SRAW || id == cs.PPC_INS_SRAWI
	amount: ^il.Pure
	switch id {
	case cs.PPC_INS_SRAW:
		shift := il_logand(il_varg(ppc_register(instruction, 2)), ppc_il_word(instruction, 0x3f))
		amount = il_cast(6, il_false(), shift)
	case cs.PPC_INS_SRAD:
		shift := il_logand(il_varg(ppc_register(instruction, 2)), ppc_il_word(instruction, 0x7f))
		amount = il_cast(7, il_false(), shift)
	case:
		amount = il_u8(u64(ppc_immediate(instruction, 2)))
	}
	divisor := il_shiftl0(ppc_il_word(instruction, 1), il_dup(amount))
	result, is_negative, remainder: ^il.Pure
	if is_word {
		result = ppc_il_sign_extend(instruction, il_shiftra(il_unsigned(32, register(instruction)), amount))
		is_negative = il_msb(il_signed(32, register(instruction)))
		remainder = il_mod(il_unsigned(32, register(instruction)), il_unsigned(32, divisor))
	} else {
		result = il_shiftra(register(instruction), amount)
		is_negative = il_msb(register(instruction))
		remainder = il_mod(register(instruction), ppc_il_zero_extend(instruction, divisor))
	}
	carry := il_ite(il_and(is_negative, il_non_zero(remainder)), il_true(), il_false())
	return {set_carry = il_setg("ca", carry), result = result}
}

@(private = "file")
lift :: proc "contextless" (instruction: ^Ppc_Instruction) -> Shift {
	id, shift := instruction.id, u64(ppc_immediate(instruction, 2))
	switch instruction.alias {
	case cs.PPC_INS_ALIAS_SLWI:
		id = cs.PPC_INS_SLWI
	case cs.PPC_INS_ALIAS_SLDI:
		id = cs.PPC_INS_SLDI
	case cs.PPC_INS_ALIAS_SRWI:
		id = cs.PPC_INS_SRWI
		// The operands are the ones of rlwinm, which rotates to the left
		shift = (32 - shift) & 0x1f
	case cs.PPC_INS_ALIAS_CLRLDI, cs.PPC_INS_ALIAS_CLRLDI_:
		return lift_clear(instruction, false)
	case cs.PPC_INS_ALIAS_CLRLWI, cs.PPC_INS_ALIAS_CLRLWI_:
		return lift_clear(instruction, true)
	}
	switch id {
	case cs.PPC_INS_RLWIMI, cs.PPC_INS_RLWINM, cs.PPC_INS_RLWNM:
		return lift_word_rotation(instruction)
	case cs.PPC_INS_SLWI, cs.PPC_INS_SRWI, cs.PPC_INS_SLDI:
		return lift_shift_by_immediate(instruction, id, shift)
	case cs.PPC_INS_SLD, cs.PPC_INS_SRD, cs.PPC_INS_SLW, cs.PPC_INS_SRW:
		return lift_shift_by_register(instruction)
	case cs.PPC_INS_SRAD, cs.PPC_INS_SRADI, cs.PPC_INS_SRAW, cs.PPC_INS_SRAWI:
		return lift_arithmetic_shift(instruction)
	}
	return lift_double_word_rotation(instruction)
}

ppc_lift_shift :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	shift := lift(instruction)
	return il_seq(
		shift.set_mask if shift.set_mask != nil else il_empty(),
		shift.set_carry if shift.set_carry != nil else il_empty(),
		il_setl("result", shift.result),
		il_setg(ppc_register(instruction, 0), il_varl("result")),
		ppc_il_record(instruction, il_varl("result")),
	)
}
