// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the 32 bit ARM: multiplications and divisions
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
low_half :: proc "contextless" (word: ^il.Pure) -> ^il.Pure {
	return il_unsigned(16, word)
}

@(private = "file")
half :: proc "contextless" (word: ^il.Pure, is_high: bool) -> ^il.Pure {
	return armil32_high_half(word) if is_high else low_half(word)
}

// Writes the 64 bit variable res to the registers of the operands 0 (low) and 1.
@(private = "file")
write_res_pair :: proc "contextless" (i: ^Armil32_Instruction) -> (low, high: ^il.Effect) {
	low = armil32_write(i, 0, il_unsigned(32, il_varl("res")))
	high = armil32_write(i, 1, il_unsigned(32, il_shiftr0(il_varl("res"), il_un(6, 32))))
	return
}

// mul
armil32_lift_mul :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	a, b, ok := armil32_sources(i)
	if !ok {
		return nil
	}
	write := armil32_write(i, 0, il_mul(a, b))
	return il_seq(write, armil32_set_zn(armil32_read_register(armil32_register(i, 0)))) if i.update_flags else write
}

// mla, mls
armil32_lift_mla :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 3)
	if !ok {
		return nil
	}
	product, addend := il_mul(values[0], values[1]), values[2]
	write := armil32_write(i, 0, il_sub(addend, product) if i.raw.id == cs.ARM_INS_MLS else il_add(product, addend))
	return il_seq(write, armil32_set_zn(armil32_read_register(armil32_register(i, 0)))) if i.update_flags else write
}

// sdiv, udiv. A division by zero gives zero.
armil32_lift_divide :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	a, b := values[0], values[1]
	is_zero := il_eq(b, il_u32(0))
	quotient: ^il.Pure
	if i.raw.id == cs.ARM_INS_SDIV {
		INT_MIN :: 0x80000000
		overflows := il_and(il_eq(a, il_u32(INT_MIN)), il_eq(il_dup(b), il_u32(0xffffffff)))
		quotient = il_ite(overflows, il_u32(INT_MIN), il_sdiv(il_dup(a), il_dup(b)))
	} else {
		quotient = il_div(a, il_dup(b))
	}
	return armil32_write(i, 0, il_ite(is_zero, il_u32(0), quotient))
}

// umull, and umaal, which adds both target registers
armil32_lift_umull :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !armil32_is_target(i, 1) {
		return nil
	}
	values, ok := armil32_operands(i, 2, 2)
	if !ok {
		return nil
	}
	result := il_mul(il_unsigned(64, values[0]), il_unsigned(64, values[1]))
	if i.raw.id == cs.ARM_INS_UMAAL {
		result = il_add(result, il_unsigned(64, armil32_read_register(armil32_register(i, 0))))
		result = il_add(result, il_unsigned(64, armil32_read_register(armil32_register(i, 1))))
	}
	low, high := write_res_pair(i)
	if i.raw.id == cs.ARM_INS_UMULL && i.update_flags {
		return il_seq(il_setl("res", result), low, high, armil32_set_zn(il_varl("res")))
	}
	return il_seq(il_setl("res", result), low, high)
}

// Which halves of its sources a multiplication takes, and what it does with a
// second product of the other halves
@(private = "file")
Halves :: struct {
	a_high, b_high: bool,
	second:         enum {
		None,
		Add,
		Subtract,
	},
}

@(private = "file")
halves_of :: proc "contextless" (id: u32) -> Halves {
	switch id {
	case cs.ARM_INS_SMLABT, cs.ARM_INS_SMLALBT, cs.ARM_INS_SMULBT:
		return {b_high = true}
	case cs.ARM_INS_SMLATB, cs.ARM_INS_SMLALTB, cs.ARM_INS_SMULTB:
		return {a_high = true}
	case cs.ARM_INS_SMLATT, cs.ARM_INS_SMLALTT, cs.ARM_INS_SMULTT:
		return {a_high = true, b_high = true}
	case cs.ARM_INS_SMLAD, cs.ARM_INS_SMLALD, cs.ARM_INS_SMUAD:
		return {second = .Add}
	case cs.ARM_INS_SMLADX, cs.ARM_INS_SMLALDX, cs.ARM_INS_SMUADX:
		return {b_high = true, second = .Add}
	case cs.ARM_INS_SMLSD, cs.ARM_INS_SMLSLD, cs.ARM_INS_SMUSD:
		return {second = .Subtract}
	case cs.ARM_INS_SMLSDX, cs.ARM_INS_SMLSLDX, cs.ARM_INS_SMUSDX:
		return {b_high = true, second = .Subtract}
	}
	return {} // smlabb, smlalbb, smulbb
}

// Multiplies halves of a and b as numbers of the given size. Owns a and b.
@(private = "file")
multiply_halves :: proc "contextless" (halves: Halves, bits: u32, a, b: ^il.Pure) -> ^il.Pure {
	product := il_mul(il_signed(bits, half(a, halves.a_high)), il_signed(bits, half(b, halves.b_high)))
	if halves.second == .None {
		return product
	}
	second := il_mul(
		il_signed(bits, half(il_dup(a), !halves.a_high)),
		il_signed(bits, half(il_dup(b), !halves.b_high)),
	)
	return il_add(product, second) if halves.second == .Add else il_sub(product, second)
}

// Sets Q if the condition is true
@(private = "file")
set_q_if :: proc "contextless" (condition: ^il.Pure) -> ^il.Effect {
	return il_branch(condition, il_setg("qf", il_true()), nil)
}

// smlabb, smlabt, smlatb, smlatt, smlad, smladx, smlsd, smlsdx. Q is set if the
// sum does not fit in the target.
armil32_lift_smla :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 3)
	if !ok {
		return nil
	}
	halves := halves_of(i.raw.id)
	// Enough for the exact sum of two or three numbers of 32 bits
	bits: u32 = 33 if halves.second == .None else 34
	product := multiply_halves(halves, bits, values[0], values[1])
	write := armil32_write(i, 0, il_unsigned(32, il_varl("res")))
	target := armil32_read_register(armil32_register(i, 0))
	return il_seq(
		il_setl("res", il_add(product, il_signed(bits, values[2]))),
		write,
		set_q_if(il_inv(il_eq(il_varl("res"), il_signed(bits, target)))),
	)
}

// smulbb, smulbt, smultb, smultt, smusd, smusdx, and smuad, smuadx, which set Q
// if the sum does not fit in the target
armil32_lift_smul :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	halves := halves_of(i.raw.id)
	if halves.second != .Add {
		return armil32_write(i, 0, multiply_halves(halves, 32, values[0], values[1]))
	}
	return il_seq(
		il_setl("res", multiply_halves(halves, 33, values[0], values[1])),
		armil32_write(i, 0, il_unsigned(32, il_varl("res"))),
		set_q_if(il_xor(il_msb(il_varl("res")), il_msb(armil32_read_register(armil32_register(i, 0))))),
	)
}

// smlal, umlal, and smlalbb, smlalbt, smlaltb, smlaltt, smlald, smlaldx, smlsld,
// smlsldx, which multiply halves. The targets are a part of the sum.
armil32_lift_mlal :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !armil32_is_target(i, 1) {
		return nil
	}
	values, ok := armil32_operands(i, 2, 2)
	if !ok {
		return nil
	}
	a, b := values[0], values[1]
	product: ^il.Pure
	switch i.raw.id {
	case cs.ARM_INS_UMLAL:
		product = il_mul(il_unsigned(64, a), il_unsigned(64, b))
	case cs.ARM_INS_SMLAL:
		product = il_mul(il_signed(64, a), il_signed(64, b))
	case:
		product = multiply_halves(halves_of(i.raw.id), 64, a, b)
	}
	accumulator := il_append(
		armil32_read_register(armil32_register(i, 1)),
		armil32_read_register(armil32_register(i, 0)),
	)
	set_res := il_setl("res", il_add(product, accumulator))
	low, high := write_res_pair(i)
	if i.update_flags {
		return il_seq(set_res, armil32_set_zn(il_varl("res")), low, high)
	}
	return il_seq(set_res, low, high)
}

// smlawb, smlawt. Q is set if the sum does not fit in the target.
armil32_lift_smlaw :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 3)
	if !ok {
		return nil
	}
	b := il_shiftra(values[1], il_un(5, 16)) if i.raw.id == cs.ARM_INS_SMLAWT else il_unsigned(16, values[1])
	product := il_mul(il_signed(64, values[0]), il_signed(64, b))
	target := armil32_read_register(armil32_register(i, 0))
	return il_seq(
		il_setl("res", il_add(il_shiftr0(product, il_un(6, 16)), il_signed(64, values[2]))),
		armil32_write(i, 0, il_unsigned(32, il_varl("res"))),
		set_q_if(il_inv(il_eq(il_unsigned(48, il_varl("res")), il_signed(48, target)))),
	)
}

// smmul, smmla, smmls, and smmulr, smmlar, smmlsr, which round: the high word of
// a product or of its sum with the accumulator
armil32_lift_smmul :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	accumulates, subtracts, rounds: bool
	switch i.raw.id {
	case cs.ARM_INS_SMMULR:
		rounds = true
	case cs.ARM_INS_SMMLA:
		accumulates = true
	case cs.ARM_INS_SMMLAR:
		accumulates, rounds = true, true
	case cs.ARM_INS_SMMLS:
		accumulates, subtracts = true, true
	case cs.ARM_INS_SMMLSR:
		accumulates, subtracts, rounds = true, true, true
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	accumulator: ^il.Pure
	if accumulates {
		accumulator = armil32_operand(i, 3)
		if accumulator == nil {
			il.rz_il_op_pure_free(values[0])
			il.rz_il_op_pure_free(values[1])
			return nil
		}
	}
	result := il_mul(il_signed(64, values[0]), il_signed(64, values[1]))
	if accumulates {
		accumulator = il_append(accumulator, il_u32(0))
		result = il_sub(accumulator, result) if subtracts else il_add(result, accumulator)
	}
	if rounds {
		result = il_add(result, il_u64(0x80000000))
	}
	return armil32_write(i, 0, il_unsigned(32, il_shiftr0(result, il_un(6, 32))))
}
