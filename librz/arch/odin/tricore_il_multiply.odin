// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of multiplications, divisions and searches for an extremum of TriCore.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
Part :: enum u8 {
	Word,
	// Lower half-word
	Low,
	// Upper half-word
	High,
}

// Returns the exact product of two registers or of parts of them. It is shifted to
// the left by the operand n of the instructions with fractions.
@(private = "file")
product :: proc "contextless" (
	wide: u32,
	is_signed: bool,
	a: ^il.Pure,
	a_part: Part,
	b: ^il.Pure,
	b_part: Part,
	n: u32,
) -> ^il.Pure {
	extended :: proc "contextless" (wide: u32, is_signed: bool, x: ^il.Pure, part: Part) -> ^il.Pure {
		x := x
		switch part {
		case .Word:
		case .Low:
			x = il_unsigned(16, x)
		case .High:
			x = il_unsigned(16, il_shiftr0(x, il_u8(16)))
		}
		return tricore_extend(wide, is_signed, x)
	}
	x := il_mul(extended(wide, is_signed, a, a_part), extended(wide, is_signed, b, b_part))
	if n == 0 {
		return x
	}
	if n == 1 && a_part != .Word && b_part != .Word {
		// (-1) * (-1) as fractions is the only product which has to be saturated.
		is_one := il_eq(il_varlp("product"), il_un(wide, 0x40000000))
		doubled := il_shiftl0(il_varlp("product"), il_u8(1))
		return il_let("product", x, il_ite(is_one, il_un(wide, 0x7fffffff), doubled))
	}
	return il_shiftl0(x, il_u8(u64(n)))
}

// Half of the least significant bit of a rounded result.
@(private = "file")
ROUND_HALF :: 0x8000

// Rounds the product of two half-words. A saturated one is not rounded, it would
// leave the range.
@(private = "file")
rounded_product :: proc "contextless" (wide: u32, x: ^il.Pure) -> ^il.Pure {
	is_saturated := il_eq(il_varlp("rounded"), il_un(wide, 0x7fffffff))
	rounded := il_add(il_varlp("rounded"), il_un(wide, ROUND_HALF))
	return il_let("rounded", x, il_ite(is_saturated, il_varlp("rounded"), rounded))
}

@(private = "file")
signed_sum :: proc "contextless" (x: ^il.Pure, subtract: bool, y: ^il.Pure) -> ^il.Pure {
	return il_sub(x, y) if subtract else il_add(x, y)
}

@(private = "file")
Accumulator :: enum {
	None,
	// The product is added to the first source
	Add,
	Subtract,
}

@(private = "file")
result_lane :: proc "contextless" (l: ^Tricore_Lifter, is_signed, saturate: bool) -> Tricore_Lanes {
	return {
		count = 1,
		bits = TRICORE_DOUBLE_WORD_BITS if tricore_has_double_result(l) else TRICORE_WORD_BITS,
		wide = TRICORE_DOUBLE_WORD_BITS * 2,
		is_signed = is_signed,
		saturate = saturate,
	}
}

// `mul`, `madd` and `msub` with words, which have a word or double word as result.
@(private = "file")
lift_words :: proc "contextless" (
	l: ^Tricore_Lifter,
	accumulator: Accumulator,
	is_signed, saturate: bool,
) -> ^il.Effect {
	is_double := tricore_has_double_result(l)
	if accumulator != .None {
		if !tricore_operands_are(l, "pprv" if is_double else "rrrv") {
			return nil
		}
	} else if !tricore_operands_are(l, "prv" if is_double else "rrv") && !tricore_operands_are(l, "rr") {
		return nil
	}
	lanes := result_lane(l, is_signed, saturate)
	b := len(l.operands) - 1
	x := product(lanes.wide, is_signed, tricore_value(l, b - 1), .Word, tricore_source(l, b, is_signed), .Word, 0)
	if accumulator != .None {
		x = signed_sum(tricore_lane_of(&lanes, tricore_value(l, 1), 0), accumulator == .Subtract, x)
	}
	return il_seq(tricore_set_lane(0, x), tricore_finish_lanes(l, &lanes))
}

// The bits of the second opcode with the form of the operands, and the one which
// is set if the result is saturated.
@(private = "file")
FRACTION_FORM :: 0x1f

@(private = "file")
SATURATED :: 0x20

// A multiplication with one product of fractions.
@(private = "file")
Fraction_Form :: struct {
	// The lower bits of the second opcode
	form:  u8,
	a:     Part,
	b:     Part,
	// Distance by which the product is shifted to the left before it is added
	left:  u8,
	// Bits of the sum which are not in the result
	right: u8,
	// Only the rounded upper half-word is in the result
	round: bool,
}

@(rodata, private = "file")
FRACTION_FORMS := [?]Fraction_Form {
	{0x00, .Word, .High, 0, 16, false},
	{0x01, .Word, .Low, 0, 16, false},
	{0x02, .Word, .Word, 0, 32, false},
	{0x04, .High, .High, 0, 0, false},
	{0x05, .Low, .Low, 0, 0, false},
	{0x06, .High, .High, 0, 0, true},
	{0x07, .Low, .Low, 0, 0, true},
	{0x18, .Word, .High, 0, 0, false},
	{0x19, .Word, .Low, 0, 0, false},
	{0x1b, .Word, .Word, 0, 0, false},
	{0x1c, .High, .High, 16, 0, false},
	{0x1d, .Low, .Low, 16, 0, false},
}

@(private = "file")
second_opcode :: proc "contextless" (l: ^Tricore_Lifter) -> u32 {
	return tricore_word_bits(l, 18, 6)
}

@(private = "file")
find_fraction_form :: proc "contextless" (form: u32) -> (Fraction_Form, bool) {
	for candidate in FRACTION_FORMS {
		if u32(candidate.form) == form {
			return candidate, true
		}
	}
	return {}, false
}

// `mul.q`, `mulr.q`, `madd.q`, `maddr.q`, `msub.q`, `msubr.q` and the variants with saturation.
@(private = "file")
lift_fractions :: proc "contextless" (l: ^Tricore_Lifter, accumulator: Accumulator) -> ^il.Effect {
	is_double := tricore_has_double_result(l)
	accumulates := accumulator != .None
	shape := "prri" if is_double else "rrri"
	if accumulates {
		shape = "pprri" if is_double else "rrrri"
	}
	if !tricore_operands_are(l, shape) {
		return nil
	}
	form, ok := find_fraction_form(second_opcode(l) & FRACTION_FORM)
	if !ok {
		return nil
	}
	lanes := result_lane(l, true, second_opcode(l) & SATURATED != 0)
	// The product can not overflow, except that of two words.
	lanes.no_overflow = !accumulates && form.round
	a := 2 if accumulates else 1
	x := product(lanes.wide, true, tricore_value(l, a), form.a, tricore_value(l, a + 1), form.b, tricore_immediate(l, a + 2))
	if form.left != 0 {
		x = il_shiftl0(x, il_u8(u64(form.left)))
	}
	if accumulates {
		old := tricore_lane_of(&lanes, tricore_value(l, 1), 0)
		if form.right != 0 {
			old = il_shiftl0(old, il_u8(u64(form.right)))
		}
		x = signed_sum(old, accumulator == .Subtract, x)
	}
	if form.right != 0 {
		x = il_shiftra(x, il_u8(u64(form.right)))
	}
	if !form.round {
		return il_seq(tricore_set_lane(0, x), tricore_finish_lanes(l, &lanes))
	}
	x = il_add(x, il_un(lanes.wide, ROUND_HALF)) if accumulates else rounded_product(lanes.wide, x)
	return il_seq(
		tricore_set_lane(0, x),
		tricore_set_lanes_status(&lanes, nil),
		tricore_write(l, 0, il_logand(tricore_join_lanes(&lanes), il_u32(0xffff0000))),
	)
}

// The parts of the registers for the lower and the upper product, indexed by the
// lowest bits of the second opcode.
@(rodata, private = "file")
HALF_WORD_PARTS := [4][2][2]Part {
	{{.Low, .Low}, {.High, .High}}, // UL
	{{.Low, .High}, {.High, .Low}}, // LU
	{{.Low, .Low}, {.High, .Low}}, // LL
	{{.High, .High}, {.Low, .High}}, // UU
}

// The bits of the second opcode with the kind of the result.
@(private = "file")
HALF_WORDS_KIND :: 0x1c

// Two rounded half-words.
@(private = "file")
HALF_WORDS_ROUNDED :: 0x0c

// The sum of the products. The remaining kind has two words.
@(private = "file")
HALF_WORDS_SUM :: 0x1c

// Whether the lower and the upper product are subtracted.
@(private = "file")
Signs :: [2]bool

// Multiplications with two products of half-words: `mul.h`, `madd.h`, `msub.h`,
// `maddsu.h`, `msubad.h` and the variants with rounding, with multi-precision and
// with saturation.
@(private = "file")
lift_half_words :: proc "contextless" (l: ^Tricore_Lifter, accumulates: bool, subtract: Signs) -> ^il.Effect {
	// maddr.h and msubr.h have a form with a double word as accumulator, which has
	// the major opcode of madd.q.
	from_double := accumulates && tricore_operands_are(l, "rprri")
	kind := HALF_WORDS_ROUNDED if from_double else second_opcode(l) & HALF_WORDS_KIND
	is_rounded := kind == HALF_WORDS_ROUNDED
	shape := "rrri" if is_rounded else "prri"
	if accumulates {
		shape = "rrrri" if is_rounded else "pprri"
	}
	if !from_double && !tricore_operands_are(l, shape) {
		return nil
	}
	a := 2 if accumulates else 1
	parts := HALF_WORD_PARTS[0 if from_double else second_opcode(l) & 3]
	wide: u32 = TRICORE_DOUBLE_WORD_BITS * 2 if kind == HALF_WORDS_SUM else TRICORE_DOUBLE_WORD_BITS
	products: [2]^il.Pure
	for &x, i in products {
		x = product(
			wide,
			true,
			tricore_value(l, a),
			parts[i][0],
			tricore_value(l, a + 1),
			parts[i][1],
			tricore_immediate(l, a + 2),
		)
	}
	saturate := second_opcode(l) & SATURATED != 0
	if kind == HALF_WORDS_SUM {
		return finish_half_words_sum(l, accumulates, subtract, products, saturate)
	}
	lanes := Tricore_Lanes {
		count       = 2,
		bits        = TRICORE_WORD_BITS,
		wide        = wide,
		is_signed   = true,
		saturate    = saturate,
		round       = is_rounded,
		no_overflow = !accumulates,
	}
	effect: ^il.Effect
	for i in u32(0) ..< 2 {
		x := products[i]
		if accumulates {
			old := tricore_value(l, 1)
			if !lanes.round || from_double {
				old = tricore_lane_of(&lanes, old, i)
			} else {
				// The accumulator has the upper halves of the lanes.
				old = il_logand(old, il_u32(0xffff0000)) if i == 1 else il_shiftl0(old, il_u8(16))
				old = il_signed(wide, old)
			}
			x = signed_sum(old, subtract[i], x)
		}
		if lanes.round {
			x = il_add(x, il_un(wide, ROUND_HALF)) if accumulates else rounded_product(wide, x)
		}
		effect = tricore_then(effect, tricore_set_lane(i, x))
	}
	return tricore_then(effect, tricore_finish_lanes(l, &lanes))
}

@(private = "file")
finish_half_words_sum :: proc "contextless" (
	l: ^Tricore_Lifter,
	accumulates: bool,
	subtract: Signs,
	products: [2]^il.Pure,
	saturate: bool,
) -> ^il.Effect {
	x := signed_sum(il_neg(products[1]) if subtract[1] else products[1], subtract[0], products[0])
	x = il_shiftl0(x, il_u8(16))
	if !accumulates {
		return il_seq(
			tricore_set_status(nil, nil, nil),
			tricore_write(l, 0, il_unsigned(TRICORE_DOUBLE_WORD_BITS, x)),
		)
	}
	lanes := result_lane(l, true, saturate)
	old := tricore_lane_of(&lanes, tricore_value(l, 1), 0)
	return il_seq(tricore_set_lane(0, il_add(old, x)), tricore_finish_lanes(l, &lanes))
}

// A division overflows if the divisor is zero, or for lowest / -1.
@(private = "file")
division_overflow :: proc "contextless" (l: ^Tricore_Lifter, is_signed: bool, lowest: u32) -> ^il.Pure {
	by_zero := il_is_zero(tricore_value(l, 2))
	if !is_signed {
		return by_zero
	}
	by_minus_one := il_eq(tricore_value(l, 2), il_u32(0xffffffff))
	return il_or(by_zero, il_and(by_minus_one, il_eq(tricore_value(l, 1), il_u32(u64(lowest)))))
}

@(private = "file")
LOWEST_WORD :: 0x80000000

@(private = "file")
lift_division :: proc "contextless" (l: ^Tricore_Lifter, is_signed: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "prr") {
		return nil
	}
	quotient, limit: ^il.Pure
	if is_signed {
		quotient = il_sdiv(tricore_value(l, 1), tricore_value(l, 2))
		is_negative := il_and(il_is_zero(tricore_value(l, 2)), il_msb(tricore_value(l, 1)))
		limit = il_ite(is_negative, il_u32(LOWEST_WORD), il_u32(0x7fffffff))
	} else {
		quotient = il_div(tricore_value(l, 1), tricore_value(l, 2))
		limit = il_u32(0xffffffff)
	}
	// il_smod has the sign of the divisor, the remainder has that of the dividend.
	remainder := il_sub(tricore_value(l, 1), il_mul(il_varl("quotient"), tricore_value(l, 2)))
	result := il_ite(
		il_varl("overflow"),
		il_append(il_u32(0), limit),
		il_append(remainder, il_varl("quotient")),
	)
	return il_seq(
		il_setl("quotient", quotient),
		il_setl("overflow", division_overflow(l, is_signed, LOWEST_WORD)),
		tricore_set_status(nil, il_varl("overflow"), nil),
		tricore_write(l, 0, result),
	)
}

// `dvinit`: the first partial remainder of a division in steps, for a quotient
// with the given number of bits.
@(private = "file")
lift_division_start :: proc "contextless" (l: ^Tricore_Lifter, bits: u32, is_signed: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "prr") {
		return nil
	}
	x := tricore_extend(TRICORE_DOUBLE_WORD_BITS, is_signed, tricore_value(l, 1))
	if bits < TRICORE_WORD_BITS {
		position := u64(TRICORE_WORD_BITS - bits)
		x = il_shiftl0(x, il_u8(position))
		if is_signed {
			is_negative := il_msb(il_logxor(tricore_value(l, 1), tricore_value(l, 2)))
			x = il_logor(x, il_ite(is_negative, il_u64(1 << position - 1), il_u64(0)))
		}
	}
	return il_seq(
		tricore_set_status(nil, division_overflow(l, is_signed, max(u32) << (bits - 1)), nil),
		tricore_write(l, 0, x),
	)
}

// The bits of the quotient which one `dvstep` calculates.
@(private = "file")
DIVISION_STEP_BITS :: 8

@(private = "file")
lift_division_step :: proc "contextless" (l: ^Tricore_Lifter, is_signed: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "ppr") {
		return nil
	}
	quotient := tricore_low_name(l, 1)
	remainder := tricore_high_name(l, 1)
	divisor := tricore_extend(TRICORE_DOUBLE_WORD_BITS, is_signed, tricore_value(l, 2))
	start := il_seq(
		il_setl("quotient", il_varg(quotient)),
		il_setl("remainder", tricore_extend(TRICORE_DOUBLE_WORD_BITS, is_signed, il_varg(remainder))),
		il_setl("bits", il_u8(DIVISION_STEP_BITS)),
	)
	take, bit: ^il.Pure
	if is_signed {
		start = il_seq(
			start,
			il_setl("negative", il_msb(il_varg(remainder))),
			il_setl("differ", il_xor(il_varl("negative"), il_msb(tricore_value(l, 2)))),
			il_setl("addend", il_ite(il_varl("differ"), divisor, il_neg(il_dup(divisor)))),
		)
		take = il_inv(il_xor(il_msb(il_varl("next")), il_varl("negative")))
		bit = il_xor(il_varl("take"), il_varl("differ"))
	} else {
		start = il_seq(start, il_setl("addend", il_neg(divisor)))
		take = il_inv(il_msb(il_varl("next")))
		bit = il_varl("take")
	}
	next_bit := il_bool_to_bv(il_msb(il_varl("quotient")), TRICORE_DOUBLE_WORD_BITS)
	step := il_seq(
		il_setl("remainder", il_logor(il_shiftl0(il_varl("remainder"), il_u8(1)), next_bit)),
		il_setl("next", il_add(il_varl("remainder"), il_varl("addend"))),
		il_setl("take", take),
		il_setl("remainder", il_ite(il_varl("take"), il_varl("next"), il_varl("remainder"))),
		il_setl("quotient", il_logor(il_shiftl0(il_varl("quotient"), il_u8(1)), tricore_bool_word(bit))),
		il_setl("bits", il_sub(il_varl("bits"), il_u8(1))),
	)
	return il_seq(
		start,
		il_repeat(il_non_zero(il_varl("bits")), step),
		tricore_write(l, 0, il_append(tricore_low_word(il_varl("remainder")), il_varl("quotient"))),
	)
}

// `dvadj`: corrects the quotient and the remainder of a signed division after the last step.
@(private = "file")
lift_division_end :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "ppr") {
		return nil
	}
	quotient := tricore_low_name(l, 1)
	remainder := tricore_high_name(l, 1)
	is_equal := il_eq(il_varg(remainder), tricore_value(l, 2))
	is_opposite := il_eq(il_varg(remainder), il_neg(tricore_value(l, 2)))
	differ := il_xor(il_varl("negative"), il_msb(tricore_value(l, 2)))
	increment := il_or(il_varl("equal"), il_and(differ, il_inv(il_varl("opposite"))))
	result := il_append(
		il_ite(il_or(il_varl("equal"), il_varl("opposite")), il_u32(0), il_varg(remainder)),
		il_add(il_varg(quotient), tricore_bool_word(il_varl("increment"))),
	)
	return il_seq(
		il_setl("negative", il_msb(il_varg(remainder))),
		il_setl("equal", il_and(il_varl("negative"), is_equal)),
		il_setl("opposite", il_and(il_varl("negative"), is_opposite)),
		il_setl("increment", increment),
		tricore_write(l, 0, result),
	)
}

// `ixmax` and `ixmin`: compares the two half-words of D[b] with the current extremum
// in the third half-word of E[d]. The second one is its index and the first one the
// index of the next element.
@(private = "file")
lift_index_extremum :: proc "contextless" (l: ^Tricore_Lifter, is_signed, is_minimum: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "ppr") {
		return nil
	}
	is_better :: proc "contextless" (is_signed, is_minimum: bool, x, y: ^il.Pure) -> ^il.Pure {
		x, y := x, y
		if is_minimum {
			x, y = y, x
		}
		return il_sgt(x, y) if is_signed else il_ugt(x, y)
	}
	low := tricore_low_name(l, 1)
	high := tricore_high_name(l, 1)
	better := is_better(is_signed, is_minimum, il_varl("candidate"), il_unsigned(16, il_varg(high)))
	extremum := il_ite(better, il_varl("candidate"), il_unsigned(16, il_varg(high)))
	index := il_ite(
		il_dup(better),
		il_add(il_varl("index"), il_bool_to_bv(il_varl("use_second"), 16)),
		il_unsigned(16, il_shiftr0(il_varg(low), il_u8(16))),
	)
	return il_seq(
		il_setl("first", il_unsigned(16, tricore_value(l, 2))),
		il_setl("second", il_unsigned(16, il_shiftr0(tricore_value(l, 2), il_u8(16)))),
		il_setl("use_second", is_better(is_signed, is_minimum, il_varl("second"), il_varl("first"))),
		il_setl("candidate", il_ite(il_varl("use_second"), il_varl("second"), il_varl("first"))),
		il_setl("index", il_unsigned(16, il_varg(low))),
		tricore_write(
			l,
			0,
			il_append(il_append(il_u16(0), extremum), il_append(index, il_add(il_varl("index"), il_u16(2)))),
		),
	)
}

tricore_lift_multiply :: proc "contextless" (l: ^Tricore_Lifter) -> (effect: ^il.Effect, is_known: bool) {
	switch l.instruction.id {
	case cs.TRICORE_INS_MUL, cs.TRICORE_INS_MULM:
		effect = lift_words(l, .None, true, false)
	case cs.TRICORE_INS_MULS:
		effect = lift_words(l, .None, true, true)
	case cs.TRICORE_INS_MUL_U, cs.TRICORE_INS_MULM_U:
		effect = lift_words(l, .None, false, false)
	case cs.TRICORE_INS_MULS_U:
		effect = lift_words(l, .None, false, true)
	case cs.TRICORE_INS_MADD, cs.TRICORE_INS_MADDM:
		effect = lift_words(l, .Add, true, false)
	case cs.TRICORE_INS_MADDS, cs.TRICORE_INS_MADDMS:
		effect = lift_words(l, .Add, true, true)
	case cs.TRICORE_INS_MADD_U, cs.TRICORE_INS_MADDM_U:
		effect = lift_words(l, .Add, false, false)
	case cs.TRICORE_INS_MADDS_U, cs.TRICORE_INS_MADDMS_U:
		effect = lift_words(l, .Add, false, true)
	case cs.TRICORE_INS_MSUB, cs.TRICORE_INS_MSUBM:
		effect = lift_words(l, .Subtract, true, false)
	case cs.TRICORE_INS_MSUBS, cs.TRICORE_INS_MSUBMS:
		effect = lift_words(l, .Subtract, true, true)
	case cs.TRICORE_INS_MSUB_U, cs.TRICORE_INS_MSUBM_U:
		effect = lift_words(l, .Subtract, false, false)
	case cs.TRICORE_INS_MSUBS_U, cs.TRICORE_INS_MSUBMS_U:
		effect = lift_words(l, .Subtract, false, true)
	case cs.TRICORE_INS_MUL_Q, cs.TRICORE_INS_MULR_Q:
		effect = lift_fractions(l, .None)
	case cs.TRICORE_INS_MADD_Q, cs.TRICORE_INS_MADDS_Q, cs.TRICORE_INS_MADDR_Q, cs.TRICORE_INS_MADDRS_Q:
		effect = lift_fractions(l, .Add)
	case cs.TRICORE_INS_MSUB_Q, cs.TRICORE_INS_MSUBS_Q, cs.TRICORE_INS_MSUBR_Q, cs.TRICORE_INS_MSUBRS_Q:
		effect = lift_fractions(l, .Subtract)
	case cs.TRICORE_INS_MUL_H, cs.TRICORE_INS_MULM_H, cs.TRICORE_INS_MULR_H:
		effect = lift_half_words(l, false, {false, false})
	case cs.TRICORE_INS_MADD_H,
	     cs.TRICORE_INS_MADDS_H,
	     cs.TRICORE_INS_MADDM_H,
	     cs.TRICORE_INS_MADDMS_H,
	     cs.TRICORE_INS_MADDR_H,
	     cs.TRICORE_INS_MADDRS_H:
		effect = lift_half_words(l, true, {false, false})
	case cs.TRICORE_INS_MSUB_H,
	     cs.TRICORE_INS_MSUBS_H,
	     cs.TRICORE_INS_MSUBM_H,
	     cs.TRICORE_INS_MSUBMS_H,
	     cs.TRICORE_INS_MSUBR_H,
	     cs.TRICORE_INS_MSUBRS_H:
		effect = lift_half_words(l, true, {true, true})
	case cs.TRICORE_INS_MADDSU_H,
	     cs.TRICORE_INS_MADDSUS_H,
	     cs.TRICORE_INS_MADDSUM_H,
	     cs.TRICORE_INS_MADDSUMS_H,
	     cs.TRICORE_INS_MADDSUR_H,
	     cs.TRICORE_INS_MADDSURS_H:
		effect = lift_half_words(l, true, {true, false})
	case cs.TRICORE_INS_MSUBAD_H,
	     cs.TRICORE_INS_MSUBADS_H,
	     cs.TRICORE_INS_MSUBADM_H,
	     cs.TRICORE_INS_MSUBADMS_H,
	     cs.TRICORE_INS_MSUBADR_H,
	     cs.TRICORE_INS_MSUBADRS_H:
		effect = lift_half_words(l, true, {false, true})
	case cs.TRICORE_INS_DIV:
		effect = lift_division(l, true)
	case cs.TRICORE_INS_DIV_U:
		effect = lift_division(l, false)
	case cs.TRICORE_INS_DVINIT:
		effect = lift_division_start(l, 32, true)
	case cs.TRICORE_INS_DVINIT_H:
		effect = lift_division_start(l, 16, true)
	case cs.TRICORE_INS_DVINIT_B:
		effect = lift_division_start(l, 8, true)
	case cs.TRICORE_INS_DVINIT_U:
		effect = lift_division_start(l, 32, false)
	case cs.TRICORE_INS_DVINIT_HU:
		effect = lift_division_start(l, 16, false)
	case cs.TRICORE_INS_DVINIT_BU:
		effect = lift_division_start(l, 8, false)
	case cs.TRICORE_INS_DVSTEP:
		effect = lift_division_step(l, true)
	case cs.TRICORE_INS_DVSTEP_U:
		effect = lift_division_step(l, false)
	case cs.TRICORE_INS_DVADJ:
		effect = lift_division_end(l)
	case cs.TRICORE_INS_IXMAX:
		effect = lift_index_extremum(l, true, false)
	case cs.TRICORE_INS_IXMAX_U:
		effect = lift_index_extremum(l, false, false)
	case cs.TRICORE_INS_IXMIN:
		effect = lift_index_extremum(l, true, true)
	case cs.TRICORE_INS_IXMIN_U:
		effect = lift_index_extremum(l, false, true)
	case:
		return nil, false
	}
	return effect, true
}
