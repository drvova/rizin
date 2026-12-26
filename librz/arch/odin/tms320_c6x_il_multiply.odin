// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lift of the C6000 multiplies and dot products of real numbers, and of those in
// Galois fields.
package rz_arch

import il "rz:il/odin"

// Which half words of the sources a 16x16 multiply takes, and how
@(private = "file")
Half_Source :: enum {
	A_High,
	A_Signed,
	B_High,
	B_Signed,
}

@(private = "file")
Half_Sources :: bit_set[Half_Source]

@(private = "file")
half :: proc "contextless" (value: ^il.Pure, is_high, is_signed: bool) -> ^il.Pure {
	return c6x_extend(32, c6x_lane(value, u32(is_high), 16), is_signed)
}

// The product of a half word of a and one of b, which fits into 32 bits for every mix
// of signs.
@(private = "file")
multiply_halves :: proc "contextless" (a, b: ^il.Pure, sources: Half_Sources) -> ^il.Pure {
	return il_mul(
		half(a, .A_High in sources, .A_Signed in sources),
		half(b, .B_High in sources, .B_Signed in sources),
	)
}

@(private = "file")
lift_halves :: proc "contextless" (insn: ^C6x_Instruction, sources: Half_Sources) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	return ok ? c6x_write_word(&insn.ops[2], multiply_halves(a, b, sources)) : nil
}

// The doubled product of two signed half words. Only 8000h squared overflows, which
// saturates.
@(private = "file")
double_product :: proc "contextless" (product: ^il.Pure) -> ^il.Pure {
	doubled := il_shiftl0(il_varlp("_p"), il_u32(1))
	return il_let(
		"_p",
		product,
		il_ite(il_eq(il_varlp("_p"), il_u32(0x40000000)), il_u32(0x7fffffff), doubled),
	)
}

@(private = "file")
lift_doubled_halves :: proc "contextless" (insn: ^C6x_Instruction, sources: Half_Sources) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	return c6x_write_word(
		&insn.ops[2],
		double_product(multiply_halves(a, b, sources + {.A_Signed, .B_Signed})),
	)
}

// The 32x32 multiplies. A pair takes the 64 bits of the product, a register its low
// ones, which do not depend on the signs.
@(private = "file")
lift_words :: proc "contextless" (insn: ^C6x_Instruction, is_a_signed, is_b_signed: bool) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	destination := &insn.ops[2]
	if destination.kind != .Regpair {
		return c6x_write_word(destination, il_mul(a, b))
	}
	product := il_mul(c6x_extend(64, a, is_a_signed), c6x_extend(64, b, is_b_signed))
	return c6x_write_pair(destination, product)
}

// A half word of a value, sign-extended to 64 bits.
@(private = "file")
wide_half :: proc "contextless" (value: ^il.Pure, index: u32) -> ^il.Pure {
	return il_signed(64, c6x_lane(value, index, 16))
}

// A byte of a value, widened to 32 or 16 bits.
@(private = "file")
wide_byte :: proc "contextless" (value: ^il.Pure, index, length: u32, is_signed: bool) -> ^il.Pure {
	return c6x_extend(length, c6x_lane(value, index, 8), is_signed)
}

// MPY2 and SMPY2: the products of the lower and of the upper half words.
@(private = "file")
lift_both_halves :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	a0, b0, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	a1, b1, _ := c6x_read_words(insn)
	low := multiply_halves(a0, b0, {.A_Signed, .B_Signed})
	high := multiply_halves(a1, b1, {.A_High, .A_Signed, .B_High, .B_Signed})
	if insn.id == .Smpy2 {
		low = c6x_saturate32(il_shiftl0(il_signed(64, low), il_u32(1)))
		high = c6x_saturate32(il_shiftl0(il_signed(64, high), il_u32(1)))
	}
	return c6x_write_pair(&insn.ops[2], il_append(high, low))
}

// MPYHI, MPYLI and their rounded forms: a half word of src1 by the word of src2.
@(private = "file")
lift_half_by_word :: proc "contextless" (insn: ^C6x_Instruction, is_high, is_rounded: bool) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	product := il_mul(il_signed(64, half(a, is_high, true)), il_signed(64, b))
	if !is_rounded {
		return c6x_write_pair(&insn.ops[2], product)
	}
	rounded := il_shiftra(il_add(product, il_s64(0x4000)), il_u32(15))
	return c6x_write_word(&insn.ops[2], il_unsigned(32, rounded))
}

// MPY2IR: both half words of src1 by src2, rounded and shifted right by 15. 8000h by
// 80000000h saturates.
@(private = "file")
lift_both_halves_by_word :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_words(insn)
		if !ok {
			return nil // which is found at the first one
		}
		is_lowest := il_and(
			il_eq(il_varlp("_h"), il_u16(0x8000)),
			il_eq(il_varlp("_v"), il_u32(0x80000000)),
		)
		product := il_mul(il_signed(64, il_varlp("_h")), il_signed(64, il_varlp("_v")))
		rounded := il_shiftra(il_add(product, il_s64(0x4000)), il_u32(15))
		result := il_ite(is_lowest, il_u32(0x7fffffff), il_unsigned(32, rounded))
		word = il_let("_h", c6x_lane(a, u32(i), 16), il_let("_v", b, result))
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

// SMPY32: the upper word of the doubled product. Only 80000000h squared overflows.
@(private = "file")
lift_doubled_words :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	is_lowest := il_and(
		il_eq(il_varlp("_a"), il_u32(0x80000000)),
		il_eq(il_varlp("_b"), il_u32(0x80000000)),
	)
	product := il_mul(il_signed(64, il_varlp("_a")), il_signed(64, il_varlp("_b")))
	result := il_ite(is_lowest, il_u32(0x7fffffff), il_unsigned(32, il_shiftra(product, il_u32(31))))
	return c6x_write_word(&insn.ops[2], il_let("_a", a, il_let("_b", b, result)))
}

// MPYU4 and MPYSU4: the products of the bytes, each of which fits into a half word.
@(private = "file")
lift_bytes :: proc "contextless" (insn: ^C6x_Instruction, is_a_signed: bool) -> ^il.Effect {
	products: [4]^il.Pure
	for &product, i in products {
		a, b, ok := c6x_read_words(insn)
		if !ok {
			return nil // which is found at the first one
		}
		product = il_mul(wide_byte(a, u32(i), 16, is_a_signed), wide_byte(b, u32(i), 16, false))
	}
	return c6x_write_pair(&insn.ops[2], c6x_join(..products[:]))
}

// DOTPU4 and DOTPSU4: the sum of the products of the bytes.
@(private = "file")
lift_dot_bytes :: proc "contextless" (insn: ^C6x_Instruction, is_a_signed: bool) -> ^il.Effect {
	sum: ^il.Pure
	for i in u32(0) ..< 4 {
		a, b, ok := c6x_read_words(insn)
		if !ok {
			return nil // which is found at the first one
		}
		product := il_mul(wide_byte(a, i, 32, is_a_signed), wide_byte(b, i, 32, false))
		sum = sum != nil ? il_add(sum, product) : product
	}
	return c6x_write_word(&insn.ops[2], sum)
}

// DOTP2, the sum of the products of the half words, and DOTPN2, the product of the
// upper ones less that of the lower ones. The long form keeps all bits of the sum.
@(private = "file")
lift_dot_halves :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	combine :: proc "contextless" (low, high: ^il.Pure, is_difference: bool) -> ^il.Pure {
		return is_difference ? il_sub(high, low) : il_add(low, high)
	}
	a0, b0, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	a1, b1, _ := c6x_read_words(insn)
	factors := [4]^il.Pure{half(a0, false, true), half(b0, false, true), half(a1, true, true), half(b1, true, true)}
	is_difference := insn.id == .Dotpn2
	destination := &insn.ops[2]
	is_long := destination.kind == .Regpair
	if is_long {
		for &factor in factors {
			factor = il_signed(64, factor)
		}
	}
	sum := combine(il_mul(factors[0], factors[1]), il_mul(factors[2], factors[3]), is_difference)
	return is_long ? c6x_write_pair(destination, sum) : c6x_write_word(destination, sum)
}

// DOTPRSU2 and DOTPNRSU2: the signed half words of src1 by the unsigned ones of src2,
// the products added, or the lower one subtracted, rounded and shifted right by 16.
// With 64 bits neither the sum nor the rounding overflows (the 33-bit note of
// SPRUFE8B).
@(private = "file")
lift_dot_rounded :: proc "contextless" (insn: ^C6x_Instruction, is_difference: bool) -> ^il.Effect {
	a1, b1, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	a0, b0, _ := c6x_read_words(insn)
	high := il_mul(wide_half(a1, 1), il_unsigned(64, c6x_lane(b1, 1, 16)))
	low := il_mul(wide_half(a0, 0), il_unsigned(64, c6x_lane(b0, 0, 16)))
	sum := il_add(is_difference ? il_sub(high, low) : il_add(high, low), il_u64(0x8000))
	return c6x_write_word(&insn.ops[2], il_unsigned(32, il_shiftra(sum, il_u32(16))))
}

// DDOTPH2 and DDOTPL2: src1 is four half words, of which src2 is multiplied with two
// neighbours for each word of the result, the upper three or the lower three of them.
// The sums saturate.
@(private = "file")
lift_dot_windows :: proc "contextless" (insn: ^C6x_Instruction, is_high: bool) -> ^il.Effect {
	even := c6x_read_half_pair(&insn.ops[0], 0)
	factors := c6x_read_word_of(&insn.ops[1])
	if even == nil || factors == nil {
		il.rz_il_op_pure_free(even)
		il.rz_il_op_pure_free(factors)
		return nil
	}
	term :: proc "contextless" (name: cstring, index, factor: u32) -> ^il.Pure {
		return il_mul(c6x_wide_half_of(name, index), c6x_wide_half_of("_c", factor))
	}
	middle := c6x_saturate32(il_add(term("_o", 0, 1), term("_e", 1, 0)))
	result: ^il.Pure
	if is_high {
		result = il_append(c6x_saturate32(il_add(term("_o", 1, 1), term("_o", 0, 0))), middle)
	} else {
		result = il_append(middle, c6x_saturate32(il_add(term("_e", 1, 1), term("_e", 0, 0))))
	}
	odd := c6x_read_half_pair(&insn.ops[0], 1)
	result = il_let("_o", odd, il_let("_c", factors, result))
	return c6x_write_pair(&insn.ops[2], il_let("_e", even, result))
}

// DDOTPH2R and DDOTPL2R: the sums of DDOTPH2 and DDOTPL2 rounded to half words.
@(private = "file")
lift_dot_windows_rounded :: proc "contextless" (insn: ^C6x_Instruction, is_high: bool) -> ^il.Effect {
	window := &insn.ops[0]
	factors: [4]^il.Pure
	for &factor in factors {
		factor = c6x_read_word_of(&insn.ops[1])
	}
	if window.kind != .Regpair || factors[0] == nil {
		for factor in factors {
			il.rz_il_op_pure_free(factor)
		}
		return nil
	}
	rounded :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
		sum := c6x_saturate32(il_add(il_add(a, b), il_s64(0x8000)))
		return il_unsigned(16, il_shiftr0(sum, il_u32(16)))
	}
	middle := rounded(
		il_mul(wide_half(c6x_read_half_pair(window, 1), 0), wide_half(factors[0], 1)),
		il_mul(wide_half(c6x_read_half_pair(window, 0), 1), wide_half(factors[1], 0)),
	)
	outer := rounded(
		il_mul(wide_half(il_varlp("_w"), 1), wide_half(factors[2], 1)),
		il_mul(wide_half(il_varlp("_w"), 0), wide_half(factors[3], 0)),
	)
	outer = il_let("_w", c6x_read_half_pair(window, u8(is_high)), outer)
	return c6x_write_word(&insn.ops[2], is_high ? il_append(outer, middle) : il_append(middle, outer))
}

// DDOTP4: the half words of src1 by the signed bytes of each half word of src2.
@(private = "file")
lift_dot_half_bytes :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		a1, b1, ok := c6x_read_words(insn)
		if !ok {
			return nil // which is found at the first one
		}
		a0, b0, _ := c6x_read_words(insn)
		first := u32(2 * i)
		word = il_add(
			il_mul(half(a1, true, true), wide_byte(b1, first + 1, 32, true)),
			il_mul(half(a0, false, true), wide_byte(b0, first, 32, true)),
		)
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

// The four products of the half words of two registers of src1 and of src2 summed
// with 64 bits, src2 being signed or not.
@(private = "file")
dot_four_halves :: proc "contextless" (a, b: [2]^il.Pure, is_b_signed: bool) -> ^il.Pure {
	sum: ^il.Pure
	for i in 0 ..< 2 {
		upper_a, upper_b := il_dup(a[i]), il_dup(b[i])
		low := il_mul(wide_half(a[i], 0), c6x_extend(64, c6x_lane(b[i], 0, 16), is_b_signed))
		high := il_mul(wide_half(upper_a, 1), c6x_extend(64, c6x_lane(upper_b, 1, 16), is_b_signed))
		sum = sum != nil ? il_add(sum, low) : low
		sum = il_add(sum, high)
	}
	return sum
}

// DOTP4H and DOTPSU4H: the sum saturated into a word or whole into a pair.
@(private = "file")
lift_dot_four_halves :: proc "contextless" (insn: ^C6x_Instruction, is_b_signed: bool) -> ^il.Effect {
	a0, b0, ok := c6x_read_half_pairs(insn, 0)
	if !ok {
		return nil
	}
	a1, b1, _ := c6x_read_half_pairs(insn, 1)
	sum := dot_four_halves({a0, a1}, {b0, b1}, is_b_signed)
	if insn.ops[2].kind == .Regpair {
		return c6x_write_pair(&insn.ops[2], sum)
	}
	return c6x_write_word(&insn.ops[2], c6x_saturate32(sum))
}

// DDOTP4H and DDOTPSU4H: the same for the lower and the upper pairs of quads.
@(private = "file")
lift_dot_four_halves_twice :: proc "contextless" (insn: ^C6x_Instruction, is_b_signed: bool) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		first := u8(2 * i)
		a0, b0, ok := c6x_read_quarters(insn, first)
		if !ok {
			return nil // which is found at the first one
		}
		a1, b1, _ := c6x_read_quarters(insn, first + 1)
		word = c6x_saturate32(dot_four_halves({a0, a1}, {b0, b1}, is_b_signed))
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

// The products of two bytes from the first one packed into a word.
@(private = "file")
multiply_two_bytes :: proc "contextless" (a, b: ^il.Pure, first: u32, is_a_signed: bool) -> ^il.Pure {
	product :: proc "contextless" (index: u32, is_a_signed: bool) -> ^il.Pure {
		return il_mul(
			wide_byte(il_varlp("_ma"), index, 16, is_a_signed),
			wide_byte(il_varlp("_mb"), index, 16, false),
		)
	}
	products := il_append(product(first + 1, is_a_signed), product(first, is_a_signed))
	return il_let("_ma", a, il_let("_mb", b, products))
}

// The double-word forms of MPY2, MPYU2, SMPY2, MPYU4 and MPYSU4, whose result is a
// quad.
@(private = "file")
lift_double_multiply :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	words: [4]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_half_pairs(insn, u8(i / 2))
		if !ok {
			return nil // which is found at the first one
		}
		halves := i % 2 != 0 ? Half_Sources{.A_High, .B_High} : {}
		#partial switch insn.id {
		case .Dmpy2:
			word = multiply_halves(a, b, halves + {.A_Signed, .B_Signed})
		case .Dmpyu2:
			word = multiply_halves(a, b, halves)
		case .Dsmpy2:
			word = double_product(multiply_halves(a, b, halves + {.A_Signed, .B_Signed}))
		case:
			word = multiply_two_bytes(a, b, u32(2 * (i % 2)), insn.id == .Dmpysu4)
		}
	}
	return c6x_write_quad(&insn.ops[2], words)
}

// QMPY32, the low words of four products, and QSMPY32R1, four products of Q31 numbers
// rounded.
@(private = "file")
lift_quad_multiply :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	words: [4]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_quarters(insn, u8(i))
		if !ok {
			return nil // which is found at the first one
		}
		word = insn.id == .Qmpy32 ? il_mul(a, b) : c6x_round_q31(c6x_multiply96(a, b))
	}
	return c6x_write_quad(&insn.ops[2], words)
}

// The value of src1 in the local _ga if a bit of src2 in the local _gb is set, else 0
@(private = "file")
selected_factor :: proc "contextless" (bit: ^il.Pure) -> ^il.Pure {
	return il_ite(il_lsb(bit), il_varlp("_ga"), il_u32(0))
}

// GMPY and XORMPY: 32 bits by 9 without carries, as in gmpy() of SPRUFE8B. GMPY is in
// the field whose polynomial the register of its side has: that is added whenever the
// shift drops a one.
@(private = "file")
lift_carryless :: proc "contextless" (insn: ^C6x_Instruction, is_field: bool) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	product := il_u32(0)
	for bit := u64(8); bit >= 1; bit -= 1 {
		sum := il_logxor(product, selected_factor(il_shiftr0(il_varlp("_gb"), il_u32(bit))))
		if !is_field {
			product = il_shiftl0(sum, il_u32(1))
			continue
		}
		product = il_let(
			"_gs",
			sum,
			il_ite(
				il_msb(il_varlp("_gs")),
				il_logxor(il_shiftl0(il_varlp("_gs"), il_u32(1)), il_varlp("_gp")),
				il_shiftl0(il_varlp("_gs"), il_u32(1)),
			),
		)
	}
	product = il_logxor(product, selected_factor(il_varlp("_gb")))
	if is_field {
		product = il_let("_gp", il_varg(insn.unit_side == .B ? "gplyb" : "gplya"), product)
	}
	return c6x_write_word(&insn.ops[2], il_let("_ga", a, il_let("_gb", b, product)))
}

// GMPY4: the bytes multiplied in the field which GFPGFR sets. Exact for elements of
// the field: SPRUFE8B does not say what happens to bytes above it.
@(private = "file")
lift_field_bytes :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	// A byte of src1 if a bit of src2 is set
	term :: proc "contextless" (index: u32, bit: u32) -> ^il.Pure {
		is_set := il_lsb(il_shiftr0(il_varlp("_gb"), il_u32(u64(8 * index + bit))))
		factor := il_logand(il_shiftr0(il_varlp("_ga"), il_u32(u64(8 * index))), il_u32(0xff))
		return il_ite(is_set, factor, il_u32(0))
	}
	// By the rule of Horner over the bits of src2, in the field with elements of _gm
	// bits, generated by _gg, which includes the term x^_gm
	multiply :: proc "contextless" (index: u32) -> ^il.Pure {
		product := term(index, 7)
		for bit := 6; bit >= 0; bit -= 1 {
			doubled := il_let(
				"_g4",
				il_shiftl0(product, il_u32(1)),
				il_ite(
					il_lsb(il_shiftr0(il_varlp("_g4"), il_varlp("_gm"))),
					il_logxor(il_varlp("_g4"), il_varlp("_gg")),
					il_varlp("_g4"),
				),
			)
			product = il_logxor(doubled, term(index, u32(bit)))
		}
		return il_unsigned(8, product)
	}
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	size := il_add(il_logand(il_shiftr0(il_varg("gfpgfr"), il_u32(24)), il_u32(7)), il_u32(1))
	generator := il_logor(
		il_logand(il_varg("gfpgfr"), il_u32(0xff)),
		il_shiftl0(il_u32(1), il_varlp("_gm")),
	)
	result := il_append(il_append(multiply(3), multiply(2)), il_append(multiply(1), multiply(0)))
	result = il_let("_gm", size, il_let("_gg", generator, result))
	return c6x_write_word(&insn.ops[2], il_let("_ga", a, il_let("_gb", b, result)))
}

c6x_lift_multiply :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	case .Mpy:
		return lift_halves(insn, {.A_Signed, .B_Signed})
	case .Mpyh:
		return lift_halves(insn, {.A_High, .A_Signed, .B_High, .B_Signed})
	case .Mpyhl:
		return lift_halves(insn, {.A_High, .A_Signed, .B_Signed})
	case .Mpylh:
		return lift_halves(insn, {.A_Signed, .B_High, .B_Signed})
	case .Mpyu:
		return lift_halves(insn, {})
	case .Mpyus:
		return lift_halves(insn, {.B_Signed})
	case .Mpysu:
		return lift_halves(insn, {.A_Signed})
	case .Mpyhu:
		return lift_halves(insn, {.A_High, .B_High})
	case .Mpyhus:
		return lift_halves(insn, {.A_High, .B_High, .B_Signed})
	case .Mpyhsu:
		return lift_halves(insn, {.A_High, .A_Signed, .B_High})
	case .Mpylhu:
		return lift_halves(insn, {.B_High})
	case .Mpyhlu:
		return lift_halves(insn, {.A_High})
	case .Mpyluhs:
		return lift_halves(insn, {.B_High, .B_Signed})
	case .Mpyhuls:
		return lift_halves(insn, {.A_High, .B_Signed})
	case .Mpylshu:
		return lift_halves(insn, {.A_Signed, .B_High})
	case .Mpyhslu:
		return lift_halves(insn, {.A_High, .A_Signed})
	case .Smpy:
		return lift_doubled_halves(insn, {})
	case .Smpyh:
		return lift_doubled_halves(insn, {.A_High, .B_High})
	case .Smpyhl:
		return lift_doubled_halves(insn, {.A_High})
	case .Smpylh:
		return lift_doubled_halves(insn, {.B_High})
	case .Mpyi, .Mpyid, .Mpy32:
		return lift_words(insn, true, true)
	case .Mpy32u:
		return lift_words(insn, false, false)
	case .Mpy32su:
		return lift_words(insn, true, false)
	case .Mpy32us:
		return lift_words(insn, false, true)
	case .Mpy2, .Smpy2:
		return lift_both_halves(insn)
	case .Mpyu2:
		a1, b1, ok := c6x_read_words(insn)
		if !ok {
			return nil
		}
		a0, b0, _ := c6x_read_words(insn)
		high := multiply_halves(a1, b1, {.A_High, .B_High})
		return c6x_write_halves(&insn.ops[2], high, multiply_halves(a0, b0, {}))
	case .Mpyhi:
		return lift_half_by_word(insn, is_high = true, is_rounded = false)
	case .Mpyli:
		return lift_half_by_word(insn, is_high = false, is_rounded = false)
	case .Mpyhir:
		return lift_half_by_word(insn, is_high = true, is_rounded = true)
	case .Mpylir:
		return lift_half_by_word(insn, is_high = false, is_rounded = true)
	case .Mpy2ir:
		return lift_both_halves_by_word(insn)
	case .Smpy32:
		return lift_doubled_words(insn)
	case .Mpyu4:
		return lift_bytes(insn, false)
	case .Mpysu4:
		return lift_bytes(insn, true)
	case .Dotpu4:
		return lift_dot_bytes(insn, false)
	case .Dotpsu4:
		return lift_dot_bytes(insn, true)
	case .Dotp2, .Dotpn2:
		return lift_dot_halves(insn)
	case .Dotprsu2:
		return lift_dot_rounded(insn, false)
	case .Dotpnrsu2:
		return lift_dot_rounded(insn, true)
	case .Ddotpl2:
		return lift_dot_windows(insn, false)
	case .Ddotph2:
		return lift_dot_windows(insn, true)
	case .Ddotpl2r:
		return lift_dot_windows_rounded(insn, false)
	case .Ddotph2r:
		return lift_dot_windows_rounded(insn, true)
	case .Ddotp4:
		return lift_dot_half_bytes(insn)
	case .Dotp4h:
		return lift_dot_four_halves(insn, true)
	case .Dotpsu4h:
		return lift_dot_four_halves(insn, false)
	case .Ddotp4h:
		return lift_dot_four_halves_twice(insn, true)
	case .Ddotpsu4h:
		return lift_dot_four_halves_twice(insn, false)
	case .Dmpy2, .Dmpyu2, .Dsmpy2, .Dmpyu4, .Dmpysu4:
		return lift_double_multiply(insn)
	case .Qmpy32, .Qsmpy32r1:
		return lift_quad_multiply(insn)
	case .Gmpy:
		return lift_carryless(insn, true)
	case .Xormpy:
		return lift_carryless(insn, false)
	case .Gmpy4:
		return lift_field_bytes(insn)
	}
	return nil
}
