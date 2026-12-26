// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lift of the C6000 multiplies of complex numbers. A word holds one with 16 bits
// for each part, the real part in its upper half. The forms with the conjugate of src2
// compute it exactly: the examples of DCCMPYR1 in SPRUGH7 do not saturate its 8000h.
package rz_arch

import il "rz:il/odin"

@(private = "file")
Part :: enum {
	Real,
	Imaginary,
}

// A half word of the word in a local, sign-extended to 64 bits.
c6x_wide_half_of :: proc "contextless" (name: cstring, index: u32) -> ^il.Pure {
	return il_signed(64, il_signed(32, c6x_lane(il_varlp(name), index, 16)))
}

// A signed product with 96 bits, since the sum of two of 32x32 bits overflows 64.
c6x_multiply96 :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return il_mul(il_signed(96, a), il_signed(96, b))
}

// Round a sum of products of Q31 numbers with 96 bits to one, saturated.
c6x_round_q31 :: proc "contextless" (sum: ^il.Pure) -> ^il.Pure {
	return il_let(
		"_r",
		il_shiftra(il_add(sum, il_sn(96, 1 << 30)), il_u32(31)),
		il_ite(
			il_sgt(il_varlp("_r"), il_sn(96, 0x7fffffff)),
			il_u32(0x7fffffff),
			il_ite(
				il_slt(il_varlp("_r"), il_sn(96, -0x80000000)),
				il_u32(0x80000000),
				il_unsigned(32, il_varlp("_r")),
			),
		),
	)
}

// A part of the product of the numbers in the locals _a and _b with 64 bits, _b
// conjugated or not.
@(private = "file")
part_of_product :: proc "contextless" (part: Part, is_conjugate: bool) -> ^il.Pure {
	term :: proc "contextless" (a, b: u32) -> ^il.Pure {
		return il_mul(c6x_wide_half_of("_a", a), c6x_wide_half_of("_b", b))
	}
	if part == .Imaginary {
		combine := is_conjugate ? il_sub : il_add
		return combine(term(0, 1), term(1, 0))
	}
	combine := is_conjugate ? il_add : il_sub
	return combine(term(1, 1), term(0, 0))
}

@(private = "file")
with_factors :: proc "contextless" (a, b, result: ^il.Pure) -> ^il.Pure {
	return il_let("_a", a, il_let("_b", b, result))
}

// The product of two words with 32 bits for each part. Only one part can overflow, by
// 8000h: the imaginary one, or the real one with a conjugate. It saturates.
@(private = "file")
multiply_complex :: proc "contextless" (a, b: ^il.Pure, is_conjugate: bool) -> ^il.Pure {
	real := part_of_product(.Real, is_conjugate)
	imaginary := part_of_product(.Imaginary, is_conjugate)
	if is_conjugate {
		real, imaginary = c6x_saturate32(real), il_unsigned(32, imaginary)
	} else {
		real, imaginary = il_unsigned(32, real), c6x_saturate32(imaginary)
	}
	return with_factors(a, b, il_append(real, imaginary))
}

// A sum with 64 bits saturated to 32, rounded, and cut to its upper half word. The
// R1 forms double it with saturation after rounding one bit lower.
@(private = "file")
round_to_half :: proc "contextless" (sum: ^il.Pure, is_doubled: bool) -> ^il.Pure {
	saturated := il_signed(64, c6x_saturate32(sum))
	rounded: ^il.Pure
	if is_doubled {
		rounded = il_shiftl0(il_add(saturated, il_u64(0x4000)), il_u32(1))
	} else {
		rounded = il_add(saturated, il_u64(0x8000))
	}
	return il_unsigned(16, il_shiftr0(c6x_saturate32(rounded), il_u32(16)))
}

// The product of two words rounded to 16 bits for each part (CMPYR and CMPYR1).
@(private = "file")
multiply_complex_rounded :: proc "contextless" (a, b: ^il.Pure, is_conjugate, is_doubled: bool) -> ^il.Pure {
	real := round_to_half(part_of_product(.Real, is_conjugate), is_doubled)
	imaginary := round_to_half(part_of_product(.Imaginary, is_conjugate), is_doubled)
	return with_factors(a, b, il_append(real, imaginary))
}

@(private = "file")
lift_rounded :: proc "contextless" (insn: ^C6x_Instruction, is_doubled: bool) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	return ok ? c6x_write_word(&insn.ops[2], multiply_complex_rounded(a, b, false, is_doubled)) : nil
}

// DCMPY and DCCMPY: both numbers of the pairs, each product into two registers of a
// quad.
@(private = "file")
lift_double :: proc "contextless" (insn: ^C6x_Instruction, is_conjugate: bool) -> ^il.Effect {
	even_a, even_b, ok := c6x_read_half_pairs(insn, 0)
	if !ok {
		return nil
	}
	even := multiply_complex(even_a, even_b, is_conjugate)
	odd_a, odd_b, _ := c6x_read_half_pairs(insn, 1)
	odd := multiply_complex(odd_a, odd_b, is_conjugate)
	write := c6x_write_quad(
		&insn.ops[2],
		{
			il_unsigned(32, il_varl("_ce")),
			il_unsigned(32, il_shiftr0(il_varl("_ce"), il_u32(32))),
			il_unsigned(32, il_varl("_co")),
			il_unsigned(32, il_shiftr0(il_varl("_co"), il_u32(32))),
		},
	)
	if write == nil {
		il.rz_il_op_pure_free(even)
		il.rz_il_op_pure_free(odd)
		return nil
	}
	return il_seq(il_setl("_ce", even), il_setl("_co", odd), write)
}

// DCMPYR1 and DCCMPYR1
@(private = "file")
lift_double_rounded :: proc "contextless" (insn: ^C6x_Instruction, is_conjugate: bool) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_half_pairs(insn, u8(i))
		if !ok {
			return nil // which is found at the first one
		}
		word = multiply_complex_rounded(a, b, is_conjugate, true)
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

// CMPY32R1 and CCMPY32R1: numbers with a Q31 part in each register of a pair, the
// real one in the odd register.
@(private = "file")
lift_q31 :: proc "contextless" (insn: ^C6x_Instruction, is_conjugate: bool) -> ^il.Effect {
	a, b := &insn.ops[0], &insn.ops[1]
	if a.kind != .Regpair || b.kind != .Regpair {
		return nil
	}
	term :: proc "contextless" (a, b: ^C6x_Operand, a_index, b_index: u8) -> ^il.Pure {
		return c6x_multiply96(c6x_read_half_pair(a, a_index), c6x_read_half_pair(b, b_index))
	}
	real, imaginary: ^il.Pure
	if is_conjugate {
		real = il_add(term(a, b, 1, 1), term(a, b, 0, 0))
		imaginary = il_sub(term(a, b, 0, 1), term(a, b, 1, 0))
	} else {
		real = il_sub(term(a, b, 1, 1), term(a, b, 0, 0))
		imaginary = il_add(term(a, b, 1, 0), term(a, b, 0, 1))
	}
	return c6x_write_halves(&insn.ops[2], c6x_round_q31(real), c6x_round_q31(imaginary))
}

// CMATMPY and its forms: the vector of two numbers in the pair src1, conjugated or
// not, by the matrix in the quad src2. The sums saturate once at the end, or are
// rounded into a word for each row.
@(private = "file")
lift_matrix :: proc "contextless" (insn: ^C6x_Instruction, is_conjugate, is_rounded: bool) -> ^il.Effect {
	vector, factors := &insn.ops[0], &insn.ops[1]
	if vector.kind != .Regpair || factors.kind != .Regquad {
		return nil
	}
	// The matrix comes first, since the second factor is the one conjugated
	part_of_row :: proc "contextless" (
		vector, factors: ^C6x_Operand,
		row: u8,
		part: Part,
		is_conjugate: bool,
	) -> ^il.Pure {
		term :: proc "contextless" (a, b: ^il.Pure, part: Part, is_conjugate: bool) -> ^il.Pure {
			return with_factors(a, b, part_of_product(part, is_conjugate))
		}
		return il_add(
			term(c6x_read_quarter(factors, row), c6x_read_half_pair(vector, 0), part, is_conjugate),
			term(c6x_read_quarter(factors, row + 2), c6x_read_half_pair(vector, 1), part, is_conjugate),
		)
	}
	if is_rounded {
		rows: [2]^il.Pure
		for &row, i in rows {
			real := part_of_row(vector, factors, u8(i), .Real, is_conjugate)
			imaginary := part_of_row(vector, factors, u8(i), .Imaginary, is_conjugate)
			row = il_append(round_to_half(real, true), round_to_half(imaginary, true))
		}
		return c6x_write_halves(&insn.ops[2], rows[1], rows[0])
	}
	words: [4]^il.Pure
	for i in 0 ..< 2 {
		imaginary := part_of_row(vector, factors, u8(i), .Imaginary, is_conjugate)
		words[2 * i] = c6x_saturate32(imaginary)
		words[2 * i + 1] = c6x_saturate32(part_of_row(vector, factors, u8(i), .Real, is_conjugate))
	}
	return c6x_write_quad(&insn.ops[2], words)
}

c6x_lift_complex :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	case .Cmpy:
		a, b, ok := c6x_read_words(insn)
		return ok ? c6x_write_pair(&insn.ops[2], multiply_complex(a, b, false)) : nil
	case .Cmpyr:
		return lift_rounded(insn, false)
	case .Cmpyr1:
		return lift_rounded(insn, true)
	case .Dcmpy:
		return lift_double(insn, false)
	case .Dccmpy:
		return lift_double(insn, true)
	case .Dcmpyr1:
		return lift_double_rounded(insn, false)
	case .Dccmpyr1:
		return lift_double_rounded(insn, true)
	case .Cmpy32r1:
		return lift_q31(insn, false)
	case .Ccmpy32r1:
		return lift_q31(insn, true)
	case .Cmatmpy:
		return lift_matrix(insn, is_conjugate = false, is_rounded = false)
	case .Ccmatmpy:
		return lift_matrix(insn, is_conjugate = true, is_rounded = false)
	case .Cmatmpyr1:
		return lift_matrix(insn, is_conjugate = false, is_rounded = true)
	case .Ccmatmpyr1:
		return lift_matrix(insn, is_conjugate = true, is_rounded = true)
	}
	return nil
}
