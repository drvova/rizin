// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of the packed decimal format of the FPU
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

// Wide enough for 10^999 times the largest mantissa
@(private = "file")
M68K_PACKED_LOAD_INTEGER_BITS :: 4096
@(private = "file")
M68K_PACKED_STORE_INTEGER_BITS :: 12288

@(private = "file")
m68k_fpu_packed_one :: proc "contextless" () -> ^il.Pure {
	return il_bv2f(.Binary80, m68k_fpu_const80_bits(0x3fff, 0x8000000000000000))
}

@(private = "file")
m68k_fpu_packed_ten :: proc "contextless" () -> ^il.Pure {
	return il_bv2f(.Binary80, m68k_fpu_const80_bits(0x4002, 0xa000000000000000))
}

@(private = "file")
m68k_fpu_packed_pow10_const :: proc "contextless" (selector: u8) -> ^il.Pure {
	constant := m68k_fmovecr_constant(u64(selector))
	if constant == nil {
		return nil
	}
	return il_bv2f(.Binary80, m68k_fpu_const80_bits(constant.sign_exp, constant.mantissa))
}

// Construct 5^packed_power_exp_abs exactly. Repeated shift-and-add is much
// cheaper than multiplying two dense multi-kilobit RzIL bitvectors.
@(private = "file")
m68k_fpu_packed_power5_effect :: proc "contextless" (bits: u32) -> ^il.Effect {
	body := il_seq(
		il_setl("packed_power5", il_add(il_varl("packed_power5"), il_shiftl0(il_varl("packed_power5"), il_u8(2)))),
		il_setl("packed_power5_work", il_sub(il_varl("packed_power5_work"), il_u32(1))),
	)
	return il_seq(
		il_setl("packed_power5", il_unsigned(bits, il_u64(1))),
		il_setl("packed_power5_work", il_varl("packed_power_exp_abs")),
		il_repeat(il_non_zero(il_varl("packed_power5_work")), body),
	)
}

@(private = "file")
m68k_fpu_packed_wide_multiply_u64_effect :: proc "contextless" (
	bits: u32,
	wide_name, multiplier_name, result_name: cstring,
) -> ^il.Effect {
	add := il_branch(
		il_lsb(il_varl("packed_wide_mul_multiplier")),
		il_setl(
			"packed_wide_mul_result",
			il_add(il_varl("packed_wide_mul_result"), il_varl("packed_wide_mul_addend")),
		),
		il_empty(),
	)
	body := il_seq(
		add,
		il_setl("packed_wide_mul_addend", il_shiftl0(il_varl("packed_wide_mul_addend"), il_u8(1))),
		il_setl("packed_wide_mul_multiplier", il_shiftr0(il_varl("packed_wide_mul_multiplier"), il_u8(1))),
	)
	return il_seq(
		il_setl("packed_wide_mul_result", il_unsigned(bits, il_u64(0))),
		il_setl("packed_wide_mul_addend", il_varl(wide_name)),
		il_setl("packed_wide_mul_multiplier", il_varl(multiplier_name)),
		il_repeat(il_non_zero(il_varl("packed_wide_mul_multiplier")), body),
		il_setl(result_name, il_varl("packed_wide_mul_result")),
	)
}

// Represent coefficient * 10^scale as numerator / denominator * 2^scale.
// The coefficient is at most 64 bits; numerator and denominator use the
// caller-selected width needed for the packed load or full-range FP80 store.
@(private = "file")
m68k_fpu_packed_decimal_rational_effect :: proc "contextless" (
	bits: u32,
	scale_name: cstring,
	coefficient: ^il.Pure,
) -> ^il.Effect {
	positive_scale := il_seq(
		m68k_fpu_packed_wide_multiply_u64_effect(
			bits,
			"packed_power5",
			"packed_integer_coefficient",
			"packed_numerator",
		),
		il_setl("packed_denominator", il_unsigned(bits, il_u64(1))),
	)
	negative_scale := il_seq(
		il_setl("packed_numerator", il_unsigned(bits, il_varl("packed_integer_coefficient"))),
		il_setl("packed_denominator", il_varl("packed_power5")),
	)
	return il_seq(
		il_setl("packed_integer_coefficient", il_unsigned(64, coefficient)),
		m68k_fpu_packed_power5_effect(bits),
		il_branch(il_sge(il_varl(scale_name), il_s32(0)), positive_scale, negative_scale),
	)
}

@(private = "file")
m68k_fpu_packed_apply_binary_shift_effect :: proc "contextless" () -> ^il.Effect {
	return il_branch(
		il_sge(il_varl("packed_binary_shift"), il_s32(0)),
		il_setl("packed_numerator", il_shiftl0(il_varl("packed_numerator"), il_varl("packed_binary_shift"))),
		il_setl(
			"packed_denominator",
			il_shiftl0(il_varl("packed_denominator"), il_neg(il_varl("packed_binary_shift"))),
		),
	)
}

// The quotient is known to fit in 64 bits. Long division keeps the exact
// remainder without invoking a second wide division or multiplication.
@(private = "file")
m68k_fpu_packed_divide_rational_effect :: proc "contextless" () -> ^il.Effect {
	take_bit := il_seq(
		il_setl("packed_remainder", il_sub(il_varl("packed_remainder"), il_varl("packed_trial_denominator"))),
		il_setl("packed_quotient", il_logor(il_varl("packed_quotient"), il_varl("packed_quotient_bit"))),
	)
	body := il_seq(
		il_branch(il_uge(il_varl("packed_remainder"), il_varl("packed_trial_denominator")), take_bit, il_empty()),
		il_setl("packed_trial_denominator", il_shiftr0(il_varl("packed_trial_denominator"), il_u8(1))),
		il_setl("packed_quotient_bit", il_shiftr0(il_varl("packed_quotient_bit"), il_u8(1))),
		il_setl("packed_divide_count", il_sub(il_varl("packed_divide_count"), il_u8(1))),
	)
	return il_seq(
		il_setl("packed_remainder", il_varl("packed_numerator")),
		il_setl("packed_trial_denominator", il_shiftl0(il_varl("packed_denominator"), il_u8(63))),
		il_setl("packed_quotient", il_u64(0)),
		il_setl("packed_quotient_bit", il_u64(0x8000000000000000)),
		il_seq(
			il_setl("packed_divide_count", il_u8(64)),
			il_repeat(il_non_zero(il_varl("packed_divide_count")), body),
		),
	)
}

@(private = "file")
m68k_fpu_packed_round_quotient_up :: proc "contextless" () -> ^il.Pure {
	nearest := il_and(
		il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Nearest_Even))),
		il_or(
			il_ugt(il_varl("packed_remainder"), il_sub(il_varl("packed_denominator"), il_varl("packed_remainder"))),
			il_and(
				il_eq(
					il_varl("packed_remainder"),
					il_sub(il_varl("packed_denominator"), il_varl("packed_remainder")),
				),
				il_lsb(il_varl("packed_quotient")),
			),
		),
	)
	directed := il_and(
		il_non_zero(il_varl("packed_remainder")),
		il_or(
			il_and(
				il_inv(il_varl("packed_negative")),
				il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Up))),
			),
			il_and(
				il_varl("packed_negative"),
				il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Down))),
			),
		),
	)
	return il_or(nearest, directed)
}

@(private = "file")
m68k_fpu_packed_bit_length_effect :: proc "contextless" (
	value_name, work_name, result_name: cstring,
) -> ^il.Effect {
	chunks := il_repeat(
		il_non_zero(il_shiftr0(il_varl(work_name), il_u8(64))),
		il_seq(
			il_setl(work_name, il_shiftr0(il_varl(work_name), il_u8(64))),
			il_setl(result_name, il_add(il_varl(result_name), il_u32(64))),
		),
	)
	bits := il_repeat(
		il_non_zero(il_varl(work_name)),
		il_seq(
			il_setl(work_name, il_shiftr0(il_varl(work_name), il_u8(1))),
			il_setl(result_name, il_add(il_varl(result_name), il_u32(1))),
		),
	)
	return il_seq(il_setl(work_name, il_varl(value_name)), il_setl(result_name, il_u32(0)), chunks, bits)
}

// Convert the finite packed coefficient to FP80 from an exact integer ratio.
// Packed exponents cannot reach the FP80 denormal or overflow ranges.
@(private = "file")
m68k_fpu_packed_load_finite_effect :: proc "contextless" () -> ^il.Effect {
	seq := il_setl("packed_negative", il_non_zero(il_logand(il_varl("packed_header"), il_u32(0x80000000))))
	seq = il_seq(
		seq,
		m68k_fpu_packed_decimal_rational_effect(
			M68K_PACKED_LOAD_INTEGER_BITS,
			"packed_scale_exp",
			il_varl("packed_coefficient"),
		),
	)
	seq = il_seq(
		seq,
		m68k_fpu_packed_bit_length_effect(
			"packed_numerator",
			"packed_numerator_bits_work",
			"packed_numerator_bits",
		),
		m68k_fpu_packed_bit_length_effect(
			"packed_denominator",
			"packed_denominator_bits_work",
			"packed_denominator_bits",
		),
	)
	seq = il_seq(
		seq,
		il_setl("packed_ratio_exp", il_sub(il_varl("packed_numerator_bits"), il_varl("packed_denominator_bits"))),
	)
	below_power := il_ite(
		il_sge(il_varl("packed_ratio_exp"), il_s32(0)),
		il_ult(
			il_varl("packed_numerator"),
			il_shiftl0(il_varl("packed_denominator"), il_varl("packed_ratio_exp")),
		),
		il_ult(
			il_shiftl0(il_varl("packed_numerator"), il_neg(il_varl("packed_ratio_exp"))),
			il_varl("packed_denominator"),
		),
	)
	seq = il_seq(
		seq,
		il_setl(
			"packed_ratio_exp",
			il_sub(il_varl("packed_ratio_exp"), il_ite(below_power, il_u32(1), il_u32(0))),
		),
		il_setl("packed_binary_exp", il_add(il_varl("packed_ratio_exp"), il_varl("packed_scale_exp"))),
	)
	seq = il_seq(
		seq,
		il_setl("packed_binary_shift", il_sub(il_s32(63), il_varl("packed_ratio_exp"))),
		m68k_fpu_packed_apply_binary_shift_effect(),
	)
	seq = il_seq(seq, m68k_fpu_packed_divide_rational_effect())
	seq = il_seq(
		seq,
		il_setl("packed_input_inexact", il_non_zero(il_varl("packed_remainder"))),
		il_setl("packed_round_up", m68k_fpu_packed_round_quotient_up()),
	)
	seq = il_seq(
		seq,
		il_setl(
			"packed_round_carry",
			il_and(il_varl("packed_round_up"), il_eq(il_varl("packed_quotient"), il_u64(0xffffffffffffffff))),
		),
		il_setl(
			"packed_result_mantissa",
			il_ite(
				il_varl("packed_round_carry"),
				il_u64(0x8000000000000000),
				il_add(il_varl("packed_quotient"), il_ite(il_varl("packed_round_up"), il_u64(1), il_u64(0))),
			),
		),
	)
	seq = il_seq(
		seq,
		il_setl(
			"packed_result_exp",
			il_add(
				il_add(il_varl("packed_binary_exp"), il_s32(0x3fff)),
				il_ite(il_varl("packed_round_carry"), il_u32(1), il_u32(0)),
			),
		),
	)
	sign_exp := il_logor(
		il_ite(il_varl("packed_negative"), il_u16(0x8000), il_u16(0)),
		il_unsigned(16, il_varl("packed_result_exp")),
	)
	return il_seq(seq, il_setl("packed_finite_bits", il_append(sign_exp, il_varl("packed_result_mantissa"))))
}

// Decode the raw 96-bit packed-decimal representation into an FP80 local.
// EXP3 is ignored on input. Non-decimal A-F nibbles deliberately retain
// their numeric values 10-15, matching the repeatable MC6888x behavior.
@(private = "file")
m68k_fpu_packed_decode_effect :: proc "contextless" (raw: ^il.Pure, name: cstring) -> ^il.Effect {
	seq := il_seq(
		il_setl("packed_raw", raw),
		il_setl("packed_header", il_unsigned(32, il_shiftr0(il_varl("packed_raw"), il_u8(64)))),
		il_setl("packed_fraction", il_unsigned(64, il_varl("packed_raw"))),
		il_setl("packed_coefficient", il_unsigned(64, il_logand(il_varl("packed_header"), il_u32(0xf)))),
	)
	for i in u32(0) ..< 16 {
		shift := u8(60 - i * 4)
		digit := il_unsigned(
			64,
			il_logand(il_shiftr0(il_varl("packed_fraction"), il_u8(u64(shift))), il_u64(0xf)),
		)
		seq = il_seq(
			seq,
			il_setl("packed_coefficient", il_add(il_mul(il_varl("packed_coefficient"), il_u64(10)), digit)),
		)
	}

	exp2 := il_mul(il_logand(il_shiftr0(il_varl("packed_header"), il_u8(24)), il_u32(0xf)), il_u32(100))
	exp1 := il_mul(il_logand(il_shiftr0(il_varl("packed_header"), il_u8(20)), il_u32(0xf)), il_u32(10))
	exp0 := il_logand(il_shiftr0(il_varl("packed_header"), il_u8(16)), il_u32(0xf))
	seq = il_seq(
		seq,
		il_setl("packed_exp_magnitude", il_add(il_add(exp2, exp1), exp0)),
		il_setl(
			"packed_signed_exp",
			il_ite(
				il_non_zero(il_logand(il_varl("packed_header"), il_u32(0x40000000))),
				il_neg(il_varl("packed_exp_magnitude")),
				il_varl("packed_exp_magnitude"),
			),
		),
		il_setl("packed_scale_exp", il_sub(il_varl("packed_signed_exp"), il_s32(16))),
		il_setl(
			"packed_power_exp_abs",
			il_ite(
				il_slt(il_varl("packed_scale_exp"), il_s32(0)),
				il_neg(il_varl("packed_scale_exp")),
				il_varl("packed_scale_exp"),
			),
		),
		il_setl(
			"packed_special",
			il_eq(il_logand(il_shiftr0(il_varl("packed_header"), il_u8(16)), il_u32(0x7fff)), il_u32(0x7fff)),
		),
		il_setl(
			"packed_zero",
			il_and(
				il_is_zero(il_logand(il_varl("packed_header"), il_u32(0xf))),
				il_is_zero(il_varl("packed_fraction")),
			),
		),
		il_setl(
			"packed_input_snan",
			il_and(
				il_varl("packed_special"),
				il_and(
					il_non_zero(il_varl("packed_fraction")),
					il_is_zero(il_logand(il_varl("packed_fraction"), il_u64(0x4000000000000000))),
				),
			),
		),
	)

	finite := il_and(il_inv(il_varl("packed_special")), il_inv(il_varl("packed_zero")))
	nonfinite := il_seq(
		il_setl("packed_finite_bits", il_unsigned(80, il_u64(0))),
		il_setl("packed_input_inexact", il_false()),
	)
	seq = il_seq(seq, il_branch(finite, m68k_fpu_packed_load_finite_effect(), nonfinite))

	sign_exp := il_logor(
		il_ite(il_non_zero(il_logand(il_varl("packed_header"), il_u32(0x80000000))), il_u16(0x8000), il_u16(0)),
		il_u16(0x7fff),
	)
	special_mantissa := il_ite(
		il_is_zero(il_varl("packed_fraction")),
		il_u64(0x8000000000000000),
		il_varl("packed_fraction"),
	)
	special_bits := il_append(sign_exp, special_mantissa)
	special_fp := il_bv2f(.Binary80, il_varl("packed_special_bits"))
	zero_bits := il_append(
		il_ite(il_non_zero(il_logand(il_varl("packed_header"), il_u32(0x80000000))), il_u16(0x8000), il_u16(0)),
		il_u64(0),
	)
	finite_fp := il_bv2f(.Binary80, il_varl("packed_finite_bits"))
	value := il_ite(
		il_varl("packed_special"),
		special_fp,
		il_ite(il_varl("packed_zero"), il_bv2f(.Binary80, zero_bits), finite_fp),
	)
	return il_seq(seq, il_setl("packed_special_bits", special_bits), il_setl(name, value))
}

// Normalize |src_fp| to [1, 10) while retaining a signed base-10 exponent.
// FMOVECR's architectural 10^(2^n) constants make this logarithmic even for
// the full FP80 decimal range; final one-decade loops correct boundaries.
@(private = "file")
m68k_fpu_packed_normalize_effect :: proc "contextless" () -> ^il.Effect {
	large := il_empty()
	small := il_empty()
	for selector: i32 = 0x3f; selector >= 0x33; selector -= 1 {
		power := u32(1) << u32(selector - 0x33)
		large_const_cond := m68k_fpu_packed_pow10_const(u8(selector))
		large_const_body := m68k_fpu_packed_pow10_const(u8(selector))
		large_step := il_seq(
			il_setl("packed_norm", il_fdiv(.Nearest_Even, il_varl("packed_norm"), large_const_body)),
			il_setl("packed_decimal_exp", il_add(il_varl("packed_decimal_exp"), il_u32(u64(power)))),
		)
		large = il_seq(large, il_branch(il_fge(il_varl("packed_norm"), large_const_cond), large_step, il_empty()))

		small_const_cond := m68k_fpu_packed_pow10_const(u8(selector))
		small_const_body := m68k_fpu_packed_pow10_const(u8(selector))
		small_step := il_seq(
			il_setl("packed_norm", il_fmul(.Nearest_Even, il_varl("packed_norm"), small_const_body)),
			il_setl("packed_decimal_exp", il_sub(il_varl("packed_decimal_exp"), il_u32(u64(power)))),
		)
		small = il_seq(
			small,
			il_branch(
				il_flt(il_fmul(.Nearest_Even, il_varl("packed_norm"), small_const_cond), m68k_fpu_packed_one()),
				small_step,
				il_empty(),
			),
		)
	}

	large = il_seq(
		large,
		il_repeat(
			il_fge(il_varl("packed_norm"), m68k_fpu_packed_ten()),
			il_seq(
				il_setl("packed_norm", il_fdiv(.Nearest_Even, il_varl("packed_norm"), m68k_fpu_packed_ten())),
				il_setl("packed_decimal_exp", il_add(il_varl("packed_decimal_exp"), il_u32(1))),
			),
		),
	)
	small = il_seq(
		small,
		il_repeat(
			il_flt(il_varl("packed_norm"), m68k_fpu_packed_one()),
			il_seq(
				il_setl("packed_norm", il_fmul(.Nearest_Even, il_varl("packed_norm"), m68k_fpu_packed_ten())),
				il_setl("packed_decimal_exp", il_sub(il_varl("packed_decimal_exp"), il_u32(1))),
			),
		),
	)

	return il_seq(
		il_setl("packed_norm", il_fabs(il_varl("src_fp"))),
		il_setl("packed_decimal_exp", il_s32(0)),
		il_branch(il_fge(il_varl("packed_norm"), m68k_fpu_packed_one()), large, small),
	)
}

@(private = "file")
m68k_fpu_packed_zero_raw_effect :: proc "contextless" () -> ^il.Effect {
	header := il_ite(il_is_fneg(il_varl("src_fp")), il_u32(0x80000000), il_u32(0))
	return il_setl("packed_raw", il_append(header, il_u64(0)))
}

@(private = "file")
m68k_fpu_packed_special_raw_effect :: proc "contextless" () -> ^il.Effect {
	quiet_bits := m68k_fpu_quiet_fp80_nan_bits(il_varl("src_bits"))
	header := il_logor(il_ite(il_msb(il_varl("src_bits")), il_u32(0x80000000), il_u32(0)), il_u32(0x7fff0000))
	fraction := il_ite(il_is_fnan(il_varl("src_fp")), il_unsigned(64, quiet_bits), il_u64(0))
	return il_setl("packed_raw", il_append(header, fraction))
}

@(private = "file")
m68k_fpu_packed_encode_nonzero_effect :: proc "contextless" () -> ^il.Effect {
	seq := il_seq(il_setl("packed_digit_count", il_u32(1)), il_setl("packed_digit_threshold", il_u64(10)))
	seq = il_seq(
		seq,
		il_repeat(
			il_uge(il_varl("packed_coefficient"), il_varl("packed_digit_threshold")),
			il_seq(
				il_setl("packed_digit_count", il_add(il_varl("packed_digit_count"), il_u32(1))),
				il_setl("packed_digit_threshold", il_mul(il_varl("packed_digit_threshold"), il_u64(10))),
			),
		),
	)

	seq = il_seq(
		seq,
		il_setl(
			"packed_output_exp",
			il_add(
				il_sub(il_varl("packed_decimal_exp"), il_varl("packed_digits_requested")),
				il_varl("packed_digit_count"),
			),
		),
		il_setl(
			"packed_output_exp_abs",
			il_ite(
				il_slt(il_varl("packed_output_exp"), il_s32(0)),
				il_neg(il_varl("packed_output_exp")),
				il_varl("packed_output_exp"),
			),
		),
		il_setl(
			"packed_operr",
			il_or(il_varl("packed_operr"), il_ugt(il_varl("packed_output_exp_abs"), il_u32(999))),
		),
		il_setl("packed_padded_coefficient", il_varl("packed_coefficient")),
		il_setl("packed_pad_count", il_sub(il_u32(17), il_varl("packed_digit_count"))),
	)
	seq = il_seq(
		seq,
		il_repeat(
			il_non_zero(il_varl("packed_pad_count")),
			il_seq(
				il_setl("packed_padded_coefficient", il_mul(il_varl("packed_padded_coefficient"), il_u64(10))),
				il_setl("packed_pad_count", il_sub(il_varl("packed_pad_count"), il_u32(1))),
			),
		),
	)

	seq = il_seq(
		seq,
		il_setl("packed_bcd_work", il_varl("packed_padded_coefficient")),
		il_setl("packed_bcd_fraction", il_u64(0)),
	)
	for i in u32(0) ..< 16 {
		digit := il_mod(il_varl("packed_bcd_work"), il_u64(10))
		placed := il_shiftl0(digit, il_u8(u64(i * 4))) if i != 0 else digit
		seq = il_seq(
			seq,
			il_setl("packed_bcd_fraction", il_logor(il_varl("packed_bcd_fraction"), placed)),
			il_setl("packed_bcd_work", il_div(il_varl("packed_bcd_work"), il_u64(10))),
		)
	}

	exp0 := il_mod(il_varl("packed_output_exp_abs"), il_u32(10))
	exp1 := il_mod(il_div(il_varl("packed_output_exp_abs"), il_u32(10)), il_u32(10))
	exp2 := il_mod(il_div(il_varl("packed_output_exp_abs"), il_u32(100)), il_u32(10))
	exp3 := il_mod(il_div(il_varl("packed_output_exp_abs"), il_u32(1000)), il_u32(10))
	header := il_logor(
		il_logor(
			il_ite(il_is_fneg(il_varl("src_fp")), il_u32(0x80000000), il_u32(0)),
			il_ite(il_slt(il_varl("packed_output_exp"), il_s32(0)), il_u32(0x40000000), il_u32(0)),
		),
		il_logor(
			il_logor(il_shiftl0(exp2, il_u8(24)), il_shiftl0(exp1, il_u8(20))),
			il_logor(
				il_logor(il_shiftl0(exp0, il_u8(16)), il_shiftl0(exp3, il_u8(12))),
				il_unsigned(32, il_varl("packed_bcd_work")),
			),
		),
	)
	return il_seq(seq, il_setl("packed_raw", il_append(header, il_varl("packed_bcd_fraction"))))
}

// Round src_fp * 10^packed_round_scale_exp from its exact FP80 integer
// significand. The 12288-bit ratio covers the complete FP80 exponent range.
@(private = "file")
m68k_fpu_packed_store_exact_round_effect :: proc "contextless" () -> ^il.Effect {
	seq := il_seq(
		il_setl("packed_negative", il_is_fneg(il_varl("src_fp"))),
		il_setl(
			"packed_src_exp",
			il_unsigned(32, il_logand(il_unsigned(16, il_shiftr0(il_varl("src_bits"), il_u8(64))), il_u16(0x7fff))),
		),
		il_setl("packed_src_mantissa", il_unsigned(64, il_varl("src_bits"))),
		il_setl(
			"packed_src_binary_exp",
			il_sub(
				il_ite(il_is_zero(il_varl("packed_src_exp")), il_s32(1), il_varl("packed_src_exp")),
				il_s32(0x403e),
			),
		),
	)
	seq = il_seq(
		seq,
		m68k_fpu_packed_decimal_rational_effect(
			M68K_PACKED_STORE_INTEGER_BITS,
			"packed_round_scale_exp",
			il_varl("packed_src_mantissa"),
		),
	)
	seq = il_seq(
		seq,
		il_setl(
			"packed_binary_shift",
			il_add(il_varl("packed_src_binary_exp"), il_varl("packed_round_scale_exp")),
		),
		m68k_fpu_packed_apply_binary_shift_effect(),
	)
	seq = il_seq(seq, m68k_fpu_packed_divide_rational_effect())
	seq = il_seq(
		seq,
		il_setl("packed_round_exact", il_is_zero(il_varl("packed_remainder"))),
		il_setl("packed_round_up", m68k_fpu_packed_round_quotient_up()),
	)
	return il_seq(
		seq,
		il_setl(
			"packed_coefficient",
			il_add(il_varl("packed_quotient"), il_ite(il_varl("packed_round_up"), il_u64(1), il_u64(0))),
		),
	)
}

@(private = "file")
m68k_fpu_packed_finite_raw_effect :: proc "contextless" () -> ^il.Effect {
	seq := m68k_fpu_packed_normalize_effect()
	seq = il_seq(
		seq,
		il_setl(
			"packed_digits_requested",
			il_ite(
				il_sgt(il_varl("packed_effective_k"), il_s32(0)),
				il_varl("packed_effective_k"),
				il_add(il_sub(il_varl("packed_decimal_exp"), il_varl("packed_effective_k")), il_u32(1)),
			),
		),
		il_setl(
			"packed_digits_requested",
			il_ite(
				il_sgt(il_varl("packed_digits_requested"), il_s32(17)),
				il_s32(17),
				il_varl("packed_digits_requested"),
			),
		),
		il_setl(
			"packed_round_scale_exp",
			il_sub(il_sub(il_varl("packed_digits_requested"), il_u32(1)), il_varl("packed_decimal_exp")),
		),
		il_setl(
			"packed_power_exp_abs",
			il_ite(
				il_slt(il_varl("packed_round_scale_exp"), il_s32(0)),
				il_neg(il_varl("packed_round_scale_exp")),
				il_varl("packed_round_scale_exp"),
			),
		),
	)

	round_away := il_or(
		il_and(
			il_inv(il_is_fneg(il_varl("src_fp"))),
			il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Up))),
		),
		il_and(
			il_is_fneg(il_varl("src_fp")),
			il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Down))),
		),
	)
	negative_precision := il_seq(
		il_setl("packed_coefficient", il_ite(round_away, il_u64(1), il_u64(0))),
		il_setl("packed_round_exact", il_false()),
	)
	seq = il_seq(
		seq,
		il_branch(
			il_sge(il_varl("packed_digits_requested"), il_s32(0)),
			m68k_fpu_packed_store_exact_round_effect(),
			negative_precision,
		),
	)
	// 17 requested digits can round 9.99… to the 18-digit integer 10^17.
	// Renormalize it before BCD packing; lower precisions still fit in the
	// 17 available nibbles without this step.
	seq = il_seq(
		seq,
		il_branch(
			il_and(
				il_eq(il_varl("packed_digits_requested"), il_s32(17)),
				il_eq(il_varl("packed_coefficient"), il_u64(100000000000000000)),
			),
			il_seq(
				il_setl("packed_coefficient", il_div(il_varl("packed_coefficient"), il_u64(10))),
				il_setl("packed_decimal_exp", il_add(il_varl("packed_decimal_exp"), il_u32(1))),
			),
			il_empty(),
		),
	)
	return il_seq(
		seq,
		il_branch(
			il_is_zero(il_varl("packed_coefficient")),
			m68k_fpu_packed_zero_raw_effect(),
			m68k_fpu_packed_encode_nonzero_effect(),
		),
	)
}

// Packed input is rounded directly to extended precision. Decimal conversion
// inexactness uses INEX1; all unrelated current exception bits are cleared.
@(private = "file")
m68k_set_fpsr_fmove_packed_load_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_ite(
		il_varl("packed_input_snan"),
		il_u32(1 << M68K_FPSR_EXC_SNAN | 1 << M68K_FPSR_AEXC_IOP),
		il_ite(
			il_varl("packed_input_inexact"),
			il_u32(1 << M68K_FPSR_EXC_INEX1 | 1 << M68K_FPSR_AEXC_INEX),
			il_u32(0),
		),
	)
	return il_setg("fpsr", il_logor(cleared, flags))
}

// Packed output uses INEX2. A k-factor above 17 or a rounded decimal exponent
// wider than three digits sets OPERR, while the four-digit result is stored.
@(private = "file")
m68k_set_fpsr_fmove_packed_store_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_ite(il_varl("packed_operr"), il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
		il_ite(
			il_varl("packed_output_inexact"),
			il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX),
			il_u32(0),
		),
	)
	flags = il_ite(m68k_fpu_is_snan("src_fp"), il_u32(1 << M68K_FPSR_EXC_SNAN | 1 << M68K_FPSR_AEXC_IOP), flags)
	return il_setg("fpsr", il_logor(cleared, flags))
}

@(private = "file")
m68k_lift_fpu_move_packed_load :: proc "contextless" (
	ctx: ^M68k_Lifter,
	src, dst: ^cs.cs_m68k_op,
) -> ^il.Effect {
	if !m68k_op_is_fpu_reg(dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}

	pre: ^il.Effect
	post: ^il.Effect
	raw: ^il.Pure
	if src.type == cs.M68K_OP_FP_PACKED {
		raw = il_append(il_u32(u64(src.fp_packed.header)), il_u64(src.fp_packed.fraction))
	} else if m68k_op_is_mem_addr(src) {
		raw = m68k_read_operand(ctx, src, M68K_FMOVEM_EXTENDED_BITS, &pre, &post)
	}
	if raw == nil {
		il.rz_il_op_effect_free(pre)
		il.rz_il_op_effect_free(post)
		return m68k_fpu_read_failure_label(ctx, src)
	}

	seq := il_setl("round_mode", m68k_fpu_fpcr_round_mode())
	seq = m68k_then(seq, pre)
	seq = il_seq(seq, m68k_fpu_packed_decode_effect(raw, "src_fp"))
	seq = m68k_then(seq, post)
	// Decimal input conversion always rounds to extended precision. The FPCR
	// precision field is ignored for this step, but its rounding mode applies.
	seq = il_seq(
		seq,
		il_setl(
			"packed_res_bits",
			il_ite(
				il_varl("packed_special"),
				il_ite(
					il_varl("packed_input_snan"),
					m68k_fpu_quiet_fp80_nan_bits(il_varl("packed_special_bits")),
					il_varl("packed_special_bits"),
				),
				il_f2bv(il_varl("src_fp")),
			),
		),
		il_setl("res_fp", il_bv2f(.Binary80, il_varl("packed_res_bits"))),
	)
	write := m68k_write_reg_sized(ctx, dst.reg, 80, il_varl("packed_res_bits"))
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	return il_seq(seq, write, m68k_set_fpsr_cc_from_float_local("res_fp"), m68k_set_fpsr_fmove_packed_load_exc())
}

@(private = "file")
m68k_lift_fpu_move_packed_store :: proc "contextless" (
	ctx: ^M68k_Lifter,
	src, dst: ^cs.cs_m68k_op,
) -> ^il.Effect {
	if !m68k_op_is_fpu_reg(src) || ctx.detail.op_count != 3 || m68k_fpu_op_is_illegal_write(ctx.detail, dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	k_op := &ctx.detail.operands[2]
	k: ^il.Pure
	if k_op.type == cs.M68K_OP_IMM {
		k = il_s32(i64(i32(i64(k_op.imm))))
	} else if m68k_op_is_data_reg(k_op) {
		raw_k := m68k_read_reg_sized(ctx, k_op.reg, 32)
		if raw_k != nil {
			k = il_signed(32, il_unsigned(7, raw_k))
		}
	}
	src_bits := m68k_read_reg_sized(ctx, src.reg, 80)
	if k == nil || src_bits == nil {
		il.rz_il_op_pure_free(k)
		il.rz_il_op_pure_free(src_bits)
		return m68k_fpu_read_failure_label(ctx, src if k != nil else k_op)
	}

	seq := il_seq(
		il_setl("round_mode", m68k_fpu_fpcr_round_mode()),
		il_setl("src_bits", src_bits),
		il_setl("src_fp", il_bv2f(.Binary80, m68k_fpu_numeric_ext80_bits(il_varl("src_bits")))),
		il_setl("packed_k", k),
		il_setl("packed_operr", il_sgt(il_varl("packed_k"), il_s32(17))),
		il_setl(
			"packed_effective_k",
			il_ite(il_sgt(il_varl("packed_k"), il_s32(17)), il_s32(17), il_varl("packed_k")),
		),
		il_setl(
			"packed_output_finite",
			il_and(il_inv(il_is_fnan(il_varl("src_fp"))), il_inv(il_is_finf(il_varl("src_fp")))),
		),
		il_setl("packed_round_exact", il_true()),
	)
	seq = il_seq(
		seq,
		il_branch(
			il_or(il_is_fnan(il_varl("src_fp")), il_is_finf(il_varl("src_fp"))),
			m68k_fpu_packed_special_raw_effect(),
			il_branch(
				il_is_fzero(il_varl("src_fp")),
				m68k_fpu_packed_zero_raw_effect(),
				m68k_fpu_packed_finite_raw_effect(),
			),
		),
	)

	seq = il_seq(
		seq,
		il_setl(
			"packed_output_inexact",
			il_and(il_varl("packed_output_finite"), il_inv(il_varl("packed_round_exact"))),
		),
	)
	write := m68k_write_operand(ctx, dst, M68K_FMOVEM_EXTENDED_BITS, il_varl("packed_raw"))
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	return il_seq(seq, write, m68k_set_fpsr_fmove_packed_store_exc())
}

m68k_lift_fpu_move_packed :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	if ctx.detail.op_count == 3 {
		return m68k_lift_fpu_move_packed_store(ctx, src, dst)
	}
	return m68k_lift_fpu_move_packed_load(ctx, src, dst)
}
