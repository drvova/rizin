// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of FPU arithmetic
package rz_arch

import "core:encoding/endian"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
M68k_Fpu_Constant :: struct {
	selector: u8,
	sign_exp: u16,
	mantissa: u64,
	// The sign of the exact constant minus its nearest FP80 value
	tail:     i8,
}

@(private = "file")
M68k_Fpu_Binary :: #type proc "c" (mode: util.Float_Rounding_Mode, x, y: ^il.Pure) -> ^il.Pure
@(private = "file")
M68k_Make_Flag :: #type proc "contextless" () -> ^il.Pure
@(private = "file")
M68k_Make_Effect :: #type proc "contextless" () -> ^il.Effect

// The ROM of fmovecr
@(rodata, private = "file")
M68K_FPU_CONSTANTS := [?]M68k_Fpu_Constant {
	{0x00, 0x4000, 0xc90fdaa22168c235, -1}, // pi
	{0x0b, 0x3ffd, 0x9a209a84fbcff799, -1}, // log10(2)
	{0x0c, 0x4000, 0xadf85458a2bb4a9b, -1}, // e
	{0x0d, 0x3fff, 0xb8aa3b295c17f0bc, -1}, // log2(e)
	{0x0e, 0x3ffd, 0xde5bd8a937287195, 1}, // log10(e)
	{0x0f, 0x0000, 0x0000000000000000, 0}, // 0.0
	{0x30, 0x3ffe, 0xb17217f7d1cf79ac, -1}, // ln(2)
	{0x31, 0x4000, 0x935d8dddaaa8ac17, -1}, // ln(10)
	{0x32, 0x3fff, 0x8000000000000000, 0}, // 10^0
	{0x33, 0x4002, 0xa000000000000000, 0}, // 10^1
	{0x34, 0x4005, 0xc800000000000000, 0}, // 10^2
	{0x35, 0x400c, 0x9c40000000000000, 0}, // 10^4
	{0x36, 0x4019, 0xbebc200000000000, 0}, // 10^8
	{0x37, 0x4034, 0x8e1bc9bf04000000, 0}, // 10^16
	{0x38, 0x4069, 0x9dc5ada82b70b59e, -1}, // 10^32
	{0x39, 0x40d3, 0xc2781f49ffcfa6d5, 1}, // 10^64
	{0x3a, 0x41a8, 0x93ba47c980e98ce0, -1}, // 10^128
	{0x3b, 0x4351, 0xaa7eebfb9df9de8e, -1}, // 10^256
	{0x3c, 0x46a3, 0xe319a0aea60e91c7, -1}, // 10^512
	{0x3d, 0x4d48, 0xc976758681750c17, 1}, // 10^1024
	{0x3e, 0x5a92, 0x9e8b3b5dc53d5de5, -1}, // 10^2048
	{0x3f, 0x7525, 0xc46052028a20979b, -1}, // 10^4096
}

@(private = "file")
m68k_fpu_format_for_bits :: proc "contextless" (bits: u32) -> util.Float_Format {
	switch bits {
	case 32:
		return .Binary32
	case 64:
		return .Binary64
	case:
		return .Binary80
	}
}

@(private = "file")
m68k_fpu_external_bits :: proc "contextless" (ctx: ^M68k_Lifter, bits: u32) -> u32 {
	if m68k_fpu_size_is_extended(ctx.detail) {
		return M68K_FMOVEM_EXTENDED_BITS
	}

	if m68k_fpu_size_is_packed(ctx.detail) {
		return M68K_FMOVEM_EXTENDED_BITS
	}

	return bits
}

@(private = "file")
m68k_fpu_insn_result_format :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> util.Float_Format {
	switch insn_id {
	case cs.M68K_INS_FSABS,
	     cs.M68K_INS_FSADD,
	     cs.M68K_INS_FSDIV,
	     cs.M68K_INS_FSMOVE,
	     cs.M68K_INS_FSMUL,
	     cs.M68K_INS_FSNEG,
	     cs.M68K_INS_FSGLDIV,
	     cs.M68K_INS_FSGLMUL,
	     cs.M68K_INS_FSSQRT,
	     cs.M68K_INS_FSSUB:
		return .Binary32
	case cs.M68K_INS_FDABS,
	     cs.M68K_INS_FDADD,
	     cs.M68K_INS_FDDIV,
	     cs.M68K_INS_FDMOVE,
	     cs.M68K_INS_FDMUL,
	     cs.M68K_INS_FDNEG,
	     cs.M68K_INS_FDSQRT,
	     cs.M68K_INS_FDSUB:
		return .Binary64
	case cs.M68K_INS_FMOVE:
		if ctx.detail.op_size.type == cs.M68K_SIZE_TYPE_FPU {
			return m68k_fpu_format_for_bits(m68k_detail_op_bits(ctx.detail, 80))
		}
		return .Binary80
	case:
		return .Binary80
	}
}

m68k_fpu_to_format :: proc "contextless" (value: ^il.Pure, format: util.Float_Format) -> ^il.Pure {
	return il_fconvert(format, .Nearest_Even, value)
}

@(private = "file")
m68k_fpu_result_to_fp80 :: proc "contextless" (value: ^il.Pure, result_format: util.Float_Format) -> ^il.Pure {
	rounded := m68k_fpu_to_format(value, result_format)
	return rounded if result_format == .Binary80 else m68k_fpu_to_format(rounded, .Binary80)
}

m68k_fpu_fpcr_round_mode :: proc "contextless" () -> ^il.Pure {
	// Map 680x0 FPCR rounding bits to RzFloatRMode.
	// FPCR[5:4]: 0=RNE, 1=RTZ, 2=RTN, 3=RTP.
	// Enum order is RNE, RNA, RTP, RTN, RTZ — not the 680x0 encoding.
	return il_let(
		"fpcr_round_mode",
		il_logand(il_shiftr0(il_varg("fpcr"), il_u8(4)), il_u32(3)),
		il_ite(
			il_eq(il_varlp("fpcr_round_mode"), il_u32(0)),
			il_u32(u64(util.Float_Rounding_Mode.Nearest_Even)),
			il_ite(
				il_eq(il_varlp("fpcr_round_mode"), il_u32(1)),
				il_u32(u64(util.Float_Rounding_Mode.To_Zero)),
				il_ite(
					il_eq(il_varlp("fpcr_round_mode"), il_u32(2)),
					il_u32(u64(util.Float_Rounding_Mode.Down)),
					il_u32(u64(util.Float_Rounding_Mode.Up)),
				),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fpcr_precision :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Pure {
	// ColdFire's one-bit PREC field selects double (0) or single (1).
	if m68k_mode_is_coldfire(ctx.mode) {
		return il_ite(il_non_zero(il_logand(il_varg("fpcr"), il_u32(1 << 6))), il_u32(1), il_u32(2))
	}
	return il_logand(il_shiftr0(il_varg("fpcr"), il_u8(6)), il_u32(3))
}

@(private = "file")
m68k_fpu_to_format_with_fpcr_rmode :: proc "contextless" (
	value: ^il.Pure,
	format: util.Float_Format,
) -> ^il.Pure {
	return il_fconvert_dyn_rmode(format, il_varl("round_mode"), value)
}

@(private = "file")
m68k_fpu_result_to_fp80_with_fpcr_rmode :: proc "contextless" (
	value: ^il.Pure,
	result_format: util.Float_Format,
) -> ^il.Pure {
	rounded := m68k_fpu_to_format_with_fpcr_rmode(value, result_format)
	return rounded if result_format == .Binary80 else m68k_fpu_to_format(rounded, .Binary80)
}

@(private = "file")
m68k_fpu_result_with_fpcr_precision :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_let(
		"unrounded_fp",
		value,
		il_ite(
			il_eq(il_varl("precision"), il_u32(1)),
			m68k_fpu_result_to_fp80_with_fpcr_rmode(il_varlp("unrounded_fp"), .Binary32),
			il_ite(
				il_eq(il_varl("precision"), il_u32(2)),
				m68k_fpu_result_to_fp80_with_fpcr_rmode(il_varlp("unrounded_fp"), .Binary64),
				m68k_fpu_result_to_fp80_with_fpcr_rmode(il_varlp("unrounded_fp"), .Binary80),
			),
		),
	)
}

@(private = "file")
m68k_normalize_fpu_quotient_operand :: proc "contextless" (
	float_name, bits_name, exp_field_name, exp_name, mant_name: cstring,
) -> ^il.Effect {
	seq := il_setl(bits_name, il_f2bv(m68k_fpu_to_format(il_varl(float_name), .Binary80)))
	seq = il_seq(
		seq,
		il_setl(
			exp_field_name,
			il_unsigned(32, il_logand(il_unsigned(16, il_shiftr0(il_varl(bits_name), il_u8(64))), il_u16(0x7fff))),
		),
		il_setl(exp_name, il_ite(il_is_zero(il_varl(exp_field_name)), il_u32(1), il_varl(exp_field_name))),
		il_setl(mant_name, il_unsigned(64, il_varl(bits_name))),
	)
	return il_seq(
		seq,
		il_repeat(
			il_and(il_non_zero(il_varl(mant_name)), il_inv(il_msb(il_varl(mant_name)))),
			il_seq(
				il_setl(mant_name, il_shiftl0(il_varl(mant_name), il_u8(1))),
				il_setl(exp_name, il_sub(il_varl(exp_name), il_u32(1))),
			),
		),
	)
}

@(private = "file")
m68k_fpu_quotient_add_mod :: proc "contextless" (left, right: ^il.Pure) -> ^il.Pure {
	return il_let(
		"quot_mod_sum",
		il_add(left, right),
		il_ite(
			il_uge(il_varlp("quot_mod_sum"), il_varl("quot_modulus")),
			il_sub(il_varlp("quot_mod_sum"), il_varl("quot_modulus")),
			il_varlp("quot_mod_sum"),
		),
	)
}

@(private = "file")
m68k_multiply_fpu_quotient_mod :: proc "contextless" (
	left_name, right_name, result_name: cstring,
) -> ^il.Effect {
	seq := il_setl("quot_mul_result", il_unsigned(128, il_u32(0)))
	seq = il_seq(
		seq,
		il_setl("quot_mul_addend", il_varl(left_name)),
		il_setl("quot_mul_factor", il_varl(right_name)),
	)
	add := il_branch(
		il_lsb(il_varl("quot_mul_factor")),
		il_setl(
			"quot_mul_result",
			m68k_fpu_quotient_add_mod(il_varl("quot_mul_result"), il_varl("quot_mul_addend")),
		),
		il_empty(),
	)
	double_addend := il_setl(
		"quot_mul_addend",
		m68k_fpu_quotient_add_mod(il_varl("quot_mul_addend"), il_varl("quot_mul_addend")),
	)
	shift_factor := il_setl("quot_mul_factor", il_shiftr0(il_varl("quot_mul_factor"), il_u8(1)))
	seq = il_seq(
		seq,
		il_repeat(il_non_zero(il_varl("quot_mul_factor")), il_seq(add, double_addend, shift_factor)),
	)
	return il_seq(seq, il_setl(result_name, il_varl("quot_mul_result")))
}

// For normalized FP80 operands, the quotient magnitude is
// dst_mant * 2^quot_exp_delta / src_mant. Reduce the scaled numerator
// modulo 128 * src_mant so the exact low seven quotient bits survive even
// when the full quotient exceeds FP80 precision.
@(private = "file")
m68k_set_fpu_nonnegative_quotient_low7 :: proc "contextless" (insn_id: u32) -> ^il.Effect {
	seq := il_setl("quot_modulus", il_shiftl0(il_unsigned(128, il_varl("quot_src_mant")), il_u8(7)))
	seq = m68k_then(seq, il_setl("quot_mod_value", il_unsigned(128, il_varl("quot_dst_mant"))))
	seq = il_seq(
		seq,
		il_setl("quot_mod_factor", il_unsigned(128, il_u32(2))),
		il_setl("quot_mod_exp", il_varl("quot_exp_delta")),
	)
	multiply_factor := il_branch(
		il_lsb(il_varl("quot_mod_exp")),
		m68k_multiply_fpu_quotient_mod("quot_mod_value", "quot_mod_factor", "quot_mod_value"),
		il_empty(),
	)
	square_factor := m68k_multiply_fpu_quotient_mod("quot_mod_factor", "quot_mod_factor", "quot_mod_factor")
	shift_exp := il_setl("quot_mod_exp", il_shiftr0(il_varl("quot_mod_exp"), il_u8(1)))
	seq = il_seq(
		seq,
		il_repeat(il_non_zero(il_varl("quot_mod_exp")), il_seq(multiply_factor, square_factor, shift_exp)),
		il_setl("quot_den", il_unsigned(128, il_varl("quot_src_mant"))),
		il_setl("quot_floor", il_u32(0)),
		il_setl("quot_remainder", il_varl("quot_mod_value")),
		il_repeat(
			il_uge(il_varl("quot_remainder"), il_varl("quot_den")),
			il_seq(
				il_setl("quot_remainder", il_sub(il_varl("quot_remainder"), il_varl("quot_den"))),
				il_setl("quot_floor", il_add(il_varl("quot_floor"), il_u32(1))),
			),
		),
		il_setl("quot_trunc_low7", il_logand(il_varl("quot_floor"), il_u32(0x7f))),
	)
	quotient := il_varl("quot_floor")
	if insn_id == cs.M68K_INS_FREM {
		round_up := il_bool_to_bv(
			il_or(
				il_ugt(il_shiftl0(il_varl("quot_remainder"), il_u8(1)), il_varl("quot_den")),
				il_and(
					il_eq(il_shiftl0(il_varl("quot_remainder"), il_u8(1)), il_varl("quot_den")),
					il_lsb(il_varl("quot_floor")),
				),
			),
			32,
		)
		quotient = il_add(quotient, round_up)
	}
	return il_seq(seq, il_setl("quot_low7", il_logand(quotient, il_u32(0x7f))))
}

@(private = "file")
m68k_set_fpu_negative_quotient_low7 :: proc "contextless" (insn_id: u32) -> ^il.Effect {
	round_up: ^il.Pure
	if insn_id == cs.M68K_INS_FREM {
		round_up = il_bool_to_bv(
			il_and(
				il_eq(il_varl("quot_exp_delta"), il_s32(-1)),
				il_ugt(il_varl("quot_dst_mant"), il_varl("quot_src_mant")),
			),
			32,
		)
	} else {
		round_up = il_u32(0)
	}
	return il_seq(il_setl("quot_trunc_low7", il_u32(0)), il_setl("quot_low7", round_up))
}

@(private = "file")
m68k_set_fpsr_quotient_byte :: proc "contextless" (insn_id: u32) -> ^il.Effect {
	seq := m68k_normalize_fpu_quotient_operand(
		"src_fp",
		"quot_src_bits",
		"quot_src_exp_field",
		"quot_src_exp",
		"quot_src_mant",
	)
	seq = m68k_then(
		seq,
		m68k_normalize_fpu_quotient_operand(
			"dst_fp",
			"quot_dst_bits",
			"quot_dst_exp_field",
			"quot_dst_exp",
			"quot_dst_mant",
		),
	)
	seq = il_seq(seq, il_setl("quot_exp_delta", il_sub(il_varl("quot_dst_exp"), il_varl("quot_src_exp"))))
	valid := il_and(
		il_and(
			il_ne(il_varl("quot_src_exp_field"), il_u32(0x7fff)),
			il_ne(il_varl("quot_dst_exp_field"), il_u32(0x7fff)),
		),
		il_non_zero(il_varl("quot_src_mant")),
	)
	set_valid_quotient := il_branch(
		il_slt(il_varl("quot_exp_delta"), il_s32(0)),
		m68k_set_fpu_negative_quotient_low7(insn_id),
		m68k_set_fpu_nonnegative_quotient_low7(insn_id),
	)
	seq = il_seq(
		seq,
		il_branch(
			valid,
			set_valid_quotient,
			il_seq(il_setl("quot_trunc_low7", il_u32(0)), il_setl("quot_low7", il_u32(0))),
		),
	)
	quotient_byte := il_logor(
		il_shiftl0(
			il_bool_to_bv(il_xor(il_is_fneg(il_varl("dst_fp")), il_is_fneg(il_varl("src_fp"))), 32),
			il_u8(7),
		),
		il_varl("quot_low7"),
	)
	return il_seq(
		seq,
		il_setg(
			"fpsr",
			il_logor(
				il_logand(il_varg("fpsr"), il_u32(u64(~u32(M68K_FPSR_QUOTIENT_MASK)))),
				il_shiftl0(quotient_byte, il_u8(M68K_FPSR_QUOTIENT_SHIFT)),
			),
		),
	)
}

@(private = "file")
m68k_fpu_nearest_remainder_result :: proc "contextless" (dst, src: ^il.Pure) -> ^il.Pure {
	truncated := il_fmod(.To_Zero, il_dup(dst), il_dup(src))
	// The exact quotient computation already resolved ties to even.
	adjust := il_ne(il_varl("quot_low7"), il_varl("quot_trunc_low7"))
	signed_src_magnitude := il_ite(il_is_fneg(dst), il_fneg(il_varlp("abs_src")), il_varlp("abs_src"))
	return il_let(
		"trunc_rem",
		truncated,
		il_let(
			"abs_src",
			il_fabs(src),
			il_ite(
				adjust,
				il_fsub(.Nearest_Even, il_varlp("trunc_rem"), signed_src_magnitude),
				il_varlp("trunc_rem"),
			),
		),
	)
}

@(private = "file")
m68k_fpu_insn_is_fsgl :: proc "contextless" (insn_id: u32) -> bool {
	return insn_id == cs.M68K_INS_FSGLMUL || insn_id == cs.M68K_INS_FSGLDIV
}

// FSGLMUL/FSGLDIV truncate both input mantissas to 24 bits before the
// operation, but retain the extended exponent (PRM 5-112 / 5-115).
@(private = "file")
m68k_fpu_fsgl_truncate_operand :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	bits := il_f2bv(m68k_fpu_to_format(value, .Binary80))
	sign_exp := il_unsigned(16, il_shiftr0(il_varlp("fsgl_operand_bits"), il_u8(64)))
	mant := il_unsigned(64, il_varlp("fsgl_operand_bits"))
	truncated_bits := il_append(
		il_varlp("fsgl_operand_sign_exp"),
		il_logand(il_varlp("fsgl_operand_mant"), il_u64(0xffffff0000000000)),
	)
	return il_let(
		"fsgl_operand_bits",
		bits,
		il_let(
			"fsgl_operand_sign_exp",
			sign_exp,
			il_let(
				"fsgl_operand_mant",
				mant,
				il_ite(
					il_eq(il_logand(il_varlp("fsgl_operand_sign_exp"), il_u16(0x7fff)), il_u16(0x7fff)),
					il_bv2f(.Binary80, il_varlp("fsgl_operand_bits")),
					il_bv2f(.Binary80, truncated_bits),
				),
			),
		),
	)
}

// FSGL result range control is extended precision even though the result
// mantissa is rounded to 24 bits (PRM 5-112 / 5-115). Round the FP80
// significand directly so a finite exponent outside the IEEE binary32
// range is not turned into infinity or zero by FCONVERT(binary32).
@(private = "file")
m68k_fpu_fsgl_round_result :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	bits := il_f2bv(value)
	sign_exp := il_unsigned(16, il_shiftr0(il_varlp("fsgl_result_bits"), il_u8(64)))
	exp := il_logand(il_varlp("fsgl_result_sign_exp"), il_u16(0x7fff))
	mant := il_unsigned(64, il_varlp("fsgl_result_bits"))
	kept := il_logand(il_varlp("fsgl_result_mant"), il_u64(0xffffff0000000000))
	discarded := il_logand(il_varlp("fsgl_result_mant"), il_u64(0x000000ffffffffff))
	rne_up := il_and(
		il_non_zero(il_logand(il_varlp("fsgl_result_discarded"), il_u64(0x0000008000000000))),
		il_or(
			il_non_zero(il_logand(il_varlp("fsgl_result_discarded"), il_u64(0x0000007fffffffff))),
			il_non_zero(il_logand(il_varlp("fsgl_result_kept"), il_u64(0x0000010000000000))),
		),
	)
	round_up := il_ite(
		il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Nearest_Even))),
		rne_up,
		il_ite(
			il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.To_Zero))),
			il_false(),
			il_ite(
				il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Up))),
				il_and(
					il_inv(il_msb(il_varlp("fsgl_result_sign_exp"))),
					il_non_zero(il_varlp("fsgl_result_discarded")),
				),
				il_and(il_msb(il_varlp("fsgl_result_sign_exp")), il_non_zero(il_varlp("fsgl_result_discarded"))),
			),
		),
	)
	rounded := il_add(
		il_varlp("fsgl_result_kept"),
		il_ite(il_varlp("fsgl_result_round_up"), il_u64(0x0000010000000000), il_u64(0)),
	)
	carry := il_and(
		il_varlp("fsgl_result_round_up"),
		il_eq(il_varlp("fsgl_result_kept"), il_u64(0xffffff0000000000)),
	)
	new_exp := il_ite(
		il_varlp("fsgl_result_carry"),
		il_add(il_varlp("fsgl_result_exp"), il_u16(1)),
		il_ite(
			il_and(il_is_zero(il_varlp("fsgl_result_exp")), il_msb(il_varlp("fsgl_result_rounded"))),
			il_u16(1),
			il_varlp("fsgl_result_exp"),
		),
	)
	new_sign_exp := il_logor(
		il_logand(il_varlp("fsgl_result_sign_exp"), il_u16(0x8000)),
		il_varlp("fsgl_result_new_exp"),
	)
	new_mant := il_ite(
		il_varlp("fsgl_result_carry"),
		il_u64(0x8000000000000000),
		il_varlp("fsgl_result_rounded"),
	)
	rounded_bits := il_append(il_varlp("fsgl_result_new_sign_exp"), il_varlp("fsgl_result_new_mant"))
	return il_let(
		"fsgl_result_bits",
		bits,
		il_let(
			"fsgl_result_sign_exp",
			sign_exp,
			il_let(
				"fsgl_result_exp",
				exp,
				il_let(
					"fsgl_result_mant",
					mant,
					il_let(
						"fsgl_result_kept",
						kept,
						il_let(
							"fsgl_result_discarded",
							discarded,
							il_let(
								"fsgl_result_round_up",
								round_up,
								il_let(
									"fsgl_result_rounded",
									rounded,
									il_let(
										"fsgl_result_carry",
										carry,
										il_let(
											"fsgl_result_new_exp",
											new_exp,
											il_let(
												"fsgl_result_new_sign_exp",
												new_sign_exp,
												il_let(
													"fsgl_result_new_mant",
													new_mant,
													il_ite(
														il_eq(il_varlp("fsgl_result_exp"), il_u16(0x7fff)),
														il_bv2f(.Binary80, il_varlp("fsgl_result_bits")),
														il_bv2f(.Binary80, rounded_bits),
													),
												),
											),
										),
									),
								),
							),
						),
					),
				),
			),
		),
	)
}

@(private = "file")
m68k_fpu_binary_intermediate_result :: proc "contextless" (insn_id: u32, round_mode: ^il.Pure) -> ^il.Pure {
	src_value := m68k_fpu_to_format_with_fpcr_rmode(il_varl("src_fp"), .Binary80)
	dst_value := m68k_fpu_to_format_with_fpcr_rmode(il_varl("dst_fp"), .Binary80)
	if m68k_fpu_insn_is_fsgl(insn_id) {
		src_value = m68k_fpu_fsgl_truncate_operand(src_value)
		dst_value = m68k_fpu_fsgl_truncate_operand(dst_value)
	}
	result: ^il.Pure
	switch insn_id {
	case cs.M68K_INS_FADD, cs.M68K_INS_FSADD, cs.M68K_INS_FDADD:
		result = il_fadd_dyn_rmode(round_mode, il_varlp("dst_ext"), il_varlp("src_ext"))
	case cs.M68K_INS_FSUB, cs.M68K_INS_FSSUB, cs.M68K_INS_FDSUB:
		result = il_fsub_dyn_rmode(round_mode, il_varlp("dst_ext"), il_varlp("src_ext"))
	case cs.M68K_INS_FMUL ..= cs.M68K_INS_FDMUL, cs.M68K_INS_FSGLMUL:
		result = il_fmul_dyn_rmode(round_mode, il_varlp("dst_ext"), il_varlp("src_ext"))
	case cs.M68K_INS_FDIV ..= cs.M68K_INS_FDDIV, cs.M68K_INS_FSGLDIV:
		result = il_fdiv_dyn_rmode(round_mode, il_varlp("dst_ext"), il_varlp("src_ext"))
	case cs.M68K_INS_FMOD:
		result = il_fmod_dyn_rmode(round_mode, il_varlp("dst_ext"), il_varlp("src_ext"))
	case cs.M68K_INS_FREM:
		il.rz_il_op_pure_free(round_mode)
		result = m68k_fpu_nearest_remainder_result(il_varlp("dst_ext"), il_varlp("src_ext"))
	case:
		il.rz_il_op_pure_free(round_mode)
		il.rz_il_op_pure_free(src_value)
		il.rz_il_op_pure_free(dst_value)
		return nil
	}
	return il_let("src_ext", src_value, il_let("dst_ext", dst_value, result))
}

// Round to odd at 64 significand bits before rounding to 24 or 53 bits.
// A toward-zero result plus a sticky low bit retains which side of a target
// midpoint the exact result lies on. Merely using FP80 (or FP128) RNE can
// erase that information. Directed bounds also detect inexact tiny results
// that round to zero, without depending on the host's floating-point state.
@(private = "file")
m68k_fpu_binary_round_to_odd :: proc "contextless" (insn_id: u32) -> ^il.Pure {
	truncated := m68k_fpu_binary_intermediate_result(insn_id, il_u32(u64(util.Float_Rounding_Mode.To_Zero)))
	away := m68k_fpu_binary_intermediate_result(
		insn_id,
		il_ite(
			il_is_fneg(il_varlp("binary_truncated")),
			il_u32(u64(util.Float_Rounding_Mode.Down)),
			il_u32(u64(util.Float_Rounding_Mode.Up)),
		),
	)
	exact_or_special := il_or(
		il_or(il_is_fnan(il_varlp("binary_truncated")), il_is_finf(il_varlp("binary_truncated"))),
		il_feq(il_varlp("binary_truncated"), il_varlp("binary_away")),
	)
	return il_let(
		"binary_truncated",
		truncated,
		il_let(
			"binary_away",
			away,
			il_ite(
				exact_or_special,
				il_ite(
					il_is_fzero(il_varlp("binary_truncated")),
					m68k_fpu_binary_intermediate_result(insn_id, il_varl("round_mode")),
					il_varlp("binary_truncated"),
				),
				il_bv2f(.Binary80, il_logor(il_f2bv(il_varlp("binary_truncated")), il_un(80, 1))),
			),
		),
	)
}

@(private = "file")
m68k_fpu_binary_uses_fpcr_precision :: proc "contextless" (insn_id: u32) -> bool {
	switch insn_id {
	case cs.M68K_INS_FADD,
	     cs.M68K_INS_FDIV,
	     cs.M68K_INS_FMOD,
	     cs.M68K_INS_FMUL,
	     cs.M68K_INS_FREM,
	     cs.M68K_INS_FSUB:
		return true
	case:
		return false
	}
}

@(private = "file")
m68k_fpu_binary_result :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Pure {
	if m68k_fpu_insn_is_fsgl(insn_id) {
		return m68k_fpu_fsgl_round_result(m68k_fpu_binary_round_to_odd(insn_id))
	}
	if m68k_fpu_binary_uses_fpcr_precision(insn_id) {
		result := m68k_fpu_binary_intermediate_result(insn_id, il_varl("round_mode"))
		if result == nil {
			return nil
		}
		// Modulo/remainder results are exact at the input precision.
		if insn_id != cs.M68K_INS_FMOD && insn_id != cs.M68K_INS_FREM {
			result = il_ite(
				il_or(il_eq(il_varl("precision"), il_u32(1)), il_eq(il_varl("precision"), il_u32(2))),
				m68k_fpu_binary_round_to_odd(insn_id),
				result,
			)
		}
		return m68k_fpu_result_with_fpcr_precision(result)
	}
	return m68k_fpu_result_to_fp80_with_fpcr_rmode(
		m68k_fpu_binary_round_to_odd(insn_id),
		m68k_fpu_insn_result_format(ctx, insn_id),
	)
}

// Preserve the sign, signaling bit, and left-justified payload when widening
// an external NaN. FCONVERT canonicalizes NaNs, including FP80 -> FP80.
m68k_fpu_operand_raw80 :: proc "contextless" (name: cstring, format: util.Float_Format) -> ^il.Pure {
	if format == .Binary80 {
		return il_f2bv(il_varl(name))
	}
	bits: u32 = 32 if format == .Binary32 else 64
	fraction_bits: u32 = 23 if bits == 32 else 52
	sign_exp := il_logor(
		il_u16(0x7fff),
		il_shiftl0(il_unsigned(16, il_shiftr0(il_varlp("nan_source_bits"), il_u8(u64(bits - 1)))), il_u8(15)),
	)
	mantissa := il_logor(
		il_u64(0x8000000000000000),
		il_shiftl0(
			il_logand(il_unsigned(64, il_varlp("nan_source_bits")), il_u64(u64(1) << fraction_bits - 1)),
			il_u8(u64(63 - fraction_bits)),
		),
	)
	return il_ite(
		il_is_fnan(il_varl(name)),
		il_let("nan_source_bits", il_f2bv(il_varl(name)), il_append(sign_exp, mantissa)),
		il_f2bv(m68k_fpu_to_format(il_varl(name), .Binary80)),
	)
}

// M68000PRM Table 1-6 accepts either integer bit for extended infinity.
// Map the zero-bit encoding to the infinity used by RzFloat for arithmetic.
// FMOVEM transfers the register bits directly.
m68k_fpu_numeric_ext80_bits :: proc "contextless" (bits: ^il.Pure) -> ^il.Pure {
	alternate_inf := il_eq(il_unsigned(79, il_varlp("ext80")), il_append(il_un(15, 0x7fff), il_u64(0)))
	return il_let(
		"ext80",
		bits,
		il_ite(alternate_inf, il_logor(il_varlp("ext80"), il_un(80, 0x8000000000000000)), il_varlp("ext80")),
	)
}

@(private = "file")
m68k_fpu_operand_to_float_local :: proc "contextless" (
	ctx: ^M68k_Lifter,
	name, raw80_name: cstring,
	op: ^cs.cs_m68k_op,
	bits: u32,
	seq: ^^il.Effect,
) -> bool {
	value: ^il.Pure
	format: util.Float_Format = .Binary80
	pre: ^il.Effect
	post: ^il.Effect
	raw80: ^il.Pure

	switch op.type {
	case cs.M68K_OP_FP_SINGLE:
		if ctx.insn.size < 8 {
			return false
		}
		value = il_bv2f(.Binary32, il_u32(u64(endian.unchecked_get_u32be(ctx.insn.bytes[4:]))))
		format = .Binary32
	case cs.M68K_OP_FP_DOUBLE:
		if ctx.insn.size < 12 {
			return false
		}
		value = il_bv2f(.Binary64, il_u64(endian.unchecked_get_u64be(ctx.insn.bytes[4:])))
		format = .Binary64
	case cs.M68K_OP_FP_EXTENDED:
		raw80 = m68k_fpu_const80_bits(op.fp_extended.sign_exp, op.fp_extended.significand)
	case cs.M68K_OP_FP_PACKED:
		return false
	case cs.M68K_OP_REG:
		if m68k_reg_is_fpu(op.reg) {
			raw80 = m68k_read_reg_sized(ctx, op.reg, 80)
			break
		}
		fallthrough
	// fall through
	case:
		if op.type == cs.M68K_OP_MEM && op.address_mode == cs.M68K_AM_NONE {
			return false
		}
		is_real := ctx.detail.op_size.type == cs.M68K_SIZE_TYPE_FPU
		if is_real {
			if m68k_fpu_size_is_packed(ctx.detail) {
				return false
			}

			single_dreg := bits == 32 && m68k_op_is_data_reg(op)
			if !single_dreg && !m68k_op_is_mem_addr(op) {
				return false
			}
		} else if bits != 8 && bits != 16 && bits != 32 {
			return false
		}
		access_bits := m68k_fpu_external_bits(ctx, bits)
		raw := m68k_read_operand(ctx, op, access_bits, &pre, &post)
		if raw == nil {
			return false
		}
		if pre != nil {
			seq^ = m68k_then(seq^, pre)
		}
		if !is_real {
			value = il_sint2f(.Binary80, .Nearest_Even, raw)
		} else if m68k_fpu_size_is_extended(ctx.detail) {
			seq^ = m68k_then(seq^, il_setl("mem_ext", raw))
			raw80 = m68k_fpu_ext96_to_fp80(il_varl("mem_ext"))
		} else {
			format = m68k_fpu_format_for_bits(bits)
			value = il_bv2f(format, raw)
		}
	}

	if raw80 != nil {
		raw80 = m68k_fpu_numeric_ext80_bits(raw80)
		if raw80_name != nil {
			seq^ = m68k_then(seq^, il_setl(raw80_name, raw80))
			raw80 = il_varl(raw80_name)
		}
		value = il_bv2f(.Binary80, raw80)
	}
	if value == nil {
		il.rz_il_op_effect_free(post)
		return false
	}
	seq^ = m68k_then(seq^, il_setl(name, value))
	if raw80_name != nil && raw80 == nil {
		seq^ = il_seq(seq^, il_setl(raw80_name, m68k_fpu_operand_raw80(name, format)))
	}
	seq^ = m68k_then(seq^, post)
	return true
}

m68k_fpu_read_failure_label :: proc "contextless" (ctx: ^M68k_Lifter, op: ^cs.cs_m68k_op) -> ^il.Effect {
	if m68k_op_detail_is_invalid(op) {
		return nil
	}
	return m68k_fpu_reject(
		ctx,
		"m68k_illegal" if m68k_fpu_op_is_illegal_read(ctx.detail, op) else "m68k_unimplemented",
	)
}

m68k_fpu_write_failure_label :: proc "contextless" (ctx: ^M68k_Lifter, op: ^cs.cs_m68k_op) -> ^il.Effect {
	if m68k_op_detail_is_invalid(op) {
		return nil
	}
	return m68k_fpu_reject(
		ctx,
		"m68k_illegal" if m68k_fpu_op_is_illegal_write(ctx.detail, op) else "m68k_unimplemented",
	)
}

@(private = "file")
m68k_fpu_write_float_local :: proc "contextless" (
	ctx: ^M68k_Lifter,
	dst: ^cs.cs_m68k_op,
	bits: u32,
	name: cstring,
	seq: ^il.Effect,
) -> ^il.Effect {
	bits := bits
	seq := seq
	value: ^il.Pure
	if dst.type == cs.M68K_OP_MEM && dst.address_mode == cs.M68K_AM_NONE {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	if m68k_op_is_fpu_reg(dst) {
		write := m68k_write_reg_sized(ctx, dst.reg, 80, il_f2bv(il_varl(name)))
		if write == nil {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		return m68k_then(seq, write)
	}
	if ctx.detail.op_size.type == cs.M68K_SIZE_TYPE_FPU {
		if !m68k_op_is_mem_addr(dst) {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		if m68k_fpu_size_is_extended(ctx.detail) {
			seq = m68k_then(seq, il_setl("fp80_bits", il_f2bv(m68k_fpu_to_format(il_varl(name), .Binary80))))
			value = m68k_fpu_fp80_to_ext96(il_varl("fp80_bits"))
			bits = M68K_FMOVEM_EXTENDED_BITS
		} else {
			format := m68k_fpu_format_for_bits(bits)
			value = il_f2bv(m68k_fpu_to_format_with_fpcr_rmode(il_varl(name), format))
		}
	} else if bits == 8 || bits == 16 || bits == 32 {
		value = il_f2sint_dyn_rmode(bits, il_varl("round_mode"), il_varl(name))
	} else {
		il.rz_il_op_effect_free(seq)
		return nil
	}

	write := m68k_write_operand(ctx, dst, bits, value)
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	return m68k_then(seq, write)
}

m68k_fmovecr_constant :: proc "contextless" (selector: u64) -> ^M68k_Fpu_Constant {
	for &constant in M68K_FPU_CONSTANTS {
		if u64(constant.selector) == selector {
			return &constant
		}
	}
	return nil
}

m68k_fpu_const80_bits :: proc "contextless" (sign_exp: u16, mantissa: u64) -> ^il.Pure {
	return il_append(il_u16(u64(sign_exp)), il_u64(mantissa))
}

// FMOVECR sets INEX2 for an inexact ROM constant or a loss of precision
// at the destination. Accrued INEX is sticky (PRM 5-83, UM 6.1.7).
@(private = "file")
m68k_set_fpsr_fmovecr_exc :: proc "contextless" (inexact: bool) -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	inex2 := il_ite(
		il_true() if inexact else il_inv(il_eq(il_varl("src_bits"), il_f2bv(il_varl("res_fp")))),
		il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX),
		il_u32(0),
	)
	return il_setg("fpsr", il_logor(cleared, inex2))
}

@(private = "file")
m68k_lift_fmovecr :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}

	src := &ctx.detail.operands[0]
	hidden_dst: cs.cs_m68k_op
	dst := m68k_fpu_insn_second_op_or_hidden_dst(ctx.insn, &hidden_dst)
	if src.type != cs.M68K_OP_IMM {
		return m68k_fpu_read_failure_label(ctx, src)
	}
	if dst == nil || !m68k_op_is_fpu_reg(dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}

	extension, ok := m68k_insn_extension_word(ctx.insn)
	if !ok {
		return nil
	}
	constant := m68k_fmovecr_constant(u64(extension & 0x7f))
	if constant == nil {
		return m68k_label("m68k_fpu")
	}
	nearest := constant.mantissa
	mantissa := il_u64(nearest)
	if constant.tail != 0 {
		lower := nearest - 1 if constant.tail < 0 else nearest
		directed := il_ite(
			il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Up))),
			il_u64(lower + 1),
			il_u64(lower),
		)
		mantissa = il_ite(
			il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Nearest_Even))),
			mantissa,
			directed,
		)
	}

	return il_seq(
		il_setl("round_mode", m68k_fpu_fpcr_round_mode()),
		il_setl("precision", m68k_fpu_fpcr_precision(ctx)),
		il_setl("src_bits", il_append(il_u16(u64(constant.sign_exp)), mantissa)),
		il_setl("src_fp", il_bv2f(.Binary80, il_varl("src_bits"))),
		il_setl("res_fp", m68k_fpu_result_with_fpcr_precision(il_varl("src_fp"))),
		m68k_write_reg_sized(ctx, dst.reg, 80, il_f2bv(il_varl("res_fp"))),
		m68k_set_fpsr_cc_from_float_local("res_fp"),
		m68k_set_fpsr_fmovecr_exc(constant.tail != 0),
	)
}

@(private = "file")
m68k_lift_fpu_move_data :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}

	if insn_id == cs.M68K_INS_FMOVE && m68k_fpu_size_is_packed(ctx.detail) {
		return m68k_lift_fpu_move_packed(ctx)
	}

	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	if m68k_op_is_fpu_control_reg(src) || m68k_op_is_fpu_control_reg(dst) {
		return nil
	}
	if m68k_op_detail_is_invalid(src) {
		return m68k_fpu_read_failure_label(ctx, src)
	}
	if m68k_fpu_op_is_illegal_write(ctx.detail, dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	src_data_fpu := m68k_op_is_fpu_reg(src) ||
		src.type == cs.M68K_OP_FP_SINGLE ||
		src.type == cs.M68K_OP_FP_DOUBLE

	src_data_fpu = src_data_fpu || src.type == cs.M68K_OP_FP_EXTENDED || src.type == cs.M68K_OP_FP_PACKED

	dst_data_fpu := m68k_op_is_fpu_reg(dst)
	if !src_data_fpu && !dst_data_fpu && ctx.detail.op_size.type != cs.M68K_SIZE_TYPE_FPU {
		return nil
	}

	bits := m68k_detail_op_bits(ctx.detail, 80)
	seq: ^il.Effect
	if !m68k_fpu_operand_to_float_local(ctx, "src_fp", "src_bits", src, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, src)
	}
	seq = il_seq(seq, il_setl("round_mode", m68k_fpu_fpcr_round_mode()))
	result: ^il.Pure
	if insn_id == cs.M68K_INS_FMOVE && dst_data_fpu {
		seq = il_seq(seq, il_setl("precision", m68k_fpu_fpcr_precision(ctx)))
		result = m68k_fpu_result_with_fpcr_precision(il_varl("src_fp"))
	} else if dst_data_fpu {
		result_format := m68k_fpu_insn_result_format(ctx, insn_id)
		if insn_id == cs.M68K_INS_FMOVE {
			result = m68k_fpu_result_to_fp80(il_varl("src_fp"), result_format)
		} else {
			result = m68k_fpu_result_to_fp80_with_fpcr_rmode(il_varl("src_fp"), result_format)
		}
	} else {
		result = m68k_fpu_to_format(il_varl("src_fp"), .Binary80)
	}
	seq = il_seq(
		seq,
		il_setl("res_fp", result),
		il_setl(
			"res_fp",
			il_ite(
				il_is_fnan(il_varl("src_fp")),
				il_bv2f(.Binary80, m68k_fpu_quiet_fp80_nan_bits(il_varl("src_bits"))),
				il_varl("res_fp"),
			),
		),
	)
	if !dst_data_fpu &&
	   ctx.detail.op_size.type == cs.M68K_SIZE_TYPE_CPU &&
	   (bits == 8 || bits == 16 || bits == 32) {
		seq = il_seq(
			seq,
			il_setl(
				"src_exp",
				il_unsigned(16, il_logand(il_shiftr0(il_varl("src_bits"), il_u8(64)), il_un(80, 0x7fff))),
			),
			il_setl("src_man", il_unsigned(64, il_varl("src_bits"))),
			il_setl(
				"int_wide",
				il_ite(
					il_uge(il_varl("src_exp"), il_u16(u64(0x3fff + bits))),
					il_u64(u64(1) << bits),
					il_f2sint_dyn_rmode(64, il_varl("round_mode"), il_varl("src_fp")),
				),
			),
			il_setl("overflow", m68k_signed_out_of_range(il_varl("int_wide"), bits)),
		)
		nan_bits := il_cast(
			bits,
			il_false(),
			il_shiftr0(il_logor(il_varl("src_man"), il_u64(0x4000000000000000)), il_u8(u64(64 - bits))),
		)
		limit := il_ite(
			il_is_fneg(il_varl("src_fp")),
			il_un(bits, u64(1) << (bits - 1)),
			il_un(bits, u64(1) << (bits - 1) - 1),
		)
		int_res := il_ite(
			il_is_fnan(il_varl("src_fp")),
			nan_bits,
			il_ite(
				il_or(il_is_finf(il_varl("src_fp")), il_varl("overflow")),
				limit,
				il_cast(bits, il_msb(il_varl("int_wide")), il_varl("int_wide")),
			),
		)
		seq = il_seq(seq, il_setl("int_res", int_res))
		write := m68k_write_operand(ctx, dst, bits, il_varl("int_res"))
		if write == nil {
			il.rz_il_op_effect_free(seq)
			return m68k_fpu_write_failure_label(ctx, dst)
		}
		return il_seq(seq, write, m68k_set_fpsr_fmove_int_exc())
	}
	if !dst_data_fpu && ctx.detail.op_size.type == cs.M68K_SIZE_TYPE_FPU && (bits == 32 || bits == 64) {
		fraction_bits: u8 = 23 if bits == 32 else 52
		exponent: u64 = 0x7f800000 if bits == 32 else 0x7ff0000000000000
		nan_bits := il_logor(
			il_un(bits, exponent),
			il_logor(
				il_shiftl0(il_unsigned(bits, il_shiftr0(il_varl("src_bits"), il_u8(79))), il_u8(u64(bits - 1))),
				il_unsigned(
					bits,
					il_shiftr0(
						il_logand(
							il_unsigned(64, m68k_fpu_quiet_fp80_nan_bits(il_varl("src_bits"))),
							il_u64(0x7fffffffffffffff),
						),
						il_u8(u64(63 - i32(fraction_bits))),
					),
				),
			),
		)
		ovfl_exp: u16 = 0x407f if bits == 32 else 0x43ff
		unfl_exp: u16 = 0x3f81 if bits == 32 else 0x3c01
		format := m68k_fpu_format_for_bits(bits)
		seq = il_seq(
			seq,
			il_setl(
				"src_exp",
				il_unsigned(16, il_logand(il_shiftr0(il_varl("src_bits"), il_u8(64)), il_un(80, 0x7fff))),
			),
			il_setl("ovfl_exp", il_u16(u64(ovfl_exp))),
			il_setl("unfl_exp", il_u16(u64(unfl_exp))),
			il_setl("dest_fp", il_fconvert_dyn_rmode(format, il_varl("round_mode"), il_varl("src_fp"))),
			il_setl("dest_bits", il_ite(il_is_fnan(il_varl("src_fp")), nan_bits, il_f2bv(il_varl("dest_fp")))),
			il_setl("back_fp", m68k_fpu_to_format(il_varl("dest_fp"), .Binary80)),
		)
		write := m68k_write_operand(ctx, dst, bits, il_varl("dest_bits"))
		if write == nil {
			il.rz_il_op_effect_free(seq)
			return m68k_fpu_write_failure_label(ctx, dst)
		}
		return il_seq(seq, write, m68k_set_fpsr_fmove_real_exc())
	}
	if !dst_data_fpu &&
	   ctx.detail.op_size.type == cs.M68K_SIZE_TYPE_FPU &&
	   m68k_fpu_size_is_extended(ctx.detail) {
		// UM 4-66: FMOVE.X to memory. FPCC unchanged. OVFL/UNFL/INEX2
		// follow 6.1.4 / 6.1.5 / 6.1.7. Rebuild the exception byte.
		seq = il_seq(
			seq,
			il_setl(
				"src_exp",
				il_unsigned(16, il_logand(il_shiftr0(il_varl("src_bits"), il_u8(64)), il_un(80, 0x7fff))),
			),
			il_setl("ovfl_exp", il_u16(0x7fff)),
			il_setl("unfl_exp", il_u16(1)),
			il_setl("dest_fp", il_varl("res_fp")),
			il_setl("dest_bits", il_f2bv(il_varl("dest_fp"))),
			il_setl("back_fp", il_varl("dest_fp")),
			il_setl("fp80_bits", il_varl("dest_bits")),
		)
		write := m68k_write_operand(
			ctx,
			dst,
			M68K_FMOVEM_EXTENDED_BITS,
			m68k_fpu_fp80_to_ext96(il_varl("fp80_bits")),
		)
		if write == nil {
			il.rz_il_op_effect_free(seq)
			return m68k_fpu_write_failure_label(ctx, dst)
		}
		return il_seq(seq, write, m68k_set_fpsr_fmove_real_exc())
	}
	seq = m68k_fpu_write_float_local(ctx, dst, bits, "res_fp", seq)
	if seq == nil {
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	if dst_data_fpu {
		seq = il_seq(
			seq,
			m68k_set_fpsr_cc_from_float_local("res_fp"),
			il_setl("src80_bits", il_f2bv(m68k_fpu_to_format(il_varl("src_fp"), .Binary80))),
			il_setl(
				"src_exp",
				il_unsigned(16, il_logand(il_shiftr0(il_varl("src80_bits"), il_u8(64)), il_un(80, 0x7fff))),
			),
			il_setl("res_bits", il_f2bv(il_varl("res_fp"))),
			m68k_set_fpsr_fmove_fpn_exc(),
		)
	}
	return seq
}

@(private = "file")
m68k_lift_fpu_unary_data :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	src := &ctx.detail.operands[0]
	hidden_dst: cs.cs_m68k_op
	dst := m68k_fpu_insn_unary_dst_op(ctx.insn, src, &hidden_dst)
	if dst == nil || !m68k_op_is_fpu_reg(dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}

	bits := m68k_detail_op_bits(ctx.detail, 80)
	seq: ^il.Effect
	if !m68k_fpu_operand_to_float_local(ctx, "src_fp", "src_bits", src, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, src)
	}
	seq = il_seq(seq, il_setl("round_mode", m68k_fpu_fpcr_round_mode()))
	result: ^il.Pure
	switch insn_id {
	case cs.M68K_INS_FABS, cs.M68K_INS_FSABS, cs.M68K_INS_FDABS:
		result = il_fabs(il_varl("src_fp"))
	case cs.M68K_INS_FNEG, cs.M68K_INS_FSNEG, cs.M68K_INS_FDNEG:
		result = il_fneg(il_varl("src_fp"))
	case cs.M68K_INS_FSQRT, cs.M68K_INS_FSSQRT, cs.M68K_INS_FDSQRT:
		seq = il_seq(
			seq,
			il_setl("sqrt_src", il_bv2f(.Binary80, il_varl("src_bits"))),
			il_setl("sqrt_rne_bits", il_f2bv(il_fsqrt(.Nearest_Even, il_varl("sqrt_src")))),
			il_setl("sqrt_rtz_bits", il_f2bv(il_fsqrt(.To_Zero, il_varl("sqrt_src")))),
			il_setl("sqrt_rtp_bits", il_f2bv(il_fsqrt(.Up, il_varl("sqrt_src")))),
		)
		// A sticky low bit keeps an inexact FP80 root on the correct side of a narrower midpoint.
		result = il_bv2f(
			.Binary80,
			il_logor(
				il_varl("sqrt_rtz_bits"),
				il_bool_to_bv(il_inv(il_eq(il_varl("sqrt_rtz_bits"), il_varl("sqrt_rtp_bits"))), 80),
			),
		)
		if insn_id == cs.M68K_INS_FSQRT {
			seq = il_seq(seq, il_setl("precision", m68k_fpu_fpcr_precision(ctx)))
			result = il_ite(
				il_or(il_eq(il_varl("precision"), il_u32(1)), il_eq(il_varl("precision"), il_u32(2))),
				result,
				il_fsqrt_dyn_rmode(il_varl("round_mode"), il_varl("sqrt_src")),
			)
		}
	case cs.M68K_INS_FINT:
		result = il_fround_dyn_rmode(il_varl("round_mode"), il_varl("src_fp"))
	case cs.M68K_INS_FINTRZ:
		result = il_fround(.To_Zero, il_varl("src_fp"))
	case:
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_reject(ctx, "m68k_unimplemented")
	}

	switch insn_id {
	case cs.M68K_INS_FABS, cs.M68K_INS_FNEG:
		seq = il_seq(seq, il_setl("precision", m68k_fpu_fpcr_precision(ctx)))
		fallthrough
	// fall through
	case cs.M68K_INS_FSQRT:
		result = m68k_fpu_result_with_fpcr_precision(result)
	case cs.M68K_INS_FSABS, cs.M68K_INS_FSNEG, cs.M68K_INS_FSSQRT:
		result = m68k_fpu_result_to_fp80_with_fpcr_rmode(result, .Binary32)
	case cs.M68K_INS_FDABS, cs.M68K_INS_FDNEG, cs.M68K_INS_FDSQRT:
		result = m68k_fpu_result_to_fp80_with_fpcr_rmode(result, .Binary64)
	case:
		result = m68k_fpu_to_format(result, .Binary80)
	}
	seq = il_seq(seq, il_setl("res_fp", result))
	switch insn_id {
	case cs.M68K_INS_FSQRT, cs.M68K_INS_FSSQRT, cs.M68K_INS_FDSQRT:
		seq = il_seq(
			seq,
			il_setl(
				"res_fp",
				il_ite(
					il_is_fzero(il_varl("src_fp")),
					il_bv2f(.Binary80, il_varl("src_bits")),
					il_ite(m68k_fpu_fsqrt_operr(), m68k_fpu_default_nan(), il_varl("res_fp")),
				),
			),
		)
	}
	seq = il_seq(
		seq,
		il_setl(
			"res_fp",
			il_ite(
				il_is_fnan(il_varl("src_fp")),
				il_bv2f(.Binary80, m68k_fpu_quiet_fp80_nan_bits(il_varl("src_bits"))),
				il_varl("res_fp"),
			),
		),
	)
	seq = il_seq(
		seq,
		m68k_write_reg_sized(ctx, dst.reg, 80, il_f2bv(il_varl("res_fp"))),
		m68k_set_fpsr_cc_from_float_local("res_fp"),
	)
	switch insn_id {
	case cs.M68K_INS_FINT, cs.M68K_INS_FINTRZ:
		return il_seq(
			seq,
			il_setl("src_bits", il_f2bv(m68k_fpu_to_format(il_varl("src_fp"), .Binary80))),
			il_setl(
				"src_exp",
				il_unsigned(16, il_logand(il_shiftr0(il_varl("src_bits"), il_u8(64)), il_un(80, 0x7fff))),
			),
			il_setl("src_man", il_unsigned(64, il_varl("src_bits"))),
			m68k_set_fpsr_fint_exc(),
		)
	case cs.M68K_INS_FSQRT, cs.M68K_INS_FSSQRT, cs.M68K_INS_FDSQRT:
		return il_seq(seq, il_setl("res_bits", il_f2bv(il_varl("res_fp"))), m68k_set_fpsr_fsqrt_exc())
	case cs.M68K_INS_FABS ..= cs.M68K_INS_FDABS, cs.M68K_INS_FNEG ..= cs.M68K_INS_FDNEG:
		return il_seq(
			seq,
			il_setl("src_bits", il_f2bv(m68k_fpu_to_format(il_varl("src_fp"), .Binary80))),
			il_setl(
				"src_exp",
				il_unsigned(16, il_logand(il_shiftr0(il_varl("src_bits"), il_u8(64)), il_un(80, 0x7fff))),
			),
			m68k_set_fpsr_fabs_exc(),
		)
	case:
		return seq
	}
}

@(private = "file")
m68k_lift_fpu_extract_data :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	hidden_dst: cs.cs_m68k_op
	dst := m68k_fpu_insn_second_op_or_hidden_dst(ctx.insn, &hidden_dst)
	if dst == nil || !m68k_op_is_fpu_reg(dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}

	src := &ctx.detail.operands[0]
	bits := m68k_detail_op_bits(ctx.detail, 80)
	seq: ^il.Effect
	if !m68k_fpu_operand_to_float_local(ctx, "src_fp", "src_bits", src, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, src)
	}

	seq = il_seq(
		seq,
		il_setl(
			"src_sign",
			il_logand(il_unsigned(16, il_shiftr0(il_varl("src_bits"), il_u8(64))), il_u16(0x8000)),
		),
		il_setl("src_zero_bits", il_append(il_varl("src_sign"), il_u64(0))),
		il_setl(
			"src_exp_field",
			il_unsigned(32, il_logand(il_unsigned(16, il_shiftr0(il_varl("src_bits"), il_u8(64))), il_u16(0x7fff))),
		),
		il_setl("src_norm_mant", il_unsigned(64, il_varl("src_bits"))),
		il_setl("src_shift", il_u32(0)),
		il_repeat(
			il_and(
				il_is_zero(il_varl("src_exp_field")),
				il_and(il_non_zero(il_varl("src_norm_mant")), il_inv(il_msb(il_varl("src_norm_mant")))),
			),
			il_seq(
				il_setl("src_norm_mant", il_shiftl0(il_varl("src_norm_mant"), il_u8(1))),
				il_setl("src_shift", il_add(il_varl("src_shift"), il_u32(1))),
			),
		),
	)
	if insn_id == cs.M68K_INS_FGETEXP {
		// An extended denormal has an exponent of -16383 before normalization
		// (M68000 PRM, Table 1-6).
		exp := il_sub(il_sub(il_varl("src_exp_field"), il_u32(0x3fff)), il_varl("src_shift"))
		seq = il_seq(seq, il_setl("src_exp", exp))
		finite_res := il_sint2f(.Binary80, .Nearest_Even, il_varl("src_exp"))
		res := il_ite(
			il_is_fnan(il_varl("src_fp")),
			il_bv2f(.Binary80, m68k_fpu_quiet_fp80_nan_bits(il_varl("src_bits"))),
			il_ite(
				il_is_finf(il_varl("src_fp")),
				m68k_fpu_default_nan(),
				il_ite(il_is_fzero(il_varl("src_fp")), il_bv2f(.Binary80, il_varl("src_zero_bits")), finite_res),
			),
		)
		seq = il_seq(seq, il_setl("res_fp", res))
	} else if insn_id == cs.M68K_INS_FGETMAN {
		sign_exp := il_logor(il_varl("src_sign"), il_u16(0x3fff))
		seq = il_seq(seq, il_setl("finite_res_bits", il_append(sign_exp, il_varl("src_norm_mant"))))
		finite_res := il_bv2f(.Binary80, il_varl("finite_res_bits"))
		res := il_ite(
			il_is_fnan(il_varl("src_fp")),
			il_bv2f(.Binary80, m68k_fpu_quiet_fp80_nan_bits(il_varl("src_bits"))),
			il_ite(
				il_is_finf(il_varl("src_fp")),
				m68k_fpu_default_nan(),
				il_ite(il_is_fzero(il_varl("src_fp")), il_bv2f(.Binary80, il_varl("src_zero_bits")), finite_res),
			),
		)
		seq = il_seq(seq, il_setl("res_fp", res))
	} else {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_reject(ctx, "m68k_unimplemented")
	}

	return il_seq(
		seq,
		m68k_write_reg_sized(ctx, dst.reg, 80, il_f2bv(il_varl("res_fp"))),
		m68k_set_fpsr_cc_from_float_local("res_fp"),
		m68k_set_fpsr_fget_exc(),
	)
}

@(private = "file")
m68k_fscale_commit :: proc "contextless" (ctx: ^M68k_Lifter, dst_reg: cs.m68k_reg) -> ^il.Effect {
	return il_seq(
		m68k_write_reg_sized(ctx, dst_reg, 80, il_f2bv(il_varl("res_fp"))),
		m68k_set_fpsr_cc_from_float_local("res_fp"),
		m68k_set_fpsr_fscale_exc(),
	)
}

@(private = "file")
m68k_fscale_round_and_commit :: proc "contextless" (ctx: ^M68k_Lifter, dst_reg: cs.m68k_reg) -> ^il.Effect {
	return il_seq(
		il_setl(
			"exact_exp",
			il_unsigned(16, il_logand(il_shiftr0(il_f2bv(il_varl("res_fp")), il_u8(64)), il_un(80, 0x7fff))),
		),
		il_setl("res_fp", m68k_fpu_result_with_fpcr_precision(il_varl("res_fp"))),
		m68k_fscale_commit(ctx, dst_reg),
	)
}

@(private = "file")
m68k_fscale_overflow_rounds_to_inf :: proc "contextless" () -> ^il.Pure {
	negative := il_non_zero(il_varl("dst_sign"))
	return il_or(
		il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Nearest_Even))),
		il_or(
			il_and(
				il_inv(il_dup(negative)),
				il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Up))),
			),
			il_and(negative, il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Down)))),
		),
	)
}

@(private = "file")
m68k_fscale_overflow_result :: proc "contextless" () -> ^il.Pure {
	max_fp := il_bv2f(
		.Binary80,
		il_append(il_logor(il_varl("dst_sign"), il_u16(0x7ffe)), il_u64(0xffffffffffffffff)),
	)
	narrow := m68k_fpu_result_with_fpcr_precision(il_dup(max_fp))
	extended := il_ite(m68k_fscale_overflow_rounds_to_inf(), il_varl("inf_fp"), max_fp)
	return il_ite(
		il_or(il_eq(il_varl("precision"), il_u32(1)), il_eq(il_varl("precision"), il_u32(2))),
		narrow,
		extended,
	)
}

@(private = "file")
m68k_fscale_bind_denormal :: proc "contextless" () -> ^il.Effect {
	short_shift := il_ult(il_varl("denorm_shift"), il_u64(64))
	shift8 := il_unsigned(8, il_varl("denorm_shift"))
	truncated := il_ite(il_dup(short_shift), il_shiftr0(il_varl("dst_mant"), il_dup(shift8)), il_u64(0))
	remainder := il_ite(
		short_shift,
		il_sub(il_varl("dst_mant"), il_shiftl0(il_varl("denorm_truncated"), shift8)),
		il_varl("dst_mant"),
	)
	half := il_ite(
		il_ult(il_varl("denorm_shift"), il_u64(64)),
		il_shiftl0(il_u64(1), il_unsigned(8, il_sub(il_varl("denorm_shift"), il_u64(1)))),
		il_u64(0x8000000000000000),
	)
	rne_increment := il_and(
		il_ule(il_varl("denorm_shift"), il_u64(64)),
		il_or(
			il_ugt(il_varl("denorm_remainder"), il_varl("denorm_half")),
			il_and(il_eq(il_varl("denorm_remainder"), il_varl("denorm_half")), il_lsb(il_varl("denorm_truncated"))),
		),
	)
	discarded := il_non_zero(il_varl("denorm_remainder"))
	directed_increment := il_and(
		discarded,
		il_or(
			il_and(
				il_is_zero(il_varl("dst_sign")),
				il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Up))),
			),
			il_and(
				il_non_zero(il_varl("dst_sign")),
				il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Down))),
			),
		),
	)
	increment := il_ite(
		il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.Nearest_Even))),
		rne_increment,
		il_ite(
			il_eq(il_varl("round_mode"), il_u32(u64(util.Float_Rounding_Mode.To_Zero))),
			il_false(),
			directed_increment,
		),
	)
	return il_seq(
		il_setl("denorm_shift", il_unsigned(64, il_sub(il_s64(1), il_varl("new_exp64")))),
		il_setl("denorm_truncated", truncated),
		il_setl("denorm_remainder", remainder),
		il_setl("denorm_half", half),
		il_setl("denorm_increment", il_bool_to_bv(increment, 64)),
		il_setl("denorm_mant", il_add(il_varl("denorm_truncated"), il_varl("denorm_increment"))),
		il_setl("denorm_exp", il_ite(il_msb(il_varl("denorm_mant")), il_u16(1), il_u16(0))),
	)
}

@(private = "file")
m68k_lift_fpu_scale_data :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	hidden_dst: cs.cs_m68k_op
	dst := m68k_fpu_insn_second_op_or_hidden_dst(ctx.insn, &hidden_dst)
	if dst == nil || !m68k_op_is_fpu_reg(dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	src := &ctx.detail.operands[0]
	bits := m68k_detail_op_bits(ctx.detail, 80)
	seq: ^il.Effect
	if !m68k_fpu_operand_to_float_local(ctx, "src_fp", "src_bits", src, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, src)
	}
	if !m68k_fpu_operand_to_float_local(ctx, "dst_fp", "dst_bits", dst, 80, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, dst)
	}

	seq = il_seq(
		seq,
		il_setl("round_mode", m68k_fpu_fpcr_round_mode()),
		il_setl("precision", m68k_fpu_fpcr_precision(ctx)),
		il_setl(
			"dst_sign",
			il_logand(il_unsigned(16, il_shiftr0(il_varl("dst_bits"), il_u8(64))), il_u16(0x8000)),
		),
		il_setl(
			"inf_fp",
			il_bv2f(
				.Binary80,
				il_append(il_logor(il_varl("dst_sign"), il_u16(0x7fff)), il_u64(0x8000000000000000)),
			),
		),
	)

	scaled_commit := m68k_fscale_commit(ctx, dst.reg)
	if scaled_commit == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}

	denormal := il_seq(
		m68k_fscale_bind_denormal(),
		il_setl(
			"res_fp",
			il_bv2f(
				.Binary80,
				il_append(il_logor(il_varl("dst_sign"), il_varl("denorm_exp")), il_varl("denorm_mant")),
			),
		),
	)
	select_scaled := il_branch(
		il_is_zero(il_varl("src_int")),
		il_setl("res_fp", il_varl("dst_fp")),
		il_branch(
			il_sge(il_varl("new_exp64"), il_s64(0x7fff)),
			il_setl("res_fp", m68k_fscale_overflow_result()),
			il_branch(il_sle(il_varl("new_exp64"), il_s64(0)), denormal, il_setl("res_fp", il_varl("finite_fp"))),
		),
	)
	scale := il_seq(
		il_setl(
			"dst_exp_field",
			il_unsigned(
				32,
				il_logand(il_unsigned(16, il_shiftr0(il_varl("dst_bits"), il_u8(64))), il_u16(0x7fff)),
			),
		),
		il_setl("dst_mant", il_unsigned(64, il_varl("dst_bits"))),
		il_setl("dst_shift", il_u32(0)),
		il_repeat(
			il_and(
				il_is_zero(il_varl("dst_exp_field")),
				il_and(il_non_zero(il_varl("dst_mant")), il_inv(il_msb(il_varl("dst_mant")))),
			),
			il_seq(
				il_setl("dst_mant", il_shiftl0(il_varl("dst_mant"), il_u8(1))),
				il_setl("dst_shift", il_add(il_varl("dst_shift"), il_u32(1))),
			),
		),
		il_setl(
			"dst_exp",
			il_ite(
				il_is_zero(il_varl("dst_exp_field")),
				il_sub(il_s32(1), il_varl("dst_shift")),
				il_varl("dst_exp_field"),
			),
		),
		// UM 4-93: a scale factor with magnitude >= 2^14 always overflows
		// or underflows, even if the destination exponent would offset it.
		il_setl(
			"src_int",
			il_ite(
				il_uge(
					il_logand(il_unsigned(16, il_shiftr0(il_varl("src_bits"), il_u8(64))), il_u16(0x7fff)),
					il_u16(0x400d),
				),
				il_ite(il_is_fneg(il_varl("src_fp")), il_s32(-0x10000), il_s32(0x10000)),
				il_f2sint(32, .To_Zero, il_varl("src_fp")),
			),
		),
		il_setl("new_exp64", il_add(il_signed(64, il_varl("dst_exp")), il_signed(64, il_varl("src_int")))),
		il_setl(
			"exact_exp",
			il_ite(
				il_sge(il_varl("new_exp64"), il_s64(0x7fff)),
				il_u16(0x7fff),
				il_ite(
					il_sle(il_varl("new_exp64"), il_s64(0)),
					il_u16(0),
					il_unsigned(16, il_varl("new_exp64")),
				),
			),
		),
		il_setl(
			"finite_fp",
			il_bv2f(
				.Binary80,
				il_append(
					il_logor(il_varl("dst_sign"), il_unsigned(16, il_varl("new_exp64"))),
					il_varl("dst_mant"),
				),
			),
		),
		select_scaled,
		il_setl("res_fp", m68k_fpu_result_with_fpcr_precision(il_varl("res_fp"))),
		scaled_commit,
	)

	nan := il_seq(
		il_setl(
			"res_fp",
			il_bv2f(
				.Binary80,
				m68k_fpu_quiet_fp80_nan_bits(
					il_ite(il_is_fnan(il_varl("dst_fp")), il_varl("dst_bits"), il_varl("src_bits")),
				),
			),
		),
		il_setl("exact_exp", il_u16(0x7fff)),
		m68k_fscale_commit(ctx, dst.reg),
	)
	seq = il_seq(
		seq,
		il_branch(
			il_or(il_is_fnan(il_varl("src_fp")), il_is_fnan(il_varl("dst_fp"))),
			nan,
			il_branch(
				il_is_finf(il_varl("src_fp")),
				il_seq(
					il_setl("exact_exp", il_u16(0x7fff)),
					il_setl("res_fp", m68k_fpu_default_nan()),
					m68k_fscale_commit(ctx, dst.reg),
				),
				il_branch(
					il_or(il_is_finf(il_varl("dst_fp")), il_is_fzero(il_varl("dst_fp"))),
					il_seq(il_setl("res_fp", il_varl("dst_fp")), m68k_fscale_round_and_commit(ctx, dst.reg)),
					scale,
				),
			),
		),
	)
	return seq
}

@(private = "file")
m68k_fpu_binary_precision :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Pure {
	switch insn_id {
	case cs.M68K_INS_FSADD, cs.M68K_INS_FSDIV, cs.M68K_INS_FSMUL, cs.M68K_INS_FSSUB:
		return il_u32(1)
	case cs.M68K_INS_FDADD, cs.M68K_INS_FDDIV, cs.M68K_INS_FDMUL, cs.M68K_INS_FDSUB:
		return il_u32(2)
	case cs.M68K_INS_FSGLMUL, cs.M68K_INS_FSGLDIV:
		// FSGL rounds its mantissa to single precision but keeps the extended exponent range.
		return il_u32(0)
	case:
		return m68k_fpu_fpcr_precision(ctx)
	}
}

@(private = "file")
m68k_fpu_binary_load_wide_operands :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setl("src80", m68k_fpu_to_format(il_varl("src_fp"), .Binary80)),
		il_setl("dst80", m68k_fpu_to_format(il_varl("dst_fp"), .Binary80)),
	)
}

@(private = "file")
m68k_fpu_binary_result_exponent :: proc "contextless" (bits_local: cstring) -> ^il.Pure {
	return il_unsigned(16, il_logand(il_shiftr0(il_varl(bits_local), il_u8(64)), il_un(80, 0x7fff)))
}

@(private = "file")
m68k_fpu_finite_dst_and_inf_src :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_is_finf(il_varl("src_fp")),
		il_and(il_inv(il_is_fnan(il_varl("dst_fp"))), il_inv(il_is_finf(il_varl("dst_fp")))),
	)
}

@(private = "file")
m68k_fpu_binary_rounding_effect :: proc "contextless" (
	operation: M68k_Fpu_Binary,
	truncate: bool,
) -> ^il.Effect {
	seq := m68k_fpu_binary_load_wide_operands()
	src: cstring = "src80"
	dst: cstring = "dst80"
	if truncate {
		src = "src_calc80"
		dst = "dst_calc80"
		seq = il_seq(
			seq,
			il_setl(src, m68k_fpu_fsgl_truncate_operand(il_varl("src80"))),
			il_setl(dst, m68k_fpu_fsgl_truncate_operand(il_varl("dst80"))),
		)
	}
	seq = il_seq(
		seq,
		il_setl("rne_bits", il_f2bv(operation(.Nearest_Even, il_varl(dst), il_varl(src)))),
		il_setl("rtz_bits", il_f2bv(operation(.To_Zero, il_varl(dst), il_varl(src)))),
		il_setl("rtp_bits", il_f2bv(operation(.Up, il_varl(dst), il_varl(src)))),
		il_setl("rtn_bits", il_f2bv(operation(.Down, il_varl(dst), il_varl(src)))),
		il_setl("res_bits", il_f2bv(il_varl("res_fp"))),
		il_setl("exact_exp", m68k_fpu_binary_result_exponent("rne_bits")),
	)
	// Test tininess before rounding (MC68040 UM 9.7.5). Truncation cannot
	// round a tiny result up to the minimum normal. For magnitudes below
	// the smallest FP80 subnormal, one of the directed bounds is nonzero.
	min_exp := il_ite(
		il_eq(il_varl("precision"), il_u32(1)),
		il_u16(0x3f81),
		il_ite(il_eq(il_varl("precision"), il_u32(2)), il_u16(0x3c01), il_u16(1)),
	)
	both_zero := il_and(
		il_is_fzero(il_bv2f(.Binary80, il_varl("rtp_bits"))),
		il_is_fzero(il_bv2f(.Binary80, il_varl("rtn_bits"))),
	)
	return il_seq(
		seq,
		il_setl(
			"tiny_result",
			il_and(il_ult(m68k_fpu_binary_result_exponent("rtz_bits"), min_exp), il_inv(both_zero)),
		),
	)
}

@(private = "file")
m68k_fpu_remainder_exception_effect :: proc "contextless" (modulo: bool) -> ^il.Effect {
	exact: ^il.Pure
	if modulo {
		exact = il_fmod(.To_Zero, il_varl("dst80"), il_varl("src80"))
	} else {
		exact = m68k_fpu_nearest_remainder_result(il_varl("dst80"), il_varl("src80"))
	}
	seq := il_seq(
		m68k_fpu_binary_load_wide_operands(),
		il_setl(
			"exact_bits",
			il_ite(m68k_fpu_finite_dst_and_inf_src(), il_f2bv(il_varl("dst80")), il_f2bv(exact)),
		),
	)
	if modulo {
		seq = il_seq(seq, il_setl("res_bits", il_f2bv(il_varl("res_fp"))))
	}
	return il_seq(
		seq,
		il_setl("exact_exp", m68k_fpu_binary_result_exponent("exact_bits")),
		m68k_set_fpsr_fmod_exc(modulo),
	)
}

@(private = "file")
m68k_lift_fpu_binary_data :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Effect {
	operation: M68k_Fpu_Binary
	operand_error: M68k_Make_Flag
	set_exception_flags: M68k_Make_Effect
	switch insn_id {
	case cs.M68K_INS_FADD, cs.M68K_INS_FSADD, cs.M68K_INS_FDADD:
		operation = il_fadd
		operand_error = m68k_fpu_fadd_operr
		set_exception_flags = m68k_set_fpsr_fadd_exc
	case cs.M68K_INS_FSUB, cs.M68K_INS_FSSUB, cs.M68K_INS_FDSUB:
		operation = il_fsub
		operand_error = m68k_fpu_fsub_operr
		set_exception_flags = m68k_set_fpsr_fsub_exc
	case cs.M68K_INS_FMUL ..= cs.M68K_INS_FDMUL, cs.M68K_INS_FSGLMUL:
		operation = il_fmul
		operand_error = m68k_fpu_fmul_operr
		set_exception_flags = m68k_set_fpsr_fmul_exc
	case cs.M68K_INS_FDIV ..= cs.M68K_INS_FDDIV, cs.M68K_INS_FSGLDIV:
		operation = il_fdiv
		operand_error = m68k_fpu_fdiv_operr
		set_exception_flags = m68k_set_fpsr_fdiv_exc
	case cs.M68K_INS_FMOD, cs.M68K_INS_FREM:
		operand_error = m68k_fpu_fmod_operr
	case:
		return m68k_fpu_reject(ctx, "m68k_unimplemented")
	}

	if ctx.detail.op_count < 1 {
		return nil
	}
	hidden_dst: cs.cs_m68k_op
	dst := m68k_fpu_insn_second_op_or_hidden_dst(ctx.insn, &hidden_dst)
	if dst == nil || !m68k_op_is_fpu_reg(dst) {
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	src := &ctx.detail.operands[0]
	bits := m68k_detail_op_bits(ctx.detail, 80)
	seq: ^il.Effect
	if !m68k_fpu_operand_to_float_local(ctx, "src_fp", "src_bits", src, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, src)
	}
	if !m68k_fpu_operand_to_float_local(ctx, "dst_fp", "dst_bits", dst, 80, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, dst)
	}
	seq = il_seq(
		seq,
		il_setl("round_mode", m68k_fpu_fpcr_round_mode()),
		il_setl("precision", m68k_fpu_binary_precision(ctx, insn_id)),
	)
	if operation == nil {
		seq = il_seq(seq, m68k_set_fpsr_quotient_byte(insn_id))
	}
	result := m68k_fpu_binary_result(ctx, insn_id)
	if result == nil {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_reject(ctx, "m68k_unimplemented")
	}

	valid_result := il_varl("res_fp")
	if operation == nil {
		valid_result = il_ite(
			m68k_fpu_finite_dst_and_inf_src(),
			m68k_fpu_result_with_fpcr_precision(il_varl("dst_fp")),
			valid_result,
		)
	}
	write := il_seq(
		m68k_write_reg_sized(ctx, dst.reg, 80, il_f2bv(il_varl("res_fp"))),
		m68k_set_fpsr_cc_from_float_local("res_fp"),
	)
	if ctx.mode == cs.CS_MODE_M68K_060 && operation == il_fdiv {
		// MC68060 UM 6.6.6.2: preserve the destination until the DZ handler supplies a result.
		write = il_branch(
			il_and(il_non_zero(il_logand(il_varg("fpcr"), il_u32(1 << M68K_FPSR_EXC_DZ))), m68k_fpu_fdiv_dz()),
			m68k_fpu_latch_exception_060(.Fp_Dz, il_varl("src_bits")),
			write,
		)
	}
	seq = il_seq(
		seq,
		il_setl("res_fp", result),
		il_setl("res_fp", il_ite(operand_error(), m68k_fpu_default_nan(), valid_result)),
		il_setl(
			"res_fp",
			il_ite(
				il_or(il_is_fnan(il_varl("src_fp")), il_is_fnan(il_varl("dst_fp"))),
				m68k_fpu_binary_nan_result(),
				il_varl("res_fp"),
			),
		),
		write,
	)
	if operation == nil {
		return il_seq(seq, m68k_fpu_remainder_exception_effect(insn_id == cs.M68K_INS_FMOD))
	}
	return il_seq(
		seq,
		m68k_fpu_binary_rounding_effect(operation, m68k_fpu_insn_is_fsgl(insn_id)),
		set_exception_flags(),
	)
}

@(private = "file")
m68k_lift_fpu_compare_data :: proc "contextless" (ctx: ^M68k_Lifter, test_zero: bool) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 80)
	seq: ^il.Effect
	if !m68k_fpu_operand_to_float_local(ctx, "src_fp", nil, &ctx.detail.operands[0], bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, &ctx.detail.operands[0])
	}
	if test_zero {
		// EXC first on the original encoding. Do not reuse src_fp: a 32-bit
		// memory/imm source cannot be rebound as an 80-bit float.
		// FTST CC is the operand itself (UM 4-103): −0 is NZ, not Z.
		seq = il_seq(seq, m68k_set_fpsr_fcmp_exc(false))
		seq = il_seq(seq, il_setl("src80", m68k_fpu_to_format(il_varl("src_fp"), .Binary80)))
		return il_seq(seq, m68k_set_fpsr_cc_from_float_local("src80"))
	}
	hidden_dst: cs.cs_m68k_op
	dst := m68k_fpu_insn_second_op_or_hidden_dst(ctx.insn, &hidden_dst)
	if dst == nil || !m68k_op_is_fpu_reg(dst) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_write_failure_label(ctx, dst)
	}
	if !m68k_fpu_operand_to_float_local(ctx, "dst_fp", nil, dst, 80, &seq) {
		il.rz_il_op_effect_free(seq)
		return m68k_fpu_read_failure_label(ctx, dst)
	}
	seq = il_seq(seq, m68k_set_fpsr_fcmp_exc(true))
	seq = il_seq(seq, il_setl("src80", m68k_fpu_to_format(il_varl("src_fp"), .Binary80)))
	return il_seq(seq, m68k_set_fpsr_cc_from_float_cmp("dst_fp", "src80"))
}

m68k_lift_fpu_data :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	switch ctx.insn.id {
	case cs.M68K_INS_FMOVECR:
		return m68k_lift_fmovecr(ctx)
	case cs.M68K_INS_FMOVEM:
		return m68k_lift_fmovem_data(ctx)
	case cs.M68K_INS_FMOVE, cs.M68K_INS_FSMOVE, cs.M68K_INS_FDMOVE:
		return m68k_lift_fpu_move_data(ctx, ctx.insn.id)
	case cs.M68K_INS_FABS ..= cs.M68K_INS_FDABS,
	     cs.M68K_INS_FINT,
	     cs.M68K_INS_FINTRZ,
	     cs.M68K_INS_FNEG ..= cs.M68K_INS_FDNEG,
	     cs.M68K_INS_FSQRT ..= cs.M68K_INS_FDSQRT:
		return m68k_lift_fpu_unary_data(ctx, ctx.insn.id)
	case cs.M68K_INS_FACOS,
	     cs.M68K_INS_FASIN ..= cs.M68K_INS_FATANH,
	     cs.M68K_INS_FCOS,
	     cs.M68K_INS_FCOSH,
	     cs.M68K_INS_FETOX,
	     cs.M68K_INS_FETOXM1,
	     cs.M68K_INS_FLOG10 ..= cs.M68K_INS_FLOGNP1,
	     cs.M68K_INS_FSIN,
	     cs.M68K_INS_FSINH,
	     cs.M68K_INS_FTAN ..= cs.M68K_INS_FTENTOX,
	     cs.M68K_INS_FTWOTOX:
		util.rz_log(#procedure, #file, #line, .Info, nil, "IL instruction not implemented.\n")
		return nil
	case cs.M68K_INS_FGETEXP, cs.M68K_INS_FGETMAN:
		return m68k_lift_fpu_extract_data(ctx, ctx.insn.id)
	case cs.M68K_INS_FADD ..= cs.M68K_INS_FDADD,
	     cs.M68K_INS_FDIV ..= cs.M68K_INS_FDDIV,
	     cs.M68K_INS_FMOD,
	     cs.M68K_INS_FMUL ..= cs.M68K_INS_FDMUL,
	     cs.M68K_INS_FREM,
	     cs.M68K_INS_FSGLDIV,
	     cs.M68K_INS_FSGLMUL,
	     cs.M68K_INS_FSUB ..= cs.M68K_INS_FDSUB:
		return m68k_lift_fpu_binary_data(ctx, ctx.insn.id)
	case cs.M68K_INS_FSCALE:
		return m68k_lift_fpu_scale_data(ctx)
	case cs.M68K_INS_FCMP:
		return m68k_lift_fpu_compare_data(ctx, false)
	case cs.M68K_INS_FTST:
		return m68k_lift_fpu_compare_data(ctx, true)
	case:
		return nil
	}
}

m68k_lift_fpu_unmodeled_address_effects :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	bits := m68k_fpu_external_bits(ctx, m68k_detail_op_bits(ctx.detail, 80))
	seq: ^il.Effect
	for i in 0 ..< ctx.detail.op_count {
		op := &ctx.detail.operands[i]
		if !m68k_op_is_mem_addr(op) {
			continue
		}
		if op.type == cs.M68K_OP_MEM && op.address_mode == cs.M68K_AM_NONE {
			continue
		}
		ea := m68k_effective_addr(ctx, op, bits)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			il.rz_il_op_effect_free(seq)
			return nil
		}
		addr := il_setl("fpu_addr", il_unsigned(M68K_ADDR_BITS, ea.addr))
		addr = m68k_effect_pre_post(ea.pre, addr, ea.post)
		seq = m68k_then(seq, addr)
	}
	trap := m68k_label("m68k_fpu")
	return m68k_then(seq, trap)
}

// UM 2.4 / PRM 1.2.4: before an exception-capable FPU instruction is
// executed, load its logical address into FPIAR unless every arithmetic
// exception is disabled. FPCR ENABLE occupies the same bit positions as
// the FPSR EXC byte. FMOVE control and every FMOVEM are excluded by the
// caller because they cannot generate floating-point exceptions.
@(private = "file")
m68k_set_fpiar_for_fpu_exception_instruction :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	return il_branch(
		il_non_zero(il_logand(il_varg("fpcr"), il_u32(M68K_FPSR_EXC_MASK))),
		il_setg("fpiar", il_u32(ctx.addr)),
		il_empty(),
	)
}

m68k_finish_fpu_instruction :: proc "contextless" (
	ctx: ^M68k_Lifter,
	effect: ^il.Effect,
	update_fpiar: bool,
) -> ^il.Effect {
	effect := effect
	if effect == nil || ctx.fpu_lift_rejected {
		return effect
	}
	if update_fpiar {
		effect = il_seq(m68k_set_fpiar_for_fpu_exception_instruction(ctx), effect)
	}
	// MC68040 UM 9.8: FNOP and floating-point conditionals leave a null state intact.
	if ctx.mode != cs.CS_MODE_M68K_040 ||
	   (ctx.insn.id != cs.M68K_INS_FNOP && m68k_fpu_cond_offset(ctx.insn.id) < 0) {
		effect = il_seq(il_setg("fpu_state", il_u32(0)), effect)
	}
	if ctx.mode == cs.CS_MODE_M68K_060 {
		status := il_unsigned(32, il_shiftr0(il_varg("fpu_excp_frame"), il_u8(64)))
		trap := il_seq(
			il_setl("trap_op", il_u32(u64(M68k_Trap.Fpu))),
			il_setl("trap_vector", il_add(il_u32(u64(M68k_Vector.Fp_Bsun)), il_logand(status, il_u32(7)))),
			m68k_label("m68k_trap"),
		)
		effect = il_branch(il_non_zero(il_varg("fpu_excp_frame")), trap, effect)
	}
	return effect
}
