// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of the condition codes and exceptions of the FPU
package rz_arch

import il "rz:il/odin"

m68k_fpsr_without_exceptions :: proc "contextless" () -> ^il.Pure {
	return il_logand(il_varg("fpsr"), il_u32(u64(~u32(M68K_FPSR_EXC_MASK))))
}

m68k_set_fpsr_cc_from_float_local :: proc "contextless" (name: cstring) -> ^il.Effect {
	return m68k_set_fpsr_cc(
		il_is_fneg(il_varl(name)),
		il_is_fzero(il_varl(name)),
		il_is_finf(il_varl(name)),
		il_is_fnan(il_varl(name)),
	)
}

@(private = "file")
m68k_fpu_cmp_nan :: proc "contextless" (lhs, rhs: cstring) -> ^il.Pure {
	return il_or(il_is_fnan(il_varl(lhs)), il_is_fnan(il_varl(rhs)))
}

m68k_set_fpsr_cc_from_float_cmp :: proc "contextless" (lhs, rhs: cstring) -> ^il.Effect {
	// FCMP always clears I (UM 4-31). N is the sign of dest−src (4.5.5.1 /
	// Table 2-1). Finite x−x is +0 (Z only). Dest sign applies only when the
	// table hard-wires NZ: both zeros or both infinities.
	nan := m68k_fpu_cmp_nan(lhs, rhs)
	eq_signed_zero_or_inf := il_and(
		il_feq(il_varl(lhs), il_varl(rhs)),
		il_and(
			il_or(
				il_and(il_is_fzero(il_varl(lhs)), il_is_fzero(il_varl(rhs))),
				il_and(il_is_finf(il_varl(lhs)), il_is_finf(il_varl(rhs))),
			),
			il_is_fneg(il_varl(lhs)),
		),
	)
	return m68k_set_fpsr_cc(
		il_and(il_inv(nan), il_or(il_flt(il_varl(lhs), il_varl(rhs)), eq_signed_zero_or_inf)),
		il_and(il_inv(m68k_fpu_cmp_nan(lhs, rhs)), il_feq(il_varl(lhs), il_varl(rhs))),
		il_false(),
		m68k_fpu_cmp_nan(lhs, rhs),
	)
}

m68k_fpu_reject :: proc "contextless" (ctx: ^M68k_Lifter, label: cstring) -> ^il.Effect {
	ctx.fpu_lift_rejected = true
	return m68k_label(label)
}

// 80-bit extended is an integer iff it is ±0 or no significand bit sits
// below the units place. Do not use FEQ of a SINT2F round-trip: RzIL
// FEQ is a bit-order compare of encodings, not numerical equality.
@(private = "file")
m68k_fpu_fp80_is_integer :: proc "contextless" () -> ^il.Pure {
	return il_or(
		il_and(il_is_zero(il_varl("src_exp")), il_is_zero(il_varl("src_man"))),
		il_and(
			il_uge(il_varl("src_exp"), il_u16(0x3fff)),
			il_or(
				il_uge(il_varl("src_exp"), il_u16(0x403e)),
				il_is_zero(
					il_logand(
						il_varl("src_man"),
						il_sub(
							il_shiftl0(il_u64(1), il_unsigned(8, il_sub(il_u16(0x403e), il_varl("src_exp")))),
							il_u64(1),
						),
					),
				),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fmove_src_special :: proc "contextless" () -> ^il.Pure {
	return il_or(il_is_finf(il_varl("src_fp")), il_is_fnan(il_varl("src_fp")))
}

@(private = "file")
m68k_fpu_fmove_real_ovfl :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(m68k_fpu_fmove_src_special()),
		il_or(il_is_finf(il_varl("dest_fp")), il_uge(il_varl("src_exp"), il_varl("ovfl_exp"))),
	)
}

@(private = "file")
m68k_fpu_fmove_real_unfl :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(m68k_fpu_fmove_src_special()),
		il_and(il_inv(il_is_fzero(il_varl("src_fp"))), il_ult(il_varl("src_exp"), il_varl("unfl_exp"))),
	)
}

@(private = "file")
m68k_fpu_fmove_real_inex2 :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_finf(il_varl("src_fp"))),
			il_inv(il_eq(il_varl("src_bits"), il_f2bv(il_varl("back_fp")))),
		),
	)
}

// FMOVE to S/D: FPCC unchanged (PRM 5-76). OVFL if the source exponent
// reaches the dest format maximum (UM 6.1.4). UNFL if the unrounded source
// exponent is below the dest format minimum normalized exponent (UM 6.1.5).
// INEX2 if the dest encoding is not the source (UM 6.1.7). Accrued UNFL
// needs UNFL and INEX2; accrued INEX follows INEX2 or OVFL (UM 2.3.4).
// Do not copy SoftFloat flags.
m68k_set_fpsr_fmove_real_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_logor(
			il_ite(
				m68k_fpu_fmove_real_ovfl(),
				il_u32(1 << M68K_FPSR_EXC_OVFL | 1 << M68K_FPSR_AEXC_OVFL | 1 << M68K_FPSR_AEXC_INEX),
				il_u32(0),
			),
			il_ite(m68k_fpu_fmove_real_unfl(), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
		),
		il_logor(
			il_ite(
				il_and(m68k_fpu_fmove_real_unfl(), m68k_fpu_fmove_real_inex2()),
				il_u32(1 << M68K_FPSR_AEXC_UNFL),
				il_u32(0),
			),
			il_ite(
				m68k_fpu_fmove_real_inex2(),
				il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX),
				il_u32(0),
			),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_src_snan(flags)))
}

// FMOVE to FPn (UM 4-64): OVFL cleared. UNFL if the source is an extended
// denormal (UM 6.1.5); a single/double denormal is normalized when converted
// to 80-bit, so it does not UNFL. INEX2 if PREC rounding changes the 80-bit
// encoding (UM 6.1.7 / 4-64 table). Quotient unchanged.
@(private = "file")
m68k_fpu_fmove_fpn_unfl :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_finf(il_varl("src_fp"))),
			il_and(il_inv(il_is_fzero(il_varl("src_fp"))), il_is_zero(il_varl("src_exp"))),
		),
	)
}

@(private = "file")
m68k_fpu_fmove_fpn_inex2 :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_inv(il_eq(il_varl("res_bits"), il_varl("src80_bits"))),
	)
}

m68k_set_fpsr_fmove_fpn_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_ite(m68k_fpu_fmove_fpn_unfl(), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
		il_logor(
			il_ite(
				il_and(m68k_fpu_fmove_fpn_unfl(), m68k_fpu_fmove_fpn_inex2()),
				il_u32(1 << M68K_FPSR_AEXC_UNFL),
				il_u32(0),
			),
			il_ite(
				m68k_fpu_fmove_fpn_inex2(),
				il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX),
				il_u32(0),
			),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_src_snan(flags)))
}

// FINT/FINTRZ: CC from the integer result (UM 4-50). OPERR/OVFL/UNFL/DZ
// cleared. INEX2 if the source is finite and not an integer (UM 6.1.7).
m68k_set_fpsr_fint_exc :: proc "contextless" () -> ^il.Effect {
	inex2 := il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(il_inv(il_is_finf(il_varl("src_fp"))), il_inv(m68k_fpu_fp80_is_integer())),
	)
	cleared := m68k_fpsr_without_exceptions()
	flags := il_ite(inex2, il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX), il_u32(0))
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_src_snan(flags)))
}

// FGETEXP/FGETMAN: CC from the extracted result (UM 4-45 / 4-47).
// OPERR if the source is ±infinity. Other EXC bits cleared. Quotient
// is unchanged. Do not follow QEMU: SoftFloat flags are not Motorola EXC.
m68k_set_fpsr_fget_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_ite(
		il_is_finf(il_varl("src_fp")),
		il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP),
		il_u32(0),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_src_snan(flags)))
}

// FSQRT: CC from the root (UM 4-109). OPERR if the source is negative
// and not zero. -0 stays -0 without OPERR. INEX2 if the stored root is
// not exact (UM 6.1.7): compare directed sqrt results, then account for
// destination-precision rounding. Other EXC bits cleared. Quotient unchanged.
m68k_fpu_fsqrt_operr :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(il_is_fneg(il_varl("src_fp")), il_inv(il_is_fzero(il_varl("src_fp")))),
	)
}

@(private = "file")
m68k_fpu_fsqrt_inex2 :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_finf(il_varl("src_fp"))),
			il_and(
				il_inv(il_is_fzero(il_varl("src_fp"))),
				il_and(
					il_inv(m68k_fpu_fsqrt_operr()),
					il_or(
						il_inv(il_eq(il_varl("sqrt_rtz_bits"), il_varl("sqrt_rtp_bits"))),
						il_inv(il_eq(il_varl("res_bits"), il_varl("sqrt_rne_bits"))),
					),
				),
			),
		),
	)
}

m68k_set_fpsr_fsqrt_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_ite(m68k_fpu_fsqrt_operr(), il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
		il_ite(m68k_fpu_fsqrt_inex2(), il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX), il_u32(0)),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_src_snan(flags)))
}

// SNAN: NaN with the format's quiet bit clear (IEEE 754-2008 / UM 4.5.4.2).
// Detect on the original encoding width: F2BV of a single is 32 bits.
// Do not convert before checking the signaling bit, or use FEQ.
m68k_fpu_is_snan :: proc "contextless" (fp_name: cstring) -> ^il.Pure {
	return il_let(
		"snan_bits",
		il_cast(80, il_false(), il_f2bv(il_varl(fp_name))),
		il_and(
			il_is_fnan(il_varl(fp_name)),
			il_is_zero(
				il_logand(
					il_varlp("snan_bits"),
					il_ite(
						il_is_zero(il_shiftr0(il_varlp("snan_bits"), il_u8(32))),
						il_un(80, 0x00400000),
						il_ite(
							il_is_zero(il_shiftr0(il_varlp("snan_bits"), il_u8(64))),
							il_un(80, 0x0008000000000000),
							il_un(80, 0x4000000000000000),
						),
					),
				),
			),
		),
	)
}

m68k_fpu_quiet_fp80_nan_bits :: proc "contextless" (bits: ^il.Pure) -> ^il.Pure {
	if bits == nil {
		return nil
	}
	return il_logor(il_unsigned(80, bits), il_un(80, 0x4000000000000000))
}

@(private = "file")
m68k_fpu_binary_snan :: proc "contextless" () -> ^il.Pure {
	return il_or(m68k_fpu_is_snan("src_fp"), m68k_fpu_is_snan("dst_fp"))
}

m68k_fpu_binary_nan_result :: proc "contextless" () -> ^il.Pure {
	// After quieting, 4.5.4.1: one NAN → that NAN; both → dest.
	return il_bv2f(
		.Binary80,
		m68k_fpu_quiet_fp80_nan_bits(
			il_ite(il_is_fnan(il_varl("dst_fp")), il_varl("dst_bits"), il_varl("src_bits")),
		),
	)
}

@(private = "file")
m68k_fpu_exc_with_snan :: proc "contextless" (flags: ^il.Pure) -> ^il.Pure {
	return il_ite(m68k_fpu_binary_snan(), il_u32(1 << M68K_FPSR_EXC_SNAN | 1 << M68K_FPSR_AEXC_IOP), flags)
}

@(private = "file")
m68k_fpu_exc_with_src_snan :: proc "contextless" (flags: ^il.Pure) -> ^il.Pure {
	return il_ite(m68k_fpu_is_snan("src_fp"), il_u32(1 << M68K_FPSR_EXC_SNAN | 1 << M68K_FPSR_AEXC_IOP), flags)
}

// FADD: CC from the sum (UM 4-13 / Figure 4-2). OPERR if the operands
// are infinities of opposite sign. Same-sign infinities stay inf.
// INEX2 if RN/RZ/RP/RM 80-bit encodings disagree (UM 6.1.7; not FEQ).
// OVFL if the unrounded 80-bit sum exponent meets the selected PREC
// format maximum (UM 6.1.4 / 3.2.4); trap-disabled RZ stores the largest
// finite number. UNFL if the unrounded 80-bit sum exponent is below the
// selected PREC minimum normalized exponent (UM 6.1.5); exact 0 from
// cancellation is not UNFL. Accrued UNFL needs UNFL and INEX2; accrued
// INEX follows INEX2 or OVFL (UM 2.3.4). Quotient unchanged.
m68k_fpu_fadd_operr :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_is_finf(il_varl("src_fp")),
		il_and(
			il_is_finf(il_varl("dst_fp")),
			il_xor(il_is_fneg(il_varl("src_fp")), il_is_fneg(il_varl("dst_fp"))),
		),
	)
}

@(private = "file")
m68k_fpu_result_overflows_precision :: proc "contextless" () -> ^il.Pure {
	limit := il_ite(
		il_eq(il_varl("precision"), il_u32(1)),
		il_u16(0x407f),
		il_ite(il_eq(il_varl("precision"), il_u32(2)), il_u16(0x43ff), il_u16(0x7fff)),
	)
	return il_or(il_uge(il_varl("exact_exp"), limit), il_is_finf(il_varl("res_fp")))
}

@(private = "file")
m68k_fpu_add_sub_ovfl :: proc "contextless" () -> ^il.Pure {
	// UM 6.1.4: overflow if the unrounded intermediate exponent meets
	// the selected PREC format maximum. Trap-disabled RZ stores the
	// largest finite number, so IS_FINF(res) is not sufficient.
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_fnan(il_varl("dst_fp"))),
			il_and(
				il_inv(il_is_finf(il_varl("src_fp"))),
				il_and(il_inv(il_is_finf(il_varl("dst_fp"))), m68k_fpu_result_overflows_precision()),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fadd_inex2 :: proc "contextless" () -> ^il.Pure {
	// +0 vs -0 is an exact cancellation whose sign follows the rounding
	// mode (UM 4-21 note 1). That is not INEX2.
	signed_zero_only := il_and(
		il_is_fzero(il_bv2f(.Binary80, il_varl("rne_bits"))),
		il_and(
			il_is_fzero(il_bv2f(.Binary80, il_varl("rtz_bits"))),
			il_and(
				il_is_fzero(il_bv2f(.Binary80, il_varl("rtp_bits"))),
				il_is_fzero(il_bv2f(.Binary80, il_varl("rtn_bits"))),
			),
		),
	)
	return il_and(
		il_inv(m68k_fpu_fadd_operr()),
		il_and(
			il_inv(il_is_fnan(il_varl("src_fp"))),
			il_and(
				il_inv(il_is_fnan(il_varl("dst_fp"))),
				il_and(
					il_inv(signed_zero_only),
					il_or(
						il_inv(il_eq(il_varl("res_bits"), il_varl("rne_bits"))),
						il_or(
							il_inv(il_eq(il_varl("rne_bits"), il_varl("rtz_bits"))),
							il_or(
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtp_bits"))),
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtn_bits"))),
							),
						),
					),
				),
			),
		),
	)
}

m68k_set_fpsr_fadd_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_logor(
			il_ite(m68k_fpu_fadd_operr(), il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
			il_ite(
				m68k_fpu_add_sub_ovfl(),
				il_u32(1 << M68K_FPSR_EXC_OVFL | 1 << M68K_FPSR_AEXC_OVFL | 1 << M68K_FPSR_AEXC_INEX),
				il_u32(0),
			),
		),
		il_logor(
			il_logor(
				il_ite(il_varl("tiny_result"), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
				il_ite(
					il_and(il_varl("tiny_result"), m68k_fpu_fadd_inex2()),
					il_u32(1 << M68K_FPSR_AEXC_UNFL),
					il_u32(0),
				),
			),
			il_ite(m68k_fpu_fadd_inex2(), il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX), il_u32(0)),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_snan(flags)))
}

// FSUB: CC from the difference (UM 4-110). OPERR if the operands are
// like-signed infinities. Opposite-sign infinities stay inf.
// INEX2 if RN/RZ/RP/RM 80-bit encodings disagree (UM 6.1.7; not FEQ),
// or the stored encoding is not the 80-bit difference.
// OVFL if the unrounded 80-bit difference exponent meets the selected
// PREC format maximum (UM 6.1.4 / 3.2.4); trap-disabled RZ stores the
// largest finite number. UNFL if the unrounded 80-bit difference exponent
// is below the selected PREC minimum normalized exponent (UM 6.1.5);
// exact 0 from cancellation is not UNFL. Accrued UNFL needs UNFL and
// INEX2; accrued INEX follows INEX2 or OVFL (UM 2.3.4).
// Quotient unchanged.
m68k_fpu_fsub_operr :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_is_finf(il_varl("src_fp")),
		il_and(
			il_is_finf(il_varl("dst_fp")),
			il_inv(il_xor(il_is_fneg(il_varl("src_fp")), il_is_fneg(il_varl("dst_fp")))),
		),
	)
}

@(private = "file")
m68k_fpu_fsub_inex2 :: proc "contextless" () -> ^il.Pure {
	// +0 vs -0 is an exact cancellation whose sign follows the rounding
	// mode (UM 4-110 note 1). That is not INEX2.
	signed_zero_only := il_and(
		il_is_fzero(il_bv2f(.Binary80, il_varl("rne_bits"))),
		il_and(
			il_is_fzero(il_bv2f(.Binary80, il_varl("rtz_bits"))),
			il_and(
				il_is_fzero(il_bv2f(.Binary80, il_varl("rtp_bits"))),
				il_is_fzero(il_bv2f(.Binary80, il_varl("rtn_bits"))),
			),
		),
	)
	return il_and(
		il_inv(m68k_fpu_fsub_operr()),
		il_and(
			il_inv(il_is_fnan(il_varl("src_fp"))),
			il_and(
				il_inv(il_is_fnan(il_varl("dst_fp"))),
				il_and(
					il_inv(signed_zero_only),
					il_or(
						il_inv(il_eq(il_varl("res_bits"), il_varl("rne_bits"))),
						il_or(
							il_inv(il_eq(il_varl("rne_bits"), il_varl("rtz_bits"))),
							il_or(
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtp_bits"))),
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtn_bits"))),
							),
						),
					),
				),
			),
		),
	)
}

m68k_set_fpsr_fsub_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_logor(
			il_ite(m68k_fpu_fsub_operr(), il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
			il_ite(
				m68k_fpu_add_sub_ovfl(),
				il_u32(1 << M68K_FPSR_EXC_OVFL | 1 << M68K_FPSR_AEXC_OVFL | 1 << M68K_FPSR_AEXC_INEX),
				il_u32(0),
			),
		),
		il_logor(
			il_logor(
				il_ite(il_varl("tiny_result"), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
				il_ite(
					il_and(il_varl("tiny_result"), m68k_fpu_fsub_inex2()),
					il_u32(1 << M68K_FPSR_AEXC_UNFL),
					il_u32(0),
				),
			),
			il_ite(m68k_fpu_fsub_inex2(), il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX), il_u32(0)),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_snan(flags)))
}

// FMUL: CC from the product (UM 4-79). OPERR if one operand is 0 and the
// other is ±infinity (UM Table 6-2). 0×0 stays 0; inf×inf stays inf.
// INEX2 if RN/RZ/RP/RM 80-bit encodings disagree (UM 6.1.7; not FEQ),
// or the stored encoding is not the 80-bit product.
// OVFL if the unrounded 80-bit product exponent meets the selected
// PREC format maximum (UM 6.1.4 / 3.2.4); trap-disabled RZ stores the
// largest finite number. UNFL if the unrounded 80-bit product exponent
// is below the selected PREC minimum normalized exponent (UM 6.1.5).
// Accrued UNFL needs UNFL and INEX2; accrued INEX follows INEX2 or OVFL
// (UM 2.3.4). Quotient unchanged.
m68k_fpu_fmul_operr :: proc "contextless" () -> ^il.Pure {
	return il_or(
		il_and(il_is_fzero(il_varl("src_fp")), il_is_finf(il_varl("dst_fp"))),
		il_and(il_is_finf(il_varl("src_fp")), il_is_fzero(il_varl("dst_fp"))),
	)
}

@(private = "file")
m68k_fpu_fmul_ovfl :: proc "contextless" () -> ^il.Pure {
	// UM 6.1.4: overflow if the unrounded intermediate exponent meets
	// the selected PREC format maximum. Trap-disabled RZ stores the
	// largest finite number, so IS_FINF(res) is not sufficient.
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_fnan(il_varl("dst_fp"))),
			il_and(
				il_inv(il_is_finf(il_varl("src_fp"))),
				il_and(
					il_inv(il_is_finf(il_varl("dst_fp"))),
					il_and(
						il_inv(il_is_fzero(il_varl("src_fp"))),
						il_and(il_inv(il_is_fzero(il_varl("dst_fp"))), m68k_fpu_result_overflows_precision()),
					),
				),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fmul_inex2 :: proc "contextless" () -> ^il.Pure {
	signed_zero_only := il_and(
		il_is_fzero(il_bv2f(.Binary80, il_varl("rne_bits"))),
		il_and(
			il_is_fzero(il_bv2f(.Binary80, il_varl("rtz_bits"))),
			il_and(
				il_is_fzero(il_bv2f(.Binary80, il_varl("rtp_bits"))),
				il_is_fzero(il_bv2f(.Binary80, il_varl("rtn_bits"))),
			),
		),
	)
	return il_and(
		il_inv(m68k_fpu_fmul_operr()),
		il_and(
			il_inv(il_is_fnan(il_varl("src_fp"))),
			il_and(
				il_inv(il_is_fnan(il_varl("dst_fp"))),
				il_and(
					il_inv(signed_zero_only),
					il_or(
						il_inv(il_eq(il_varl("res_bits"), il_varl("rne_bits"))),
						il_or(
							il_inv(il_eq(il_varl("rne_bits"), il_varl("rtz_bits"))),
							il_or(
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtp_bits"))),
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtn_bits"))),
							),
						),
					),
				),
			),
		),
	)
}

m68k_set_fpsr_fmul_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_logor(
			il_ite(m68k_fpu_fmul_operr(), il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
			il_ite(
				m68k_fpu_fmul_ovfl(),
				il_u32(1 << M68K_FPSR_EXC_OVFL | 1 << M68K_FPSR_AEXC_OVFL | 1 << M68K_FPSR_AEXC_INEX),
				il_u32(0),
			),
		),
		il_logor(
			il_logor(
				il_ite(il_varl("tiny_result"), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
				il_ite(
					il_and(il_varl("tiny_result"), m68k_fpu_fmul_inex2()),
					il_u32(1 << M68K_FPSR_AEXC_UNFL),
					il_u32(0),
				),
			),
			il_ite(m68k_fpu_fmul_inex2(), il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX), il_u32(0)),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_snan(flags)))
}

// FMOD/FREM: OPERR if the source is 0 or the destination is infinity
// (UM 4-61 / 4-85, Table 6-2). NaNs follow 4.5.4. Finite dest and infinite
// source return dest without OPERR, then the normal end rounding (4-61
// note 2 / 4-85 note 2). FMOD INEX2 if the stored encoding is not the
// unrounded 80-bit remainder or dest (UM 6.1.7; not FEQ). PREC=S/D can
// also set OVFL. UNFL if the unrounded intermediate exponent is below the
// selected PREC minimum normalized exponent (UM 6.1.5). FREM still rounds
// dest; INEX2 and OVFL are cleared (UM 4-86). Quotient byte is loaded
// separately.
m68k_fpu_fmod_operr :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_fnan(il_varl("dst_fp"))),
			il_or(il_is_fzero(il_varl("src_fp")), il_is_finf(il_varl("dst_fp"))),
		),
	)
}

@(private = "file")
m68k_fpu_fmod_inex2 :: proc "contextless" () -> ^il.Pure {
	// UM 6.1.7 / 4-61 note 2: INEX2 if the stored remainder or dest is not
	// the unrounded 80-bit encoding (PREC=S/D rounds it). Compare encodings,
	// not FEQ. Finite dest and infinite source still go through rounding.
	return il_and(
		il_inv(m68k_fpu_fmod_operr()),
		il_and(
			il_inv(il_is_fnan(il_varl("src_fp"))),
			il_and(
				il_inv(il_is_fnan(il_varl("dst_fp"))),
				il_and(
					il_inv(il_is_fzero(il_varl("src_fp"))),
					il_inv(il_eq(il_varl("res_bits"), il_varl("exact_bits"))),
				),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fmod_ovfl :: proc "contextless" () -> ^il.Pure {
	// UM 6.1.4 / 4-61 note 2: overflow if the unrounded intermediate
	// exponent meets the selected PREC format maximum. Trap-disabled RZ
	// (and RM+/RP−) stores the largest finite number, so IS_FINF(res) is
	// not sufficient. Single threshold unbiased 128 (exp 0x407f); double
	// 1024 (exp 0x43ff); extended uses format max 0x7fff.
	return il_and(
		il_inv(m68k_fpu_fmod_operr()),
		il_and(
			il_inv(il_is_fnan(il_varl("src_fp"))),
			il_and(
				il_inv(il_is_fnan(il_varl("dst_fp"))),
				il_and(il_inv(il_is_finf(il_varl("dst_fp"))), m68k_fpu_result_overflows_precision()),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fmod_unfl :: proc "contextless" () -> ^il.Pure {
	// UM 6.1.5 / 4-61 note 2: underflow if the unrounded dest or remainder
	// exponent is too small to be a normalized number in the selected PREC.
	// A single denormal converted back to 80-bit is renormalized, so
	// res_exp==0 is not sufficient.
	return il_and(
		il_inv(m68k_fpu_fmod_operr()),
		il_and(
			il_inv(il_is_fnan(il_varl("src_fp"))),
			il_and(
				il_inv(il_is_fnan(il_varl("dst_fp"))),
				il_and(
					il_inv(il_is_finf(il_varl("dst_fp"))),
					il_and(
						il_inv(il_is_fzero(il_varl("dst_fp"))),
						il_and(
							il_inv(il_is_fzero(il_bv2f(.Binary80, il_varl("exact_bits")))),
							il_ite(
								il_eq(il_varl("precision"), il_u32(1)),
								il_ult(il_varl("exact_exp"), il_u16(0x3f81)),
								il_ite(
									il_eq(il_varl("precision"), il_u32(2)),
									il_ult(il_varl("exact_exp"), il_u16(0x3c01)),
									il_is_zero(il_varl("exact_exp")),
								),
							),
						),
					),
				),
			),
		),
	)
}

m68k_set_fpsr_fmod_exc :: proc "contextless" (set_inex2: bool) -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_logor(
			il_ite(m68k_fpu_fmod_operr(), il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
			il_logor(
				il_ite(
					m68k_fpu_fmod_ovfl(),
					il_u32(1 << M68K_FPSR_EXC_OVFL | 1 << M68K_FPSR_AEXC_OVFL | 1 << M68K_FPSR_AEXC_INEX),
					il_u32(0),
				),
				il_ite(
					m68k_fpu_fmod_inex2(),
					il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX),
					il_u32(0),
				),
			) if set_inex2 else il_u32(0),
		),
		il_logor(
			il_ite(m68k_fpu_fmod_unfl(), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
			il_ite(
				il_and(m68k_fpu_fmod_unfl(), m68k_fpu_fmod_inex2()),
				il_u32(1 << M68K_FPSR_AEXC_UNFL),
				il_u32(0),
			) if set_inex2 else il_u32(0),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_snan(flags)))
}

// FDIV: CC from the quotient (UM 4-39). DZ if the source is zero and the
// destination is finite and nonzero (UM 6.1.6 / Table 6-3). OPERR for 0/0
// or inf/inf. INEX2 if RN/RZ/RP/RM 80-bit encodings disagree (UM 6.1.7;
// not FEQ), or the stored encoding is not the 80-bit quotient.
// OVFL if the unrounded 80-bit quotient exponent meets the selected
// PREC format maximum (UM 6.1.4 / 3.2.4); trap-disabled RZ stores the
// largest finite number. UNFL if the unrounded 80-bit quotient exponent
// is below the selected PREC minimum normalized exponent (UM 6.1.5).
// Accrued UNFL needs UNFL and INEX2; accrued INEX follows INEX2 or OVFL
// (UM 2.3.4). Quotient byte unchanged.
m68k_fpu_fdiv_operr :: proc "contextless" () -> ^il.Pure {
	return il_or(
		il_and(il_is_fzero(il_varl("src_fp")), il_is_fzero(il_varl("dst_fp"))),
		il_and(il_is_finf(il_varl("src_fp")), il_is_finf(il_varl("dst_fp"))),
	)
}

m68k_fpu_fdiv_dz :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_is_fzero(il_varl("src_fp")),
		il_and(
			il_inv(il_is_fnan(il_varl("dst_fp"))),
			il_and(il_inv(il_is_finf(il_varl("dst_fp"))), il_inv(il_is_fzero(il_varl("dst_fp")))),
		),
	)
}

@(private = "file")
m68k_fpu_fdiv_ovfl :: proc "contextless" () -> ^il.Pure {
	// UM 6.1.4: overflow if the unrounded intermediate exponent meets
	// the selected PREC format maximum. Trap-disabled RZ stores the
	// largest finite number, so IS_FINF(res) is not sufficient.
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_fnan(il_varl("dst_fp"))),
			il_and(
				il_inv(il_is_finf(il_varl("src_fp"))),
				il_and(
					il_inv(il_is_finf(il_varl("dst_fp"))),
					il_and(il_inv(il_is_fzero(il_varl("src_fp"))), m68k_fpu_result_overflows_precision()),
				),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fdiv_inex2 :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(m68k_fpu_fdiv_operr()),
		il_and(
			il_inv(m68k_fpu_fdiv_dz()),
			il_and(
				il_inv(il_is_fnan(il_varl("src_fp"))),
				il_and(
					il_inv(il_is_fnan(il_varl("dst_fp"))),
					il_or(
						il_inv(il_eq(il_varl("res_bits"), il_varl("rne_bits"))),
						il_or(
							il_inv(il_eq(il_varl("rne_bits"), il_varl("rtz_bits"))),
							il_or(
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtp_bits"))),
								il_inv(il_eq(il_varl("rne_bits"), il_varl("rtn_bits"))),
							),
						),
					),
				),
			),
		),
	)
}

m68k_set_fpsr_fdiv_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_logor(
			il_ite(m68k_fpu_fdiv_operr(), il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
			il_ite(m68k_fpu_fdiv_dz(), il_u32(1 << M68K_FPSR_EXC_DZ | 1 << M68K_FPSR_AEXC_DZ), il_u32(0)),
		),
		il_logor(
			il_logor(
				il_ite(
					m68k_fpu_fdiv_ovfl(),
					il_u32(1 << M68K_FPSR_EXC_OVFL | 1 << M68K_FPSR_AEXC_OVFL | 1 << M68K_FPSR_AEXC_INEX),
					il_u32(0),
				),
				il_ite(il_varl("tiny_result"), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
			),
			il_logor(
				il_ite(
					il_and(il_varl("tiny_result"), m68k_fpu_fdiv_inex2()),
					il_u32(1 << M68K_FPSR_AEXC_UNFL),
					il_u32(0),
				),
				il_ite(
					m68k_fpu_fdiv_inex2(),
					il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX),
					il_u32(0),
				),
			),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_snan(flags)))
}

// FMOVE to B/W/L: FPCC unchanged (PRM 5-76). OPERR if inf, a quiet NaN,
// or the rounded integer does not fit (UM 6.1.3 / Table 6-2). A signaling
// NaN takes only the SNAN path. INEX2 if the integer is not the source value.
m68k_set_fpsr_fmove_int_exc :: proc "contextless" () -> ^il.Effect {
	operr := il_and(
		il_inv(m68k_fpu_is_snan("src_fp")),
		il_or(il_is_finf(il_varl("src_fp")), il_or(il_is_fnan(il_varl("src_fp")), il_varl("overflow"))),
	)
	inex2 := il_and(
		il_inv(il_is_finf(il_varl("src_fp"))),
		il_and(il_inv(il_is_fnan(il_varl("src_fp"))), il_inv(m68k_fpu_fp80_is_integer())),
	)
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_ite(m68k_fpu_is_snan("src_fp"), il_u32(1 << M68K_FPSR_EXC_SNAN | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
		il_logor(
			il_ite(operr, il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP), il_u32(0)),
			il_ite(inex2, il_u32(1 << M68K_FPSR_EXC_INEX2 | 1 << M68K_FPSR_AEXC_INEX), il_u32(0)),
		),
	)
	return il_setg("fpsr", il_logor(cleared, flags))
}

// FABS/FNEG: CC from the result (UM 4-19 / 4-82). NANs follow 4.5.4: return
// the NAN (quieted if SNAN) without applying abs/neg. SNAN sets SNAN+IOP.
// UNFL if the source is an extended denormal (UM 6.1.5); a single/double
// denormal is normalized when converted to extended, so it does not UNFL.
// OPERR/OVFL/DZ/INEX2 cleared. Accrued UNFL needs UNFL and INEX2, so a
// denormal abs/neg does not set AUNFL. Quotient unchanged.
@(private = "file")
m68k_fpu_fabs_unfl :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_finf(il_varl("src_fp"))),
			il_and(il_inv(il_is_fzero(il_varl("src_fp"))), il_is_zero(il_varl("src_exp"))),
		),
	)
}

m68k_set_fpsr_fabs_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_ite(m68k_fpu_fabs_unfl(), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0))
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_src_snan(flags)))
}

// MC68881/68882 FSCALE: convert the source to an integer with round-toward-zero
// and add it to the destination exponent. A NaN source replaces the destination.
// A NaN destination is unchanged. Source ±infinity with a non-NaN destination
// yields a quiet NaN and sets OPERR (UM 4-93 / Table 6-2), not overflow/underflow.
// SNAN follows 4.5.4 (detect on the original encoding width). Zero source returns
// dest after normal end rounding (4-93 note 1). OVFL if the unrounded intermediate
// exponent meets the selected PREC format maximum (UM 6.1.4 / 3.2.4); trap-disabled
// RZ stores the largest finite number. UNFL if the unrounded intermediate
// exponent is below the selected PREC minimum normalized exponent (UM 6.1.5),
// even when the value still fits in 80-bit after a denormal round-trip.
// Single threshold unbiased -126 (exp 0x3f81); double -1022 (exp 0x3c01);
// extended uses a zero exponent. INEX2 is cleared so AUNFL is not set
// (UM 4-94 / 2.3.4). Accrued INEX follows OVFL. Quotient unchanged.
@(private = "file")
m68k_fpu_fscale_ovfl :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_fnan(il_varl("dst_fp"))),
			il_and(
				il_inv(il_is_finf(il_varl("src_fp"))),
				il_and(
					il_inv(il_is_finf(il_varl("dst_fp"))),
					il_and(il_inv(il_is_fzero(il_varl("dst_fp"))), m68k_fpu_result_overflows_precision()),
				),
			),
		),
	)
}

@(private = "file")
m68k_fpu_fscale_unfl :: proc "contextless" () -> ^il.Pure {
	// UM 6.1.5: underflow if the unrounded intermediate exponent is too
	// small to be a normalized number in the selected PREC. A single
	// denormal converted back to 80-bit is renormalized, so res_exp==0
	// is not sufficient.
	return il_and(
		il_inv(il_is_fnan(il_varl("src_fp"))),
		il_and(
			il_inv(il_is_fnan(il_varl("dst_fp"))),
			il_and(
				il_inv(il_is_finf(il_varl("src_fp"))),
				il_and(
					il_inv(il_is_finf(il_varl("dst_fp"))),
					il_and(
						il_inv(il_is_fzero(il_varl("dst_fp"))),
						il_ite(
							il_eq(il_varl("precision"), il_u32(1)),
							il_ult(il_varl("exact_exp"), il_u16(0x3f81)),
							il_ite(
								il_eq(il_varl("precision"), il_u32(2)),
								il_ult(il_varl("exact_exp"), il_u16(0x3c01)),
								il_is_zero(il_varl("exact_exp")),
							),
						),
					),
				),
			),
		),
	)
}

m68k_set_fpsr_fscale_exc :: proc "contextless" () -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := il_logor(
		il_ite(
			il_and(il_is_finf(il_varl("src_fp")), il_inv(il_is_fnan(il_varl("dst_fp")))),
			il_u32(1 << M68K_FPSR_EXC_OPERR | 1 << M68K_FPSR_AEXC_IOP),
			il_u32(0),
		),
		il_logor(
			il_ite(
				m68k_fpu_fscale_ovfl(),
				il_u32(1 << M68K_FPSR_EXC_OVFL | 1 << M68K_FPSR_AEXC_OVFL | 1 << M68K_FPSR_AEXC_INEX),
				il_u32(0),
			),
			il_ite(m68k_fpu_fscale_unfl(), il_u32(1 << M68K_FPSR_EXC_UNFL), il_u32(0)),
		),
	)
	return il_setg("fpsr", il_logor(cleared, m68k_fpu_exc_with_snan(flags)))
}

// FCMP/FTST: CC as in UM 4-31 / 4-103. SNAN if an operand is SNAN (4.5.4).
// Other EXC bits cleared. Quotient unchanged. Detect SNAN on the original
// encoding width before converting a memory/imm source to 80-bit.
m68k_set_fpsr_fcmp_exc :: proc "contextless" (binary: bool) -> ^il.Effect {
	cleared := m68k_fpsr_without_exceptions()
	flags := m68k_fpu_exc_with_snan(il_u32(0)) if binary else m68k_fpu_exc_with_src_snan(il_u32(0))
	return il_setg("fpsr", il_logor(cleared, flags))
}
