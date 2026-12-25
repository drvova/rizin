// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of the multiply-accumulate units of the ColdFire
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

// Bits of the MAC status register. S/U = 0 is signed for integers.
@(private = "file")
M68K_MACSR_EV :: 0
@(private = "file")
M68K_MACSR_V :: 1
@(private = "file")
M68K_MACSR_Z :: 2
@(private = "file")
M68K_MACSR_N :: 3
@(private = "file")
M68K_MACSR_RT :: 4
@(private = "file")
M68K_MACSR_FI :: 5
@(private = "file")
M68K_MACSR_SU :: 6
@(private = "file")
M68K_MACSR_OMC :: 7
@(private = "file")
M68K_MACSR_PAV0 :: 8
@(private = "file")
M68K_MACSR_NZVE_MASK :: ((1 << M68K_MACSR_N) | (1 << M68K_MACSR_Z) | (1 << M68K_MACSR_V) | (1 << M68K_MACSR_EV))

m68k_lift_mov3q :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_IMM {
		return nil
	}
	dst := &ctx.detail.operands[1]
	value := il_u32(ctx.detail.operands[0].imm)
	write := m68k_write_operand_local(ctx, dst, 32, "res", value)
	if write == nil && dst.type == cs.M68K_OP_IMM {
		write = il_seq(
			il_setl("res", il_u32(ctx.detail.operands[0].imm)),
			il_storew(il_u32(dst.imm), il_unsigned(32, il_varl("res"))),
		)
	}
	if write == nil {
		return nil
	}
	return il_seq(write, m68k_set_flags_nzvcx(il_varl("res"), 32, il_false(), il_false(), nil))
}

@(private = "file")
m68k_mac_acc_index :: proc "contextless" (reg: cs.m68k_reg) -> i32 {
	if reg == cs.M68K_REG_ACC || reg == cs.M68K_REG_ACC0 {
		return 0
	}
	if reg >= cs.M68K_REG_ACC1 && reg <= cs.M68K_REG_ACC3 {
		return i32(reg - cs.M68K_REG_ACC0)
	}
	return -1
}

@(private = "file")
m68k_mac_acc_ext16 :: proc "contextless" (ctx: ^M68k_Lifter, acc_index: i32) -> ^il.Pure {
	ext_reg: cs.m68k_reg = cs.M68K_REG_ACCEXT01 if acc_index < 2 else cs.M68K_REG_ACCEXT23
	ext := m68k_read_reg_sized(ctx, ext_reg, 32)
	if ext == nil {
		return nil
	}
	if acc_index & 1 != 0 {
		return il_unsigned(16, il_shiftr0(ext, il_u8(16)))
	}
	return il_unsigned(16, ext)
}

@(private = "file")
m68k_macsr_flag :: proc "contextless" (bit: u32) -> ^il.Pure {
	return il_non_zero(il_logand(il_varg("macsr"), il_u32(u64(u32(1) << bit))))
}

@(private = "file")
m68k_mac_round_nearest_even32 :: proc "contextless" (value, frac: cstring, mid: u32) -> ^il.Pure {
	tie_up := il_non_zero(il_logand(il_varl(value), il_u32(1)))
	return il_ite(
		il_ult(il_varl(frac), il_u32(u64(mid))),
		il_varl(value),
		il_ite(
			il_ugt(il_varl(frac), il_u32(u64(mid))),
			il_add(il_varl(value), il_u32(1)),
			il_ite(tie_up, il_add(il_varl(value), il_u32(1)), il_varl(value)),
		),
	)
}

@(private = "file")
m68k_mac_round_nearest_even64 :: proc "contextless" (value, frac32: cstring, mid: u64) -> ^il.Pure {
	tie_up := il_non_zero(il_logand(il_varl(value), il_u64(1)))
	frac := il_unsigned(64, il_varl(frac32))
	return il_ite(
		il_ult(frac, il_u64(mid)),
		il_varl(value),
		il_ite(
			il_ugt(il_unsigned(64, il_varl(frac32)), il_u64(mid)),
			il_add(il_varl(value), il_u64(1)),
			il_ite(tie_up, il_add(il_varl(value), il_u64(1)), il_varl(value)),
		),
	)
}

// CFPRM integer MOVCLR/MOVE from ACC with OMC=1 uses the 48-bit accumulator
// {ACCext[15:0], ACC[31:0]}. Signed fits iff ACC[47:31] is all 0 or all 1;
// unsigned fits iff ACC[47:32] is 0. Fractional mode packs
// {ACCext[15:8], ACC[31:0], ACCext[7:0]} and rounds/saturates from that.
@(private = "file")
m68k_mac_movclr_integer_store :: proc "contextless" () -> ^il.Pure {
	omc := m68k_macsr_flag(M68K_MACSR_OMC)
	signed_fits := il_or(il_is_zero(il_varl("bits_47_31")), il_eq(il_varl("bits_47_31"), il_u32(0x1ffff)))
	unsigned_fits := il_is_zero(il_varl("ext16"))
	signed_sat := il_ite(il_msb(il_varl("ext16")), il_u32(0x80000000), il_u32(0x7fffffff))
	return il_ite(
		omc,
		il_ite(
			m68k_macsr_signed(),
			il_ite(signed_fits, il_varl("src"), signed_sat),
			il_ite(unsigned_fits, il_varl("src"), il_u32(0xffffffff)),
		),
		il_varl("src"),
	)
}

@(private = "file")
m68k_mac_movclr_fractional_store :: proc "contextless" () -> ^il.Pure {
	acc47 := il_non_zero(il_logand(il_varl("ext_hi"), il_u32(0x80)))
	unsat32 := il_ite(m68k_macsr_flag(M68K_MACSR_RT), il_varl("rnd32"), il_varl("src"))
	fits9 := il_or(il_is_zero(il_varl("bits_47_39")), il_eq(il_varl("bits_47_39"), il_u32(0x1ff)))
	sat32_trunc := il_ite(fits9, il_varl("src"), il_ite(acc47, il_u32(0x80000000), il_u32(0x7fffffff)))
	rnd32_fits9 := il_or(
		il_is_zero(il_varl("rnd32_bits_47_39")),
		il_eq(il_varl("rnd32_bits_47_39"), il_u32(0x1ff)),
	)
	rnd32_neg := il_non_zero(il_logand(il_varl("rnd40"), il_u64(1 << 39)))
	sat32_round := il_ite(
		rnd32_fits9,
		il_varl("rnd32"),
		il_ite(rnd32_neg, il_u32(0x80000000), il_u32(0x7fffffff)),
	)
	rnd16_fits9 := il_or(
		il_is_zero(il_varl("rnd16_bits_47_39")),
		il_eq(il_varl("rnd16_bits_47_39"), il_u32(0x1ff)),
	)
	rnd16_neg := il_non_zero(il_logand(il_varl("rnd24"), il_u64(1 << 23)))
	sat16 := il_ite(
		rnd16_fits9,
		il_logand(il_varl("rnd16"), il_u32(0xffff)),
		il_ite(rnd16_neg, il_u32(0x8000), il_u32(0x7fff)),
	)
	sat32 := il_ite(m68k_macsr_flag(M68K_MACSR_RT), sat32_round, sat32_trunc)
	return il_ite(
		m68k_macsr_flag(M68K_MACSR_SU),
		il_ite(m68k_macsr_flag(M68K_MACSR_OMC), sat16, il_logand(il_varl("rnd16"), il_u32(0xffff))),
		il_ite(m68k_macsr_flag(M68K_MACSR_OMC), sat32, unsat32),
	)
}

@(private = "file")
m68k_mac_movclr_store_value :: proc "contextless" () -> ^il.Pure {
	return il_ite(
		m68k_macsr_flag(M68K_MACSR_FI),
		m68k_mac_movclr_fractional_store(),
		m68k_mac_movclr_integer_store(),
	)
}

@(private = "file")
m68k_mac_clear_extension :: proc "contextless" (ctx: ^M68k_Lifter, acc_index: i32) -> ^il.Effect {
	ext_reg: cs.m68k_reg = cs.M68K_REG_ACCEXT01 if acc_index < 2 else cs.M68K_REG_ACCEXT23
	keep: u32 = 0x0000ffff if acc_index & 1 != 0 else 0xffff0000
	ext := m68k_read_reg_sized(ctx, ext_reg, 32)
	if ext == nil {
		return nil
	}
	return m68k_write_reg_sized(ctx, ext_reg, 32, il_logand(ext, il_u32(u64(keep))))
}

@(private = "file")
m68k_mac_bind_acc_store :: proc "contextless" (
	ctx: ^M68k_Lifter,
	acc: cs.m68k_reg,
	acc_index: i32,
) -> ^il.Effect {
	if !m68k_mode_has_emac(ctx.mode) {
		// CFPRM 5-6 / MCF5213RM 4.3.1.1: original MAC transfers use only
		// ACC[31:0]. Fractional S/U selects a rounded, zero-extended word;
		// neither OMC nor R/T changes this transfer.
		return il_seq(
			il_setl("src", m68k_read_reg_sized(ctx, acc, 32)),
			il_setl("hi16", il_shiftr0(il_varl("src"), il_u8(16))),
			il_setl("lo16", il_logand(il_varl("src"), il_u32(0xffff))),
			il_setl(
				"stored",
				il_ite(
					il_and(m68k_macsr_flag(M68K_MACSR_FI), m68k_macsr_flag(M68K_MACSR_SU)),
					il_logand(m68k_mac_round_nearest_even32("hi16", "lo16", 0x8000), il_u32(0xffff)),
					il_varl("src"),
				),
			),
		)
	}
	ext16 := m68k_mac_acc_ext16(ctx, acc_index)
	if ext16 == nil {
		return nil
	}
	return il_seq(
		il_setl("src", m68k_read_reg_sized(ctx, acc, 32)),
		il_setl("ext16", ext16),
		il_setl("ext_hi", il_shiftr0(il_unsigned(32, il_varl("ext16")), il_u8(8))),
		il_setl("ext_lo", il_logand(il_unsigned(32, il_varl("ext16")), il_u32(0xff))),
		il_setl("hi16", il_shiftr0(il_varl("src"), il_u8(16))),
		il_setl(
			"frac24",
			il_logor(il_shiftl0(il_logand(il_varl("src"), il_u32(0xffff)), il_u8(8)), il_varl("ext_lo")),
		),
		il_setl(
			"bits_47_31",
			il_logor(
				il_shiftl0(il_unsigned(32, il_varl("ext16")), il_u8(1)),
				il_bool_to_bv(il_msb(il_varl("src")), 32),
			),
		),
		il_setl(
			"bits_47_39",
			il_logor(il_shiftl0(il_varl("ext_hi"), il_u8(1)), il_bool_to_bv(il_msb(il_varl("src")), 32)),
		),
		il_setl(
			"field40",
			il_logor(il_shiftl0(il_unsigned(64, il_varl("ext_hi")), il_u8(32)), il_unsigned(64, il_varl("src"))),
		),
		il_setl(
			"field24",
			il_logor(il_shiftl0(il_unsigned(64, il_varl("ext_hi")), il_u8(16)), il_unsigned(64, il_varl("hi16"))),
		),
		il_setl("rnd32", m68k_mac_round_nearest_even32("src", "ext_lo", 0x80)),
		il_setl("rnd16", m68k_mac_round_nearest_even32("hi16", "frac24", 0x800000)),
		il_setl("rnd40", m68k_mac_round_nearest_even64("field40", "ext_lo", 0x80)),
		il_setl("rnd24", m68k_mac_round_nearest_even64("field24", "frac24", 0x800000)),
		il_setl(
			"rnd32_bits_47_39",
			il_unsigned(32, il_logand(il_shiftr0(il_varl("rnd40"), il_u8(31)), il_u64(0x1ff))),
		),
		il_setl(
			"rnd16_bits_47_39",
			il_unsigned(32, il_logand(il_shiftr0(il_varl("rnd24"), il_u8(15)), il_u64(0x1ff))),
		),
		il_setl("stored", m68k_mac_movclr_store_value()),
	)
}

m68k_lift_move_from_acc :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 ||
	   !m68k_op_is_acc_reg(&ctx.detail.operands[0]) ||
	   !m68k_op_is_gpr(&ctx.detail.operands[1]) {
		return nil
	}
	acc := ctx.detail.operands[0].reg
	dst := ctx.detail.operands[1].reg
	acc_index := m68k_mac_acc_index(acc)
	if acc_index < 0 {
		return nil
	}
	seq := m68k_mac_bind_acc_store(ctx, acc, acc_index)
	if seq == nil {
		return nil
	}
	write_dst := m68k_write_reg_sized(ctx, dst, 32, il_varl("stored"))
	if write_dst == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	return il_seq(seq, write_dst)
}

@(private = "file")
m68k_mac_write_ext16 :: proc "contextless" (ctx: ^M68k_Lifter, acc_index: i32) -> ^il.Effect {
	ext_reg: cs.m68k_reg = cs.M68K_REG_ACCEXT01 if acc_index < 2 else cs.M68K_REG_ACCEXT23
	ext := m68k_read_reg_sized(ctx, ext_reg, 32)
	if ext == nil {
		return nil
	}
	merged: ^il.Pure
	if acc_index & 1 != 0 {
		merged = il_logor(
			il_shiftl0(il_unsigned(32, il_varl("ext16")), il_u8(16)),
			il_logand(ext, il_u32(0x0000ffff)),
		)
	} else {
		merged = il_logor(il_logand(ext, il_u32(0xffff0000)), il_unsigned(32, il_varl("ext16")))
	}
	return m68k_write_reg_sized(ctx, ext_reg, 32, merged)
}

@(private = "file")
m68k_mac_update_macsr_acc_copy :: proc "contextless" (
	mode: cs.cs_mode,
	src_index, dst_index: i32,
) -> ^il.Effect {
	emac := m68k_mode_has_emac(mode)
	pav_src := u32(1) << u32(M68K_MACSR_PAV0 + src_index)
	pav_dst := u32(1) << u32(M68K_MACSR_PAV0 + dst_index)
	clear := 1 << M68K_MACSR_N | 1 << M68K_MACSR_Z | 1 << M68K_MACSR_V | pav_dst
	if emac {
		clear |= 1 << M68K_MACSR_EV
	}
	src_pav := il_non_zero(il_logand(il_varg("macsr"), il_u32(u64(pav_src))))
	n := il_non_zero(il_logand(il_unsigned(32, il_varl("ext16")), il_u32(0x8000)))
	z := il_and(il_is_zero(il_varl("src")), il_is_zero(il_varl("ext16")))
	flags := il_logand(il_varg("macsr"), il_u32(u64(~clear)))
	flags = il_logor(flags, il_ite(n, il_u32(1 << M68K_MACSR_N), il_u32(0)))
	flags = il_logor(flags, il_ite(z, il_u32(1 << M68K_MACSR_Z), il_u32(0)))
	flags = il_logor(flags, il_ite(src_pav, il_u32(u64(1 << M68K_MACSR_V | pav_dst)), il_u32(0)))
	if emac {
		int_ev := il_ite(
			m68k_macsr_signed(),
			il_inv(il_or(il_is_zero(il_varl("bits_47_31")), il_eq(il_varl("bits_47_31"), il_u32(0x1ffff)))),
			il_non_zero(il_varl("ext16")),
		)
		frac_ev := il_inv(il_or(il_is_zero(il_varl("bits_47_39")), il_eq(il_varl("bits_47_39"), il_u32(0x1ff))))
		flags = il_logor(
			flags,
			il_ite(il_ite(m68k_macsr_flag(M68K_MACSR_FI), frac_ev, int_ev), il_u32(1 << M68K_MACSR_EV), il_u32(0)),
		)
	}
	return il_setg("macsr", flags)
}

m68k_lift_move_acc_to_acc :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 ||
	   !m68k_op_is_acc_reg(&ctx.detail.operands[0]) ||
	   !m68k_op_is_acc_reg(&ctx.detail.operands[1]) {
		return nil
	}
	src := ctx.detail.operands[0].reg
	dst := ctx.detail.operands[1].reg
	src_index := m68k_mac_acc_index(src)
	dst_index := m68k_mac_acc_index(dst)
	if src_index < 0 || dst_index < 0 {
		return nil
	}
	ext16 := m68k_mac_acc_ext16(ctx, src_index)
	if ext16 == nil {
		return nil
	}
	seq := il_seq(
		il_setl("src", m68k_read_reg_sized(ctx, src, 32)),
		il_setl("ext16", ext16),
		il_setl("ext_hi", il_shiftr0(il_unsigned(32, il_varl("ext16")), il_u8(8))),
		il_setl(
			"bits_47_31",
			il_logor(
				il_shiftl0(il_unsigned(32, il_varl("ext16")), il_u8(1)),
				il_bool_to_bv(il_msb(il_varl("src")), 32),
			),
		),
		il_setl(
			"bits_47_39",
			il_logor(il_shiftl0(il_varl("ext_hi"), il_u8(1)), il_bool_to_bv(il_msb(il_varl("src")), 32)),
		),
	)
	write_acc := m68k_write_reg_sized(ctx, dst, 32, il_varl("src"))
	write_ext := m68k_mac_write_ext16(ctx, dst_index)
	if write_acc == nil || write_ext == nil {
		il.rz_il_op_effect_free(seq)
		il.rz_il_op_effect_free(write_acc)
		il.rz_il_op_effect_free(write_ext)
		return nil
	}
	return il_seq(seq, write_acc, write_ext, m68k_mac_update_macsr_acc_copy(ctx.mode, src_index, dst_index))
}

m68k_lift_move_to_acc :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 || !m68k_op_is_acc_reg(&ctx.detail.operands[1]) {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := ctx.detail.operands[1].reg
	acc_index := m68k_mac_acc_index(dst)
	if acc_index < 0 {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", src, 32, &seq) {
		return nil
	}
	if !m68k_mode_has_emac(ctx.mode) {
		// CFPRM 5-10: loading the original 32-bit ACC updates N/Z and
		// clears V, without accessing EMAC extension or PAV registers.
		clear: u32 = 1 << M68K_MACSR_N | 1 << M68K_MACSR_Z | 1 << M68K_MACSR_V
		flags := il_logand(il_varg("macsr"), il_u32(u64(~clear)))
		flags = il_logor(flags, il_ite(il_msb(il_varl("src")), il_u32(1 << M68K_MACSR_N), il_u32(0)))
		flags = il_logor(flags, il_ite(il_is_zero(il_varl("src")), il_u32(1 << M68K_MACSR_Z), il_u32(0)))
		return il_seq(seq, m68k_write_reg_sized(ctx, dst, 32, il_varl("src")), il_setg("macsr", flags))
	}
	signed_ext := il_ite(il_msb(il_varl("src")), il_u32(0xffff), il_u32(0))
	frac_ext := il_ite(il_msb(il_varl("src")), il_u32(0xff00), il_u32(0))
	seq = il_seq(
		seq,
		il_setl(
			"ext16",
			il_ite(m68k_macsr_flag(M68K_MACSR_FI), frac_ext, il_ite(m68k_macsr_signed(), signed_ext, il_u32(0))),
		),
	)
	write_acc := m68k_write_reg_sized(ctx, dst, 32, il_varl("src"))
	write_ext := m68k_mac_write_ext16(ctx, acc_index)
	if write_acc == nil || write_ext == nil {
		il.rz_il_op_effect_free(seq)
		il.rz_il_op_effect_free(write_acc)
		il.rz_il_op_effect_free(write_ext)
		return nil
	}
	pav := u32(1) << u32(M68K_MACSR_PAV0 + acc_index)
	clear := 1 << M68K_MACSR_N | 1 << M68K_MACSR_Z | 1 << M68K_MACSR_V | 1 << M68K_MACSR_EV | pav
	n := il_non_zero(il_logand(il_varl("ext16"), il_u32(0x8000)))
	z := il_and(il_is_zero(il_varl("src")), il_is_zero(il_varl("ext16")))
	flags := il_logand(il_varg("macsr"), il_u32(u64(~clear)))
	flags = il_logor(flags, il_ite(n, il_u32(1 << M68K_MACSR_N), il_u32(0)))
	flags = il_logor(flags, il_ite(z, il_u32(1 << M68K_MACSR_Z), il_u32(0)))
	return il_seq(seq, write_acc, write_ext, il_setg("macsr", flags))
}

m68k_mac_op_is_accext :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op != nil &&
		op.type == cs.M68K_OP_REG &&
		(op.reg == cs.M68K_REG_ACCEXT01 || op.reg == cs.M68K_REG_ACCEXT23)
}

m68k_lift_move_accext :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	if dst.type != cs.M68K_OP_REG {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", src, 32, &seq) {
		return nil
	}
	write := m68k_write_reg_sized(ctx, dst.reg, 32, il_varl("src"))
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	return il_seq(seq, write)
}

m68k_mac_op_is_mask :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op != nil && op.type == cs.M68K_OP_REG && op.reg == cs.M68K_REG_MASK
}

m68k_lift_move_mask :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	if dst.type != cs.M68K_OP_REG {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", src, 32, &seq) {
		return nil
	}
	seq = il_seq(seq, il_setl("masked", il_logor(il_logand(il_varl("src"), il_u32(0xffff)), il_u32(0xffff0000))))
	write := m68k_write_reg_sized(ctx, dst.reg, 32, il_varl("masked"))
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	return il_seq(seq, write)
}

m68k_mac_op_is_macsr :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op != nil && op.type == cs.M68K_OP_REG && op.reg == cs.M68K_REG_MACSR
}

@(private = "file")
m68k_macsr_visible_mask :: proc "contextless" (mode: cs.cs_mode) -> u32 {
	// CFPRM MOVE from MACSR: EMAC clears Rx[31:12]; original MAC clears Rx[31:8].
	return 0xfff if m68k_mode_has_emac(mode) else 0xff
}

m68k_lift_move_macsr :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	if dst.type != cs.M68K_OP_REG {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", src, 32, &seq) {
		return nil
	}
	seq = il_seq(seq, il_setl("vis", il_logand(il_varl("src"), il_u32(u64(m68k_macsr_visible_mask(ctx.mode))))))
	write := m68k_write_reg_sized(ctx, dst.reg, 32, il_varl("vis"))
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	return il_seq(seq, write)
}

m68k_mac_op_is_ccr :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op != nil && op.type == cs.M68K_OP_REG && op.reg == cs.M68K_REG_CCR
}

m68k_lift_move_macsr_to_ccr :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	seq := il_setl("macsr_src", il_varg("macsr"))
	ccr := il_u8(0)
	ccr = m68k_ccr_with_flag(
		ccr,
		M68K_CCR_N,
		il_non_zero(il_logand(il_varl("macsr_src"), il_u32(1 << M68K_MACSR_N))),
	)
	ccr = m68k_ccr_with_flag(
		ccr,
		M68K_CCR_Z,
		il_non_zero(il_logand(il_varl("macsr_src"), il_u32(1 << M68K_MACSR_Z))),
	)
	ccr = m68k_ccr_with_flag(
		ccr,
		M68K_CCR_V,
		il_non_zero(il_logand(il_varl("macsr_src"), il_u32(1 << M68K_MACSR_V))),
	)
	if m68k_mode_has_emac(ctx.mode) {
		ccr = m68k_ccr_with_flag(
			ccr,
			M68K_CCR_C,
			il_non_zero(il_logand(il_varl("macsr_src"), il_u32(1 << M68K_MACSR_EV))),
		)
	} else {
		ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, il_false())
	}
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_X, il_false())
	return il_seq(seq, m68k_set_ccr_from_value(ccr))
}

m68k_lift_movclr :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_REG || ctx.detail.operands[1].type != cs.M68K_OP_REG {
		return nil
	}
	acc := ctx.detail.operands[0].reg
	dst := ctx.detail.operands[1].reg

	acc_index := m68k_mac_acc_index(acc)
	if acc_index < 0 {
		return nil
	}
	pav := u32(1) << u32(M68K_MACSR_PAV0 + acc_index)
	seq := m68k_mac_bind_acc_store(ctx, acc, acc_index)
	if seq == nil {
		return nil
	}
	write_dst := m68k_write_reg_sized(ctx, dst, 32, il_varl("stored"))
	write_acc := m68k_write_reg_sized(ctx, acc, 32, il_u32(0))
	write_ext := m68k_mac_clear_extension(ctx, acc_index)
	if write_dst == nil || write_acc == nil || write_ext == nil {
		il.rz_il_op_effect_free(seq)
		il.rz_il_op_effect_free(write_dst)
		il.rz_il_op_effect_free(write_acc)
		il.rz_il_op_effect_free(write_ext)
		return nil
	}
	return il_seq(
		seq,
		write_dst,
		write_acc,
		write_ext,
		il_setg("macsr", il_logand(il_varg("macsr"), il_u32(u64(~pav)))),
	)
}

@(private = "file")
m68k_macsr_signed :: proc "contextless" () -> ^il.Pure {
	// ColdFire PRM integer mode: S/U=0 signed, S/U=1 unsigned.
	// QEMU treats MACSR_SU the other way around; do not follow QEMU.
	return il_is_zero(il_logand(il_varg("macsr"), il_u32(1 << M68K_MACSR_SU)))
}

@(private = "file")
m68k_mac_mode_signed :: proc "contextless" () -> ^il.Pure {
	// Fractional operands are always two's-complement signed. In fractional
	// mode S/U selects the store width rather than operand signedness.
	return il_or(m68k_macsr_flag(M68K_MACSR_FI), m68k_macsr_signed())
}

@(private = "file")
m68k_mac_read_reg_part :: proc "contextless" (ctx: ^M68k_Lifter, op: ^cs.cs_m68k_op, bits: u32) -> ^il.Pure {
	if !m68k_op_is_gpr(op) {
		return nil
	}
	value := m68k_read_reg_sized(ctx, op.reg, 32)
	if value == nil {
		return nil
	}
	if bits == 16 {
		upper := op.flags & cs.M68K_OP_FLAG_REG_UPPER != 0
		fractional_half: ^il.Pure
		if upper {
			fractional_half = il_logand(il_dup(value), il_u32(0xffff0000))
		} else {
			fractional_half = il_shiftl0(il_dup(value), il_u8(16))
		}
		value = il_shiftr0(value, il_u8(16)) if upper else value
		value = il_unsigned(16, value)
		unsigned_half := il_dup(value)
		integer_half := il_ite(m68k_macsr_signed(), il_signed(32, value), il_unsigned(32, unsigned_half))
		return il_ite(m68k_macsr_flag(M68K_MACSR_FI), fractional_half, integer_half)
	}
	return value
}

@(private = "file")
m68k_mac_local_out_of_range :: proc "contextless" (local: cstring, bits: u32) -> ^il.Pure {
	return il_ite(
		m68k_mac_mode_signed(),
		il_ne(il_signed(80, il_signed(bits, il_varl(local))), il_varl(local)),
		il_non_zero(il_shiftr0(il_varl(local), il_u8(u64(bits)))),
	)
}

@(private = "file")
m68k_mac_bind_product :: proc "contextless" (mode: cs.cs_mode, shift: ^cs.cs_m68k_op) -> ^il.Effect {
	emac := m68k_mode_has_emac(mode)
	shift_left := shift != nil && shift.flags & cs.M68K_OP_FLAG_SHIFT_LEFT != 0
	product_bits: u32 = 40 if emac else 32
	// The EMAC extends the 40-bit product to 48 bits before it is scaled, and
	// (-1) * (-1) is +1 there. One additional bit holds both results.
	result_bits := product_bits + 1 if emac else product_bits
	// The product of two 1.31 fractions has two sign bits. The accumulator is
	// aligned with the product after it is shifted left by one.
	fractional_shift := 63 - product_bits
	remainder_mask := u64(1) << fractional_shift - 1
	halfway := u64(1) << (fractional_shift - 1)

	seq := il_setl(
		"prod_wide",
		il_ite(
			m68k_mac_mode_signed(),
			il_mul(il_signed(80, il_varl("src0")), il_signed(80, il_varl("src1"))),
			il_mul(il_unsigned(80, il_varl("src0")), il_unsigned(80, il_varl("src1"))),
		),
	)
	scaled := il_varl("prod_wide")
	if emac {
		scaled = il_ite(
			m68k_macsr_signed(),
			il_signed(80, il_unsigned(product_bits, scaled)),
			il_unsigned(80, il_unsigned(product_bits, il_dup(scaled))),
		)
	}
	if shift != nil {
		if shift_left {
			scaled = il_shiftl0(scaled, il_u8(1))
		} else {
			scaled = il_ite(
				m68k_mac_mode_signed(),
				il_shiftra(il_dup(scaled), il_u8(1)),
				il_shiftr0(scaled, il_u8(1)),
			)
		}
	}
	seq = il_seq(seq, il_setl("prod_scaled", scaled))
	// The CFPRM specifies that the encoded scale factor is ignored for
	// fractional operands, so truncation and rounding use prod_wide.
	fractional_truncated := il_shiftr0(il_varl("prod_wide"), il_u8(u64(fractional_shift)))
	remainder := il_logand(il_varl("prod_wide"), il_un(80, remainder_mask))
	round_fractional := il_and(
		m68k_macsr_flag(M68K_MACSR_RT),
		il_or(
			il_ugt(il_dup(remainder), il_un(80, halfway)),
			il_and(
				il_eq(remainder, il_un(80, halfway)),
				il_non_zero(il_logand(il_dup(fractional_truncated), il_un(80, 1))),
			),
		),
	)
	fractional_product := il_signed(
		64,
		il_unsigned(
			result_bits,
			il_add(fractional_truncated, il_ite(round_fractional, il_un(80, 1), il_un(80, 0))),
		),
	)
	integer_product_bits := il_unsigned(result_bits, il_varl("prod_scaled"))
	integer_product := il_ite(
		m68k_macsr_signed(),
		il_signed(64, il_dup(integer_product_bits)),
		il_unsigned(64, integer_product_bits),
	)
	// The unscaled product has to fit. Only the 32-bit MAC also checks the bit
	// which is lost by a left shift.
	checked: cstring = "prod_scaled" if !emac && shift_left else "prod_wide"
	return il_seq(
		seq,
		il_setl("prod", il_ite(m68k_macsr_flag(M68K_MACSR_FI), fractional_product, integer_product)),
		il_setl(
			"prod_overflow",
			il_ite(
				m68k_macsr_flag(M68K_MACSR_FI),
				il_u32(0),
				il_ite(m68k_mac_local_out_of_range(checked, product_bits), il_u32(1), il_u32(0)),
			),
		),
	)
}

@(private = "file")
m68k_mac_bind_acc :: proc "contextless" (
	ctx: ^M68k_Lifter,
	acc_reg: cs.m68k_reg,
	acc_index: i32,
) -> ^il.Effect {
	acc := m68k_read_reg_sized(ctx, acc_reg, 32)
	if acc == nil {
		return nil
	}
	if !m68k_mode_has_emac(ctx.mode) {
		return il_seq(
			il_setl("acc_full", acc),
			il_setl(
				"acc",
				il_ite(
					m68k_mac_mode_signed(),
					il_signed(64, il_varl("acc_full")),
					il_unsigned(64, il_varl("acc_full")),
				),
			),
		)
	}
	ext := m68k_mac_acc_ext16(ctx, acc_index)
	if ext == nil {
		il.rz_il_op_pure_free(acc)
		return nil
	}
	fractional := il_logor(
		il_shiftl0(il_unsigned(48, il_shiftr0(il_varl("acc_ext"), il_u8(8))), il_u8(40)),
		il_logor(
			il_shiftl0(il_unsigned(48, il_varl("acc_word")), il_u8(8)),
			il_unsigned(48, il_logand(il_varl("acc_ext"), il_u16(0xff))),
		),
	)
	integer := il_logor(
		il_shiftl0(il_unsigned(48, il_varl("acc_ext")), il_u8(32)),
		il_unsigned(48, il_varl("acc_word")),
	)
	return il_seq(
		il_setl("acc_word", acc),
		il_setl("acc_ext", ext),
		il_setl("acc_full", il_ite(m68k_macsr_flag(M68K_MACSR_FI), fractional, integer)),
		il_setl(
			"acc",
			il_ite(
				m68k_mac_mode_signed(),
				il_signed(64, il_varl("acc_full")),
				il_unsigned(64, il_varl("acc_full")),
			),
		),
	)
}

@(private = "file")
m68k_mac_accumulate_result :: proc "contextless" (subtract: bool) -> ^il.Pure {
	signed_result: ^il.Pure
	if subtract {
		signed_result = il_sub(il_signed(80, il_varl("acc")), il_signed(80, il_varl("prod")))
	} else {
		signed_result = il_add(il_signed(80, il_varl("acc")), il_signed(80, il_varl("prod")))
	}
	unsigned_result: ^il.Pure
	if subtract {
		unsigned_result = il_sub(il_unsigned(80, il_varl("acc")), il_unsigned(80, il_varl("prod")))
	} else {
		unsigned_result = il_add(il_unsigned(80, il_varl("acc")), il_unsigned(80, il_varl("prod")))
	}
	return il_ite(m68k_mac_mode_signed(), signed_result, unsigned_result)
}

@(private = "file")
m68k_mac_operation_overflow :: proc "contextless" (mode: cs.cs_mode) -> ^il.Pure {
	return il_or(
		il_non_zero(il_varl("prod_overflow")),
		m68k_mac_local_out_of_range("res_wide", 48 if m68k_mode_has_emac(mode) else 32),
	)
}

@(private = "file")
m68k_mac_extension_overflow :: proc "contextless" () -> ^il.Pure {
	return il_ite(
		m68k_macsr_flag(M68K_MACSR_FI),
		m68k_mac_local_out_of_range("res_value", 40),
		m68k_mac_local_out_of_range("res_value", 32),
	)
}

// An accumulator has overflowed before, so saturation mode does not change it
// until its overflow flag is cleared (CFPRM, MACSR[OMC]).
@(private = "file")
m68k_mac_is_saturated :: proc "contextless" (mode: cs.cs_mode, acc_index: i32) -> ^il.Pure {
	bit := u32(M68K_MACSR_PAV0 + acc_index if m68k_mode_has_emac(mode) else M68K_MACSR_V)
	return il_and(m68k_macsr_flag(M68K_MACSR_OMC), m68k_macsr_flag(bit))
}

@(private = "file")
m68k_mac_saturation_value :: proc "contextless" (mode: cs.cs_mode, subtract: bool) -> ^il.Pure {
	emac := m68k_mode_has_emac(mode)
	bits: u32 = 48 if emac else 32
	// A product which does not fit has the sign of the unreduced product, the
	// operation decides if it moves the accumulator up or down.
	product_down := il_inv(il_msb(il_varl("prod_wide"))) if subtract else il_msb(il_varl("prod_wide"))
	down := il_ite(il_non_zero(il_varl("prod_overflow")), product_down, il_msb(il_varl("res_wide")))
	signed_value := il_ite(
		il_dup(down),
		il_un(bits, 0xffff80000000 if emac else 0x80000000),
		il_un(bits, 0x7fffffff),
	)
	fractional_value := il_ite(
		down,
		il_un(bits, 0xff8000000000 if emac else 0x80000000),
		il_un(bits, 0x007fffffff00 if emac else 0x7fffffff),
	)
	unsigned_value := il_un(bits, 0 if subtract else 0xffffffffffff if emac else 0xffffffff)
	return il_ite(
		m68k_macsr_flag(M68K_MACSR_FI),
		fractional_value,
		il_ite(m68k_macsr_signed(), signed_value, unsigned_value),
	)
}

@(private = "file")
m68k_mac_bind_result :: proc "contextless" (mode: cs.cs_mode, acc_index: i32, subtract: bool) -> ^il.Effect {
	bits: u32 = 48 if m68k_mode_has_emac(mode) else 32
	limited := il_ite(
		il_and(m68k_macsr_flag(M68K_MACSR_OMC), il_non_zero(il_varl("overflow"))),
		m68k_mac_saturation_value(mode, subtract),
		il_unsigned(bits, il_varl("res_wide")),
	)
	bind_full := il_seq(
		il_setl("overflow", il_bool_to_bv(m68k_mac_operation_overflow(mode), 32)),
		il_setl("res_full", il_ite(m68k_mac_is_saturated(mode, acc_index), il_varl("acc_full"), limited)),
		il_setl(
			"res_value",
			il_ite(
				m68k_mac_mode_signed(),
				il_signed(80, il_varl("res_full")),
				il_unsigned(80, il_varl("res_full")),
			),
		),
	)
	if !m68k_mode_has_emac(mode) {
		return il_seq(bind_full, il_setl("res", il_varl("res_full")))
	}
	fractional_ext := il_logor(
		il_shiftl0(il_unsigned(16, il_shiftr0(il_varl("res_full"), il_u8(40))), il_u8(8)),
		il_unsigned(16, il_logand(il_varl("res_full"), il_un(48, 0xff))),
	)
	integer_ext := il_unsigned(16, il_shiftr0(il_varl("res_full"), il_u8(32)))
	fractional_acc := il_unsigned(32, il_shiftr0(il_varl("res_full"), il_u8(8)))
	integer_acc := il_unsigned(32, il_varl("res_full"))
	return il_seq(
		bind_full,
		il_setl("res", il_ite(m68k_macsr_flag(M68K_MACSR_FI), fractional_acc, integer_acc)),
		il_setl("ext16", il_ite(m68k_macsr_flag(M68K_MACSR_FI), fractional_ext, integer_ext)),
	)
}

@(private = "file")
m68k_mac_write_result :: proc "contextless" (
	ctx: ^M68k_Lifter,
	acc_reg: cs.m68k_reg,
	acc_index: i32,
) -> ^il.Effect {
	write_acc := m68k_write_reg_sized(ctx, acc_reg, 32, il_varl("res"))
	if write_acc == nil {
		return nil
	}
	if !m68k_mode_has_emac(ctx.mode) {
		return write_acc
	}
	write_ext := m68k_mac_write_ext16(ctx, acc_index)
	if write_ext == nil {
		il.rz_il_op_effect_free(write_acc)
		return nil
	}
	return il_seq(write_acc, write_ext)
}

@(private = "file")
m68k_mac_update_macsr :: proc "contextless" (mode: cs.cs_mode, acc_index: i32) -> ^il.Effect {
	emac := m68k_mode_has_emac(mode)
	// CFPRM 5-2/5-13: original MAC V is sticky, unlike EMAC V.
	clear: u32 = 1 << M68K_MACSR_N | 1 << M68K_MACSR_Z
	if emac {
		clear |= 1 << M68K_MACSR_V | 1 << M68K_MACSR_EV
	}
	overflow := il_non_zero(il_varl("overflow"))
	flags := il_logand(il_varg("macsr"), il_u32(u64(~clear)))
	flags = il_logor(flags, il_ite(il_msb(il_varl("res_full")), il_u32(1 << M68K_MACSR_N), il_u32(0)))
	flags = il_logor(flags, il_ite(il_is_zero(il_varl("res_full")), il_u32(1 << M68K_MACSR_Z), il_u32(0)))
	if emac {
		pav := u32(1) << u32(M68K_MACSR_PAV0 + acc_index)
		past_overflow := il_non_zero(il_logand(il_varg("macsr"), il_u32(u64(pav))))
		flags = il_logor(
			flags,
			il_ite(il_or(il_dup(overflow), past_overflow), il_u32(1 << M68K_MACSR_V), il_u32(0)),
		)
		flags = il_logor(flags, il_ite(m68k_mac_extension_overflow(), il_u32(1 << M68K_MACSR_EV), il_u32(0)))
		flags = il_logor(flags, il_ite(overflow, il_u32(u64(pav)), il_u32(0)))
	} else {
		flags = il_logor(flags, il_ite(overflow, il_u32(1 << M68K_MACSR_V), il_u32(0)))
	}
	return il_setg("macsr", flags)
}

// CFPRM MAAAC/MASAC/MSAAC/MSSAC: N/Z/V/EV come from the secondary
// accumulator. V is also set when PAVw was already set. PAVx and PAVw
// are set on overflow of that destination and otherwise left alone.
@(private = "file")
m68k_mac_update_macsr_dual :: proc "contextless" (
	mode: cs.cs_mode,
	first_index, second_index: i32,
) -> ^il.Effect {
	emac := m68k_mode_has_emac(mode)
	clear: u32 = 1 << M68K_MACSR_N | 1 << M68K_MACSR_Z | 1 << M68K_MACSR_V
	if emac {
		clear |= 1 << M68K_MACSR_EV
	}
	pav_first := u32(1) << u32(M68K_MACSR_PAV0 + first_index)
	pav_second := u32(1) << u32(M68K_MACSR_PAV0 + second_index)
	v := il_or(
		il_non_zero(il_varl("ov_second")),
		il_non_zero(il_logand(il_varg("macsr"), il_u32(u64(pav_second)))),
	)
	flags := il_logand(il_varg("macsr"), il_u32(u64(~clear)))
	flags = il_logor(flags, il_ite(il_msb(il_varl("res_full")), il_u32(1 << M68K_MACSR_N), il_u32(0)))
	flags = il_logor(flags, il_ite(il_is_zero(il_varl("res_full")), il_u32(1 << M68K_MACSR_Z), il_u32(0)))
	flags = il_logor(flags, il_ite(v, il_u32(1 << M68K_MACSR_V), il_u32(0)))
	if emac {
		flags = il_logor(flags, il_ite(il_non_zero(il_varl("ev_second")), il_u32(1 << M68K_MACSR_EV), il_u32(0)))
	}
	flags = il_logor(flags, il_ite(il_non_zero(il_varl("ov_first")), il_u32(u64(pav_first)), il_u32(0)))
	flags = il_logor(flags, il_ite(il_non_zero(il_varl("ov_second")), il_u32(u64(pav_second)), il_u32(0)))
	return il_setg("macsr", flags)
}

@(private = "file")
m68k_mac_memory_update :: proc "contextless" (
	ctx: ^M68k_Lifter,
	seq: ^il.Effect,
	mem, reg: ^cs.cs_m68k_op,
) -> ^il.Effect {
	if mem == nil || reg == nil || !m68k_op_is_gpr(reg) {
		return seq
	}
	if ctx.insn.size < 4 {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	// CFPRM MAC/MSAC with load: extension bit 5 enables MASK for the
	// longword load address only. Address writeback uses the unmasked EA.
	use_mask := ctx.insn.bytes[3] & (1 << 5) != 0
	ea := m68k_effective_addr(ctx, mem, 32)
	if ea.addr == nil {
		m68k_ea_fini(&ea)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	write := m68k_write_reg_sized(ctx, reg.reg, 32, il_varl("mem_load"))
	if write == nil {
		m68k_ea_fini(&ea)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	// A parallel load may overwrite its own address register. Base the
	// postincrement on the captured, unmasked EA, not the loaded value.
	if mem.address_mode == cs.M68K_AM_REGI_ADDR_POST_INC {
		il.rz_il_op_effect_free(ea.post)
		ea.post = m68k_write_reg_sized(ctx, m68k_op_base_reg(mem), 32, il_add(il_varl("mac_ea"), il_u32(4)))
	}
	addr := il_varl("mac_ea")
	if use_mask {
		addr = il_logand(addr, il_varg("mask"))
	}
	access := m68k_effect_pre_post(
		ea.pre,
		il_seq(
			il_setl("mac_ea", il_unsigned(32, ea.addr)),
			il_setl("mem_addr", addr),
			il_setl("mem_load", il_loadw(32, il_varl("mem_addr"))),
			write,
		),
		ea.post,
	)
	return m68k_then(seq, access)
}

m68k_lift_mac_msac :: proc "contextless" (ctx: ^M68k_Lifter, subtract: bool) -> ^il.Effect {
	if ctx.detail.op_count < 3 {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 16 && bits != 32 {
		return nil
	}
	src0 := &ctx.detail.operands[0]
	src1 := &ctx.detail.operands[1]
	acc_op := &ctx.detail.operands[i32(ctx.detail.op_count) - 1]
	if !m68k_op_is_acc_reg(acc_op) {
		return nil
	}
	acc_index := m68k_mac_acc_index(acc_op.reg)
	if acc_index < 0 {
		return nil
	}
	src0_value := m68k_mac_read_reg_part(ctx, src0, bits)
	src1_value := m68k_mac_read_reg_part(ctx, src1, bits)
	if src0_value == nil || src1_value == nil {
		il.rz_il_op_pure_free(src0_value)
		il.rz_il_op_pure_free(src1_value)
		return nil
	}

	shift: ^cs.cs_m68k_op
	mem: ^cs.cs_m68k_op
	update_reg: ^cs.cs_m68k_op
	for i: u8 = 2; i32(i) + 1 < i32(ctx.detail.op_count); i += 1 {
		op := &ctx.detail.operands[i]
		if op.type == cs.M68K_OP_SHIFT {
			shift = op
		} else if op.type == cs.M68K_OP_MEM {
			mem = op
			if i32(i) + 1 < i32(ctx.detail.op_count) - 1 {
				update_reg = &ctx.detail.operands[i32(i) + 1]
			}
		}
	}

	bind_acc := m68k_mac_bind_acc(ctx, acc_op.reg, acc_index)
	if bind_acc == nil {
		il.rz_il_op_pure_free(src0_value)
		il.rz_il_op_pure_free(src1_value)
		return nil
	}
	seq := il_seq(
		il_setl("src0", src0_value),
		il_setl("src1", src1_value),
		bind_acc,
		m68k_mac_bind_product(ctx.mode, shift),
		il_setl("res_wide", m68k_mac_accumulate_result(subtract)),
		m68k_mac_bind_result(ctx.mode, acc_index, subtract),
	)
	write_result := m68k_mac_write_result(ctx, acc_op.reg, acc_index)
	if write_result == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write_result, m68k_mac_update_macsr(ctx.mode, acc_index))
	return m68k_mac_memory_update(ctx, seq, mem, update_reg)
}

@(private = "file")
m68k_mac_dual_acc_write :: proc "contextless" (
	ctx: ^M68k_Lifter,
	seq: ^il.Effect,
	acc_op: ^cs.cs_m68k_op,
	subtract: bool,
	overflow_local, extension_overflow_local: cstring,
) -> ^il.Effect {
	seq := seq
	if !m68k_op_is_acc_reg(acc_op) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	acc_index := m68k_mac_acc_index(acc_op.reg)
	if acc_index < 0 {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	bind_acc := m68k_mac_bind_acc(ctx, acc_op.reg, acc_index)
	if bind_acc == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(
		seq,
		bind_acc,
		il_setl("res_wide", m68k_mac_accumulate_result(subtract)),
		m68k_mac_bind_result(ctx.mode, acc_index, subtract),
	)
	write_result := m68k_mac_write_result(ctx, acc_op.reg, acc_index)
	if write_result == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	return il_seq(
		seq,
		write_result,
		il_setl(overflow_local, il_varl("overflow")),
		il_setl(extension_overflow_local, il_ite(m68k_mac_extension_overflow(), il_u32(1), il_u32(0))),
	)
}

m68k_lift_mac_dual_acc :: proc "contextless" (
	ctx: ^M68k_Lifter,
	subtract_first, subtract_second: bool,
) -> ^il.Effect {
	if ctx.detail.op_count < 4 {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 16 && bits != 32 {
		return nil
	}
	src0 := &ctx.detail.operands[0]
	src1 := &ctx.detail.operands[1]
	acc0 := &ctx.detail.operands[i32(ctx.detail.op_count) - 2]
	acc1 := &ctx.detail.operands[i32(ctx.detail.op_count) - 1]
	if !m68k_op_is_acc_reg(acc0) || !m68k_op_is_acc_reg(acc1) {
		return nil
	}
	first_index := m68k_mac_acc_index(acc0.reg)
	second_index := m68k_mac_acc_index(acc1.reg)
	if first_index < 0 || second_index < 0 {
		return nil
	}
	src0_value := m68k_mac_read_reg_part(ctx, src0, bits)
	src1_value := m68k_mac_read_reg_part(ctx, src1, bits)
	if src0_value == nil || src1_value == nil {
		il.rz_il_op_pure_free(src0_value)
		il.rz_il_op_pure_free(src1_value)
		return nil
	}

	shift: ^cs.cs_m68k_op
	for i: u8 = 2; i32(i) + 2 < i32(ctx.detail.op_count); i += 1 {
		op := &ctx.detail.operands[i]
		if op.type == cs.M68K_OP_SHIFT {
			shift = op
		} else {
			il.rz_il_op_pure_free(src0_value)
			il.rz_il_op_pure_free(src1_value)
			return nil
		}
	}

	seq := il_seq(
		il_setl("src0", src0_value),
		il_setl("src1", src1_value),
		m68k_mac_bind_product(ctx.mode, shift),
	)
	seq = m68k_mac_dual_acc_write(ctx, seq, acc0, subtract_first, "ov_first", "ev_first")
	if seq == nil {
		return nil
	}
	seq = m68k_mac_dual_acc_write(ctx, seq, acc1, subtract_second, "ov_second", "ev_second")
	if seq == nil {
		return nil
	}
	return il_seq(seq, m68k_mac_update_macsr_dual(ctx.mode, first_index, second_index))
}
