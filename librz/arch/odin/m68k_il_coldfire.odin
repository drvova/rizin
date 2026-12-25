// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of the instructions of the ColdFire which the 68000 family does not have
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
M68k_Debug_Operation :: enum u32 {
	Data,
	Debug,
}

@(private = "file")
M68k_Coprocessor_Operation :: enum u32 {
	Nop,
	Branch,
	Load,
	Store,
}

m68k_lift_mvs_mvz :: proc "contextless" (ctx: ^M68k_Lifter, sign_extend: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[1]) {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 8 && bits != 16 {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", &ctx.detail.operands[0], bits, &seq) {
		return nil
	}
	seq = il_seq(
		seq,
		il_setl("res", il_signed(32, il_varl("src")) if sign_extend else il_unsigned(32, il_varl("src"))),
		m68k_write_reg_sized(ctx, ctx.detail.operands[1].reg, 32, il_varl("res")),
	)
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), 32, il_false(), il_false(), nil))
}

m68k_lift_coldfire_debug_transfer :: proc "contextless" (ctx: ^M68k_Lifter, bits: u32) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if !m68k_op_is_mem_addr(&ctx.detail.operands[0]) {
		return nil
	}
	op := &ctx.detail.operands[0]
	if op.type == cs.M68K_OP_MEM && op.address_mode == cs.M68K_AM_NONE {
		return nil
	}
	ea := m68k_effective_addr(ctx, op, bits)
	if ea.addr == nil {
		return nil
	}
	seq := m68k_effect_pre_post(
		ea.pre,
		il_seq(
			il_setl("debug_addr", il_unsigned(M68K_ADDR_BITS, ea.addr)),
			il_setl("debug_data", il_loadw(bits, il_varl("debug_addr"))),
		),
		ea.post,
	)
	seq = il_seq(
		seq,
		il_setl(
			"debug_op",
			il_u32(
				u64(M68k_Debug_Operation.Debug if ctx.insn.id == cs.M68K_INS_WDEBUG else M68k_Debug_Operation.Data),
			),
		),
		il_setl("debug_bits", il_u32(u64(bits))),
	)
	return il_seq(seq, m68k_label("m68k_debug"))
}

@(private = "file")
m68k_coprocessor_number :: proc "contextless" (ctx: ^M68k_Lifter, cp_num: ^u32) -> bool {
	switch ctx.insn.id {
	case cs.M68K_INS_CP0BCBUSY ..= cs.M68K_INS_CP0ST:
		cp_num^ = 0
		return true
	case cs.M68K_INS_CP1BCBUSY ..= cs.M68K_INS_CP1ST:
		cp_num^ = 1
		return true
	case:
		return false
	}
}

@(private = "file")
m68k_coprocessor_operation :: proc "contextless" (insn_id: u32, op: ^M68k_Coprocessor_Operation) -> bool {
	switch insn_id {
	case cs.M68K_INS_CP0NOP, cs.M68K_INS_CP1NOP:
		op^ = .Nop
		return true
	case cs.M68K_INS_CP0BCBUSY, cs.M68K_INS_CP1BCBUSY:
		op^ = .Branch
		return true
	case cs.M68K_INS_CP0LD, cs.M68K_INS_CP1LD:
		op^ = .Load
		return true
	case cs.M68K_INS_CP0ST, cs.M68K_INS_CP1ST:
		op^ = .Store
		return true
	case:
		return false
	}
}

@(private = "file")
m68k_append_coprocessor_common :: proc "contextless" (ctx: ^M68k_Lifter, seq: ^il.Effect) -> ^il.Effect {
	seq := seq
	cp_num: u32
	if m68k_coprocessor_number(ctx, &cp_num) {
		seq = m68k_then(seq, il_setl("cp_num", il_u32(u64(cp_num))))
	}
	cp_op: M68k_Coprocessor_Operation = .Nop
	if m68k_coprocessor_operation(ctx.insn.id, &cp_op) {
		seq = m68k_then(seq, il_setl("cp_op", il_u32(u64(cp_op))))
	}
	return seq
}

@(private = "file")
m68k_coprocessor_transfer_is_store :: proc "contextless" (ctx: ^M68k_Lifter) -> bool {
	switch ctx.insn.id {
	case cs.M68K_INS_CP0ST, cs.M68K_INS_CP1ST:
		return true
	case:
		return false
	}
}

@(private = "file")
m68k_append_coprocessor_transfer_metadata :: proc "contextless" (
	ctx: ^M68k_Lifter,
	seq: ^il.Effect,
	bits: u32,
) -> ^il.Effect {
	seq := seq
	seq = m68k_append_coprocessor_common(ctx, seq)
	seq = m68k_then(seq, il_setl("cp_store", il_u32(1 if m68k_coprocessor_transfer_is_store(ctx) else 0)))
	seq = il_seq(seq, il_setl("cp_bits", il_u32(u64(bits))))
	if ctx.detail.op_count > 2 && ctx.detail.operands[2].type == cs.M68K_OP_IMM {
		seq = il_seq(seq, il_setl("cp_selector", il_u32(ctx.detail.operands[2].imm)))
	}
	if ctx.detail.op_count > 3 && ctx.detail.operands[3].type == cs.M68K_OP_IMM {
		seq = il_seq(seq, il_setl("cp_extension", il_u32(ctx.detail.operands[3].imm)))
	}
	return seq
}

@(private = "file")
m68k_lift_coprocessor_load_transfer :: proc "contextless" (ctx: ^M68k_Lifter, bits: u32) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return m68k_label("m68k_coprocessor")
	}

	src := &ctx.detail.operands[0]
	seq: ^il.Effect
	if src.type == cs.M68K_OP_MEM && src.address_mode == cs.M68K_AM_NONE {
		return m68k_label("m68k_coprocessor")
	}
	if m68k_op_is_mem_addr(src) {
		ea := m68k_effective_addr(ctx, src, bits)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			il.rz_il_op_effect_free(seq)
			return nil
		}
		seq = m68k_effect_pre_post(
			ea.pre,
			il_seq(
				il_setl("cp_addr", il_unsigned(M68K_ADDR_BITS, ea.addr)),
				il_setl("cp_data", il_loadw(bits, il_varl("cp_addr"))),
			),
			ea.post,
		)
	} else {
		value := m68k_read_operand(ctx, src, bits, nil, nil)
		if value == nil {
			return m68k_label("m68k_coprocessor")
		}
		seq = il_setl("cp_data", value)
	}
	seq = m68k_append_coprocessor_transfer_metadata(ctx, seq, bits)
	return m68k_then(seq, m68k_label("m68k_coprocessor"))
}

@(private = "file")
m68k_coprocessor_metadata_only_transfer :: proc "contextless" (ctx: ^M68k_Lifter, bits: u32) -> ^il.Effect {
	seq: ^il.Effect
	seq = m68k_append_coprocessor_transfer_metadata(ctx, seq, bits)
	return m68k_then(seq, m68k_label("m68k_coprocessor"))
}

@(private = "file")
m68k_coprocessor_external_data :: proc "contextless" (bits: u32) -> ^il.Pure {
	return il_varg("cp_external_data") if bits == 32 else il_unsigned(bits, il_varg("cp_external_data"))
}

@(private = "file")
m68k_lift_coprocessor_store_transfer :: proc "contextless" (ctx: ^M68k_Lifter, bits: u32) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return m68k_coprocessor_metadata_only_transfer(ctx, bits)
	}

	dst := &ctx.detail.operands[1]
	if dst.type == cs.M68K_OP_MEM && dst.address_mode == cs.M68K_AM_NONE {
		return m68k_label("m68k_coprocessor")
	}

	seq := il_setl("cp_data", m68k_coprocessor_external_data(bits))
	if m68k_op_is_mem_addr(dst) {
		ea := m68k_effective_addr(ctx, dst, bits)
		if ea.addr == nil {
			return nil
		}
		seq = il_seq(
			seq,
			m68k_effect_pre_post(
				ea.pre,
				il_seq(
					il_setl("cp_addr", il_unsigned(M68K_ADDR_BITS, ea.addr)),
					il_storew(il_varl("cp_addr"), il_unsigned(bits, il_varl("cp_data"))),
				),
				ea.post,
			),
		)
	} else if dst.type == cs.M68K_OP_REG {
		write := m68k_write_reg_sized(ctx, dst.reg, bits, il_varl("cp_data"))
		if write == nil {
			return m68k_coprocessor_metadata_only_transfer(ctx, bits)
		}
		seq = il_seq(seq, write)
	} else {
		return m68k_coprocessor_metadata_only_transfer(ctx, bits)
	}

	seq = m68k_append_coprocessor_transfer_metadata(ctx, seq, bits)
	return m68k_then(seq, m68k_label("m68k_coprocessor"))
}

m68k_lift_coprocessor_transfer :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if m68k_coprocessor_transfer_is_store(ctx) {
		return m68k_lift_coprocessor_store_transfer(ctx, bits)
	}
	return m68k_lift_coprocessor_load_transfer(ctx, bits)
}

m68k_lift_coprocessor_branch :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	seq := m68k_append_coprocessor_common(ctx, nil)
	if ctx.detail.op_count > 0 && ctx.detail.operands[0].type == cs.M68K_OP_BR_DISP {
		seq = m68k_then(seq, il_setl("cp_branch", m68k_read_operand(ctx, &ctx.detail.operands[0], 32, nil, nil)))
	}
	return il_seq(seq, m68k_label("m68k_coprocessor"))
}

m68k_lift_coprocessor_nop :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	seq := m68k_append_coprocessor_common(ctx, nil)
	if ctx.detail.op_count > 0 && ctx.detail.operands[0].type == cs.M68K_OP_IMM {
		seq = m68k_then(seq, il_setl("cp_extension", il_u32(ctx.detail.operands[0].imm)))
	}
	return il_seq(seq, m68k_label("m68k_coprocessor"))
}

m68k_lift_coldfire_bitop_reg :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[0]) {
		return nil
	}
	reg := ctx.detail.operands[0].reg
	result: ^il.Pure
	switch ctx.insn.id {
	case cs.M68K_INS_BITREV:
		result = m68k_reverse_bits32("src")
	case cs.M68K_INS_BYTEREV:
		result = m68k_reverse_bytes32("src")
	case:
		result = m68k_ff1_result32("src")
	}
	seq := il_seq(il_setl("src", m68k_read_reg_sized(ctx, reg, 32)), il_setl("res", result))
	seq = m68k_then(seq, m68k_write_reg_sized(ctx, reg, 32, il_varl("res")))
	if ctx.insn.id == cs.M68K_INS_FF1 {
		seq = il_seq(seq, m68k_set_flags_ff1(il_varl("src")))
	}
	return seq
}

m68k_lift_rem :: proc "contextless" (ctx: ^M68k_Lifter, sign: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if !m68k_op_is_data_reg_pair(&ctx.detail.operands[1]) {
		return nil
	}
	dw := ctx.detail.operands[1].reg_pair.reg_0
	dx := ctx.detail.operands[1].reg_pair.reg_1
	if dw == dx {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", &ctx.detail.operands[0], 32, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	dst := m68k_read_reg_sized(ctx, dx, 32)
	if dst == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, il_setl("dst", dst))

	dividend := il_signed(64, il_varl("dst")) if sign else il_unsigned(64, il_varl("dst"))
	divisor := il_signed(64, il_varl("src")) if sign else il_unsigned(64, il_varl("src"))
	write_remainder := m68k_write_reg_sized(ctx, dw, 32, il_unsigned(32, il_varl("rem")))
	if write_remainder == nil {
		il.rz_il_op_pure_free(dividend)
		il.rz_il_op_pure_free(divisor)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	normal := il_seq(
		il_setl("quot", il_sdiv(dividend, divisor) if sign else il_div(dividend, divisor)),
		il_setl(
			"rem",
			il_sub(
				il_signed(64, il_varl("dst")) if sign else il_unsigned(64, il_varl("dst")),
				il_mul(il_varl("quot"), il_signed(64, il_varl("src")) if sign else il_unsigned(64, il_varl("src"))),
			),
		),
		write_remainder,
		m68k_set_flags_rem(il_varl("quot"), il_false()),
	)
	overflow: ^il.Pure
	if sign {
		overflow = il_and(il_eq(il_varl("dst"), il_u32(0x80000000)), il_eq(il_varl("src"), il_u32(0xffffffff)))
	} else {
		overflow = il_ugt(
			il_div(il_unsigned(64, il_varl("dst")), il_unsigned(64, il_varl("src"))),
			il_u64(0x7fffffff),
		)
	}
	do_divide := il_branch(overflow, m68k_set_flags_rem(il_u32(0), il_true()), normal)
	return il_seq(
		seq,
		il_branch(il_is_zero(il_varl("src")), m68k_exception(.Div_Zero, .Zero_Divide, "m68k_trap"), do_divide),
	)
}

m68k_lift_sats :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[0]) {
		return nil
	}
	reg := ctx.detail.operands[0].reg
	return il_seq(
		il_setl("src", m68k_read_reg_sized(ctx, reg, 32)),
		il_setl(
			"res",
			il_ite(
				m68k_ccr_bit(M68K_CCR_V),
				il_ite(il_msb(il_varl("src")), il_u32(0x7fffffff), il_u32(0x80000000)),
				il_varl("src"),
			),
		),
		m68k_write_reg_sized(ctx, reg, 32, il_varl("res")),
		m68k_set_flags_nzvcx(il_varl("res"), 32, il_false(), il_false(), nil),
	)
}

m68k_lift_strldsr :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_IMM {
		return nil
	}

	new_sr := u16(ctx.detail.operands[0].imm)
	if new_sr & (1 << M68K_SR_S) == 0 {
		return m68k_label("m68k_privilege")
	}

	effect := il_seq(
		m68k_push32(ctx, il_unsigned(32, il_varg("sr"))),
		m68k_write_reg_sized(ctx, cs.M68K_REG_SR, 16, il_u16(u64(new_sr))),
	)
	return il_branch(m68k_supervisor_mode(), effect, m68k_label("m68k_privilege"))
}
