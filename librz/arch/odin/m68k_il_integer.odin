// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of moves and integer arithmetic
package rz_arch

import "core:math/bits"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

m68k_lift_move :: proc "contextless" (ctx: ^M68k_Lifter, address_dst: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	bits := m68k_detail_op_bits(ctx.detail, 32)
	uses_usp := (src.type == cs.M68K_OP_REG && src.reg == cs.M68K_REG_USP) ||
		(dst.type == cs.M68K_OP_REG && dst.reg == cs.M68K_REG_USP)
	reads_sr := src.type == cs.M68K_OP_REG && src.reg == cs.M68K_REG_SR
	reads_ccr := src.type == cs.M68K_OP_REG && src.reg == cs.M68K_REG_CCR
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", src, bits, &seq) {
		return nil
	}
	if m68k_op_is_status_reg(dst) {
		write := m68k_write_status_reg_unchecked(ctx, dst.reg, il_varl("src"))
		if write == nil {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		seq = il_seq(seq, write)
		if dst.reg == cs.M68K_REG_SR {
			return il_branch(m68k_supervisor_mode(), seq, m68k_label("m68k_privilege"))
		}
		return seq
	}
	write := m68k_write_operand(ctx, dst, bits, il_varl("src"))
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	if !address_dst && !uses_usp && !reads_sr && !reads_ccr {
		seq = il_seq(seq, m68k_set_flags_nzvcx(il_varl("src"), bits, il_false(), il_false(), nil))
	}
	if uses_usp || (reads_sr && ctx.mode != cs.CS_MODE_M68K_000) {
		return il_branch(m68k_supervisor_mode(), seq, m68k_label("m68k_privilege"))
	}
	return seq
}

m68k_lift_moveq :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if ctx.detail.operands[1].type != cs.M68K_OP_REG {
		return nil
	}
	value := il_s32(i64(i8(ctx.detail.operands[0].imm)))
	return il_seq(
		il_setl("res", il_dup(value)),
		m68k_write_reg_sized(ctx, ctx.detail.operands[1].reg, 32, value),
		m68k_set_flags_nzvcx(il_varl("res"), 32, il_false(), il_false(), nil),
	)
}

m68k_lift_movec :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if ctx.insn.size < 4 ||
	   ctx.detail.operands[0].type != cs.M68K_OP_REG ||
	   ctx.detail.operands[1].type != cs.M68K_OP_REG {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	to_control := m68k_op_is_control_reg(dst)
	control, gpr := (dst if to_control else src), (src if to_control else dst)
	if !m68k_op_is_control_reg(control) || !m68k_op_is_gpr(gpr) {
		return nil
	}
	if !m68k_control_reg_implemented(ctx.mode, control.reg) {
		return il_branch(m68k_supervisor_mode(), m68k_label("m68k_illegal"), m68k_label("m68k_privilege"))
	}
	value := m68k_read_reg_sized(ctx, src.reg, 32)
	if value == nil {
		return nil
	}
	if to_control && (dst.reg == cs.M68K_REG_SFC || dst.reg == cs.M68K_REG_DFC) {
		value = il_logand(value, il_u32(7))
	}
	write := m68k_write_reg_sized(ctx, dst.reg, 32, value)
	if write == nil {
		return nil
	}
	return il_branch(m68k_supervisor_mode(), write, m68k_label("m68k_privilege"))
}

m68k_lift_moves :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	src_reg := m68k_op_is_gpr(src)
	dst_reg := m68k_op_is_gpr(dst)
	src_mem := m68k_op_is_mem_addr(src)
	dst_mem := m68k_op_is_mem_addr(dst)
	if !((src_reg && dst_mem) || (src_mem && dst_reg)) {
		return nil
	}

	bits := m68k_detail_op_bits(ctx.detail, 32)
	seq: ^il.Effect
	if src_mem {
		ea := m68k_effective_addr(ctx, src, bits)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			return nil
		}
		write_bits := bits
		value := il_varl("src")
		if m68k_reg_is_areg(dst.reg) && bits < 32 {
			value = il_signed(32, value)
			write_bits = 32
		}
		write := m68k_write_reg_sized(ctx, dst.reg, write_bits, value)
		if write == nil {
			m68k_ea_fini(&ea)
			return nil
		}
		seq = m68k_effect_pre_post(
			ea.pre,
			il_setl("src", il_loadw(bits, il_unsigned(M68K_ADDR_BITS, ea.addr))),
			ea.post,
		)
		seq = il_seq(seq, write)
	} else {
		value := m68k_read_reg_sized(ctx, src.reg, bits)
		ea := m68k_effective_addr(ctx, dst, bits)
		if value == nil || ea.addr == nil {
			il.rz_il_op_pure_free(value)
			m68k_ea_fini(&ea)
			return nil
		}
		seq = il_seq(
			il_setl("src", value),
			m68k_effect_pre_post(
				ea.pre,
				il_storew(il_unsigned(M68K_ADDR_BITS, ea.addr), il_unsigned(bits, il_varl("src"))),
				ea.post,
			),
		)
	}
	return il_branch(m68k_supervisor_mode(), seq, m68k_label("m68k_privilege"))
}

@(private = "file")
m68k_bit_at32 :: proc "contextless" (local: cstring, bit: u32) -> ^il.Pure {
	return il_extract32(il_varl(local), il_u32(u64(bit)), il_u32(1))
}

m68k_reverse_bits32 :: proc "contextless" (local: cstring) -> ^il.Pure {
	res := il_u32(0)
	for i in u32(0) ..< 32 {
		bit := m68k_bit_at32(local, i)
		if i != 31 {
			bit = il_shiftl0(bit, il_u8(u64(31 - i)))
		}
		res = il_logor(res, bit)
	}
	return res
}

m68k_reverse_bytes32 :: proc "contextless" (local: cstring) -> ^il.Pure {
	return il_logor(
		il_logor(
			il_shiftl0(il_logand(il_varl(local), il_u32(0xff)), il_u8(24)),
			il_shiftl0(il_logand(il_varl(local), il_u32(0xff00)), il_u8(8)),
		),
		il_logor(
			il_logand(il_shiftr0(il_varl(local), il_u8(8)), il_u32(0xff00)),
			il_shiftr0(il_varl(local), il_u8(24)),
		),
	)
}

m68k_ff1_result32 :: proc "contextless" (local: cstring) -> ^il.Pure {
	res := il_u32(32)
	for bit in u32(0) ..< 32 {
		res = il_ite(il_non_zero(m68k_bit_at32(local, bit)), il_u32(u64(31 - bit)), res)
	}
	return res
}

m68k_set_flags_ff1 :: proc "contextless" (source: ^il.Pure) -> ^il.Effect {
	src := source
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xe0))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_N, il_msb(il_dup(src)))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_Z, il_is_zero(src))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_V, il_false())
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, il_false())
	ccr = il_logor(ccr, il_logand(il_unsigned(8, il_varg("sr")), il_u8(1 << M68K_CCR_X)))
	return m68k_set_ccr_from_value(ccr)
}

m68k_set_flags_rem :: proc "contextless" (quotient, overflow: ^il.Pure) -> ^il.Effect {
	quotient32 := il_unsigned(32, quotient)
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xe0))
	no_overflow := il_inv(il_dup(overflow))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_N, il_and(no_overflow, il_msb(il_dup(quotient32))))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_Z, il_and(il_inv(il_dup(overflow)), il_is_zero(quotient32)))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_V, overflow)
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, il_false())
	ccr = il_logor(ccr, il_logand(il_unsigned(8, il_varg("sr")), il_u8(1 << M68K_CCR_X)))
	return m68k_set_ccr_from_value(ccr)
}

@(private = "file")
m68k_div_quotient_expr :: proc "contextless" (sign: bool, dividend_local, divisor_local: cstring) -> ^il.Pure {
	dividend := il_signed(64, il_varl(dividend_local)) if sign else il_unsigned(64, il_varl(dividend_local))
	divisor := il_signed(64, il_varl(divisor_local)) if sign else il_unsigned(64, il_varl(divisor_local))
	return il_sdiv(dividend, divisor) if sign else il_div(dividend, divisor)
}

@(private = "file")
m68k_div_remainder_expr :: proc "contextless" (sign: bool, dividend_local, divisor_local: cstring) -> ^il.Pure {
	// 680x0 remainder keeps the dividend sign (truncating toward zero).
	// RzIL SMOD follows the divisor sign, so derive rem from quot.
	dividend := il_signed(64, il_varl(dividend_local)) if sign else il_unsigned(64, il_varl(dividend_local))
	divisor := il_signed(64, il_varl(divisor_local)) if sign else il_unsigned(64, il_varl(divisor_local))
	return il_sub(dividend, il_mul(il_varl("quot"), divisor))
}

@(private = "file")
m68k_div_quotient_overflows :: proc "contextless" (sign: bool, bits: u32, quotient: ^il.Pure) -> ^il.Pure {
	if sign {
		min := il_s64(-0x8000) if bits == 16 else il_s64(-0x80000000)
		max := il_s64(0x7fff) if bits == 16 else il_s64(0x7fffffff)
		return il_or(il_slt(il_dup(quotient), min), il_sgt(quotient, max))
	}
	return il_ugt(quotient, il_u64(0xffff) if bits == 16 else il_u64(0xffffffff))
}

@(private = "file")
m68k_lift_div_reg :: proc "contextless" (
	ctx: ^M68k_Lifter,
	sign: bool,
	reg: cs.m68k_reg,
	bits: u32,
	seq: ^il.Effect,
) -> ^il.Effect {
	seq := seq
	dst := m68k_read_reg_sized(ctx, reg, 32)
	if dst == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = m68k_then(seq, il_setl("dst", dst))
	quotient_bits: u32 = 16 if bits == 16 else 32
	write_result: ^il.Effect
	if bits == 16 {
		result := il_logor(
			il_shiftl0(il_unsigned(32, il_varl("rem")), il_u8(16)),
			il_unsigned(32, il_unsigned(16, il_varl("quot"))),
		)
		write_result = m68k_write_reg_sized(ctx, reg, 32, result)
	} else {
		write_result = m68k_write_reg_sized(ctx, reg, 32, il_unsigned(32, il_varl("quot")))
	}
	if write_result == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	normal: ^il.Effect
	if bits == 16 {
		normal = il_seq(
			il_setl("quot", m68k_div_quotient_expr(sign, "dst", "src")),
			il_setl("rem", m68k_div_remainder_expr(sign, "dst", "src")),
			write_result,
			m68k_set_flags_div(il_varl("quot"), quotient_bits, il_false()),
		)
	} else {
		normal = il_seq(
			il_setl("quot", m68k_div_quotient_expr(sign, "dst", "src")),
			write_result,
			m68k_set_flags_div(il_varl("quot"), quotient_bits, il_false()),
		)
	}
	overflow := m68k_div_quotient_overflows(sign, quotient_bits, m68k_div_quotient_expr(sign, "dst", "src"))
	do_divide := il_branch(
		overflow,
		m68k_set_flags_div(il_un(quotient_bits, 0), quotient_bits, il_true()),
		normal,
	)
	return il_seq(
		seq,
		il_branch(il_is_zero(il_varl("src")), m68k_exception(.Div_Zero, .Zero_Divide, "m68k_trap"), do_divide),
	)
}

@(private = "file")
m68k_lift_div_long :: proc "contextless" (
	ctx: ^M68k_Lifter,
	sign: bool,
	division: Long_Division,
	seq: ^il.Effect,
) -> ^il.Effect {
	seq := seq
	if !m68k_reg_is_dreg(division.remainder) || !m68k_reg_is_dreg(division.quotient) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	low := m68k_read_reg_sized(ctx, division.quotient, 32)
	dividend := low
	if division.wide_dividend {
		high := m68k_read_reg_sized(ctx, division.remainder, 32)
		dividend = il_append(high, low)
	}

	write_quotient := m68k_write_reg_sized(ctx, division.quotient, 32, il_unsigned(32, il_varl("quot")))
	write_remainder: ^il.Effect
	if division.remainder != division.quotient {
		write_remainder = m68k_write_reg_sized(ctx, division.remainder, 32, il_unsigned(32, il_varl("rem")))
	}

	seq = m68k_then(seq, il_setl("dst", dividend))
	normal := il_setl("quot", m68k_div_quotient_expr(sign, "dst", "src"))
	if write_remainder != nil {
		normal = il_seq(normal, il_setl("rem", m68k_div_remainder_expr(sign, "dst", "src")))
	}
	normal = il_seq(normal, write_quotient)
	normal = m68k_then(normal, write_remainder)
	normal = il_seq(normal, m68k_set_flags_div(il_varl("quot"), 32, il_false()))
	overflow := m68k_div_quotient_overflows(sign, 32, m68k_div_quotient_expr(sign, "dst", "src"))
	do_divide := il_branch(overflow, m68k_set_flags_div(il_u32(0), 32, il_true()), normal)
	return il_seq(
		seq,
		il_branch(il_is_zero(il_varl("src")), m68k_exception(.Div_Zero, .Zero_Divide, "m68k_trap"), do_divide),
	)
}

@(private = "file")
Long_Division :: struct {
	remainder:     cs.m68k_reg,
	quotient:      cs.m68k_reg,
	// The remainder register has the high half of a 64 bit dividend.
	wide_dividend: bool,
}

// The extension word of long DIV: Dq[14:12], size[10], Dr[2:0] (M68000PRM)
@(private = "file")
m68k_decode_long_division :: proc "contextless" (ctx: ^M68k_Lifter) -> (division: Long_Division, ok: bool) {
	if m68k_mode_is_coldfire(ctx.mode) {
		return {}, false
	}
	extension := m68k_insn_extension_word(ctx.insn) or_return
	return {
			remainder = cs.M68K_REG_D0 + u32(extension & 7),
			quotient = cs.M68K_REG_D0 + u32(extension >> 12 & 7),
			wide_dividend = extension & (1 << 10) != 0,
		},
		true
}

m68k_lift_div :: proc "contextless" (ctx: ^M68k_Lifter, sign: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	dst := &ctx.detail.operands[1]
	bits := m68k_detail_op_bits(ctx.detail, 16)
	if bits != 16 && bits != 32 {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", &ctx.detail.operands[0], bits, &seq) {
		return nil
	}
	if bits == 32 {
		if division, ok := m68k_decode_long_division(ctx); ok {
			return m68k_lift_div_long(ctx, sign, division, seq)
		}
	}
	if m68k_op_is_data_reg(dst) {
		return m68k_lift_div_reg(ctx, sign, dst.reg, bits, seq)
	}
	if bits == 32 && dst.type == cs.M68K_OP_REG_PAIR {
		return m68k_lift_div_long(ctx, sign, {dst.reg_pair.reg_0, dst.reg_pair.reg_1, true}, seq)
	}
	il.rz_il_op_effect_free(seq)
	return nil
}

@(private = "file")
m68k_movep_addr :: proc "contextless" (offset: u32) -> ^il.Pure {
	return il_add(il_varl("addr"), il_u32(u64(offset))) if offset != 0 else il_varl("addr")
}

@(private = "file")
m68k_movep_read_byte :: proc "contextless" (offset, bits, shift: u32) -> ^il.Pure {
	byte := il_unsigned(bits, il_loadw(8, m68k_movep_addr(offset)))
	return il_shiftl0(byte, il_u8(u64(shift))) if shift != 0 else byte
}

@(private = "file")
m68k_movep_store_byte :: proc "contextless" (offset, shift: u32) -> ^il.Effect {
	byte := il_shiftr0(il_varl("src"), il_u8(u64(shift))) if shift != 0 else il_varl("src")
	return il_storew(m68k_movep_addr(offset), il_unsigned(8, byte))
}

m68k_lift_movep :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	bits := m68k_detail_op_bits(ctx.detail, 16)
	if bits != 16 && bits != 32 {
		return nil
	}
	mem_to_reg := m68k_op_is_mem_addr(src) && m68k_op_is_data_reg(dst)
	reg_to_mem := m68k_op_is_data_reg(src) && m68k_op_is_mem_addr(dst)
	if !mem_to_reg && !reg_to_mem {
		return nil
	}
	mem := src if mem_to_reg else dst
	ea := m68k_effective_addr(ctx, mem, bits)
	if ea.addr == nil {
		return nil
	}

	seq := il_setl("addr", il_unsigned(32, ea.addr))
	if mem_to_reg {
		res: ^il.Pure
		if bits == 16 {
			res = il_logor(m68k_movep_read_byte(0, 16, 8), m68k_movep_read_byte(2, 16, 0))
		} else {
			res = il_logor(
				il_logor(m68k_movep_read_byte(0, 32, 24), m68k_movep_read_byte(2, 32, 16)),
				il_logor(m68k_movep_read_byte(4, 32, 8), m68k_movep_read_byte(6, 32, 0)),
			)
		}
		seq = il_seq(seq, il_setl("res", res), m68k_write_reg_sized(ctx, dst.reg, bits, il_varl("res")))
	} else {
		seq = il_seq(
			seq,
			il_setl("src", m68k_read_reg_sized(ctx, src.reg, bits)),
			il_seq(m68k_movep_store_byte(0, 8), m68k_movep_store_byte(2, 0)) if bits == 16 else il_seq(
				m68k_movep_store_byte(0, 24),
				m68k_movep_store_byte(2, 16),
				m68k_movep_store_byte(4, 8),
				m68k_movep_store_byte(6, 0),
			),
		)
	}
	return m68k_effect_pre_post(ea.pre, seq, ea.post)
}

@(private = "file")
m68k_movem_reg_for_bit :: proc "contextless" (bit: u32) -> cs.m68k_reg {
	return M68K_GENERAL_REGISTERS[bit] if bit < len(M68K_GENERAL_REGISTERS) else cs.M68K_REG_INVALID
}

@(private = "file")
m68k_movem_reg_count :: proc "contextless" (reg_bits: u32) -> u32 {
	return bits.count_ones(reg_bits)
}

m68k_movem_addr_at :: proc "contextless" (offset: u32) -> ^il.Pure {
	return il_add(il_varl("addr"), il_u32(u64(offset))) if offset != 0 else il_varl("addr")
}

@(private = "file")
m68k_write_movem_reg :: proc "contextless" (
	ctx: ^M68k_Lifter,
	reg: cs.m68k_reg,
	bits: u32,
	value: ^il.Pure,
) -> ^il.Effect {
	if bits == 16 {
		return m68k_write_reg_sized(ctx, reg, 32, il_signed(32, value))
	}
	return m68k_write_reg_sized(ctx, reg, 32, value)
}

m68k_lift_movem :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 16 && bits != 32 {
		return nil
	}
	reg_to_mem := src.type == cs.M68K_OP_REG_BITS && m68k_op_is_mem_addr(dst)
	mem_to_reg := m68k_op_is_mem_addr(src) && dst.type == cs.M68K_OP_REG_BITS
	if !reg_to_mem && !mem_to_reg {
		return nil
	}
	regs_op := src if reg_to_mem else dst
	mem := dst if reg_to_mem else src
	reg_bits := regs_op.register_bits
	if reg_bits &~ 0xffff != 0 {
		return nil
	}
	count := m68k_movem_reg_count(reg_bits)
	if count == 0 {
		return il_nop()
	}

	bytes := m68k_bits_access_bytes(bits)
	predec := mem.address_mode == cs.M68K_AM_REGI_ADDR_PRE_DEC
	postinc := mem.address_mode == cs.M68K_AM_REGI_ADDR_POST_INC
	base_reg := m68k_op_base_reg(mem)
	seq: ^il.Effect
	if predec || postinc {
		if !m68k_reg_is_areg(base_reg) {
			return nil
		}
		seq = il_setl("addr", m68k_reg_value(ctx, base_reg))
	} else {
		ea := m68k_effective_addr(ctx, mem, bits)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			return nil
		}
		seq = il_setl("addr", il_unsigned(32, ea.addr))
		seq = m68k_effect_pre_post(ea.pre, seq, ea.post)
	}

	if reg_to_mem && predec {
		for i: i32 = 15; i >= 0; i -= 1 {
			if reg_bits & (u32(1) << u32(i)) == 0 {
				continue
			}
			reg := m68k_movem_reg_for_bit(u32(i))
			value: ^il.Pure
			if reg == base_reg && m68k_mode_uses_later_movem_base_value(ctx.mode) {
				value = il_unsigned(bits, il_sub(m68k_reg_value(ctx, base_reg), il_u32(u64(bytes))))
			} else {
				value = m68k_read_reg_sized(ctx, reg, bits)
			}
			if value == nil {
				il.rz_il_op_effect_free(seq)
				return nil
			}
			seq = il_seq(seq, il_setl("addr", il_sub(il_varl("addr"), il_u32(u64(bytes)))))
			write := il_storew(il_varl("addr"), il_unsigned(bits, value))
			if write == nil {
				il.rz_il_op_pure_free(value)
				il.rz_il_op_effect_free(seq)
				return nil
			}
			seq = il_seq(seq, write)
		}
		return il_seq(seq, m68k_write_reg_sized(ctx, base_reg, 32, il_varl("addr")))
	}

	offset: u32
	for i in u32(0) ..< 16 {
		if reg_bits & (u32(1) << i) == 0 {
			continue
		}
		reg := m68k_movem_reg_for_bit(i)
		op: ^il.Effect
		value: ^il.Pure
		if reg_to_mem {
			value = m68k_read_reg_sized(ctx, reg, bits)
			if value == nil {
				il.rz_il_op_effect_free(seq)
				return nil
			}
			op = il_storew(m68k_movem_addr_at(offset), il_unsigned(bits, value))
		} else {
			value = il_loadw(bits, m68k_movem_addr_at(offset))
			op = m68k_write_movem_reg(ctx, reg, bits, value)
		}
		if op == nil {
			if reg_to_mem {
				il.rz_il_op_pure_free(value)
			}
			il.rz_il_op_effect_free(seq)
			return nil
		}
		seq = il_seq(seq, op)
		offset += bytes
	}
	if postinc {
		seq = il_seq(seq, m68k_write_reg_sized(ctx, base_reg, 32, il_add(il_varl("addr"), il_u32(u64(offset)))))
	}
	return seq
}

@(private = "file")
m68k_move16_addr_at :: proc "contextless" (addr_local: cstring, offset: u32) -> ^il.Pure {
	return il_add(il_varl(addr_local), il_u32(u64(offset))) if offset != 0 else il_varl(addr_local)
}

@(private = "file")
m68k_move16_operand_addr :: proc "contextless" (
	ctx: ^M68k_Lifter,
	op: ^cs.cs_m68k_op,
	addr_local: cstring,
	seq: ^^il.Effect,
	postinc_reg: ^cs.m68k_reg,
) -> bool {
	postinc_reg^ = cs.M68K_REG_INVALID
	if op.type != cs.M68K_OP_MEM {
		return false
	}
	if op.address_mode == cs.M68K_AM_REGI_ADDR_POST_INC {
		base_reg := m68k_op_base_reg(op)
		if !m68k_reg_is_areg(base_reg) {
			return false
		}
		seq^ = m68k_then(seq^, il_setl(addr_local, m68k_reg_value(ctx, base_reg)))
		postinc_reg^ = base_reg
		return true
	}
	ea := m68k_effective_addr(ctx, op, 32)
	if ea.addr == nil {
		return false
	}
	set := m68k_effect_pre_post(ea.pre, il_setl(addr_local, il_unsigned(32, ea.addr)), ea.post)
	seq^ = m68k_then(seq^, set)
	return true
}

m68k_lift_move16 :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	seq: ^il.Effect
	src_postinc: cs.m68k_reg = cs.M68K_REG_INVALID
	dst_postinc: cs.m68k_reg = cs.M68K_REG_INVALID
	if !m68k_move16_operand_addr(ctx, src, "src_addr", &seq, &src_postinc) ||
	   !m68k_move16_operand_addr(ctx, dst, "dst_addr", &seq, &dst_postinc) {
		return nil
	}

	seq = il_seq(
		seq,
		il_setl("src_line", il_logand(il_varl("src_addr"), il_u32(u64(~u32(0xf))))),
		il_setl("dst_line", il_logand(il_varl("dst_addr"), il_u32(u64(~u32(0xf))))),
		il_setl("word0", il_loadw(32, m68k_move16_addr_at("src_line", 0))),
		il_setl("word1", il_loadw(32, m68k_move16_addr_at("src_line", 4))),
		il_setl("word2", il_loadw(32, m68k_move16_addr_at("src_line", 8))),
		il_setl("word3", il_loadw(32, m68k_move16_addr_at("src_line", 12))),
		il_storew(m68k_move16_addr_at("dst_line", 0), il_unsigned(32, il_varl("word0"))),
		il_storew(m68k_move16_addr_at("dst_line", 4), il_unsigned(32, il_varl("word1"))),
		il_storew(m68k_move16_addr_at("dst_line", 8), il_unsigned(32, il_varl("word2"))),
		il_storew(m68k_move16_addr_at("dst_line", 12), il_unsigned(32, il_varl("word3"))),
	)
	if src_postinc != cs.M68K_REG_INVALID {
		seq = il_seq(seq, m68k_write_reg_sized(ctx, src_postinc, 32, il_add(il_varl("src_addr"), il_u32(16))))
	}
	if dst_postinc != cs.M68K_REG_INVALID && dst_postinc != src_postinc {
		seq = il_seq(seq, m68k_write_reg_sized(ctx, dst_postinc, 32, il_add(il_varl("dst_addr"), il_u32(16))))
	}
	return seq
}

m68k_lift_lea :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if !m68k_op_is_mem_addr(&ctx.detail.operands[0]) || ctx.detail.operands[1].type != cs.M68K_OP_REG {
		return nil
	}
	ea := m68k_effective_addr(ctx, &ctx.detail.operands[0], 32)
	if ea.addr == nil {
		return nil
	}
	seq := m68k_write_reg_sized(ctx, ctx.detail.operands[1].reg, 32, ea.addr)
	seq = m68k_effect_pre_post(ea.pre, seq, ea.post)
	return seq
}

m68k_push32 :: proc "contextless" (ctx: ^M68k_Lifter, value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("push_value", value),
		m68k_set_addr_reg_delta(ctx, cs.M68K_REG_A7, -4),
		il_storew(m68k_reg_value(ctx, cs.M68K_REG_A7), il_unsigned(32, il_varl("push_value"))),
	)
}

m68k_lift_pea :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if !m68k_op_is_mem_addr(&ctx.detail.operands[0]) {
		return nil
	}
	ea := m68k_effective_addr(ctx, &ctx.detail.operands[0], 32)
	seq := m68k_push32(ctx, ea.addr)
	seq = m68k_effect_pre_post(ea.pre, seq, ea.post)
	return seq
}

@(private = "file")
m68k_apply_binop :: proc "contextless" (binop: il.Pure_Code, dst, src: ^il.Pure) -> ^il.Pure {
	#partial switch binop {
	case .Add:
		return il_add(dst, src)
	case .Sub:
		return il_sub(dst, src)
	case .Logand:
		return il_logand(dst, src)
	case .Logor:
		return il_logor(dst, src)
	case .Logxor:
		return il_logxor(dst, src)
	case:
		return nil
	}
}

m68k_lift_binop :: proc "contextless" (
	ctx: ^M68k_Lifter,
	binop: il.Pure_Code,
	address_dst, compare_only: bool,
) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	op_bits := m68k_detail_op_bits(ctx.detail, 32)
	bits := 32 if address_dst else op_bits
	seq: ^il.Effect
	if address_dst && op_bits == 16 {
		if !m68k_operand_to_local(ctx, "src_raw", src, op_bits, &seq) {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		seq = il_seq(seq, il_setl("src", il_signed(32, il_varl("src_raw"))))
	} else if !m68k_operand_to_local(ctx, "src", src, op_bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", dst, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	res := m68k_apply_binop(binop, il_varl("dst"), il_varl("src"))
	if res == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, il_setl("res", res))
	if !compare_only {
		write := m68k_write_rw_operand(ctx, &dst_rw, 32 if address_dst else bits, il_varl("res"))
		if write == nil {
			m68k_rw_operand_fini(&dst_rw)
			il.rz_il_op_effect_free(seq)
			return nil
		}
		seq = il_seq(seq, write)
	}
	seq = m68k_then(seq, dst_rw.post)
	if !address_dst || compare_only {
		v: ^il.Pure
		c: ^il.Pure
		x: ^il.Pure
		if binop == .Add {
			v = m68k_add_overflow(il_varl("dst"), il_varl("src"), il_varl("res"))
			c = il_ult(il_varl("res"), il_varl("dst"))
			x = il_dup(c)
		} else if binop == .Sub {
			v = m68k_sub_overflow(il_varl("dst"), il_varl("src"), il_varl("res"))
			c = il_ult(il_varl("dst"), il_varl("src"))
			x = nil if compare_only else il_dup(c)
		} else {
			v = il_false()
			c = il_false()
		}
		seq = il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), bits, v, c, x))
	}
	return seq
}

m68k_lift_status_binop :: proc "contextless" (ctx: ^M68k_Lifter, binop: il.Pure_Code) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	if !m68k_op_is_status_reg(dst) {
		return nil
	}
	bits: u32 = 8 if dst.reg == cs.M68K_REG_CCR else 16
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", src, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, il_setl("dst", m68k_read_reg_sized(ctx, dst.reg, bits)))
	res := m68k_apply_binop(binop, il_varl("dst"), il_varl("src"))
	if res == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, il_setl("res", res))
	write := m68k_write_status_reg(ctx, dst.reg, il_varl("res"))
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	return il_seq(seq, write)
}

m68k_lift_addx_subx :: proc "contextless" (ctx: ^M68k_Lifter, subtract: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	bits := m68k_detail_op_bits(ctx.detail, 32)
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", src, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", dst, bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}

	seq = il_seq(
		seq,
		il_setl("x", il_bool_to_bv(m68k_ccr_bit(M68K_CCR_X), bits)),
		il_setl("srcx", il_add(il_varl("src"), il_varl("x"))),
	)
	res := il_sub(il_varl("dst"), il_varl("srcx")) if subtract else il_add(il_varl("dst"), il_varl("srcx"))
	seq = il_seq(seq, il_setl("res", res))
	write := m68k_write_rw_operand(ctx, &dst_rw, bits, il_varl("res"))
	if write == nil {
		m68k_rw_operand_fini(&dst_rw)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)

	wide_dst := il_unsigned(64, il_varl("dst"))
	wide_src := il_unsigned(64, il_varl("src"))
	wide_x := il_unsigned(64, il_varl("x"))
	c: ^il.Pure
	if subtract {
		c = il_ult(wide_dst, il_add(wide_src, wide_x))
	} else {
		c = il_ugt(
			il_add(il_add(wide_dst, wide_src), wide_x),
			il_u64(u64(max(u32) if bits == 32 else u32(u64(1) << bits - 1))),
		)
	}
	v := m68k_subx_overflow(bits) if subtract else m68k_addx_overflow(bits)
	return il_seq(seq, m68k_set_flags_nzvcx_extend(il_varl("res"), bits, v, c))
}

@(private = "file")
m68k_bcd_byte_to_decimal :: proc "contextless" (local: cstring) -> ^il.Pure {
	high := il_unsigned(32, il_shiftr0(il_logand(il_varl(local), il_u8(0xf0)), il_u8(4)))
	low := il_unsigned(32, il_logand(il_varl(local), il_u8(0x0f)))
	return il_add(il_mul(high, il_u32(10)), low)
}

@(private = "file")
m68k_bcd_decimal_to_byte :: proc "contextless" (local: cstring) -> ^il.Pure {
	high := il_shiftl0(il_div(il_unsigned(32, il_varl(local)), il_u32(10)), il_u8(4))
	low := il_mod(il_unsigned(32, il_varl(local)), il_u32(10))
	return il_unsigned(8, il_logor(high, low))
}

@(private = "file")
m68k_set_flags_bcd :: proc "contextless" (result, carry: ^il.Pure) -> ^il.Effect {
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xea))
	ccr = m68k_ccr_with_flag(
		ccr,
		M68K_CCR_Z,
		il_and(m68k_ccr_bit(M68K_CCR_Z), il_is_zero(il_unsigned(8, result))),
	)
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, il_dup(carry))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_X, carry)
	return m68k_set_ccr_from_value(ccr)
}

m68k_lift_abcd_sbcd :: proc "contextless" (ctx: ^M68k_Lifter, subtract: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "src", &ctx.detail.operands[0], 8, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", &ctx.detail.operands[1], 8, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(
		seq,
		il_setl("src_dec", m68k_bcd_byte_to_decimal("src")),
		il_setl("dst_dec", m68k_bcd_byte_to_decimal("dst")),
		il_setl("x", il_bool_to_bv(m68k_ccr_bit(M68K_CCR_X), 32)),
	)
	if subtract {
		seq = il_seq(
			seq,
			il_setl("diff", il_sub(il_sub(il_varl("dst_dec"), il_varl("src_dec")), il_varl("x"))),
			il_setl(
				"res_dec",
				il_ite(il_slt(il_varl("diff"), il_s32(0)), il_add(il_varl("diff"), il_s32(100)), il_varl("diff")),
			),
		)
	} else {
		seq = il_seq(
			seq,
			il_setl("sum", il_add(il_add(il_varl("dst_dec"), il_varl("src_dec")), il_varl("x"))),
			il_setl("res_dec", il_mod(il_varl("sum"), il_u32(100))),
		)
	}
	seq = il_seq(seq, il_setl("res", m68k_bcd_decimal_to_byte("res_dec")))
	write := m68k_write_rw_operand(ctx, &dst_rw, 8, il_varl("res"))
	if write == nil {
		m68k_rw_operand_fini(&dst_rw)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)
	carry := il_slt(il_varl("diff"), il_s32(0)) if subtract else il_ugt(il_varl("sum"), il_u32(99))
	return il_seq(seq, m68k_set_flags_bcd(il_varl("res"), carry))
}

m68k_lift_nbcd :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	seq: ^il.Effect
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", &ctx.detail.operands[0], 8, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(
		seq,
		il_setl("dst_dec", m68k_bcd_byte_to_decimal("dst")),
		il_setl("x", il_bool_to_bv(m68k_ccr_bit(M68K_CCR_X), 32)),
		il_setl("diff", il_sub(il_s32(0), il_add(il_varl("dst_dec"), il_varl("x")))),
		il_setl("borrow", il_bool_to_bv(il_slt(il_varl("diff"), il_s32(0)), 32)),
		il_setl(
			"res_dec",
			il_ite(il_non_zero(il_varl("borrow")), il_add(il_varl("diff"), il_s32(100)), il_varl("diff")),
		),
		il_setl("res", m68k_bcd_decimal_to_byte("res_dec")),
	)
	write := m68k_write_rw_operand(ctx, &dst_rw, 8, il_varl("res"))
	if write == nil {
		m68k_rw_operand_fini(&dst_rw)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)
	return il_seq(seq, m68k_set_flags_bcd(il_varl("res"), il_non_zero(il_varl("borrow"))))
}

@(private = "file")
m68k_pack_adjustment :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Pure {
	if ctx.detail.op_count > 2 && ctx.detail.operands[2].type == cs.M68K_OP_IMM {
		return il_u16(ctx.detail.operands[2].imm)
	}
	return il_u16(0)
}

m68k_lift_pack_unpk :: proc "contextless" (ctx: ^M68k_Lifter, unpack: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	reg_to_reg := m68k_op_is_data_reg(src) && m68k_op_is_data_reg(dst)
	mem_to_mem := m68k_op_is_predec_areg(src) && m68k_op_is_predec_areg(dst)
	if !reg_to_reg && !mem_to_mem {
		return nil
	}

	seq: ^il.Effect
	if mem_to_mem && !unpack {
		// M68000PRM PACK: fetch two bytes in predecrement order. Each
		// byte access decrements A7 by two, so the bytes are not adjacent.
		if !m68k_operand_to_local(ctx, "src_low", src, 8, &seq) ||
		   !m68k_operand_to_local(ctx, "src_high", src, 8, &seq) {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		seq = il_seq(seq, il_setl("src", il_append(il_varl("src_high"), il_varl("src_low"))))
	} else if !m68k_operand_to_local(ctx, "src", src, 8 if unpack else 16, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, il_setl("adjustment", m68k_pack_adjustment(ctx)))
	if unpack {
		high := il_shiftl0(il_unsigned(16, il_logand(il_varl("src"), il_u8(0xf0))), il_u8(4))
		low := il_unsigned(16, il_logand(il_varl("src"), il_u8(0x0f)))
		seq = il_seq(
			seq,
			il_setl("expanded", il_logor(high, low)),
			il_setl("res", il_add(il_varl("expanded"), il_varl("adjustment"))),
		)
	} else {
		seq = il_seq(seq, il_setl("adjusted", il_add(il_unsigned(16, il_varl("src")), il_varl("adjustment"))))
		high := il_shiftr0(il_logand(il_varl("adjusted"), il_u16(0x0f00)), il_u8(4))
		low := il_logand(il_varl("adjusted"), il_u16(0x000f))
		seq = il_seq(seq, il_setl("res", il_unsigned(8, il_logor(high, low))))
	}

	write: ^il.Effect
	if mem_to_mem && unpack {
		// UNPK stores the low byte first, then the high byte, with a
		// separate predecrement for each (including the A7 byte stride).
		low := m68k_write_operand(ctx, dst, 8, il_unsigned(8, il_varl("res")))
		high := m68k_write_operand(ctx, dst, 8, il_unsigned(8, il_shiftr0(il_varl("res"), il_u8(8))))
		if low == nil || high == nil {
			il.rz_il_op_effect_free(low)
			il.rz_il_op_effect_free(high)
			il.rz_il_op_effect_free(seq)
			return nil
		}
		write = il_seq(low, high)
	} else {
		write = m68k_write_operand(ctx, dst, 16 if unpack else 8, il_varl("res"))
	}
	if write == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, write)
	return seq
}

@(private = "file")
m68k_lift_unary_write_result :: proc "contextless" (
	ctx: ^M68k_Lifter,
	result: ^il.Pure,
	set_flags: bool,
) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		il.rz_il_op_pure_free(result)
		return nil
	}
	dst := &ctx.detail.operands[0]
	bits := m68k_detail_op_bits(ctx.detail, 32)
	seq := m68k_write_operand_local(ctx, dst, bits, "res", result)
	if seq == nil {
		return nil
	}
	if set_flags {
		seq = il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), bits, il_false(), il_false(), nil))
	}
	return seq
}

m68k_lift_tst :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	seq: ^il.Effect
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if !m68k_operand_to_local(ctx, "dst", &ctx.detail.operands[0], bits, &seq) {
		return nil
	}
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("dst"), bits, il_false(), il_false(), nil))
}

m68k_lift_clr :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	return m68k_lift_unary_write_result(ctx, il_un(m68k_detail_op_bits(ctx.detail, 32), 0), true)
}

m68k_lift_not :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	bits := m68k_detail_op_bits(ctx.detail, 32)
	seq: ^il.Effect
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", &ctx.detail.operands[0], bits, &seq) {
		return nil
	}
	seq = il_seq(seq, il_setl("res", il_lognot(il_varl("dst"))))
	write := m68k_write_rw_operand(ctx, &dst_rw, bits, il_varl("res"))
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), bits, il_false(), il_false(), nil))
}

m68k_lift_neg :: proc "contextless" (ctx: ^M68k_Lifter, with_extend: bool) -> ^il.Effect {
	bits := m68k_detail_op_bits(ctx.detail, 32)
	seq: ^il.Effect
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", &ctx.detail.operands[0], bits, &seq) {
		return nil
	}
	if with_extend {
		seq = il_seq(
			seq,
			il_setl("borrow", il_bool_to_bv(m68k_ccr_bit(M68K_CCR_X), bits)),
			il_setl("res", il_sub(il_sub(il_un(bits, 0), il_varl("dst")), il_varl("borrow"))),
		)
	} else {
		seq = il_seq(seq, il_setl("res", il_sub(il_sub(il_un(bits, 0), il_varl("dst")), il_un(bits, 0))))
	}
	write := m68k_write_rw_operand(ctx, &dst_rw, bits, il_varl("res"))
	seq = il_seq(seq, write)
	seq = m68k_then(seq, dst_rw.post)
	carry := il_non_zero(il_varl("dst"))
	if with_extend {
		carry = il_or(carry, m68k_ccr_bit(M68K_CCR_X))
		return il_seq(seq, m68k_set_flags_nzvcx_extend(il_varl("res"), bits, m68k_negx_overflow(bits), carry))
	}
	overflow := m68k_sub_overflow(il_un(bits, 0), il_varl("dst"), il_varl("res"))
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), bits, overflow, carry, il_dup(carry)))
}

m68k_lift_swap :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[0]) {
		return nil
	}
	reg := ctx.detail.operands[0].reg
	v := m68k_reg_value(ctx, reg)
	res := il_logor(il_shiftl0(v, il_u8(16)), il_shiftr0(il_dup(v), il_u8(16)))
	return il_seq(
		il_setl("res", il_dup(res)),
		m68k_write_reg_sized(ctx, reg, 32, res),
		m68k_set_flags_nzvcx(il_varl("res"), 32, il_false(), il_false(), nil),
	)
}

m68k_lift_exg :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_REG || ctx.detail.operands[1].type != cs.M68K_OP_REG {
		return nil
	}
	a := ctx.detail.operands[0].reg
	b := ctx.detail.operands[1].reg
	return il_seq(
		il_setl("tmp", m68k_read_reg_sized(ctx, a, 32)),
		m68k_write_reg_sized(ctx, a, 32, m68k_read_reg_sized(ctx, b, 32)),
		m68k_write_reg_sized(ctx, b, 32, il_varl("tmp")),
	)
}

@(private = "file")
m68k_signed_zero_for_bits :: proc "contextless" (bits: u32) -> ^il.Pure {
	return il_s16(0) if bits == 16 else il_s32(0)
}

m68k_lift_chk :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[1]) {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 16)
	if bits != 16 && bits != 32 {
		return nil
	}
	seq: ^il.Effect
	if !m68k_operand_to_local(ctx, "bound", &ctx.detail.operands[0], bits, &seq) {
		return nil
	}
	dst := m68k_read_reg_sized(ctx, ctx.detail.operands[1].reg, bits)
	if dst == nil {
		return nil
	}
	seq = il_seq(seq, il_setl("dst", dst))

	neg_trap := il_seq(
		m68k_set_ccr_from_value(m68k_ccr_with_flag(il_unsigned(8, il_varg("sr")), M68K_CCR_N, il_true())),
		m68k_exception(.Chk, .Chk, "m68k_chk"),
	)
	high_trap := il_seq(
		m68k_set_ccr_from_value(m68k_ccr_with_flag(il_unsigned(8, il_varg("sr")), M68K_CCR_N, il_false())),
		m68k_exception(.Chk, .Chk, "m68k_chk"),
	)
	return il_seq(
		seq,
		il_branch(
			il_slt(il_varl("dst"), m68k_signed_zero_for_bits(bits)),
			neg_trap,
			il_branch(il_sgt(il_varl("dst"), il_varl("bound")), high_trap, il_empty()),
		),
	)
}

@(private = "file")
m68k_cmp2_extend_value :: proc "contextless" (value: ^il.Pure, bits: u32) -> ^il.Pure {
	return value if bits == 32 else il_signed(32, value)
}

@(private = "file")
m68k_cmp2_outside_bounds :: proc "contextless" () -> ^il.Pure {
	ordered := il_sle(il_varl("lower"), il_varl("upper"))
	outside_ordered := il_or(il_slt(il_varl("rn"), il_varl("lower")), il_sgt(il_varl("rn"), il_varl("upper")))
	outside_wrapped := il_and(il_sgt(il_varl("rn"), il_varl("upper")), il_slt(il_varl("rn"), il_varl("lower")))
	return il_or(
		il_and(ordered, outside_ordered),
		il_and(il_inv(il_sle(il_varl("lower"), il_varl("upper"))), outside_wrapped),
	)
}

@(private = "file")
m68k_set_flags_cmp2 :: proc "contextless" () -> ^il.Effect {
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xfa))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_Z, il_non_zero(il_varl("equal")))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, il_non_zero(il_varl("outside")))
	return m68k_set_ccr_from_value(ccr)
}

m68k_lift_cmp2_chk2 :: proc "contextless" (ctx: ^M68k_Lifter, trap: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if !m68k_op_is_mem_addr(&ctx.detail.operands[0]) || !m68k_op_is_gpr(&ctx.detail.operands[1]) {
		return nil
	}
	bounds := &ctx.detail.operands[0]
	reg := &ctx.detail.operands[1]
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 8 && bits != 16 && bits != 32 {
		return nil
	}
	ea := m68k_effective_addr(ctx, bounds, bits)
	if ea.addr == nil {
		return nil
	}
	rn := m68k_read_reg_sized(ctx, reg.reg, 32 if m68k_reg_is_areg(reg.reg) else bits)
	if rn == nil {
		return nil
	}
	if m68k_reg_is_dreg(reg.reg) {
		rn = m68k_cmp2_extend_value(rn, bits)
	}
	addr := il_unsigned(32, ea.addr)
	upper_addr := il_add(il_varl("bounds_addr"), il_u32(u64(m68k_bits_access_bytes(bits))))
	seq := il_seq(
		il_setl("bounds_addr", addr),
		il_setl("lower", m68k_cmp2_extend_value(il_loadw(bits, il_varl("bounds_addr")), bits)),
		il_setl("upper", m68k_cmp2_extend_value(il_loadw(bits, upper_addr), bits)),
		il_setl("rn", rn),
		il_setl("outside", il_bool_to_bv(m68k_cmp2_outside_bounds(), 1)),
		il_setl(
			"equal",
			il_bool_to_bv(il_or(il_eq(il_varl("rn"), il_varl("lower")), il_eq(il_varl("rn"), il_varl("upper"))), 1),
		),
		m68k_set_flags_cmp2(),
	)
	seq = m68k_effect_pre_post(ea.pre, seq, ea.post)
	if trap {
		seq = il_seq(
			seq,
			il_branch(il_non_zero(il_varl("outside")), m68k_exception(.Chk, .Chk, "m68k_chk"), il_empty()),
		)
	}
	return seq
}

m68k_lift_cas :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 3 {
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[0]) ||
	   !m68k_op_is_data_reg(&ctx.detail.operands[1]) ||
	   !m68k_op_is_mem_addr(&ctx.detail.operands[2]) {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 8 && bits != 16 && bits != 32 {
		return nil
	}
	cmp := m68k_read_reg_sized(ctx, ctx.detail.operands[0].reg, bits)
	upd := m68k_read_reg_sized(ctx, ctx.detail.operands[1].reg, bits)
	if cmp == nil || upd == nil {
		return nil
	}
	seq := il_seq(il_setl("cmp", cmp), il_setl("upd", upd))
	dst_rw: M68k_Read_Write_Operand
	if !m68k_rw_operand_to_local(ctx, &dst_rw, "dst", "dst_addr", &ctx.detail.operands[2], bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(seq, il_setl("res", il_sub(il_varl("dst"), il_varl("cmp"))))
	success := m68k_write_rw_operand(ctx, &dst_rw, bits, il_varl("upd"))
	failure := m68k_write_reg_sized(ctx, ctx.detail.operands[0].reg, bits, il_varl("dst"))
	if success == nil || failure == nil {
		m68k_rw_operand_fini(&dst_rw)
		il.rz_il_op_effect_free(success)
		il.rz_il_op_effect_free(failure)
		il.rz_il_op_effect_free(seq)
		return nil
	}
	seq = il_seq(
		seq,
		il_branch(il_eq(il_unsigned(bits, il_varl("cmp")), il_unsigned(bits, il_varl("dst"))), success, failure),
	)
	seq = m68k_then(seq, dst_rw.post)
	return il_seq(
		seq,
		m68k_set_flags_nzvcx(
			il_varl("res"),
			bits,
			m68k_sub_overflow(il_varl("dst"), il_varl("cmp"), il_varl("res")),
			il_ult(il_varl("dst"), il_varl("cmp")),
			nil,
		),
	)
}

m68k_lift_cas2 :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 3 {
		return nil
	}
	if !m68k_op_is_data_reg_pair(&ctx.detail.operands[0]) ||
	   !m68k_op_is_data_reg_pair(&ctx.detail.operands[1]) ||
	   !m68k_op_is_gpr_reg_pair(&ctx.detail.operands[2]) {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 16 && bits != 32 {
		return nil
	}

	cmp := &ctx.detail.operands[0]
	upd := &ctx.detail.operands[1]
	addr := &ctx.detail.operands[2]
	addr0 := m68k_read_reg_sized(ctx, addr.reg_pair.reg_0, 32)
	addr1 := m68k_read_reg_sized(ctx, addr.reg_pair.reg_1, 32)
	cmp0 := m68k_read_reg_sized(ctx, cmp.reg_pair.reg_0, bits)
	cmp1 := m68k_read_reg_sized(ctx, cmp.reg_pair.reg_1, bits)
	upd0 := m68k_read_reg_sized(ctx, upd.reg_pair.reg_0, bits)
	upd1 := m68k_read_reg_sized(ctx, upd.reg_pair.reg_1, bits)
	if addr0 == nil || addr1 == nil || cmp0 == nil || cmp1 == nil || upd0 == nil || upd1 == nil {
		return nil
	}

	success := il_seq(
		il_storew(il_varl("addr0"), il_unsigned(bits, il_varl("upd0"))),
		il_storew(il_varl("addr1"), il_unsigned(bits, il_varl("upd1"))),
	)
	fail_second := m68k_write_reg_sized(ctx, cmp.reg_pair.reg_1, bits, il_varl("dst1"))
	fail_first := m68k_write_reg_sized(ctx, cmp.reg_pair.reg_0, bits, il_varl("dst0"))
	if success == nil || fail_second == nil || fail_first == nil {
		il.rz_il_op_effect_free(success)
		il.rz_il_op_effect_free(fail_second)
		il.rz_il_op_effect_free(fail_first)
		return nil
	}
	failure := il_seq(fail_second, fail_first)

	seq := il_seq(
		il_setl("addr0", addr0),
		il_setl("addr1", addr1),
		il_setl("cmp0", cmp0),
		il_setl("cmp1", cmp1),
		il_setl("upd0", upd0),
		il_setl("upd1", upd1),
		il_setl("dst0", il_loadw(bits, il_varl("addr0"))),
		il_setl("dst1", il_loadw(bits, il_varl("addr1"))),
		il_setl("first_eq", il_bool_to_bv(il_eq(il_varl("cmp0"), il_varl("dst0")), 1)),
	)
	seq = m68k_then(seq, il_setl("second_eq", il_bool_to_bv(il_eq(il_varl("cmp1"), il_varl("dst1")), 1)))
	seq = il_seq(
		seq,
		il_setl("res0", il_sub(il_varl("dst0"), il_varl("cmp0"))),
		il_setl("res1", il_sub(il_varl("dst1"), il_varl("cmp1"))),
		il_setl("flag_cmp", il_ite(il_non_zero(il_varl("first_eq")), il_varl("cmp1"), il_varl("cmp0"))),
		il_setl("flag_dst", il_ite(il_non_zero(il_varl("first_eq")), il_varl("dst1"), il_varl("dst0"))),
		il_setl("res", il_ite(il_non_zero(il_varl("first_eq")), il_varl("res1"), il_varl("res0"))),
		il_branch(il_and(il_non_zero(il_varl("first_eq")), il_non_zero(il_varl("second_eq"))), success, failure),
	)
	return il_seq(
		seq,
		m68k_set_flags_nzvcx(
			il_varl("res"),
			bits,
			m68k_sub_overflow(il_varl("flag_dst"), il_varl("flag_cmp"), il_varl("res")),
			il_ult(il_varl("flag_dst"), il_varl("flag_cmp")),
			nil,
		),
	)
}

@(private = "file")
m68k_tbl_extend_entry :: proc "contextless" (value: ^il.Pure, sign: bool) -> ^il.Pure {
	return il_signed(64, value) if sign else il_unsigned(64, value)
}

@(private = "file")
m68k_tbl_rounded_delta :: proc "contextless" () -> ^il.Pure {
	adjusted := il_ite(
		il_msb(il_varl("prod")),
		il_sub(il_varl("prod"), il_s64(0x80)),
		il_add(il_varl("prod"), il_s64(0x80)),
	)
	return il_sdiv(adjusted, il_s64(0x100))
}

@(private = "file")
m68k_tbl_unrounded_result :: proc "contextless" (bits: u32, sign: bool) -> ^il.Pure {
	result_bits := 32 if bits == 32 else bits + 8
	sized := il_unsigned(result_bits, il_varl("fixed"))
	return il_signed(32, sized) if sign else il_unsigned(32, sized)
}

@(private = "file")
m68k_tbl_immediate_base :: proc "contextless" (ctx: ^M68k_Lifter, bits: u32) -> ^il.Pure {
	return il_u32(ctx.addr + 4 + (1 if bits == 8 else 0))
}

m68k_lift_tbl :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[1]) {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst_reg := ctx.detail.operands[1].reg
	bits := m68k_detail_op_bits(ctx.detail, 32)
	if bits != 8 && bits != 16 && bits != 32 {
		return nil
	}

	sign := m68k_tbl_insn_is_signed(ctx.insn.id)
	unrounded := m68k_tbl_insn_is_unrounded(ctx.insn.id)
	seq := il_seq(
		il_setl("x", m68k_read_reg_sized(ctx, dst_reg, 16)),
		il_setl("frac", il_unsigned(64, il_logand(il_varl("x"), il_u16(0xff)))),
	)

	if m68k_op_is_data_reg_pair(src) {
		seq = il_seq(
			seq,
			il_setl("entry0", m68k_tbl_extend_entry(m68k_read_reg_sized(ctx, src.reg_pair.reg_0, bits), sign)),
			il_setl("entry1", m68k_tbl_extend_entry(m68k_read_reg_sized(ctx, src.reg_pair.reg_1, bits), sign)),
		)
	} else if m68k_op_is_mem_addr(src) {
		ea := m68k_effective_addr(ctx, src, bits)
		if ea.addr == nil {
			return nil
		}
		bytes := m68k_bits_access_bytes(bits)
		seq = il_seq(
			seq,
			m68k_effect_pre_post(
				ea.pre,
				il_seq(
					il_setl("base", il_unsigned(32, ea.addr)),
					il_setl("index", il_unsigned(32, il_shiftr0(il_logand(il_varl("x"), il_u16(0xff00)), il_u8(8)))),
					il_setl("entry_addr", il_add(il_varl("base"), il_mul(il_varl("index"), il_u32(u64(bytes))))),
					il_setl("entry0", m68k_tbl_extend_entry(il_loadw(bits, il_varl("entry_addr")), sign)),
					il_setl(
						"entry1",
						m68k_tbl_extend_entry(il_loadw(bits, il_add(il_varl("entry_addr"), il_u32(u64(bytes)))), sign),
					),
				),
				ea.post,
			),
		)
	} else if src.type == cs.M68K_OP_IMM {
		bytes := m68k_bits_access_bytes(bits)
		seq = il_seq(
			seq,
			il_setl("base", m68k_tbl_immediate_base(ctx, bits)),
			il_setl("index", il_unsigned(32, il_shiftr0(il_logand(il_varl("x"), il_u16(0xff00)), il_u8(8)))),
			il_setl("entry_addr", il_add(il_varl("base"), il_mul(il_varl("index"), il_u32(u64(bytes))))),
			il_setl("entry0", m68k_tbl_extend_entry(il_loadw(bits, il_varl("entry_addr")), sign)),
			il_setl(
				"entry1",
				m68k_tbl_extend_entry(il_loadw(bits, il_add(il_varl("entry_addr"), il_u32(u64(bytes)))), sign),
			),
		)
	} else {
		il.rz_il_op_effect_free(seq)
		return nil
	}

	seq = il_seq(
		seq,
		il_setl("diff", il_sub(il_varl("entry1"), il_varl("entry0"))),
		il_setl("prod", il_mul(il_varl("diff"), il_varl("frac"))),
	)
	if unrounded {
		seq = il_seq(
			seq,
			il_setl("fixed", il_add(il_shiftl0(il_varl("entry0"), il_u8(8)), il_varl("prod"))),
			il_setl("res", m68k_tbl_unrounded_result(bits, sign)),
			m68k_write_reg_sized(ctx, dst_reg, 32, il_varl("res")),
		)
		// M68000PRM 7-9/7-13: both TBLSN and TBLUN check the integer
		// portion against the signed 24-bit range. With eight fractional
		// bits this is a signed 32-bit range check before truncation.
		overflow := m68k_signed_out_of_range(il_varl("fixed"), 32) if bits == 32 else il_false()
		return il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), 32, overflow, il_false(), nil))
	}

	seq = il_seq(
		seq,
		il_setl("res", il_unsigned(bits, il_add(il_varl("entry0"), m68k_tbl_rounded_delta()))),
		m68k_write_reg_sized(ctx, dst_reg, bits, il_varl("res")),
	)
	return il_seq(seq, m68k_set_flags_nzvcx(il_varl("res"), bits, il_false(), il_false(), nil))
}

m68k_lift_mul :: proc "contextless" (ctx: ^M68k_Lifter, sign: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	dst_op := &ctx.detail.operands[1]

	if dst_op.type == cs.M68K_OP_REG_PAIR {
		bits := m68k_detail_op_bits(ctx.detail, 32)
		if bits != 32 {
			return nil
		}
		high_reg := dst_op.reg_pair.reg_0
		low_reg := dst_op.reg_pair.reg_1
		if !m68k_reg_is_dreg(high_reg) || !m68k_reg_is_dreg(low_reg) || high_reg == low_reg {
			return nil
		}
		seq: ^il.Effect
		if !m68k_operand_to_local(ctx, "src", &ctx.detail.operands[0], bits, &seq) {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		dst := m68k_read_reg_sized(ctx, low_reg, bits)
		if dst == nil {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		write_high := m68k_write_reg_sized(ctx, high_reg, 32, il_shiftr0(il_varl("res"), il_u8(32)))
		write_low := m68k_write_reg_sized(ctx, low_reg, 32, il_varl("res"))
		if write_high == nil || write_low == nil {
			il.rz_il_op_effect_free(write_high)
			il.rz_il_op_effect_free(write_low)
			il.rz_il_op_effect_free(seq)
			return nil
		}
		lhs := il_signed(64, il_varl("dst")) if sign else il_unsigned(64, il_varl("dst"))
		rhs := il_signed(64, il_varl("src")) if sign else il_unsigned(64, il_varl("src"))
		return il_seq(
			seq,
			il_seq(
				il_setl("dst", dst),
				il_setl("res", il_mul(lhs, rhs)),
				write_low,
				write_high,
				m68k_set_flags_nzvcx(il_varl("res"), 64, il_false(), il_false(), nil),
			),
		)
	}

	if dst_op.type != cs.M68K_OP_REG {
		return nil
	}
	seq: ^il.Effect
	bits := m68k_detail_op_bits(ctx.detail, 16)
	if bits != 16 && bits != 32 {
		return nil
	}
	if !m68k_operand_to_local(ctx, "src", &ctx.detail.operands[0], bits, &seq) {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	reg := dst_op.reg
	dst := m68k_read_reg_sized(ctx, reg, bits)
	if dst == nil {
		il.rz_il_op_effect_free(seq)
		return nil
	}
	product_bits: u32 = 64 if bits == 32 else 32
	lhs := il_signed(product_bits, dst) if sign else il_unsigned(product_bits, dst)
	rhs := il_signed(product_bits, il_varl("src")) if sign else il_unsigned(product_bits, il_varl("src"))
	if bits == 32 {
		overflow: ^il.Pure
		if m68k_mode_is_coldfire(ctx.mode) {
			overflow = il_false()
		} else if sign {
			overflow = m68k_signed_out_of_range(il_varl("res_wide"), 32)
		} else {
			overflow = il_ugt(il_varl("res_wide"), il_u64(u64(max(u32))))
		}
		return il_seq(
			seq,
			il_seq(
				il_setl("res_wide", il_mul(lhs, rhs)),
				il_setl("res", il_unsigned(32, il_varl("res_wide"))),
				m68k_write_reg_sized(ctx, reg, 32, il_varl("res")),
				m68k_set_flags_nzvcx(il_varl("res"), 32, overflow, il_false(), nil),
			),
		)
	}

	res := il_mul(lhs, rhs)
	return il_seq(
		seq,
		il_seq(
			il_setl("res", il_dup(res)),
			m68k_write_reg_sized(ctx, reg, 32, res),
			m68k_set_flags_nzvcx(il_varl("res"), 32, il_false(), il_false(), nil),
		),
	)
}
