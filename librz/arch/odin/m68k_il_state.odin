// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Access of RzIL to registers, flags and operands, for all lifters
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

M68K_ADDR_BITS :: 32
// The size of an extended precision number in memory
M68K_FMOVEM_EXTENDED_BITS :: 96

// The lifter's view of an instruction
M68k_Lifter :: struct {
	// Capstone, for the names of registers
	handle:            cs.csh,
	mode:              cs.cs_mode,
	insn:              ^cs.cs_insn,
	detail:            ^cs.cs_m68k,
	addr:              u64,
	next_address:      u64,
	// An FPU instruction was lifted to an illegal or unimplemented label.
	fpu_lift_rejected: bool,
}

// An effective address with the effects of its access
M68k_Address :: struct {
	// nil if it can't be computed
	addr: ^il.Pure,
	// Before and after the access. May be nil.
	pre:  ^il.Effect,
	post: ^il.Effect,
}

// An operand which is read and then written
M68k_Read_Write_Operand :: struct {
	op:         ^cs.cs_m68k_op,
	// The local with the address of an operand in memory, or nil
	addr_local: cstring,
	// After the access. May be nil.
	post:       ^il.Effect,
}

M68k_Trap :: enum u32 {
	Trap,
	Bkpt,
	Trapcc,
	Ftrapcc,
	Trapv,
	Bgnd,
	Div_Zero,
	Chk,
	Illegal,
	Privilege,
	Format,
	Fpu,
}

// Numbers of exception vectors
M68k_Vector :: enum u32 {
	Illegal      = 4,
	Zero_Divide  = 5,
	Chk          = 6,
	Trapv_Trapcc = 7,
	Privilege    = 8,
	Format_Error = 14,
	Fp_Bsun      = 48,
	Fp_Dz        = 50,
}

// Bits of the status register
M68K_CCR_C :: 0
M68K_CCR_V :: 1
M68K_CCR_Z :: 2
M68K_CCR_N :: 3
M68K_CCR_X :: 4
M68K_SR_M :: 12
M68K_SR_S :: 13

// Bits of the FPU status register
M68K_FPSR_CC_N :: 27
M68K_FPSR_CC_Z :: 26
M68K_FPSR_CC_I :: 25
M68K_FPSR_CC_NAN :: 24
M68K_FPSR_CC_MASK :: 1 << M68K_FPSR_CC_N | 1 << M68K_FPSR_CC_Z | 1 << M68K_FPSR_CC_I | 1 << M68K_FPSR_CC_NAN
M68K_FPSR_EXC_BSUN :: 15
M68K_FPSR_EXC_SNAN :: 14
M68K_FPSR_EXC_OPERR :: 13
M68K_FPSR_EXC_OVFL :: 12
M68K_FPSR_EXC_UNFL :: 11
M68K_FPSR_EXC_DZ :: 10
M68K_FPSR_EXC_INEX2 :: 9
M68K_FPSR_EXC_INEX1 :: 8
M68K_FPSR_EXC_MASK :: 0xff00
M68K_FPSR_AEXC_IOP :: 7
M68K_FPSR_AEXC_OVFL :: 6
M68K_FPSR_AEXC_UNFL :: 5
M68K_FPSR_AEXC_DZ :: 4
M68K_FPSR_AEXC_INEX :: 3
M68K_FPSR_QUOTIENT_SHIFT :: 16
M68K_FPSR_QUOTIENT_MASK :: 0xff << M68K_FPSR_QUOTIENT_SHIFT

@(private = "file")
M68K_CACR_EUSP :: 4

// The sequence of both effects. Each may be nil.
m68k_then :: proc "contextless" (first, second: ^il.Effect) -> ^il.Effect {
	if first == nil || second == nil {
		return first if first != nil else second
	}
	return il_seq(first, second)
}

@(private = "file")
m68k_mode_has_master_stack :: proc "contextless" (mode: cs.cs_mode) -> bool {
	// MC68060UM 11.1.2: the 68060 retains SR.M for software use, but has
	// only one supervisor stack.
	return mode == cs.CS_MODE_M68K_020 || mode == cs.CS_MODE_M68K_030 || mode == cs.CS_MODE_M68K_040
}

@(private = "file")
m68k_sr_bit :: proc "contextless" (bit: u32) -> ^il.Pure {
	return il_non_zero(il_logand(il_unsigned(16, il_varg("sr")), il_u16(u64(u32(1) << bit))))
}

@(private = "file")
m68k_is_supervisor_stack_bank :: proc "contextless" (ctx: ^M68k_Lifter, reg: cs.m68k_reg) -> bool {
	return m68k_mode_has_master_stack(ctx.mode) && (reg == cs.M68K_REG_ISP || reg == cs.M68K_REG_MSP)
}

@(private = "file")
m68k_supervisor_stack_bank_active :: proc "contextless" (reg: cs.m68k_reg) -> ^il.Pure {
	// M68000PRM 1.3.1/1.3.2: ISP and MSP name the physical A7 banks.
	// Their globals hold saved values only while the bank is inactive.
	return il_and(
		m68k_sr_bit(M68K_SR_S),
		m68k_sr_bit(M68K_SR_M) if reg == cs.M68K_REG_MSP else il_inv(m68k_sr_bit(M68K_SR_M)),
	)
}

m68k_reg_value :: proc "contextless" (ctx: ^M68k_Lifter, reg: cs.m68k_reg) -> ^il.Pure {
	name: cstring = cs.cs_reg_name(ctx.handle, reg)
	if name == nil {
		util.warn_if_reached()
		return nil
	}
	if m68k_is_supervisor_stack_bank(ctx, reg) {
		return il_ite(m68k_supervisor_stack_bank_active(reg), il_varg("a7"), il_varg(name))
	}
	return il_varg(name)
}

m68k_read_reg_sized :: proc "contextless" (ctx: ^M68k_Lifter, reg: cs.m68k_reg, bits: u32) -> ^il.Pure {
	name: cstring = cs.cs_reg_name(ctx.handle, reg)
	if name == nil {
		util.warn_if_reached()
		return nil
	}
	switch reg {
	case cs.M68K_REG_A0 ..= cs.M68K_REG_A7, cs.M68K_REG_PC, cs.M68K_REG_USP:
		return il_varg(name) if bits == 32 else il_unsigned(bits, il_varg(name))
	case cs.M68K_REG_MSP, cs.M68K_REG_ISP:
		return m68k_reg_value(ctx, reg) if bits == 32 else il_unsigned(bits, m68k_reg_value(ctx, reg))
	case cs.M68K_REG_CCR:
		return il_unsigned(bits, il_varg("sr")) if bits <= 8 else il_unsigned(bits, il_unsigned(8, il_varg("sr")))
	case cs.M68K_REG_SR:
		return il_varg(name) if bits == 16 else il_unsigned(bits, il_varg(name))
	case cs.M68K_REG_FP0 ..= cs.M68K_REG_FP7:
		return il_varg(name) if bits == 80 else il_unsigned(bits, il_varg(name))
	}
	if m68k_reg_name_is_mmu_root_pointer(name) {
		return il_varg(name) if bits == 64 else il_unsigned(bits, il_varg(name))
	}
	return il_varg(name) if bits == 32 else il_unsigned(bits, il_varg(name))
}

m68k_set_ccr_from_value :: proc "contextless" (new_ccr: ^il.Pure) -> ^il.Effect {
	ccr8 := il_unsigned(8, new_ccr)
	return il_setg("sr", il_logor(il_logand(il_varg("sr"), il_u16(0xff00)), il_unsigned(16, ccr8)))
}

m68k_ccr_bit :: proc "contextless" (bit: u32) -> ^il.Pure {
	return il_non_zero(il_logand(il_unsigned(8, il_varg("sr")), il_u8(u64(u32(1) << bit))))
}

m68k_fpsr_bit :: proc "contextless" (bit: u32) -> ^il.Pure {
	return il_non_zero(il_logand(il_unsigned(32, il_varg("fpsr")), il_u32(u64(u32(1) << bit))))
}

m68k_set_fpsr_cc :: proc "contextless" (n, z, i, nan: ^il.Pure) -> ^il.Effect {
	cc := il_shiftl0(il_bool_to_bv(n, 32), il_u8(M68K_FPSR_CC_N))
	cc = il_logor(cc, il_shiftl0(il_bool_to_bv(z, 32), il_u8(M68K_FPSR_CC_Z)))
	cc = il_logor(cc, il_shiftl0(il_bool_to_bv(i, 32), il_u8(M68K_FPSR_CC_I)))
	cc = il_logor(cc, il_shiftl0(il_bool_to_bv(nan, 32), il_u8(M68K_FPSR_CC_NAN)))
	return il_setg(
		"fpsr",
		il_logor(il_logand(il_unsigned(32, il_varg("fpsr")), il_u32(u64(~u32(M68K_FPSR_CC_MASK)))), cc),
	)
}

@(private = "file")
m68k_cacr_eusp :: proc "contextless" (cacr: ^il.Pure) -> ^il.Pure {
	return il_non_zero(il_logand(il_unsigned(32, cacr), il_u32(1 << M68K_CACR_EUSP)))
}

@(private = "file")
m68k_coldfire_supervisor_stack :: proc "contextless" (sr: ^il.Pure) -> ^il.Pure {
	// MCF5208RM 3.2.3 and 5.2.1: the second A7 bank participates only
	// while CACR[EUSP] is enabled.
	return il_and(
		il_non_zero(il_logand(il_unsigned(16, sr), il_u16(1 << M68K_SR_S))),
		m68k_cacr_eusp(il_varg("cacr")),
	)
}

m68k_supervisor_mode :: proc "contextless" () -> ^il.Pure {
	return m68k_sr_bit(M68K_SR_S)
}

m68k_ccr_with_flag :: proc "contextless" (ccr: ^il.Pure, bit: u32, value: ^il.Pure) -> ^il.Pure {
	cleared := il_logand(ccr, il_u8(u64(~(u32(1) << bit))))
	flag := il_shiftl0(il_bool_to_bv(value, 8), il_u8(u64(bit)))
	return il_logor(cleared, flag)
}

m68k_set_flags_nzvcx :: proc "contextless" (value: ^il.Pure, bits: u32, v, c, x: ^il.Pure) -> ^il.Effect {
	val := il_unsigned(bits, value)
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xe0))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_N, il_msb(il_dup(val)))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_Z, il_is_zero(val))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_V, v if v != nil else il_false())
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, c if c != nil else il_false())
	if x != nil {
		ccr = m68k_ccr_with_flag(ccr, M68K_CCR_X, x)
	} else {
		ccr = il_logor(ccr, il_logand(il_unsigned(8, il_varg("sr")), il_u8(1 << M68K_CCR_X)))
	}
	return m68k_set_ccr_from_value(ccr)
}

m68k_set_flags_nzvcx_extend :: proc "contextless" (value: ^il.Pure, bits: u32, v, c: ^il.Pure) -> ^il.Effect {
	val := il_unsigned(bits, value)
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xe0))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_N, il_msb(il_dup(val)))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_Z, il_and(m68k_ccr_bit(M68K_CCR_Z), il_is_zero(val)))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_V, v)
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, c)
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_X, il_dup(c))
	return m68k_set_ccr_from_value(ccr)
}

m68k_set_flags_div :: proc "contextless" (quotient: ^il.Pure, bits: u32, overflow: ^il.Pure) -> ^il.Effect {
	quotient_sized := il_unsigned(bits, quotient)
	ccr := il_logand(il_unsigned(8, il_varg("sr")), il_u8(0xe0))
	no_overflow := il_inv(il_dup(overflow))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_N, il_and(no_overflow, il_msb(il_dup(quotient_sized))))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_Z, il_and(il_inv(il_dup(overflow)), il_is_zero(quotient_sized)))
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_V, overflow)
	ccr = m68k_ccr_with_flag(ccr, M68K_CCR_C, il_false())
	ccr = il_logor(ccr, il_logand(il_unsigned(8, il_varg("sr")), il_u8(1 << M68K_CCR_X)))
	return m68k_set_ccr_from_value(ccr)
}

m68k_add_overflow :: proc "contextless" (a, b, r: ^il.Pure) -> ^il.Pure {
	same_sign := il_eq(il_bool_to_bv(il_msb(il_dup(a)), 1), il_bool_to_bv(il_msb(b), 1))
	diff_result := il_ne(il_bool_to_bv(il_msb(a), 1), il_bool_to_bv(il_msb(r), 1))
	return il_and(same_sign, diff_result)
}

m68k_sub_overflow :: proc "contextless" (a, b, r: ^il.Pure) -> ^il.Pure {
	diff_sign := il_ne(il_bool_to_bv(il_msb(il_dup(a)), 1), il_bool_to_bv(il_msb(b), 1))
	diff_result := il_ne(il_bool_to_bv(il_msb(a), 1), il_bool_to_bv(il_msb(r), 1))
	return il_and(diff_sign, diff_result)
}

m68k_signed_out_of_range :: proc "contextless" (value: ^il.Pure, bits: u32) -> ^il.Pure {
	min := i64(-(u64(1) << (bits - 1)))
	max := i64(u64(1) << (bits - 1) - 1)
	return il_or(il_slt(il_dup(value), il_s64(min)), il_sgt(value, il_s64(max)))
}

m68k_addx_overflow :: proc "contextless" (bits: u32) -> ^il.Pure {
	sum := il_add(
		il_add(il_signed(64, il_varl("dst")), il_signed(64, il_varl("src"))),
		il_unsigned(64, il_varl("x")),
	)
	return m68k_signed_out_of_range(sum, bits)
}

m68k_subx_overflow :: proc "contextless" (bits: u32) -> ^il.Pure {
	diff := il_sub(
		il_sub(il_signed(64, il_varl("dst")), il_signed(64, il_varl("src"))),
		il_unsigned(64, il_varl("x")),
	)
	return m68k_signed_out_of_range(diff, bits)
}

m68k_negx_overflow :: proc "contextless" (bits: u32) -> ^il.Pure {
	diff := il_sub(il_sub(il_s64(0), il_signed(64, il_varl("dst"))), il_unsigned(64, il_varl("borrow")))
	return m68k_signed_out_of_range(diff, bits)
}

@(private = "file")
m68k_reg_write_value :: proc "contextless" (
	ctx: ^M68k_Lifter,
	reg: cs.m68k_reg,
	bits: u32,
	value: ^il.Pure,
) -> ^il.Pure {
	if m68k_reg_is_dreg(reg) && bits < 32 {
		mask: u32 = 0xffffff00 if bits == 8 else 0xffff0000
		return il_logor(il_logand(m68k_reg_value(ctx, reg), il_u32(u64(mask))), il_unsigned(32, value))
	}
	if m68k_reg_is_areg(reg) && bits == 16 {
		return il_signed(32, value)
	}
	if reg == cs.M68K_REG_CCR {
		return il_unsigned(8, value)
	}
	if reg == cs.M68K_REG_SR {
		return il_unsigned(16, value)
	}
	if m68k_reg_is_fpu(reg) {
		return il_unsigned(80, value)
	}
	name: cstring = cs.cs_reg_name(ctx.handle, reg)
	if m68k_reg_name_is_mmu_root_pointer(name) {
		if bits == 64 {
			return il_unsigned(64, value)
		}
		return il_logor(il_logand(m68k_reg_value(ctx, reg), il_u64(0xffffffff00000000)), il_unsigned(64, value))
	}
	return il_unsigned(32, value)
}

m68k_write_reg_sized :: proc "contextless" (
	ctx: ^M68k_Lifter,
	reg: cs.m68k_reg,
	bits: u32,
	value: ^il.Pure,
) -> ^il.Effect {
	name: cstring = cs.cs_reg_name(ctx.handle, reg)
	if name == nil {
		util.warn_if_reached()
		il.rz_il_op_pure_free(value)
		return nil
	}
	if reg == cs.M68K_REG_PC {
		return il_jmp(il_unsigned(32, value))
	}
	if reg == cs.M68K_REG_CCR {
		return m68k_set_ccr_from_value(value)
	}
	if m68k_is_supervisor_stack_bank(ctx, reg) {
		sp := il_unsigned(32, value)
		return il_branch(m68k_supervisor_stack_bank_active(reg), il_setg("a7", il_dup(sp)), il_setg(name, sp))
	}
	if reg == cs.M68K_REG_CACR && m68k_mode_is_coldfire(ctx.mode) {
		// Changing EUSP in supervisor mode changes which physical A7 is
		// active, so preserve the outgoing bank before loading the incoming
		// one.
		enable_eusp := il_seq(
			il_setg("usp", il_unsigned(32, il_varg("a7"))),
			il_setg("a7", il_unsigned(32, il_varg("isp"))),
		)
		disable_eusp := il_seq(
			il_setg("isp", il_unsigned(32, il_varg("a7"))),
			il_setg("a7", il_unsigned(32, il_varg("usp"))),
		)
		switch_sp := il_branch(m68k_cacr_eusp(il_varg("cacr")), disable_eusp, enable_eusp)
		return il_seq(
			il_setl("cacr_write_value", il_unsigned(32, value)),
			il_branch(
				il_and(
					m68k_supervisor_mode(),
					il_xor(m68k_cacr_eusp(il_varg("cacr")), m68k_cacr_eusp(il_varl("cacr_write_value"))),
				),
				switch_sp,
				il_empty(),
			),
			il_setg("cacr", il_varl("cacr_write_value")),
		)
	}
	if reg == cs.M68K_REG_SR {
		if m68k_mode_is_coldfire(ctx.mode) {
			save_old_sp := il_branch(
				m68k_coldfire_supervisor_stack(il_varg("sr")),
				il_setg("isp", il_unsigned(32, il_varg("a7"))),
				il_setg("usp", il_unsigned(32, il_varg("a7"))),
			)
			load_new_sp := il_branch(
				m68k_coldfire_supervisor_stack(il_varl("sr_write_value")),
				il_setg("a7", il_unsigned(32, il_varg("isp"))),
				il_setg("a7", il_unsigned(32, il_varg("usp"))),
			)
			old_bank := il_ite(m68k_coldfire_supervisor_stack(il_varg("sr")), il_u8(1), il_u8(0))
			new_bank := il_ite(m68k_coldfire_supervisor_stack(il_varl("sr_write_value")), il_u8(1), il_u8(0))
			return il_seq(
				il_setl("sr_write_value", il_unsigned(16, value)),
				il_branch(il_ne(old_bank, new_bank), il_seq(save_old_sp, load_new_sp), il_empty()),
				il_setg("sr", il_varl("sr_write_value")),
			)
		}
		has_master_stack := m68k_mode_has_master_stack(ctx.mode)
		master_mask: u16 = 1 << M68K_SR_M if has_master_stack else 0
		save_old_sp := il_branch(
			il_is_zero(il_logand(il_unsigned(16, il_varg("sr")), il_u16(1 << M68K_SR_S))),
			il_setg("usp", il_unsigned(32, il_varg("a7"))),
			il_branch(
				il_non_zero(il_logand(il_unsigned(16, il_varg("sr")), il_u16(u64(master_mask)))),
				il_setg("msp", il_unsigned(32, il_varg("a7"))),
				il_setg("isp", il_unsigned(32, il_varg("a7"))),
			),
		)
		load_new_sp := il_branch(
			il_is_zero(il_logand(il_varl("sr_write_value"), il_u16(1 << M68K_SR_S))),
			il_setg("a7", il_unsigned(32, il_varg("usp"))),
			il_branch(
				il_non_zero(il_logand(il_varl("sr_write_value"), il_u16(u64(master_mask)))),
				il_setg("a7", il_unsigned(32, il_varg("msp"))),
				il_setg("a7", il_unsigned(32, il_varg("isp"))),
			),
		)
		old_bank := il_ite(
			il_is_zero(il_logand(il_unsigned(16, il_varg("sr")), il_u16(1 << M68K_SR_S))),
			il_u8(0),
			il_ite(
				il_non_zero(il_logand(il_unsigned(16, il_varg("sr")), il_u16(u64(master_mask)))),
				il_u8(2),
				il_u8(1),
			),
		)
		new_bank := il_ite(
			il_is_zero(il_logand(il_varl("sr_write_value"), il_u16(1 << M68K_SR_S))),
			il_u8(0),
			il_ite(il_non_zero(il_logand(il_varl("sr_write_value"), il_u16(u64(master_mask)))), il_u8(2), il_u8(1)),
		)
		return il_seq(
			il_setl("sr_write_value", il_unsigned(16, value)),
			il_branch(il_ne(old_bank, new_bank), il_seq(save_old_sp, load_new_sp), il_empty()),
			il_setg("sr", il_varl("sr_write_value")),
		)
	}
	return il_setg(name, m68k_reg_write_value(ctx, reg, bits, value))
}

m68k_mode_uses_later_movem_base_value :: proc "contextless" (mode: cs.cs_mode) -> bool {
	if m68k_mode_is_68020_or_later(mode) {
		return true
	}

	return mode == cs.CS_MODE_M68K_CPU32
}

m68k_mode_has_format_word :: proc "contextless" (mode: cs.cs_mode) -> bool {
	return mode != cs.CS_MODE_M68K_000
}

m68k_rte_format_valid :: proc "contextless" (mode: cs.cs_mode) -> ^il.Pure {
	switch mode {
	case cs.CS_MODE_M68K_010:
		return il_or(il_eq(il_varl("format"), il_u16(0)), il_eq(il_varl("format"), il_u16(8)))
	case cs.CS_MODE_M68K_020, cs.CS_MODE_M68K_030:
		return il_or(
			il_ult(il_varl("format"), il_u16(3)),
			il_and(il_uge(il_varl("format"), il_u16(9)), il_ult(il_varl("format"), il_u16(12))),
		)
	case cs.CS_MODE_M68K_040:
		return il_or(il_ult(il_varl("format"), il_u16(5)), il_eq(il_varl("format"), il_u16(7)))
	case cs.CS_MODE_M68K_060:
		return il_and(il_ult(il_varl("format"), il_u16(5)), il_ne(il_varl("format"), il_u16(1)))
	}

	if mode == cs.CS_MODE_M68K_CPU32 {
		return il_or(il_ult(il_varl("format"), il_u16(3)), il_eq(il_varl("format"), il_u16(12)))
	}

	return il_and(
		il_ult(il_varl("format"), il_u16(12)),
		il_and(il_ne(il_varl("format"), il_u16(5)), il_ne(il_varl("format"), il_u16(6))),
	)
}

m68k_rte_frame_size :: proc "contextless" (mode: cs.cs_mode) -> ^il.Pure {
	size := il_ite(
		il_eq(il_varl("format"), il_u16(0)),
		il_u32(8),
		il_ite(
			il_eq(il_varl("format"), il_u16(1)),
			il_u32(8),
			il_ite(
				il_eq(il_varl("format"), il_u16(2)),
				il_u32(12),
				il_ite(
					il_eq(il_varl("format"), il_u16(3)),
					il_u32(12),
					il_ite(
						il_eq(il_varl("format"), il_u16(4)),
						il_u32(16),
						il_ite(
							il_eq(il_varl("format"), il_u16(7)),
							il_u32(60),
							il_ite(
								il_eq(il_varl("format"), il_u16(8)),
								il_u32(58),
								il_ite(
									il_eq(il_varl("format"), il_u16(9)),
									il_u32(20),
									il_ite(il_eq(il_varl("format"), il_u16(10)), il_u32(32), il_u32(92)),
								),
							),
						),
					),
				),
			),
		),
	)

	if mode == cs.CS_MODE_M68K_CPU32 {
		size = il_ite(il_eq(il_varl("format"), il_u16(12)), il_u32(24), size)
	}

	return size
}

@(private = "file")
m68k_index_value :: proc "contextless" (ctx: ^M68k_Lifter, op: ^cs.cs_m68k_op) -> ^il.Pure {
	if op.mem.index_reg == cs.M68K_REG_INVALID {
		return il_u32(0)
	}
	idx := m68k_read_reg_sized(ctx, op.mem.index_reg, 32 if op.mem.index_size != 0 else 16)
	if idx == nil {
		return nil
	}
	idx = il_signed(32, idx) if op.mem.index_size == 0 else il_unsigned(32, idx)
	scale := op.mem.scale if op.mem.scale != 0 else 1
	if scale > 1 {
		idx = il_mul(idx, il_u32(u64(scale)))
	}
	return idx
}

@(private = "file")
m68k_branch_disp_base :: proc "contextless" (ctx: ^M68k_Lifter) -> u64 {
	// Capstone br_disp is relative to the opcode-word successor (addr+2).
	// FDBcc's encoding displacement is relative to the 16-bit displacement
	// word (addr+4 / MC68020 UM 7.2.2.3.2). Capstone already adds that extra
	// two bytes into br_disp.disp, so using addr+2 here is correct for both
	// DBcc/FBcc and FDBcc. Do not switch FDBcc to addr+4 or the offset is
	// applied twice.
	return ctx.addr + 2
}

m68k_branch_disp_target :: proc "contextless" (ctx: ^M68k_Lifter, op: ^cs.cs_m68k_op) -> ^il.Pure {
	if op.type != cs.M68K_OP_BR_DISP {
		return nil
	}
	return il_u32(m68k_branch_disp_base(ctx) + u64(op.br_disp.disp))
}

m68k_set_addr_reg_delta :: proc "contextless" (ctx: ^M68k_Lifter, reg: cs.m68k_reg, delta: i32) -> ^il.Effect {
	if !m68k_reg_is_areg(reg) {
		return nil
	}
	base := m68k_reg_value(ctx, reg)
	res := il_add(base, il_u32(u64(delta))) if delta >= 0 else il_sub(base, il_u32(u64(-delta)))
	return m68k_write_reg_sized(ctx, reg, 32, res)
}

m68k_effective_addr :: proc "contextless" (ctx: ^M68k_Lifter, op: ^cs.cs_m68k_op, bits: u32) -> M68k_Address {
	ea: M68k_Address
	base: ^il.Pure
	idx: ^il.Pure
	base_reg := m68k_op_base_reg(op)
	switch op.address_mode {
	case cs.M68K_AM_REGI_ADDR:
		ea.addr = m68k_reg_value(ctx, base_reg)
	case cs.M68K_AM_REGI_ADDR_POST_INC:
		ea.addr = m68k_reg_value(ctx, base_reg)
		ea.post = m68k_set_addr_reg_delta(
			ctx,
			base_reg,
			i32(m68k_reg_stack_access_bytes(ctx.mode, base_reg, bits)),
		)
	case cs.M68K_AM_REGI_ADDR_PRE_DEC:
		ea.pre = m68k_set_addr_reg_delta(
			ctx,
			base_reg,
			-i32(m68k_reg_stack_access_bytes(ctx.mode, base_reg, bits)),
		)
		ea.addr = m68k_reg_value(ctx, base_reg)
	case cs.M68K_AM_REGI_ADDR_DISP:
		ea.addr = il_add(
			il_unsigned(32, m68k_reg_value(ctx, base_reg)),
			il_unsigned(32, il_s32(i64(i32(op.mem.disp)))),
		)
	case cs.M68K_AM_AREGI_INDEX_8_BIT_DISP, cs.M68K_AM_AREGI_INDEX_BASE_DISP:
		disp := i64(op.mem.in_disp if op.address_mode == cs.M68K_AM_AREGI_INDEX_BASE_DISP else i32(op.mem.disp))
		base = m68k_reg_value(ctx, base_reg) if base_reg != cs.M68K_REG_INVALID else il_u32(0)
		idx = m68k_index_value(ctx, op)
		ea.addr = il_add(il_add(il_unsigned(32, base), il_unsigned(32, il_s32(i64(i32(disp))))), idx)
	case cs.M68K_AM_MEMI_PRE_INDEX:
		base = m68k_reg_value(ctx, base_reg) if base_reg != cs.M68K_REG_INVALID else il_u32(0)
		idx = m68k_index_value(ctx, op)
		ea.addr = il_add(
			il_loadw(32, il_add(il_add(base, idx), il_s32(i64(op.mem.in_disp)))),
			il_s32(i64(op.mem.out_disp)),
		)
	case cs.M68K_AM_MEMI_POST_INDEX:
		base = m68k_reg_value(ctx, base_reg) if base_reg != cs.M68K_REG_INVALID else il_u32(0)
		idx = m68k_index_value(ctx, op)
		ea.addr = il_add(
			il_add(il_loadw(32, il_add(base, il_s32(i64(op.mem.in_disp)))), idx),
			il_s32(i64(op.mem.out_disp)),
		)
	case cs.M68K_AM_PCI_DISP:
		ea.addr = il_u32(u64(m68k_pc_relative_base(ctx.insn, op) + u32(op.mem.disp)))
	case cs.M68K_AM_PCI_INDEX_8_BIT_DISP, cs.M68K_AM_PCI_INDEX_BASE_DISP:
		disp := i64(op.mem.in_disp if op.address_mode == cs.M68K_AM_PCI_INDEX_BASE_DISP else i32(op.mem.disp))
		idx = m68k_index_value(ctx, op)
		pc_base := m68k_pc_relative_base(ctx.insn, op)
		ea.addr = il_add(il_u32(u64(i64(pc_base) + disp)), idx)
	case cs.M68K_AM_PC_MEMI_PRE_INDEX:
		base = il_u32(u64(m68k_pc_relative_base(ctx.insn, op)))
		idx = m68k_index_value(ctx, op)
		ea.addr = il_add(
			il_loadw(32, il_add(il_add(base, idx), il_s32(i64(op.mem.in_disp)))),
			il_s32(i64(op.mem.out_disp)),
		)
	case cs.M68K_AM_PC_MEMI_POST_INDEX:
		base = il_u32(u64(m68k_pc_relative_base(ctx.insn, op)))
		idx = m68k_index_value(ctx, op)
		ea.addr = il_add(
			il_add(il_loadw(32, il_add(base, il_s32(i64(op.mem.in_disp)))), idx),
			il_s32(i64(op.mem.out_disp)),
		)
	case cs.M68K_AM_ABSOLUTE_DATA_SHORT:
		ea.addr = il_u32(u64(m68k_op_absolute_address(op, true)))
	case cs.M68K_AM_ABSOLUTE_DATA_LONG:
		ea.addr = il_u32(u64(m68k_op_absolute_address(op, false)))
	case:
		if m68k_op_is_mem_addr(op) && base_reg != cs.M68K_REG_INVALID {
			ea.addr = il_add(m68k_reg_value(ctx, base_reg), il_s32(i64(i32(op.mem.disp))))
		} else if m68k_op_is_mem_addr(op) {
			ea.addr = il_u32(u64(m68k_op_absolute_address(op, false)))
		}
	}
	return ea
}

m68k_read_operand :: proc "contextless" (
	ctx: ^M68k_Lifter,
	op: ^cs.cs_m68k_op,
	bits: u32,
	pre, post: ^^il.Effect,
) -> ^il.Pure {
	if pre != nil {
		pre^ = nil
	}
	if post != nil {
		post^ = nil
	}
	if m68k_op_is_mem_addr(op) {
		ea := m68k_effective_addr(ctx, op, bits)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			return nil
		}
		addr := ea.addr
		ea.addr = nil
		if pre != nil {
			pre^ = ea.pre
			ea.pre = nil
		}
		if post != nil {
			post^ = ea.post
			ea.post = nil
		}
		m68k_ea_fini(&ea)
		return il_loadw(bits, addr)
	}
	switch op.type {
	case cs.M68K_OP_REG:
		return m68k_read_reg_sized(ctx, op.reg, bits)
	case cs.M68K_OP_IMM:
		return il_un(bits, op.imm)
	case cs.M68K_OP_BR_DISP:
		return m68k_branch_disp_target(ctx, op)
	case cs.M68K_OP_FP_SINGLE:
		return il_f2bv(il_f32(op.simm))
	case cs.M68K_OP_FP_DOUBLE:
		return il_f2bv(il_f64(op.dimm))
	case:
		return nil
	}
}

@(private = "file")
m68k_write_operand_before_store :: proc "contextless" (
	ctx: ^M68k_Lifter,
	op: ^cs.cs_m68k_op,
	bits: u32,
	before_store: ^il.Effect,
	value: ^il.Pure,
) -> ^il.Effect {
	if m68k_op_is_mem_addr(op) {
		ea := m68k_effective_addr(ctx, op, bits)
		if ea.addr == nil {
			il.rz_il_op_effect_free(before_store)
			il.rz_il_op_pure_free(value)
			m68k_ea_fini(&ea)
			return nil
		}
		addr := ea.addr
		pre := ea.pre
		post := ea.post
		ea.addr = nil
		ea.pre = nil
		ea.post = nil
		m68k_ea_fini(&ea)
		store := il_storew(addr, il_unsigned(bits, value))
		if before_store != nil {
			store = il_seq(before_store, store)
		}
		return m68k_effect_pre_post(pre, store, post)
	}
	switch op.type {
	case cs.M68K_OP_REG:
		write := m68k_write_reg_sized(ctx, op.reg, bits, value)
		if write == nil {
			il.rz_il_op_effect_free(before_store)
			return nil
		}
		return m68k_then(before_store, write)
	case:
		il.rz_il_op_effect_free(before_store)
		il.rz_il_op_pure_free(value)
		return nil
	}
}

// Write value to op, including EA predecrement/postincrement.
//
// \param ctx Lift context
// \param op Destination operand
// \param bits Access width
// \param value Value to store; consumed on all paths
// \return `pre ; store ; post`. EA side effects are part of the returned effect.
//
// Do not sequence a SETL that the store reads *before* this effect: `pre` runs
// first and must not be assumed to commute with caller locals. Bind such a
// local with m68k_write_operand_local() so it is set after `pre`.
m68k_write_operand :: proc "contextless" (
	ctx: ^M68k_Lifter,
	op: ^cs.cs_m68k_op,
	bits: u32,
	value: ^il.Pure,
) -> ^il.Effect {
	return m68k_write_operand_before_store(ctx, op, bits, nil, value)
}

// Bind value to name after EA pre-effects, then store that local.
//
// \return `pre ; SETL(name, value) ; store(VARL(name)) ; post`
m68k_write_operand_local :: proc "contextless" (
	ctx: ^M68k_Lifter,
	op: ^cs.cs_m68k_op,
	bits: u32,
	name: cstring,
	value: ^il.Pure,
) -> ^il.Effect {
	if name == nil {
		il.rz_il_op_pure_free(value)
	}
	return m68k_write_operand_before_store(ctx, op, bits, il_setl(name, value), il_varl(name))
}

m68k_label :: proc "contextless" (label: cstring) -> ^il.Effect {
	if label == "m68k_illegal" {
		return il_seq(
			il_setl("trap_op", il_u32(u64(M68k_Trap.Illegal))),
			il_setl("trap_vector", il_u32(u64(M68k_Vector.Illegal))),
			il_goto(label),
		)
	}
	if label == "m68k_privilege" {
		return il_seq(
			il_setl("trap_op", il_u32(u64(M68k_Trap.Privilege))),
			il_setl("trap_vector", il_u32(u64(M68k_Vector.Privilege))),
			il_goto(label),
		)
	}
	return il_goto(label)
}

m68k_guard_supervisor :: proc "contextless" (effect: ^il.Effect) -> ^il.Effect {
	return il_branch(m68k_supervisor_mode(), effect, m68k_label("m68k_privilege")) if effect != nil else nil
}

m68k_write_status_reg_unchecked :: proc "contextless" (
	ctx: ^M68k_Lifter,
	reg: cs.m68k_reg,
	value: ^il.Pure,
) -> ^il.Effect {
	bits: u32 = 8 if reg == cs.M68K_REG_CCR else 16
	return m68k_write_reg_sized(ctx, reg, bits, value)
}

m68k_write_status_reg :: proc "contextless" (
	ctx: ^M68k_Lifter,
	reg: cs.m68k_reg,
	value: ^il.Pure,
) -> ^il.Effect {
	write := m68k_write_status_reg_unchecked(ctx, reg, value)
	if write == nil {
		return nil
	}
	if reg == cs.M68K_REG_SR {
		return il_branch(m68k_supervisor_mode(), write, m68k_label("m68k_privilege"))
	}
	return write
}

m68k_ea_fini :: proc "contextless" (ea: ^M68k_Address) {
	il.rz_il_op_pure_free(ea.addr)
	il.rz_il_op_effect_free(ea.pre)
	il.rz_il_op_effect_free(ea.post)
	ea^ = {}
}

// The sequence of the effects. pre and post may be nil. Without eff it frees
// them and returns nil.
m68k_effect_pre_post :: proc "contextless" (pre, eff, post: ^il.Effect) -> ^il.Effect {
	if eff == nil {
		il.rz_il_op_effect_free(pre)
		il.rz_il_op_effect_free(post)
		return nil
	}
	return m68k_then(pre, m68k_then(eff, post))
}

m68k_rw_operand_fini :: proc "contextless" (rw: ^M68k_Read_Write_Operand) {
	il.rz_il_op_effect_free(rw.post)
	rw^ = {}
}

m68k_exception :: proc "contextless" (trap_op: M68k_Trap, vector: M68k_Vector, label: cstring) -> ^il.Effect {
	return il_seq(
		il_setl("trap_op", il_u32(u64(trap_op))),
		il_setl("trap_vector", il_u32(u64(vector))),
		m68k_label(label),
	)
}

m68k_operand_to_local :: proc "contextless" (
	ctx: ^M68k_Lifter,
	name: cstring,
	op: ^cs.cs_m68k_op,
	bits: u32,
	seq: ^^il.Effect,
) -> bool {
	pre: ^il.Effect
	post: ^il.Effect
	value := m68k_read_operand(ctx, op, bits, &pre, &post)
	if value == nil {
		return false
	}
	set := m68k_effect_pre_post(pre, il_setl(name, value), post)
	seq^ = m68k_then(seq^, set)
	return true
}

m68k_rw_operand_to_local :: proc "contextless" (
	ctx: ^M68k_Lifter,
	rw: ^M68k_Read_Write_Operand,
	value_local, addr_local: cstring,
	op: ^cs.cs_m68k_op,
	bits: u32,
	seq: ^^il.Effect,
) -> bool {
	rw^ = M68k_Read_Write_Operand{op = op, addr_local = addr_local, post = nil}
	if m68k_op_is_mem_addr(op) {
		ea := m68k_effective_addr(ctx, op, bits)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			return false
		}
		pre := ea.pre
		ea.pre = nil
		addr := ea.addr
		ea.addr = nil
		load := m68k_effect_pre_post(
			pre,
			il_seq(
				il_setl(addr_local, il_unsigned(32, addr)),
				il_setl(value_local, il_loadw(bits, il_varl(addr_local))),
			),
			nil,
		)
		seq^ = m68k_then(seq^, load)
		rw.post = ea.post
		ea.post = nil
		m68k_ea_fini(&ea)
		return true
	}
	switch op.type {
	case cs.M68K_OP_REG:
		value := m68k_read_reg_sized(ctx, op.reg, bits)
		if value == nil {
			return false
		}
		seq^ = m68k_then(seq^, il_setl(value_local, value))
		return true
	case:
		return false
	}
}

m68k_write_rw_operand :: proc "contextless" (
	ctx: ^M68k_Lifter,
	rw: ^M68k_Read_Write_Operand,
	bits: u32,
	value: ^il.Pure,
) -> ^il.Effect {
	if m68k_op_is_mem_addr(rw.op) {
		return il_storew(il_varl(rw.addr_local), il_unsigned(bits, value))
	}
	switch rw.op.type {
	case cs.M68K_OP_REG:
		return m68k_write_reg_sized(ctx, rw.op.reg, bits, value)
	case:
		il.rz_il_op_pure_free(value)
		return nil
	}
}
