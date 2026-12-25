// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of FPU instructions which save, restore and move registers
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
M68K_FPCR_IMPLEMENTED_MASK :: 0x0000fff0
@(private = "file")
M68K_FPSR_IMPLEMENTED_MASK :: 0x0ffffff8
@(private = "file")
M68K_FMOVEM_FP_REG_BITS_MASK :: 0x00ff0000
@(private = "file")
M68K_FSAVE_IDLE_040 :: 0x41000000
@(private = "file")
M68K_FSAVE_IDLE_060 :: 0x00006000
@(private = "file")
M68K_FSAVE_EXCP_060 :: 0xe0
@(private = "file")
M68K_FSAVE_IDLE_68881 :: 0x1f180000
@(private = "file")
M68K_FSAVE_IDLE_68882 :: 0x1f380000
@(private = "file")
M68K_FSAVE_SIZE_040 :: 4
@(private = "file")
M68K_FSAVE_SIZE_060 :: 12
@(private = "file")
M68K_FSAVE_SIZE_68881 :: 28
@(private = "file")
M68K_FSAVE_SIZE_68882 :: 60
@(private = "file")
M68K_FRESTORE_UNIMP_040 :: 0x4130
@(private = "file")
M68K_FRESTORE_BUSY_040 :: 0x4160
@(private = "file")
M68K_FRESTORE_BUSY_68881 :: 0x1fb4
@(private = "file")
M68K_FRESTORE_BUSY_68882 :: 0x1fd4

@(rodata, private = "file")
M68K_FPU_REGISTERS := [8]cs.m68k_reg {
	cs.M68K_REG_FP0, cs.M68K_REG_FP1, cs.M68K_REG_FP2, cs.M68K_REG_FP3,
	cs.M68K_REG_FP4, cs.M68K_REG_FP5, cs.M68K_REG_FP6, cs.M68K_REG_FP7,
}

@(private = "file")
M68k_Fpu_State_Operation :: enum u32 {
	Save,
	Restore,
}

@(private = "file")
m68k_fsave_idle_format :: proc "contextless" (mode: cs.cs_mode) -> u32 {
	switch mode {
	case cs.CS_MODE_M68K_060:
		return M68K_FSAVE_IDLE_060
	case cs.CS_MODE_M68K_040:
		return M68K_FSAVE_IDLE_040
	case cs.CS_MODE_M68K_030:
		return M68K_FSAVE_IDLE_68882
	case:
		return M68K_FSAVE_IDLE_68881
	}
}

@(private = "file")
m68k_fsave_idle_size :: proc "contextless" (mode: cs.cs_mode) -> u32 {
	switch mode {
	case cs.CS_MODE_M68K_060:
		return M68K_FSAVE_SIZE_060
	case cs.CS_MODE_M68K_040:
		return M68K_FSAVE_SIZE_040
	case cs.CS_MODE_M68K_030:
		return M68K_FSAVE_SIZE_68882
	case:
		return M68K_FSAVE_SIZE_68881
	}
}

@(private = "file")
m68k_fsave_null_size :: proc "contextless" (mode: cs.cs_mode) -> u32 {
	return M68K_FSAVE_SIZE_060 if mode == cs.CS_MODE_M68K_060 else 4
}

@(private = "file")
m68k_fsave_store_idle_frame :: proc "contextless" (addr: ^il.Pure, format, size: u32) -> ^il.Effect {
	seq := il_seq(
		il_setl("fpu_state_addr", il_unsigned(M68K_ADDR_BITS, addr)),
		il_storew(il_varl("fpu_state_addr"), il_u32(u64(format))),
	)
	for off: u32 = 4; off < size; off += 4 {
		seq = il_seq(seq, il_storew(il_add(il_varl("fpu_state_addr"), il_u32(u64(off))), il_u32(0)))
	}
	return seq
}

@(private = "file")
m68k_fsave_store_null_frame :: proc "contextless" (addr: ^il.Pure, size: u32) -> ^il.Effect {
	seq := il_seq(
		il_setl("fpu_state_addr", il_unsigned(M68K_ADDR_BITS, addr)),
		il_storew(il_varl("fpu_state_addr"), il_u32(0)),
	)
	for off: u32 = 4; off < size; off += 4 {
		seq = il_seq(seq, il_storew(il_add(il_varl("fpu_state_addr"), il_u32(u64(off))), il_u32(0)))
	}
	return seq
}

@(private = "file")
m68k_fsave_store_current_frame :: proc "contextless" (addr: ^il.Pure, mode: cs.cs_mode) -> ^il.Effect {
	if mode == cs.CS_MODE_M68K_060 {
		status := il_ite(il_non_zero(il_varg("fpu_state")), il_u32(0), il_u32(M68K_FSAVE_IDLE_060))
		frame := il_ite(
			il_non_zero(il_varg("fpu_excp_frame")),
			il_varg("fpu_excp_frame"),
			il_append(status, il_u64(0)),
		)
		return il_seq(il_storew(addr, frame), il_setg("fpu_excp_frame", il_un(96, 0)))
	}
	null_addr := il_dup(addr)
	return il_branch(
		il_non_zero(il_varg("fpu_state")),
		m68k_fsave_store_null_frame(null_addr, m68k_fsave_null_size(mode)),
		m68k_fsave_store_idle_frame(addr, m68k_fsave_idle_format(mode), m68k_fsave_idle_size(mode)),
	)
}

// UM 6.4.2.1: version zero identifies a null frame and acts as a wildcard;
// its size byte is ignored. The low 16 bits of the first longword are
// reserved and are not part of the format word.
@(private = "file")
m68k_frestore_legacy_is_null_frame :: proc "contextless" () -> ^il.Pure {
	return il_is_zero(il_logand(il_varl("fpu_fmt"), il_u32(0xff00)))
}

@(private = "file")
m68k_frestore_bind_frame_size :: proc "contextless" (mode: cs.cs_mode) -> ^il.Effect {
	size: ^il.Pure
	switch mode {
	case cs.CS_MODE_M68K_060:
		// MC68060 UM 6.7: frame format moved to bits 15-8. All
		// null, idle, and exception frames contain three longwords.
		size = il_ite(
			il_non_zero(il_varl("fpu_null")),
			il_u32(M68K_FSAVE_SIZE_060),
			il_ite(
				il_eq(il_varl("fpu_fmt"), il_u32(0x60)),
				il_u32(M68K_FSAVE_SIZE_060),
				il_ite(
					il_eq(il_varl("fpu_fmt"), il_u32(M68K_FSAVE_EXCP_060)),
					il_u32(M68K_FSAVE_SIZE_060),
					il_u32(0),
				),
			),
		)
		return il_seq(
			il_setl("fpu_fmt", il_logand(il_shiftr0(il_varl("fpu_state_format"), il_u8(8)), il_u32(0xff))),
			il_setl("fpu_null", il_bool_to_bv(il_is_zero(il_varl("fpu_fmt")), 32)),
			il_setl("fpu_frame_size", size),
		)
	case cs.CS_MODE_M68K_040:
		size = il_ite(
			il_or(il_non_zero(il_varl("fpu_null")), il_eq(il_varl("fpu_fmt"), il_u32(0x4100))),
			il_u32(4),
			il_ite(
				il_eq(il_varl("fpu_fmt"), il_u32(M68K_FRESTORE_UNIMP_040)),
				il_u32(52),
				il_ite(il_eq(il_varl("fpu_fmt"), il_u32(M68K_FRESTORE_BUSY_040)), il_u32(100), il_u32(0)),
			),
		)
	case cs.CS_MODE_M68K_030:
		size = il_ite(
			il_non_zero(il_varl("fpu_null")),
			il_u32(4),
			il_ite(
				il_eq(il_varl("fpu_fmt"), il_u32(0x1f38)),
				il_u32(M68K_FSAVE_SIZE_68882),
				il_ite(il_eq(il_varl("fpu_fmt"), il_u32(M68K_FRESTORE_BUSY_68882)), il_u32(216), il_u32(0)),
			),
		)
	case:
		size = il_ite(
			il_non_zero(il_varl("fpu_null")),
			il_u32(4),
			il_ite(
				il_eq(il_varl("fpu_fmt"), il_u32(0x1f18)),
				il_u32(M68K_FSAVE_SIZE_68881),
				il_ite(il_eq(il_varl("fpu_fmt"), il_u32(M68K_FRESTORE_BUSY_68881)), il_u32(184), il_u32(0)),
			),
		)
	}
	return il_seq(
		il_setl("fpu_fmt", il_shiftr0(il_varl("fpu_state_format"), il_u8(16))),
		il_setl("fpu_null", il_bool_to_bv(m68k_frestore_legacy_is_null_frame(), 32)),
		il_setl("fpu_frame_size", size),
	)
}

@(private = "file")
m68k_fpu_default_nan_bits :: proc "contextless" () -> ^il.Pure {
	// UM 3.2.5: an FPCP-created NAN has every mantissa bit set.
	return m68k_fpu_const80_bits(0x7fff, 0xffffffffffffffff)
}

m68k_fpu_default_nan :: proc "contextless" () -> ^il.Pure {
	return il_bv2f(.Binary80, m68k_fpu_default_nan_bits())
}

// Restoring a null frame resets the FPU programmer's model (UM 4-88).
@(private = "file")
m68k_frestore_reset_null_programmer_model :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setg("fp0", m68k_fpu_default_nan_bits()),
		il_setg("fp1", m68k_fpu_default_nan_bits()),
		il_setg("fp2", m68k_fpu_default_nan_bits()),
		il_setg("fp3", m68k_fpu_default_nan_bits()),
		il_setg("fp4", m68k_fpu_default_nan_bits()),
		il_setg("fp5", m68k_fpu_default_nan_bits()),
		il_setg("fp6", m68k_fpu_default_nan_bits()),
		il_setg("fp7", m68k_fpu_default_nan_bits()),
		il_setg("fpcr", il_u32(0)),
		il_setg("fpsr", il_u32(0)),
		il_setg("fpiar", il_u32(0)),
	)
}

@(private = "file")
m68k_frestore_apply_programmer_model :: proc "contextless" (mode: cs.cs_mode) -> ^il.Effect {
	state := il_seq(
		il_branch(il_non_zero(il_varl("fpu_null")), m68k_frestore_reset_null_programmer_model(), il_nop()),
		il_setg("fpu_state", il_varl("fpu_null")),
	)
	if mode == cs.CS_MODE_M68K_060 {
		state = il_seq(
			state,
			il_setg(
				"fpu_excp_frame",
				il_ite(
					il_eq(il_varl("fpu_fmt"), il_u32(M68K_FSAVE_EXCP_060)),
					il_loadw(96, il_varl("fpu_state_addr")),
					il_un(96, 0),
				),
			),
		)
	}
	return state
}

m68k_lift_fpu_state_address_effects :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if !m68k_mode_is_68020_or_later(ctx.mode) {
		return il_branch(m68k_supervisor_mode(), m68k_label("m68k_illegal"), m68k_label("m68k_privilege"))
	}

	op := &ctx.detail.operands[0]
	if op.type == cs.M68K_OP_MEM && op.address_mode == cs.M68K_AM_NONE {
		return nil
	}
	if !m68k_op_is_mem_addr(op) {
		return nil
	}

	is_restore := ctx.insn.id == cs.M68K_INS_FRESTORE
	idle_size := m68k_fsave_idle_size(ctx.mode)
	null_size := m68k_fsave_null_size(ctx.mode)

	if op.address_mode == cs.M68K_AM_REGI_ADDR_PRE_DEC {
		if is_restore {
			return nil
		}
		base_reg := m68k_op_base_reg(op)
		if !m68k_reg_is_areg(base_reg) {
			return nil
		}
		update_addr := m68k_write_reg_sized(
			ctx,
			base_reg,
			32,
			il_sub(m68k_reg_value(ctx, base_reg), il_varl("fpu_frame_size")),
		)
		if update_addr == nil {
			return nil
		}
		seq := il_seq(
			il_setl(
				"fpu_frame_size",
				il_ite(il_non_zero(il_varg("fpu_state")), il_u32(u64(null_size)), il_u32(u64(idle_size))),
			),
			update_addr,
			m68k_fsave_store_current_frame(m68k_reg_value(ctx, base_reg), ctx.mode),
		)
		return m68k_guard_supervisor(seq)
	}
	if op.address_mode == cs.M68K_AM_REGI_ADDR_POST_INC {
		if !is_restore {
			return nil
		}
		base_reg := m68k_op_base_reg(op)
		if !m68k_reg_is_areg(base_reg) {
			return nil
		}
		seq := il_seq(
			il_setl("fpu_state_addr", il_unsigned(M68K_ADDR_BITS, m68k_reg_value(ctx, base_reg))),
			il_setl("fpu_state_format", il_loadw(32, il_varl("fpu_state_addr"))),
			m68k_frestore_bind_frame_size(ctx.mode),
		)
		update_addr := m68k_write_reg_sized(
			ctx,
			base_reg,
			32,
			il_add(il_varl("fpu_state_addr"), il_varl("fpu_frame_size")),
		)
		if update_addr == nil {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		ok := il_seq(m68k_frestore_apply_programmer_model(ctx.mode), update_addr)
		seq = il_seq(
			seq,
			il_branch(
				il_is_zero(il_varl("fpu_frame_size")),
				m68k_exception(.Format, .Format_Error, "m68k_trap"),
				ok,
			),
		)
		return m68k_guard_supervisor(seq)
	}

	ea := m68k_effective_addr(ctx, op, 32)
	if ea.addr == nil {
		m68k_ea_fini(&ea)
		return nil
	}

	seq := m68k_effect_pre_post(ea.pre, il_setl("fpu_state_addr", il_unsigned(M68K_ADDR_BITS, ea.addr)), ea.post)
	if is_restore {
		seq = il_seq(
			seq,
			il_setl("fpu_state_format", il_loadw(32, il_varl("fpu_state_addr"))),
			m68k_frestore_bind_frame_size(ctx.mode),
			il_branch(
				il_is_zero(il_varl("fpu_frame_size")),
				m68k_exception(.Format, .Format_Error, "m68k_trap"),
				m68k_frestore_apply_programmer_model(ctx.mode),
			),
		)
	} else {
		seq = il_seq(seq, m68k_fsave_store_current_frame(il_varl("fpu_state_addr"), ctx.mode))
	}
	return m68k_guard_supervisor(seq)
}

// MC68060 UM 6.7: the frame has an extended operand with the status word
// between its sign/exponent and mantissa. The low three bits select the vector.
m68k_fpu_latch_exception_060 :: proc "contextless" (vector: M68k_Vector, operand: ^il.Pure) -> ^il.Effect {
	status := u16(M68K_FSAVE_EXCP_060 << 8 | u32(vector - .Fp_Bsun))
	return il_setg(
		"fpu_excp_frame",
		il_logor(m68k_fpu_fp80_to_ext96(operand), il_append(il_u32(u64(status)), il_u64(0))),
	)
}

m68k_lift_fpu_conditional :: proc "contextless" (ctx: ^M68k_Lifter, cond: ^il.Pure) -> ^il.Effect {
	effect: ^il.Effect
	if ctx.detail.op_count == 1 && ctx.detail.operands[0].type == cs.M68K_OP_BR_DISP {
		effect = m68k_lift_branch_cond(ctx, cond)
	} else if ctx.detail.op_count == 2 &&
	   ctx.detail.operands[0].type == cs.M68K_OP_REG &&
	   ctx.detail.operands[1].type == cs.M68K_OP_BR_DISP {
		effect = m68k_lift_dbcc_cond(ctx, cond)
	} else if ctx.detail.op_count == 0 ||
	   (ctx.detail.op_count == 1 && ctx.detail.operands[0].type == cs.M68K_OP_IMM) {
		effect = m68k_lift_trapcc_cond(ctx, cond, .Ftrapcc)
	} else {
		effect = m68k_lift_scc_cond(ctx, cond)
	}
	if m68k_fpu_cond_offset(ctx.insn.id) < 16 {
		return effect
	}
	// An enabled BSUN traps before testing the predicate or changing its destination.
	flags := il_branch(
		m68k_fpsr_bit(M68K_FPSR_CC_NAN),
		il_setg("fpsr", il_logor(il_varg("fpsr"), il_u32(1 << M68K_FPSR_EXC_BSUN | 1 << M68K_FPSR_AEXC_IOP))),
		il_empty(),
	)
	trap := m68k_exception(.Fpu, .Fp_Bsun, "m68k_trap")
	if ctx.mode == cs.CS_MODE_M68K_060 {
		trap = il_seq(m68k_fpu_latch_exception_060(.Fp_Bsun, il_un(80, 0)), trap)
	}
	return il_seq(
		flags,
		il_branch(
			il_and(
				m68k_fpsr_bit(M68K_FPSR_CC_NAN),
				il_non_zero(il_logand(il_varg("fpcr"), il_u32(1 << M68K_FPSR_EXC_BSUN))),
			),
			trap,
			effect,
		),
	)
}

@(private = "file")
m68k_fpu_control_implemented_mask :: proc "contextless" (reg: cs.m68k_reg) -> u32 {
	switch reg {
	case cs.M68K_REG_FPCR:
		return M68K_FPCR_IMPLEMENTED_MASK
	case cs.M68K_REG_FPSR:
		return M68K_FPSR_IMPLEMENTED_MASK
	case:
		return 0xffffffff
	}
}

// PRM 5-80 / 68881 UM 4-69: unimplemented control bits read as zero and
// are ignored on writes. Writing ENABLE/EXC cannot raise a new trap.
@(private = "file")
m68k_fpu_control_implemented_bits :: proc "contextless" (reg: cs.m68k_reg, value: ^il.Pure) -> ^il.Pure {
	mask := m68k_fpu_control_implemented_mask(reg)
	if mask == 0xffffffff {
		return value
	}
	return il_logand(il_unsigned(32, value), il_u32(u64(mask)))
}

// PRM 5-91: FMOVEM control always moves FPCR, then FPSR, then FPIAR at
// increasing addresses. Capstone only names the first selected register.
@(private = "file")
m68k_fpu_control_list_count :: proc "contextless" (list: u32) -> u32 {
	count: u32
	if list & 4 != 0 {
		count += 1
	}
	if list & 2 != 0 {
		count += 1
	}
	if list & 1 != 0 {
		count += 1
	}
	return count
}

@(private = "file")
m68k_lift_fmovem_control :: proc "contextless" (ctx: ^M68k_Lifter, list: u32, to_mem: bool) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	mem := src if m68k_op_is_mem_addr(src) else dst if m68k_op_is_mem_addr(dst) else nil
	if mem == nil || (mem.type == cs.M68K_OP_MEM && mem.address_mode == cs.M68K_AM_NONE) {
		return nil
	}

	count := m68k_fpu_control_list_count(list)
	bytes := count * 4
	predec := mem.address_mode == cs.M68K_AM_REGI_ADDR_PRE_DEC
	postinc := mem.address_mode == cs.M68K_AM_REGI_ADDR_POST_INC
	base_reg := m68k_op_base_reg(mem)
	seq: ^il.Effect
	if predec || postinc {
		if !m68k_reg_is_areg(base_reg) {
			return nil
		}
		seq = il_setl("addr", m68k_reg_value(ctx, base_reg))
		if predec {
			seq = il_seq(
				seq,
				il_setl("addr", il_sub(il_varl("addr"), il_u32(u64(bytes)))),
				m68k_write_reg_sized(ctx, base_reg, 32, il_varl("addr")),
			)
		}
	} else {
		ea := m68k_effective_addr(ctx, mem, 32)
		if ea.addr == nil {
			m68k_ea_fini(&ea)
			return nil
		}
		seq = m68k_effect_pre_post(ea.pre, il_setl("addr", il_unsigned(32, ea.addr)), ea.post)
	}

	regs := [?]cs.m68k_reg{cs.M68K_REG_FPCR, cs.M68K_REG_FPSR, cs.M68K_REG_FPIAR}
	bits := [?]u32{4, 2, 1}
	for i in u32(0) ..< len(regs) {
		if list & bits[i] == 0 {
			continue
		}
		if to_mem {
			seq = il_seq(
				seq,
				il_storew(
					il_varl("addr"),
					m68k_fpu_control_implemented_bits(regs[i], m68k_read_reg_sized(ctx, regs[i], 32)),
				),
			)
		} else {
			seq = il_seq(
				seq,
				il_setl("src", il_loadw(32, il_varl("addr"))),
				m68k_write_reg_sized(ctx, regs[i], 32, m68k_fpu_control_implemented_bits(regs[i], il_varl("src"))),
			)
		}
		seq = il_seq(seq, il_setl("addr", il_add(il_varl("addr"), il_u32(4))))
	}
	if postinc {
		seq = il_seq(seq, m68k_write_reg_sized(ctx, base_reg, 32, il_varl("addr")))
	}
	return seq
}

m68k_lift_fmove_control :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if extension, ok := m68k_insn_extension_word(ctx.insn); ok {
		list := u32(extension) >> 10 & 7
		if m68k_fpu_control_list_count(list) > 1 {
			return m68k_lift_fmovem_control(ctx, list, extension & (1 << 13) != 0)
		}
	}
	if ctx.detail.op_count < 2 {
		return nil
	}
	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	src_control := m68k_op_is_fpu_control_reg(src)
	dst_control := m68k_op_is_fpu_control_reg(dst)
	if src_control == dst_control {
		return nil
	}

	if dst_control {
		seq: ^il.Effect
		if !m68k_operand_to_local(ctx, "src", src, 32, &seq) {
			return nil
		}
		write := m68k_write_reg_sized(
			ctx,
			dst.reg,
			32,
			m68k_fpu_control_implemented_bits(dst.reg, il_varl("src")),
		)
		if write == nil {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		return il_seq(seq, write)
	}

	return m68k_write_operand(
		ctx,
		dst,
		32,
		m68k_fpu_control_implemented_bits(src.reg, m68k_read_reg_sized(ctx, src.reg, 32)),
	)
}

@(private = "file")
m68k_fmovem_fp_reg_for_bit :: proc "contextless" (bit: u32) -> cs.m68k_reg {
	index := bit - 16 if bit >= 16 else bit
	return M68K_FPU_REGISTERS[index] if index < len(M68K_FPU_REGISTERS) else cs.M68K_REG_INVALID
}

@(private = "file")
m68k_fmovem_fp_reg_count :: proc "contextless" (reg_bits: u32) -> u32 {
	count: u32
	for i in u32(0) ..< len(M68K_FPU_REGISTERS) {
		if reg_bits & (u32(1) << (16 + i)) != 0 {
			count += 1
		}
	}
	return count
}

@(private = "file")
m68k_fmovem_dynamic_mask_bit :: proc "contextless" (fp_index: u32, predec: bool) -> u32 {
	return fp_index if predec else 7 - fp_index
}

@(private = "file")
m68k_fmovem_dynamic_mask_has :: proc "contextless" (fp_index: u32, predec: bool) -> ^il.Pure {
	return il_non_zero(
		il_logand(il_varl("reg_mask"), il_u32(u64(u32(1) << m68k_fmovem_dynamic_mask_bit(fp_index, predec)))),
	)
}

m68k_fpu_fp80_to_ext96 :: proc "contextless" (fp80: ^il.Pure) -> ^il.Pure {
	sign_exp := il_unsigned(16, il_shiftr0(il_dup(fp80), il_u8(64)))
	mantissa := il_unsigned(64, fp80)
	return il_append(sign_exp, il_append(il_u16(0), mantissa))
}

m68k_fpu_ext96_to_fp80 :: proc "contextless" (ext96: ^il.Pure) -> ^il.Pure {
	sign_exp := il_unsigned(16, il_shiftr0(il_dup(ext96), il_u8(80)))
	mantissa := il_unsigned(64, ext96)
	return il_append(sign_exp, mantissa)
}

@(private = "file")
m68k_fmovem_store_value :: proc "contextless" (fp80: ^il.Pure, bits: u32) -> ^il.Pure {
	if bits == M68K_FMOVEM_EXTENDED_BITS {
		return il_unsigned(bits, m68k_fpu_fp80_to_ext96(fp80))
	}
	// ColdFire FMOVEM copies binary64 bits, including a signaling NaN's payload.
	sign := il_bool_to_bv(il_msb(il_varlp("fp80_bits")), 1)
	fraction := il_unsigned(52, il_shiftr0(il_varlp("fp80_bits"), il_u8(11)))
	nan := il_append(sign, il_append(il_un(11, 0x7ff), fraction))
	value := il_bv2f(.Binary80, il_varlp("fp80_bits"))
	return il_let(
		"fp80_bits",
		fp80,
		il_ite(il_is_fnan(il_dup(value)), nan, il_f2bv(m68k_fpu_to_format(value, .Binary64))),
	)
}

@(private = "file")
m68k_fmovem_load_reg :: proc "contextless" (
	ctx: ^M68k_Lifter,
	reg: cs.m68k_reg,
	addr: ^il.Pure,
	bits: u32,
) -> ^il.Effect {
	raw := il_loadw(bits, addr)
	if bits == M68K_FMOVEM_EXTENDED_BITS {
		return il_seq(
			il_setl("mem_ext", raw),
			m68k_write_reg_sized(ctx, reg, 80, m68k_fpu_ext96_to_fp80(il_varl("mem_ext"))),
		)
	}
	return il_seq(
		il_setl("mem_double", il_bv2f(.Binary64, raw)),
		m68k_write_reg_sized(ctx, reg, 80, m68k_fpu_operand_raw80("mem_double", .Binary64)),
	)
}

m68k_lift_fmovem_data :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}

	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	if m68k_op_detail_is_invalid(src) || m68k_op_detail_is_invalid(dst) {
		return nil
	}

	static_reg_to_mem := src.type == cs.M68K_OP_REG_BITS && m68k_op_is_mem_addr(dst)
	static_mem_to_reg := m68k_op_is_mem_addr(src) && dst.type == cs.M68K_OP_REG_BITS
	dynamic_reg_to_mem := m68k_op_is_data_reg(src) && m68k_op_is_mem_addr(dst)
	dynamic_mem_to_reg := m68k_op_is_mem_addr(src) && m68k_op_is_data_reg(dst)
	reg_to_mem := static_reg_to_mem || dynamic_reg_to_mem
	mem_to_reg := static_mem_to_reg || dynamic_mem_to_reg
	if !reg_to_mem && !mem_to_reg {
		return nil
	}

	regs_op := src if reg_to_mem else dst
	mem := dst if reg_to_mem else src
	is_dynamic := dynamic_reg_to_mem || dynamic_mem_to_reg
	reg_bits: u32
	if !is_dynamic {
		reg_bits = regs_op.register_bits
		if reg_bits &~ M68K_FMOVEM_FP_REG_BITS_MASK != 0 {
			return nil
		}

		count := m68k_fmovem_fp_reg_count(reg_bits)
		if count == 0 {
			return il_nop()
		}
	}
	if mem.type == cs.M68K_OP_MEM && mem.address_mode == cs.M68K_AM_NONE {
		return nil
	}

	bits: u32 = 64 if m68k_mode_is_coldfire(ctx.mode) else M68K_FMOVEM_EXTENDED_BITS
	bytes := bits / 8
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

	if is_dynamic {
		seq = il_seq(seq, il_setl("reg_mask", m68k_read_reg_sized(ctx, regs_op.reg, 32)))
		if reg_to_mem && predec {
			for i := i32(len(M68K_FPU_REGISTERS)) - 1; i >= 0; i -= 1 {
				reg := M68K_FPU_REGISTERS[i]
				value := m68k_read_reg_sized(ctx, reg, 80)
				if value == nil {
					il.rz_il_op_effect_free(seq)
					return nil
				}
				store := il_seq(
					il_setl("addr", il_sub(il_varl("addr"), il_u32(u64(bytes)))),
					il_storew(il_varl("addr"), m68k_fmovem_store_value(value, bits)),
				)
				seq = il_seq(seq, il_branch(m68k_fmovem_dynamic_mask_has(u32(i), true), store, il_empty()))
			}
			return il_seq(seq, m68k_write_reg_sized(ctx, base_reg, 32, il_varl("addr")))
		}

		for i in u32(0) ..< len(M68K_FPU_REGISTERS) {
			reg := M68K_FPU_REGISTERS[i]
			op: ^il.Effect
			if reg_to_mem {
				value := m68k_read_reg_sized(ctx, reg, 80)
				if value == nil {
					il.rz_il_op_effect_free(seq)
					return nil
				}
				op = il_storew(il_varl("addr"), m68k_fmovem_store_value(value, bits))
			} else {
				op = m68k_fmovem_load_reg(ctx, reg, il_varl("addr"), bits)
			}
			op = il_seq(op, il_setl("addr", il_add(il_varl("addr"), il_u32(u64(bytes)))))
			seq = il_seq(seq, il_branch(m68k_fmovem_dynamic_mask_has(i, false), op, il_empty()))
		}
		if postinc {
			seq = il_seq(seq, m68k_write_reg_sized(ctx, base_reg, 32, il_varl("addr")))
		}
		return seq
	}

	if reg_to_mem && predec {
		for i := i32(len(M68K_FPU_REGISTERS)) - 1; i >= 0; i -= 1 {
			bit := 16 + u32(i)
			if reg_bits & (u32(1) << bit) == 0 {
				continue
			}
			reg := m68k_fmovem_fp_reg_for_bit(bit)
			value := m68k_read_reg_sized(ctx, reg, 80)
			if value == nil {
				il.rz_il_op_effect_free(seq)
				return nil
			}
			seq = il_seq(
				seq,
				il_setl("addr", il_sub(il_varl("addr"), il_u32(u64(bytes)))),
				il_storew(il_varl("addr"), m68k_fmovem_store_value(value, bits)),
			)
		}
		return il_seq(seq, m68k_write_reg_sized(ctx, base_reg, 32, il_varl("addr")))
	}

	offset: u32
	for i in u32(0) ..< len(M68K_FPU_REGISTERS) {
		bit := 16 + i
		if reg_bits & (u32(1) << bit) == 0 {
			continue
		}
		reg := m68k_fmovem_fp_reg_for_bit(bit)
		addr := m68k_movem_addr_at(offset)
		op: ^il.Effect
		if reg_to_mem {
			value := m68k_read_reg_sized(ctx, reg, 80)
			if value == nil {
				il.rz_il_op_pure_free(addr)
				il.rz_il_op_effect_free(seq)
				return nil
			}
			op = il_storew(addr, m68k_fmovem_store_value(value, bits))
		} else {
			op = m68k_fmovem_load_reg(ctx, reg, addr, bits)
		}
		if op == nil {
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
