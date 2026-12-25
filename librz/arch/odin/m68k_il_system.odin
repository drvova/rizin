// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of system instructions, and of the external MMU and the caches
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
M68k_Cache_Operation :: enum u32 {
	Touch,
	Invalidate,
	Push,
}

@(private = "file")
M68k_System_Operation :: enum u32 {
	Reset,
	Stop,
	Lpstop,
	Halt,
	Pulse,
}

@(private = "file")
M68k_Mmu_Operation :: enum u32 {
	Load,
	Flush,
	Test,
	Move,
	Load_Physical,
}

@(private = "file")
M68K_VECTOR_TRAP_BASE :: 32

@(private = "file")
m68k_callm_frame_addr :: proc "contextless" (offset: u32) -> ^il.Pure {
	return il_add(il_varl("callm_frame"), il_u32(u64(offset))) if offset != 0 else il_varl("callm_frame")
}

@(private = "file")
m68k_callm_reg_from_code :: proc "contextless" (code: u32) -> cs.m68k_reg {
	return M68K_GENERAL_REGISTERS[code] if code < len(M68K_GENERAL_REGISTERS) else cs.M68K_REG_INVALID
}

@(private = "file")
m68k_callm_reg_code_is :: proc "contextless" (code: u32) -> ^il.Pure {
	return il_eq(il_varl("callm_reg_code"), il_u32(u64(code)))
}

@(private = "file")
m68k_callm_store_selected_reg :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	effect := il_empty()
	for code: i32 = 15; code >= 0; code -= 1 {
		reg := m68k_callm_reg_from_code(u32(code))
		value := m68k_read_reg_sized(ctx, reg, 32)
		store := il_storew(m68k_callm_frame_addr(0x10), value) if value != nil else nil
		if store == nil {
			util.warn_if_reached()
			return nil
		}
		effect = il_branch(m68k_callm_reg_code_is(u32(code)), store, effect)
	}
	return effect
}

@(private = "file")
m68k_callm_load_selected_reg :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	effect := il_empty()
	for code: i32 = 14; code >= 0; code -= 1 {
		reg := m68k_callm_reg_from_code(u32(code))
		write := m68k_write_reg_sized(ctx, reg, 32, il_varl("callm_data"))
		if write == nil {
			util.warn_if_reached()
			return nil
		}
		effect = il_branch(m68k_callm_reg_code_is(u32(code)), write, effect)
	}
	return effect
}

@(private = "file")
m68k_lift_callm_type0 :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	return il_seq(
		m68k_callm_store_selected_reg(ctx),
		il_storew(m68k_callm_frame_addr(0), il_unsigned(16, il_varl("callm_frame_info"))),
		il_setl(
			"callm_ccr_arg",
			il_logor(
				il_shiftl0(il_unsigned(16, il_unsigned(8, il_varg("sr"))), il_u8(8)),
				il_unsigned(16, il_varl("callm_count")),
			),
		),
		il_storew(m68k_callm_frame_addr(2), il_unsigned(16, il_varl("callm_ccr_arg"))),
		il_storew(m68k_callm_frame_addr(4), il_unsigned(32, il_varl("callm_addr"))),
		il_storew(m68k_callm_frame_addr(8), m68k_reg_value(ctx, cs.M68K_REG_A7)),
		il_storew(m68k_callm_frame_addr(0x0c), il_u32(ctx.next_address)),
		il_storew(m68k_callm_frame_addr(0x14), il_u32(0)),
		m68k_write_reg_sized(ctx, cs.M68K_REG_A7, 32, il_varl("callm_frame")),
		m68k_callm_load_selected_reg(ctx),
		il_jmp(il_add(il_varl("callm_entry"), il_u32(2))),
	)
}

m68k_lift_callm_address_effects :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 || ctx.detail.operands[0].type != cs.M68K_OP_IMM {
		return m68k_label("m68k_callm")
	}

	target := &ctx.detail.operands[1]
	if !m68k_op_is_mem_addr(target) {
		return m68k_label("m68k_callm")
	}

	ea := m68k_effective_addr(ctx, target, 32)
	if ea.addr == nil {
		return nil
	}

	seq := il_seq(
		il_setl("callm_count", il_u32(ctx.detail.operands[0].imm & 0xff)),
		il_setl("callm_addr", il_unsigned(M68K_ADDR_BITS, ea.addr)),
		il_setl("callm_frame_info", il_loadw(16, il_varl("callm_addr"))),
		il_setl("callm_entry", il_loadw(32, il_add(il_varl("callm_addr"), il_u32(4)))),
		il_setl("callm_data", il_loadw(32, il_add(il_varl("callm_addr"), il_u32(8)))),
		il_setl("callm_entry_word", il_loadw(16, il_varl("callm_entry"))),
		il_setl("callm_reg_code", il_unsigned(32, il_shiftr0(il_varl("callm_entry_word"), il_u8(12)))),
		il_setl("callm_frame", il_sub(m68k_reg_value(ctx, cs.M68K_REG_A7), il_u32(0x18))),
	)
	seq = m68k_effect_pre_post(ea.pre, seq, ea.post)
	return il_seq(
		seq,
		il_branch(
			il_is_zero(il_logand(il_varl("callm_frame_info"), il_u16(0xff00))),
			m68k_lift_callm_type0(ctx),
			m68k_label("m68k_callm"),
		),
	)
}

@(private = "file")
m68k_pmove_address_bits :: proc "contextless" (ctx: ^M68k_Lifter) -> u32 {
	for i in 0 ..< ctx.detail.op_count {
		op := &ctx.detail.operands[i]
		if op.type != cs.M68K_OP_REG {
			continue
		}
		name: cstring = cs.cs_reg_name(ctx.handle, op.reg)
		if name == nil {
			continue
		}
		if name == "srp" || name == "crp" {
			return 64
		}
		if name == "mmusr" {
			return 16
		}
	}
	return 32
}

@(private = "file")
m68k_pmove_transfer_bits :: proc "contextless" (ctx: ^M68k_Lifter, reg: cs.m68k_reg) -> u32 {
	name: cstring = cs.cs_reg_name(ctx.handle, reg)
	if name == nil {
		return 0
	}
	if name == "mmusr" {
		return 16
	}
	if name == "srp" || name == "crp" {
		return 64
	}
	if name == "tc" ||
	   name == "itt0" ||
	   name == "itt1" ||
	   name == "dtt0" ||
	   name == "dtt1" ||
	   name == "tt0" ||
	   name == "tt1" {
		return 32
	}
	return 0
}

@(private = "file")
m68k_mmu_address_operand :: proc "contextless" (ctx: ^M68k_Lifter) -> ^cs.cs_m68k_op {
	switch ctx.insn.id {
	case cs.M68K_INS_PLOADR, cs.M68K_INS_PLOADW, cs.M68K_INS_PTESTR, cs.M68K_INS_PTESTW:
		if ctx.detail.op_count > 1 {
			return &ctx.detail.operands[1]
		}
		return &ctx.detail.operands[0] if ctx.detail.op_count != 0 else nil
	case cs.M68K_INS_PFLUSH, cs.M68K_INS_PFLUSHN:
		return &ctx.detail.operands[i32(ctx.detail.op_count) - 1] if ctx.detail.op_count != 0 else nil
	case cs.M68K_INS_PLPAR, cs.M68K_INS_PLPAW:
		return &ctx.detail.operands[0] if ctx.detail.op_count != 0 else nil
	case cs.M68K_INS_PMOVE, cs.M68K_INS_PMOVEFD:
		for i in 0 ..< ctx.detail.op_count {
			if ctx.detail.operands[i].type == cs.M68K_OP_MEM {
				return &ctx.detail.operands[i]
			}
		}
		return nil
	case:
		return nil
	}
}

@(private = "file")
m68k_mmu_operation :: proc "contextless" (insn_id: u32) -> M68k_Mmu_Operation {
	switch insn_id {
	case cs.M68K_INS_PLOADR, cs.M68K_INS_PLOADW:
		return .Load
	case cs.M68K_INS_PFLUSH ..= cs.M68K_INS_PFLUSHN:
		return .Flush
	case cs.M68K_INS_PTESTR, cs.M68K_INS_PTESTW:
		return .Test
	case cs.M68K_INS_PMOVE, cs.M68K_INS_PMOVEFD:
		return .Move
	case cs.M68K_INS_PLPAR, cs.M68K_INS_PLPAW:
		return .Load_Physical
	case:
		return .Move
	}
}

// Transfer direction encoded by an MMU instruction.
// \return 0 for a read, 1 for a write, or -1 when the instruction has no direction.
@(private = "file")
m68k_mmu_read_write_access :: proc "contextless" (insn_id: u32) -> i32 {
	switch insn_id {
	case cs.M68K_INS_PLOADR, cs.M68K_INS_PTESTR, cs.M68K_INS_PLPAR:
		return 0
	case cs.M68K_INS_PLOADW, cs.M68K_INS_PTESTW, cs.M68K_INS_PLPAW:
		return 1
	case:
		return -1
	}
}

@(private = "file")
m68k_mmu_function_code_value :: proc "contextless" (ctx: ^M68k_Lifter, op: ^cs.cs_m68k_op) -> ^il.Pure {
	if op.type == cs.M68K_OP_IMM {
		return il_u32(op.imm)
	}
	if op.type == cs.M68K_OP_REG {
		value := m68k_read_reg_sized(ctx, op.reg, 32)
		return value
	}
	return nil
}

@(private = "file")
m68k_append_mmu_operand_metadata :: proc "contextless" (ctx: ^M68k_Lifter, seq: ^il.Effect) -> ^il.Effect {
	seq := seq
	switch ctx.insn.id {
	case cs.M68K_INS_PLOADR, cs.M68K_INS_PLOADW, cs.M68K_INS_PTESTR, cs.M68K_INS_PTESTW:
		if ctx.detail.op_count > 0 {
			fc := m68k_mmu_function_code_value(ctx, &ctx.detail.operands[0])
			if fc != nil {
				seq = m68k_then(seq, il_setl("mmu_fc", fc))
			}
		}
		if (ctx.insn.id == cs.M68K_INS_PTESTR || ctx.insn.id == cs.M68K_INS_PTESTW) &&
		   ctx.detail.op_count > 2 &&
		   ctx.detail.operands[2].type == cs.M68K_OP_IMM {
			seq = il_seq(seq, il_setl("mmu_level", il_u32(ctx.detail.operands[2].imm)))
		}
	case cs.M68K_INS_PFLUSH, cs.M68K_INS_PFLUSHN:
		if ctx.detail.op_count > 2 {
			fc := m68k_mmu_function_code_value(ctx, &ctx.detail.operands[0])
			if fc != nil {
				seq = il_seq(seq, il_setl("mmu_fc", fc))
			}
			if ctx.detail.operands[1].type == cs.M68K_OP_IMM {
				seq = il_seq(seq, il_setl("mmu_mask", il_u32(ctx.detail.operands[1].imm)))
			}
		}
	}
	return seq
}

@(private = "file")
m68k_append_mmu_metadata :: proc "contextless" (ctx: ^M68k_Lifter, seq: ^il.Effect) -> ^il.Effect {
	seq := seq
	seq = m68k_then(seq, il_setl("mmu_op", il_u32(u64(m68k_mmu_operation(ctx.insn.id)))))
	rw := m68k_mmu_read_write_access(ctx.insn.id)
	if rw >= 0 {
		seq = il_seq(seq, il_setl("mmu_rw", il_u32(u64(rw))))
	}
	switch ctx.insn.id {
	case cs.M68K_INS_PFLUSH ..= cs.M68K_INS_PFLUSHN:
		seq = il_seq(
			seq,
			il_setl(
				"mmu_flush_non_global",
				il_u32(1 if ctx.insn.id == cs.M68K_INS_PFLUSHN || ctx.insn.id == cs.M68K_INS_PFLUSHAN else 0),
			),
		)
	case cs.M68K_INS_PMOVEFD:
		seq = il_seq(seq, il_setl("mmu_fd", il_u32(1)))
	}
	return m68k_append_mmu_operand_metadata(ctx, seq)
}

m68k_lift_mmu_address_effects :: proc "contextless" (ctx: ^M68k_Lifter, bits: u32) -> ^il.Effect {
	seq: ^il.Effect
	op := m68k_mmu_address_operand(ctx)
	if op != nil {
		if op.type == cs.M68K_OP_MEM && op.address_mode == 0 {
			return nil
		}
		if m68k_op_is_gpr(op) {
			addr := m68k_read_reg_sized(ctx, op.reg, M68K_ADDR_BITS)
			if addr == nil {
				return nil
			}
			seq = il_setl("mmu_addr", il_unsigned(M68K_ADDR_BITS, addr))
		} else if op.type == cs.M68K_OP_IMM {
			seq = il_setl("mmu_addr", il_u32(op.imm))
		} else if !m68k_op_is_mem_addr(op) {
			return m68k_label("m68k_mmu")
		} else {
			ea := m68k_effective_addr(ctx, op, bits)
			if ea.addr == nil {
				m68k_ea_fini(&ea)
				return nil
			}
			seq = il_setl("mmu_addr", il_unsigned(M68K_ADDR_BITS, ea.addr))
			seq = m68k_effect_pre_post(ea.pre, seq, ea.post)
		}
	}
	seq = m68k_append_mmu_metadata(ctx, seq)
	return il_seq(seq, m68k_label("m68k_mmu"))
}

m68k_lift_mmu_flush_all :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	seq: ^il.Effect
	seq = m68k_append_mmu_metadata(ctx, seq)
	seq = il_seq(seq, il_setl("mmu_flush_all", il_u32(1)))
	return il_seq(seq, m68k_label("m68k_mmu"))
}

@(private = "file")
m68k_cache_operation :: proc "contextless" (insn_id: u32) -> M68k_Cache_Operation {
	switch insn_id {
	case cs.M68K_INS_INTOUCH:
		return .Touch
	case cs.M68K_INS_CINVL, cs.M68K_INS_CINVP, cs.M68K_INS_CINVA:
		return .Invalidate
	case cs.M68K_INS_CPUSHL, cs.M68K_INS_CPUSHP, cs.M68K_INS_CPUSHA:
		return .Push
	case:
		return .Touch
	}
}

@(private = "file")
m68k_append_cache_metadata :: proc "contextless" (
	ctx: ^M68k_Lifter,
	seq: ^il.Effect,
	all_scope: bool,
) -> ^il.Effect {
	seq := seq
	seq = m68k_then(seq, il_setl("cache_op", il_u32(u64(m68k_cache_operation(ctx.insn.id)))))
	if ctx.detail.op_count > 0 && ctx.detail.operands[0].type == cs.M68K_OP_IMM {
		seq = il_seq(seq, il_setl("cache_selector", il_u32(ctx.detail.operands[0].imm)))
	}
	if all_scope {
		seq = il_seq(seq, il_setl("cache_all", il_u32(1)))
	}
	return seq
}

@(private = "file")
m68k_cache_address_operand :: proc "contextless" (ctx: ^M68k_Lifter) -> ^cs.cs_m68k_op {
	for i in 0 ..< ctx.detail.op_count {
		op := &ctx.detail.operands[i]
		if m68k_op_is_addr_reg(op) {
			return op
		}
		if m68k_op_is_mem_addr(op) {
			return op
		}
	}
	return nil
}

m68k_lift_cache_address_effects :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	seq: ^il.Effect
	op := m68k_cache_address_operand(ctx)
	needs_address := m68k_insn_cache_requires_address(ctx.insn.id)
	if op == nil {
		if needs_address {
			return nil
		}
		seq = m68k_append_cache_metadata(ctx, seq, true)
		return il_seq(seq, m68k_label("m68k_cache"))
	}
	if op.type == cs.M68K_OP_MEM && op.address_mode == 0 {
		if needs_address {
			return nil
		}
		seq = m68k_append_cache_metadata(ctx, seq, true)
		return il_seq(seq, m68k_label("m68k_cache"))
	}
	if m68k_op_is_addr_reg(op) {
		addr := m68k_read_reg_sized(ctx, op.reg, M68K_ADDR_BITS)
		if addr == nil {
			return nil
		}
		seq = il_setl("cache_addr", il_unsigned(M68K_ADDR_BITS, addr))
		seq = m68k_append_cache_metadata(ctx, seq, false)
		return il_seq(seq, m68k_label("m68k_cache"))
	}
	if !m68k_op_is_mem_addr(op) {
		return m68k_label("m68k_illegal" if needs_address else "m68k_cache")
	}

	ea := m68k_effective_addr(ctx, op, 32)
	if ea.addr == nil {
		m68k_ea_fini(&ea)
		return nil
	}
	seq = il_setl("cache_addr", il_unsigned(M68K_ADDR_BITS, ea.addr))
	seq = m68k_effect_pre_post(ea.pre, seq, ea.post)
	seq = m68k_append_cache_metadata(ctx, seq, false)
	return il_seq(seq, m68k_label("m68k_cache"))
}

m68k_lift_pmove :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count != 2 {
		return m68k_lift_mmu_address_effects(ctx, m68k_pmove_address_bits(ctx))
	}

	src := &ctx.detail.operands[0]
	dst := &ctx.detail.operands[1]
	mem: ^cs.cs_m68k_op
	reg: ^cs.cs_m68k_op
	mem_to_reg := false

	if src.type == cs.M68K_OP_MEM && dst.type == cs.M68K_OP_REG {
		mem = src
		reg = dst
		mem_to_reg = true
	} else if src.type == cs.M68K_OP_REG && dst.type == cs.M68K_OP_MEM {
		reg = src
		mem = dst
	} else if (src.type == cs.M68K_OP_REG || src.type == cs.M68K_OP_IMM) && dst.type == cs.M68K_OP_REG {
		bits := m68k_pmove_transfer_bits(ctx, dst.reg)
		if bits == 0 {
			return m68k_lift_mmu_address_effects(ctx, m68k_pmove_address_bits(ctx))
		}
		value := m68k_read_operand(ctx, src, bits, nil, nil)
		if value == nil {
			return nil
		}
		write := m68k_write_reg_sized(ctx, dst.reg, bits, il_varl("src"))
		if write == nil {
			il.rz_il_op_pure_free(value)
			return nil
		}
		return il_seq(il_setl("src", value), write)
	} else {
		return m68k_lift_mmu_address_effects(ctx, m68k_pmove_address_bits(ctx))
	}

	bits := m68k_pmove_transfer_bits(ctx, reg.reg)
	if bits == 0 {
		return m68k_lift_mmu_address_effects(ctx, m68k_pmove_address_bits(ctx))
	}
	if mem.type == cs.M68K_OP_MEM && mem.address_mode == 0 {
		return nil
	}
	if !m68k_op_is_mem_addr(mem) {
		return m68k_lift_mmu_address_effects(ctx, bits)
	}

	ea := m68k_effective_addr(ctx, mem, bits)
	if ea.addr == nil {
		m68k_ea_fini(&ea)
		return nil
	}

	seq := il_setl("mmu_addr", il_unsigned(M68K_ADDR_BITS, ea.addr))
	if mem_to_reg {
		seq = m68k_effect_pre_post(
			ea.pre,
			il_seq(seq, il_setl("src", il_loadw(bits, il_varl("mmu_addr")))),
			ea.post,
		)
		write := m68k_write_reg_sized(ctx, reg.reg, bits, il_varl("src"))
		if write == nil {
			il.rz_il_op_effect_free(seq)
			return nil
		}
		return il_seq(seq, write)
	}

	value := m68k_read_reg_sized(ctx, reg.reg, bits)
	if value == nil {
		il.rz_il_op_effect_free(seq)
		il.rz_il_op_effect_free(ea.pre)
		il.rz_il_op_effect_free(ea.post)
		return nil
	}
	return m68k_effect_pre_post(
		ea.pre,
		il_seq(seq, il_setl("src", value), il_storew(il_varl("mmu_addr"), il_unsigned(bits, il_varl("src")))),
		ea.post,
	)
}

m68k_lift_rtd :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_IMM {
		return nil
	}
	disp := i32(i16(ctx.detail.operands[0].imm))
	return il_seq(
		il_setl("target", il_loadw(32, m68k_reg_value(ctx, cs.M68K_REG_A7))),
		m68k_set_addr_reg_delta(ctx, cs.M68K_REG_A7, 4 + disp),
		il_jmp(il_varl("target")),
	)
}

m68k_lift_rtr :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	return il_seq(
		il_setl("ccr", il_loadw(16, m68k_reg_value(ctx, cs.M68K_REG_A7))),
		m68k_set_addr_reg_delta(ctx, cs.M68K_REG_A7, 2),
		il_setl("target", il_loadw(32, m68k_reg_value(ctx, cs.M68K_REG_A7))),
		m68k_set_addr_reg_delta(ctx, cs.M68K_REG_A7, 4),
		il_seq(m68k_set_ccr_from_value(il_varl("ccr")), il_jmp(il_varl("target"))),
	)
}

m68k_lift_rte :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	effect: ^il.Effect
	if m68k_mode_is_coldfire(ctx.mode) {
		// CFPRM 11.1.2: F/V and SR share the first longword, PC is the
		// second, and format 4-7 records the original A7 low bits.
		effect = il_seq(
			il_setl("frame", m68k_reg_value(ctx, cs.M68K_REG_A7)),
			il_setl("frame_data", il_loadw(32, il_varl("frame"))),
			il_setl("new_sr", il_unsigned(16, il_varl("frame_data"))),
			il_setl("format", il_unsigned(16, il_shiftr0(il_varl("frame_data"), il_u8(28)))),
			il_setl("target", il_loadw(32, il_add(il_varl("frame"), il_u32(4)))),
		)
		restore := il_seq(
			m68k_write_reg_sized(
				ctx,
				cs.M68K_REG_A7,
				32,
				il_add(
					il_add(il_varl("frame"), il_u32(8)),
					il_unsigned(32, il_logand(il_varl("format"), il_u16(3))),
				),
			),
			m68k_write_reg_sized(ctx, cs.M68K_REG_SR, 16, il_varl("new_sr")),
			il_jmp(il_varl("target")),
		)
		format_valid := il_and(il_uge(il_varl("format"), il_u16(4)), il_ule(il_varl("format"), il_u16(7)))
		effect = il_seq(
			effect,
			il_branch(format_valid, restore, m68k_exception(.Format, .Format_Error, "m68k_trap")),
		)
	} else if m68k_mode_has_format_word(ctx.mode) {
		// MC68040UM 8.4.2: format 1 restores SR and starts RTE processing
		// again on the newly active stack, whose next frame may be any type.
		parse_frame := il_seq(
			il_setl("frame", m68k_reg_value(ctx, cs.M68K_REG_A7)),
			il_setl("new_sr", il_loadw(16, il_varl("frame"))),
			il_setl("target", il_loadw(32, il_add(il_varl("frame"), il_u32(2)))),
			il_setl("format", il_shiftr0(il_loadw(16, il_add(il_varl("frame"), il_u32(6))), il_u8(12))),
			il_setl("frame_size", m68k_rte_frame_size(ctx.mode)),
		)
		restore_frame := il_seq(
			m68k_write_reg_sized(ctx, cs.M68K_REG_A7, 32, il_add(il_varl("frame"), il_varl("frame_size"))),
			m68k_write_reg_sized(ctx, cs.M68K_REG_SR, 16, il_varl("new_sr")),
			il_setl("rte_state", il_ite(il_eq(il_varl("format"), il_u16(1)), il_u8(1), il_u8(0))),
		)
		loop_body := il_seq(
			parse_frame,
			il_branch(m68k_rte_format_valid(ctx.mode), restore_frame, il_setl("rte_state", il_u8(2))),
		)
		effect = il_seq(
			il_setl("rte_state", il_u8(1)),
			il_setl("target", il_u32(0)),
			il_repeat(il_eq(il_varl("rte_state"), il_u8(1)), loop_body),
			il_branch(
				il_eq(il_varl("rte_state"), il_u8(0)),
				il_jmp(il_varl("target")),
				m68k_exception(.Format, .Format_Error, "m68k_trap"),
			),
		)
	} else {
		effect = il_seq(
			il_setl("frame", m68k_reg_value(ctx, cs.M68K_REG_A7)),
			il_setl("new_sr", il_loadw(16, il_varl("frame"))),
			il_setl("target", il_loadw(32, il_add(il_varl("frame"), il_u32(2)))),
			m68k_write_reg_sized(ctx, cs.M68K_REG_A7, 32, il_add(il_varl("frame"), il_u32(6))),
			m68k_write_reg_sized(ctx, cs.M68K_REG_SR, 16, il_varl("new_sr")),
			il_jmp(il_varl("target")),
		)
	}
	return il_branch(m68k_supervisor_mode(), effect, m68k_label("m68k_privilege"))
}

m68k_lift_rtm :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if !m68k_op_is_gpr(&ctx.detail.operands[0]) {
		return nil
	}

	module_reg := ctx.detail.operands[0].reg
	restore := il_seq(
		m68k_set_ccr_from_value(il_shiftr0(il_varl("ccr_arg"), il_u8(8))),
		m68k_write_reg_sized(ctx, module_reg, 32, il_varl("module_data")),
		m68k_write_reg_sized(
			ctx,
			cs.M68K_REG_A7,
			32,
			il_add(il_add(il_varl("frame"), il_u32(0x18)), il_varl("arg_count")),
		),
		il_jmp(il_varl("target")),
	)

	seq := il_seq(
		il_setl("frame", m68k_reg_value(ctx, cs.M68K_REG_A7)),
		il_setl("frame_info", il_loadw(16, il_varl("frame"))),
		il_setl("ccr_arg", il_loadw(16, il_add(il_varl("frame"), il_u32(2)))),
		il_setl("arg_count", il_unsigned(32, il_unsigned(8, il_varl("ccr_arg")))),
		il_setl("target", il_loadw(32, il_add(il_varl("frame"), il_u32(0x0c)))),
		il_setl("module_data", il_loadw(32, il_add(il_varl("frame"), il_u32(0x10)))),
	)
	return il_seq(
		seq,
		il_branch(il_is_zero(il_logand(il_varl("frame_info"), il_u16(0xff00))), restore, m68k_label("m68k_rtm")),
	)
}

m68k_lift_stop :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_IMM {
		return nil
	}
	new_sr := u16(ctx.detail.operands[0].imm)
	// M68000PRM 7-5 and MC68060UM D-19: clearing S in the LPSTOP
	// immediate is a privilege violation even in supervisor mode.
	if ctx.insn.id == cs.M68K_INS_LPSTOP && new_sr & (1 << M68K_SR_S) == 0 {
		return m68k_label("m68k_privilege")
	}
	load_sr := m68k_write_reg_sized(ctx, cs.M68K_REG_SR, 16, il_u16(u64(new_sr)))
	if load_sr == nil {
		return nil
	}
	effect := il_seq(
		il_setl(
			"system_op",
			il_u32(
				u64(
					M68k_System_Operation.Lpstop if ctx.insn.id == cs.M68K_INS_LPSTOP else M68k_System_Operation.Stop,
				),
			),
		),
		il_setl("system_sr", il_u32(u64(new_sr))),
		load_sr,
		m68k_label("m68k_system"),
	)
	return il_branch(m68k_supervisor_mode(), effect, m68k_label("m68k_privilege"))
}

m68k_lift_privileged_system :: proc "contextless" (op: M68k_System_Operation) -> ^il.Effect {
	effect := il_seq(il_setl("system_op", il_u32(u64(op))), m68k_label("m68k_system"))
	return il_branch(m68k_supervisor_mode(), effect, m68k_label("m68k_privilege"))
}

m68k_lift_link :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		return nil
	}
	if !m68k_op_is_addr_reg(&ctx.detail.operands[0]) || ctx.detail.operands[1].type != cs.M68K_OP_IMM {
		return nil
	}
	bits := m68k_detail_op_bits(ctx.detail, 16)
	disp := i32(i16(u16(ctx.detail.operands[1].imm))) if bits == 16 else i32(ctx.detail.operands[1].imm)
	areg := ctx.detail.operands[0].reg
	stack := m68k_reg_value(ctx, cs.M68K_REG_A7)
	new_stack := il_add(stack, il_u32(u64(disp))) if disp >= 0 else il_sub(stack, il_u32(u64(-disp)))
	return il_seq(
		m68k_push32(ctx, m68k_read_reg_sized(ctx, areg, 32)),
		m68k_write_reg_sized(ctx, areg, 32, m68k_reg_value(ctx, cs.M68K_REG_A7)),
		il_setl("new_sp", new_stack),
		m68k_write_reg_sized(ctx, cs.M68K_REG_A7, 32, il_varl("new_sp")),
	)
}

m68k_lift_unlk :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	if ctx.detail.operands[0].type != cs.M68K_OP_REG {
		return nil
	}
	areg := ctx.detail.operands[0].reg
	// Sequential op: (An) -> An; An+4 -> SP. When An is A7, the final SP
	// write must keep the +4 rather than being overwritten by An = old.
	if areg == cs.M68K_REG_A7 {
		return il_seq(
			il_setl("old", il_loadw(32, m68k_reg_value(ctx, cs.M68K_REG_A7))),
			m68k_write_reg_sized(ctx, cs.M68K_REG_A7, 32, il_add(il_varl("old"), il_u32(4))),
		)
	}
	return il_seq(
		m68k_write_reg_sized(ctx, cs.M68K_REG_A7, 32, m68k_read_reg_sized(ctx, areg, 32)),
		il_setl("old", il_loadw(32, m68k_reg_value(ctx, cs.M68K_REG_A7))),
		m68k_set_addr_reg_delta(ctx, cs.M68K_REG_A7, 4),
		m68k_write_reg_sized(ctx, areg, 32, il_varl("old")),
	)
}

@(private = "file")
m68k_append_trap_arg_metadata :: proc "contextless" (ctx: ^M68k_Lifter, seq: ^il.Effect) -> ^il.Effect {
	seq := seq
	if ctx.detail.op_count > 0 && ctx.detail.operands[0].type == cs.M68K_OP_IMM {
		fpu_trap := ctx.insn.size > 0 && ctx.insn.bytes[0] == 0xf2
		arg_bits: u32 = 32 if ctx.insn.size >= (8 if fpu_trap else 6) else 16
		seq = m68k_then(seq, il_setl("trap_arg", il_u32(ctx.detail.operands[0].imm)))
		seq = il_seq(seq, il_setl("trap_arg_bits", il_u32(u64(arg_bits))))
	}
	return seq
}

@(private = "file")
m68k_explicit_trap_vector :: proc "contextless" (trap_op: M68k_Trap, vector: ^M68k_Vector) -> bool {
	#partial switch trap_op {
	case .Trapcc, .Ftrapcc, .Trapv:
		vector^ = .Trapv_Trapcc
		return true
	case:
		return false
	}
}

m68k_explicit_trap_effect :: proc "contextless" (
	ctx: ^M68k_Lifter,
	trap_op: M68k_Trap,
	append_arg: bool,
) -> ^il.Effect {
	seq := il_setl("trap_op", il_u32(u64(trap_op)))
	vector: M68k_Vector
	if m68k_explicit_trap_vector(trap_op, &vector) {
		seq = il_seq(seq, il_setl("trap_vector", il_u32(u64(vector))))
	}
	if append_arg {
		seq = m68k_append_trap_arg_metadata(ctx, seq)
	}
	return m68k_then(seq, m68k_label("m68k_trap"))
}

m68k_lift_trapcc :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	cond := m68k_cond_code(ctx, ctx.insn.id)
	if cond == nil {
		return m68k_explicit_trap_effect(ctx, .Trapcc, true)
	}
	return il_branch(cond, m68k_explicit_trap_effect(ctx, .Trapcc, true), il_empty())
}

m68k_lift_trapcc_cond :: proc "contextless" (
	ctx: ^M68k_Lifter,
	cond: ^il.Pure,
	trap_op: M68k_Trap,
) -> ^il.Effect {
	return il_branch(cond, m68k_explicit_trap_effect(ctx, trap_op, true), il_empty())
}

m68k_lift_trap_vector :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	trap_op: M68k_Trap = .Bkpt if ctx.insn.id == cs.M68K_INS_BKPT else .Trap
	seq := il_setl("trap_op", il_u32(u64(trap_op)))
	if ctx.detail.op_count > 0 && ctx.detail.operands[0].type == cs.M68K_OP_IMM {
		arg := u32(ctx.detail.operands[0].imm)
		seq = il_seq(seq, il_setl("trap_arg", il_u32(u64(arg))))
		if trap_op == .Trap {
			seq = il_seq(seq, il_setl("trap_vector", il_u32(u64(M68K_VECTOR_TRAP_BASE + arg & 0xf))))
		}
	}
	return il_seq(seq, m68k_label("m68k_trap"))
}

m68k_lift_trapv :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	return il_branch(m68k_ccr_bit(M68K_CCR_V), m68k_explicit_trap_effect(ctx, .Trapv, false), il_empty())
}
