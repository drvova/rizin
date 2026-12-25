// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// RzIL of branches and conditions
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

m68k_cond_code :: proc "contextless" (ctx: ^M68k_Lifter, insn_id: u32) -> ^il.Pure {
	switch insn_id {
	case cs.M68K_INS_DBT, cs.M68K_INS_ST, cs.M68K_INS_TRAPT:
		return il_true()
	case cs.M68K_INS_DBF, cs.M68K_INS_DBRA, cs.M68K_INS_SF, cs.M68K_INS_TRAPF:
		return il_false()
	case cs.M68K_INS_BHI, cs.M68K_INS_DBHI, cs.M68K_INS_SHI, cs.M68K_INS_TRAPHI:
		return il_and(il_inv(m68k_ccr_bit(M68K_CCR_C)), il_inv(m68k_ccr_bit(M68K_CCR_Z)))
	case cs.M68K_INS_BLS, cs.M68K_INS_DBLS, cs.M68K_INS_SLS, cs.M68K_INS_TRAPLS:
		return il_or(m68k_ccr_bit(M68K_CCR_C), m68k_ccr_bit(M68K_CCR_Z))
	case cs.M68K_INS_BHS,
	     cs.M68K_INS_BCC,
	     cs.M68K_INS_DBCC,
	     cs.M68K_INS_SCC,
	     cs.M68K_INS_SHS,
	     cs.M68K_INS_TRAPCC,
	     cs.M68K_INS_TRAPHS:
		return il_inv(m68k_ccr_bit(M68K_CCR_C))
	case cs.M68K_INS_BLO,
	     cs.M68K_INS_BCS,
	     cs.M68K_INS_DBCS,
	     cs.M68K_INS_SCS,
	     cs.M68K_INS_SLO,
	     cs.M68K_INS_TRAPCS,
	     cs.M68K_INS_TRAPLO:
		return m68k_ccr_bit(M68K_CCR_C)
	case cs.M68K_INS_BNE, cs.M68K_INS_DBNE, cs.M68K_INS_SNE, cs.M68K_INS_TRAPNE:
		return il_inv(m68k_ccr_bit(M68K_CCR_Z))
	case cs.M68K_INS_BEQ, cs.M68K_INS_DBEQ, cs.M68K_INS_SEQ, cs.M68K_INS_TRAPEQ:
		return m68k_ccr_bit(M68K_CCR_Z)
	case cs.M68K_INS_BVC, cs.M68K_INS_DBVC, cs.M68K_INS_SVC, cs.M68K_INS_TRAPVC:
		return il_inv(m68k_ccr_bit(M68K_CCR_V))
	case cs.M68K_INS_BVS, cs.M68K_INS_DBVS, cs.M68K_INS_SVS, cs.M68K_INS_TRAPVS:
		return m68k_ccr_bit(M68K_CCR_V)
	case cs.M68K_INS_BPL, cs.M68K_INS_DBPL, cs.M68K_INS_SPL, cs.M68K_INS_TRAPPL:
		return il_inv(m68k_ccr_bit(M68K_CCR_N))
	case cs.M68K_INS_BMI, cs.M68K_INS_DBMI, cs.M68K_INS_SMI, cs.M68K_INS_TRAPMI:
		return m68k_ccr_bit(M68K_CCR_N)
	case cs.M68K_INS_BGE, cs.M68K_INS_DBGE, cs.M68K_INS_SGE, cs.M68K_INS_TRAPGE:
		return il_eq(il_bool_to_bv(m68k_ccr_bit(M68K_CCR_N), 1), il_bool_to_bv(m68k_ccr_bit(M68K_CCR_V), 1))
	case cs.M68K_INS_BLT, cs.M68K_INS_DBLT, cs.M68K_INS_SLT, cs.M68K_INS_TRAPLT:
		return il_ne(il_bool_to_bv(m68k_ccr_bit(M68K_CCR_N), 1), il_bool_to_bv(m68k_ccr_bit(M68K_CCR_V), 1))
	case cs.M68K_INS_BGT, cs.M68K_INS_DBGT, cs.M68K_INS_SGT, cs.M68K_INS_TRAPGT:
		return il_and(
			il_inv(m68k_ccr_bit(M68K_CCR_Z)),
			il_eq(il_bool_to_bv(m68k_ccr_bit(M68K_CCR_N), 1), il_bool_to_bv(m68k_ccr_bit(M68K_CCR_V), 1)),
		)
	case cs.M68K_INS_BLE, cs.M68K_INS_DBLE, cs.M68K_INS_SLE, cs.M68K_INS_TRAPLE:
		return il_or(
			m68k_ccr_bit(M68K_CCR_Z),
			il_ne(il_bool_to_bv(m68k_ccr_bit(M68K_CCR_N), 1), il_bool_to_bv(m68k_ccr_bit(M68K_CCR_V), 1)),
		)
	case:
		return nil
	}
}

m68k_fpu_cond_offset :: proc "contextless" (insn_id: u32) -> i32 {
	switch insn_id {
	case cs.M68K_INS_FBF, cs.M68K_INS_FDBF, cs.M68K_INS_FSF, cs.M68K_INS_FTRAPF:
		return 0
	case cs.M68K_INS_FBEQ, cs.M68K_INS_FDBEQ, cs.M68K_INS_FSBEQ, cs.M68K_INS_FTRAPEQ:
		return 1
	case cs.M68K_INS_FBOGT, cs.M68K_INS_FDBOGT, cs.M68K_INS_FSOGT, cs.M68K_INS_FTRAPOGT:
		return 2
	case cs.M68K_INS_FBOGE, cs.M68K_INS_FDBOGE, cs.M68K_INS_FSOGE, cs.M68K_INS_FTRAPOGE:
		return 3
	case cs.M68K_INS_FBOLT, cs.M68K_INS_FDBOLT, cs.M68K_INS_FSOLT, cs.M68K_INS_FTRAPOLT:
		return 4
	case cs.M68K_INS_FBOLE, cs.M68K_INS_FDBOLE, cs.M68K_INS_FSOLE, cs.M68K_INS_FTRAPOLE:
		return 5
	case cs.M68K_INS_FBOGL, cs.M68K_INS_FDBOGL, cs.M68K_INS_FSOGL, cs.M68K_INS_FTRAPOGL:
		return 6
	case cs.M68K_INS_FBOR, cs.M68K_INS_FDBOR, cs.M68K_INS_FSOR, cs.M68K_INS_FTRAPOR:
		return 7
	case cs.M68K_INS_FBUN, cs.M68K_INS_FDBUN, cs.M68K_INS_FSUN, cs.M68K_INS_FTRAPUN:
		return 8
	case cs.M68K_INS_FBUEQ, cs.M68K_INS_FDBUEQ, cs.M68K_INS_FSUEQ, cs.M68K_INS_FTRAPUEQ:
		return 9
	case cs.M68K_INS_FBUGT, cs.M68K_INS_FDBUGT, cs.M68K_INS_FSUGT, cs.M68K_INS_FTRAPUGT:
		return 10
	case cs.M68K_INS_FBUGE, cs.M68K_INS_FDBUGE, cs.M68K_INS_FSUGE, cs.M68K_INS_FTRAPUGE:
		return 11
	case cs.M68K_INS_FBULT, cs.M68K_INS_FDBULT, cs.M68K_INS_FSULT, cs.M68K_INS_FTRAPULT:
		return 12
	case cs.M68K_INS_FBULE, cs.M68K_INS_FDBULE, cs.M68K_INS_FSULE, cs.M68K_INS_FTRAPULE:
		return 13
	case cs.M68K_INS_FBNE, cs.M68K_INS_FDBNE, cs.M68K_INS_FSNE, cs.M68K_INS_FTRAPNE:
		return 14
	case cs.M68K_INS_FBT, cs.M68K_INS_FDBT, cs.M68K_INS_FST, cs.M68K_INS_FTRAPT:
		return 15
	case cs.M68K_INS_FBSF, cs.M68K_INS_FDBSF, cs.M68K_INS_FSSF, cs.M68K_INS_FTRAPSF:
		return 16
	case cs.M68K_INS_FBSEQ, cs.M68K_INS_FDBSEQ, cs.M68K_INS_FSSEQ, cs.M68K_INS_FTRAPSEQ:
		return 17
	case cs.M68K_INS_FBGT, cs.M68K_INS_FDBGT, cs.M68K_INS_FSGT, cs.M68K_INS_FTRAPGT:
		return 18
	case cs.M68K_INS_FBGE, cs.M68K_INS_FDBGE, cs.M68K_INS_FSGE, cs.M68K_INS_FTRAPGE:
		return 19
	case cs.M68K_INS_FBLT, cs.M68K_INS_FDBLT, cs.M68K_INS_FSLT, cs.M68K_INS_FTRAPLT:
		return 20
	case cs.M68K_INS_FBLE, cs.M68K_INS_FDBLE, cs.M68K_INS_FSLE, cs.M68K_INS_FTRAPLE:
		return 21
	case cs.M68K_INS_FBGL, cs.M68K_INS_FDBGL, cs.M68K_INS_FSGL, cs.M68K_INS_FTRAPGL:
		return 22
	case cs.M68K_INS_FBGLE, cs.M68K_INS_FDBGLE, cs.M68K_INS_FSGLE, cs.M68K_INS_FTRAPGLE:
		return 23
	case cs.M68K_INS_FBNGLE, cs.M68K_INS_FDBNGLE, cs.M68K_INS_FSNGLE, cs.M68K_INS_FTRAPNGLE:
		return 24
	case cs.M68K_INS_FBNGL, cs.M68K_INS_FDBNGL, cs.M68K_INS_FSNGL, cs.M68K_INS_FTRAPNGL:
		return 25
	case cs.M68K_INS_FBNLE, cs.M68K_INS_FDBNLE, cs.M68K_INS_FSNLE, cs.M68K_INS_FTRAPNLE:
		return 26
	case cs.M68K_INS_FBNLT, cs.M68K_INS_FDBNLT, cs.M68K_INS_FSNLT, cs.M68K_INS_FTRAPNLT:
		return 27
	case cs.M68K_INS_FBNGE, cs.M68K_INS_FDBNGE, cs.M68K_INS_FSNGE, cs.M68K_INS_FTRAPNGE:
		return 28
	case cs.M68K_INS_FBNGT, cs.M68K_INS_FDBNGT, cs.M68K_INS_FSNGT, cs.M68K_INS_FTRAPNGT:
		return 29
	case cs.M68K_INS_FBSNE, cs.M68K_INS_FDBSNE, cs.M68K_INS_FSSNE, cs.M68K_INS_FTRAPSNE:
		return 30
	case cs.M68K_INS_FBST, cs.M68K_INS_FDBST, cs.M68K_INS_FSST, cs.M68K_INS_FTRAPST:
		return 31
	}

	return -1
}

@(private = "file")
m68k_fpu_cond_ogt :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(m68k_fpsr_bit(M68K_FPSR_CC_NAN)),
		il_and(il_inv(m68k_fpsr_bit(M68K_FPSR_CC_Z)), il_inv(m68k_fpsr_bit(M68K_FPSR_CC_N))),
	)
}

@(private = "file")
m68k_fpu_cond_oge :: proc "contextless" () -> ^il.Pure {
	return il_or(
		m68k_fpsr_bit(M68K_FPSR_CC_Z),
		il_and(il_inv(m68k_fpsr_bit(M68K_FPSR_CC_NAN)), il_inv(m68k_fpsr_bit(M68K_FPSR_CC_N))),
	)
}

@(private = "file")
m68k_fpu_cond_olt :: proc "contextless" () -> ^il.Pure {
	return il_and(
		il_inv(m68k_fpsr_bit(M68K_FPSR_CC_NAN)),
		il_and(il_inv(m68k_fpsr_bit(M68K_FPSR_CC_Z)), m68k_fpsr_bit(M68K_FPSR_CC_N)),
	)
}

@(private = "file")
m68k_fpu_cond_ole :: proc "contextless" () -> ^il.Pure {
	return il_or(
		m68k_fpsr_bit(M68K_FPSR_CC_Z),
		il_and(il_inv(m68k_fpsr_bit(M68K_FPSR_CC_NAN)), m68k_fpsr_bit(M68K_FPSR_CC_N)),
	)
}

@(private = "file")
m68k_fpu_cond_ogl :: proc "contextless" () -> ^il.Pure {
	return il_and(il_inv(m68k_fpsr_bit(M68K_FPSR_CC_NAN)), il_inv(m68k_fpsr_bit(M68K_FPSR_CC_Z)))
}

@(private = "file")
m68k_fpu_cond_ueq :: proc "contextless" () -> ^il.Pure {
	return il_or(m68k_fpsr_bit(M68K_FPSR_CC_NAN), m68k_fpsr_bit(M68K_FPSR_CC_Z))
}

@(private = "file")
m68k_fpu_cond_ugt :: proc "contextless" () -> ^il.Pure {
	return il_or(
		m68k_fpsr_bit(M68K_FPSR_CC_NAN),
		il_and(il_inv(m68k_fpsr_bit(M68K_FPSR_CC_Z)), il_inv(m68k_fpsr_bit(M68K_FPSR_CC_N))),
	)
}

@(private = "file")
m68k_fpu_cond_uge :: proc "contextless" () -> ^il.Pure {
	return il_or(
		m68k_fpsr_bit(M68K_FPSR_CC_NAN),
		il_or(m68k_fpsr_bit(M68K_FPSR_CC_Z), il_inv(m68k_fpsr_bit(M68K_FPSR_CC_N))),
	)
}

@(private = "file")
m68k_fpu_cond_ult :: proc "contextless" () -> ^il.Pure {
	return il_or(
		m68k_fpsr_bit(M68K_FPSR_CC_NAN),
		il_and(il_inv(m68k_fpsr_bit(M68K_FPSR_CC_Z)), m68k_fpsr_bit(M68K_FPSR_CC_N)),
	)
}

@(private = "file")
m68k_fpu_cond_ule :: proc "contextless" () -> ^il.Pure {
	return il_or(
		m68k_fpsr_bit(M68K_FPSR_CC_NAN),
		il_or(m68k_fpsr_bit(M68K_FPSR_CC_Z), m68k_fpsr_bit(M68K_FPSR_CC_N)),
	)
}

m68k_fpu_cond_code :: proc "contextless" (insn_id: u32) -> ^il.Pure {
	switch m68k_fpu_cond_offset(insn_id) {
	// F
	// SF
	case 0, 16:
		return il_false()
	// EQ
	// SEQ
	case 1, 17:
		return m68k_fpsr_bit(M68K_FPSR_CC_Z)
	// OGT
	// GT
	case 2, 18:
		return m68k_fpu_cond_ogt()
	// OGE
	// GE
	case 3, 19:
		return m68k_fpu_cond_oge()
	// OLT
	// LT
	case 4, 20:
		return m68k_fpu_cond_olt()
	// OLE
	// LE
	case 5, 21:
		return m68k_fpu_cond_ole()
	// OGL
	// GL
	case 6, 22:
		return m68k_fpu_cond_ogl()
	// OR
	// GLE
	case 7, 23:
		return il_inv(m68k_fpsr_bit(M68K_FPSR_CC_NAN))
	// UN
	// NGLE
	case 8, 24:
		return m68k_fpsr_bit(M68K_FPSR_CC_NAN)
	// UEQ
	// NGL
	case 9, 25:
		return m68k_fpu_cond_ueq()
	// UGT
	// NLE
	case 10, 26:
		return m68k_fpu_cond_ugt()
	// UGE
	// NLT
	case 11, 27:
		return m68k_fpu_cond_uge()
	// ULT
	// NGE
	case 12, 28:
		return m68k_fpu_cond_ult()
	// ULE
	// NGT
	case 13, 29:
		return m68k_fpu_cond_ule()
	// NE
	// SNE
	case 14, 30:
		return il_inv(m68k_fpsr_bit(M68K_FPSR_CC_Z))
	// T
	// ST
	case 15, 31:
		return il_true()
	case:
		return nil
	}
}

m68k_lift_branch_cond :: proc "contextless" (ctx: ^M68k_Lifter, cond: ^il.Pure) -> ^il.Effect {
	target := m68k_read_operand(ctx, &ctx.detail.operands[0], 32, nil, nil) if ctx.detail.op_count != 0 else nil
	if target == nil {
		il.rz_il_op_pure_free(cond)
		return nil
	}
	return il_branch(cond, il_jmp(target), il_empty())
}

m68k_lift_branch :: proc "contextless" (ctx: ^M68k_Lifter, unconditional, call: bool) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	target := m68k_read_operand(ctx, &ctx.detail.operands[0], 32, nil, nil)
	if target == nil {
		return nil
	}
	jmp := il_jmp(target)
	if call {
		jmp = il_seq(m68k_push32(ctx, il_u32(ctx.next_address)), jmp)
	}
	if unconditional {
		return jmp
	}
	cond := m68k_cond_code(ctx, ctx.insn.id)
	if cond == nil {
		return nil
	}
	return il_branch(cond, jmp, il_empty())
}

m68k_lift_jmp_jsr :: proc "contextless" (ctx: ^M68k_Lifter, call: bool) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		return nil
	}
	target: ^il.Pure
	seq: ^il.Effect
	if m68k_op_is_mem_addr(&ctx.detail.operands[0]) {
		ea := m68k_effective_addr(ctx, &ctx.detail.operands[0], 32)
		if ea.pre != nil {
			seq = ea.pre
		}
		target = ea.addr
		if ea.post != nil {
			seq = m68k_then(seq, ea.post)
		}
	} else {
		target = m68k_read_operand(ctx, &ctx.detail.operands[0], 32, nil, nil)
	}
	if target == nil {
		return nil
	}
	if call {
		seq = m68k_then(seq, il_setl("target", target))
		seq = il_seq(seq, m68k_push32(ctx, il_u32(ctx.next_address)))
		target = il_varl("target")
	}
	seq = m68k_then(seq, il_jmp(target))
	return seq
}

m68k_lift_rts :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	return il_seq(
		il_setl("target", il_loadw(32, m68k_reg_value(ctx, cs.M68K_REG_A7))),
		m68k_set_addr_reg_delta(ctx, cs.M68K_REG_A7, 4),
		il_jmp(il_varl("target")),
	)
}

m68k_lift_scc_cond :: proc "contextless" (ctx: ^M68k_Lifter, cond: ^il.Pure) -> ^il.Effect {
	if ctx.detail.op_count < 1 {
		il.rz_il_op_pure_free(cond)
		return nil
	}
	value := il_ite(cond, il_u8(0xff), il_u8(0))
	return m68k_write_operand(ctx, &ctx.detail.operands[0], 8, value)
}

m68k_lift_scc :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	cond := m68k_cond_code(ctx, ctx.insn.id)
	if cond == nil {
		return nil
	}
	return m68k_lift_scc_cond(ctx, cond)
}

m68k_lift_dbcc_cond :: proc "contextless" (ctx: ^M68k_Lifter, cond: ^il.Pure) -> ^il.Effect {
	if ctx.detail.op_count < 2 {
		il.rz_il_op_pure_free(cond)
		return nil
	}
	if !m68k_op_is_data_reg(&ctx.detail.operands[0]) || ctx.detail.operands[1].type != cs.M68K_OP_BR_DISP {
		il.rz_il_op_pure_free(cond)
		return nil
	}
	reg := ctx.detail.operands[0].reg
	m68k_reg_value := m68k_read_reg_sized(ctx, reg, 32)
	if m68k_reg_value == nil {
		il.rz_il_op_pure_free(cond)
		return nil
	}
	target := m68k_branch_disp_target(ctx, &ctx.detail.operands[1])
	if target == nil {
		il.rz_il_op_pure_free(cond)
		il.rz_il_op_pure_free(m68k_reg_value)
		return nil
	}
	seq := il_setl("dec", il_sub(il_unsigned(16, m68k_reg_value), il_u16(1)))
	seq = il_seq(
		seq,
		m68k_write_reg_sized(ctx, reg, 16, il_varl("dec")),
		il_branch(il_ne(il_varl("dec"), il_u16(0xffff)), il_jmp(target), il_empty()),
	)
	return il_branch(cond, il_empty(), seq)
}

m68k_lift_dbcc :: proc "contextless" (ctx: ^M68k_Lifter) -> ^il.Effect {
	cond := m68k_cond_code(ctx, ctx.insn.id)
	if cond == nil {
		return nil
	}
	return m68k_lift_dbcc_cond(ctx, cond)
}
