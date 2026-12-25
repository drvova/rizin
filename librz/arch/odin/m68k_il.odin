// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts instructions to RzIL
package rz_arch

import "core:encoding/endian"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
M68K_MAC_MASK_RESET :: 0xffffffff

// The registers of the RzIL VM. PC is not one of them. The last one is nil.
@(rodata, private = "file")
M68K_IL_REGISTERS := [60]cstring {
	0  = "d0",
	1  = "d1",
	2  = "d2",
	3  = "d3",
	4  = "d4",
	5  = "d5",
	6  = "d6",
	7  = "d7",
	8  = "a0",
	9  = "a1",
	10 = "a2",
	11 = "a3",
	12 = "a4",
	13 = "a5",
	14 = "a6",
	15 = "a7",
	16 = "sr",
	17 = "sfc",
	18 = "dfc",
	19 = "vbr",
	20 = "cacr",
	21 = "caar",
	22 = "usp",
	23 = "msp",
	24 = "isp",
	25 = "tc",
	26 = "itt0",
	27 = "itt1",
	28 = "dtt0",
	29 = "dtt1",
	30 = "mmusr",
	31 = "urp",
	32 = "srp",
	33 = "tt0",
	34 = "tt1",
	35 = "crp",
	36 = "fp0",
	37 = "fp1",
	38 = "fp2",
	39 = "fp3",
	40 = "fp4",
	41 = "fp5",
	42 = "fp6",
	43 = "fp7",
	44 = "fpcr",
	45 = "fpsr",
	46 = "fpiar",
	47 = "acc",
	48 = "acc0",
	49 = "acc1",
	50 = "acc2",
	51 = "acc3",
	52 = "accext01",
	53 = "accext23",
	54 = "macsr",
	55 = "mask",
	56 = "cp_external_data",
	57 = "fpu_state",
	58 = "fpu_excp_frame",
}

@(rodata, private = "file")
M68K_IL_LABELS := [?]cstring {
	"m68k_unimplemented",
	"m68k_trap",
	"m68k_illegal",
	"m68k_privilege",
	"m68k_chk",
	"m68k_fpu",
	"m68k_mmu",
	"m68k_cache",
	"m68k_debug",
	"m68k_coprocessor",
	"m68k_callm",
	"m68k_rtm",
	"m68k_system",
}

@(rodata, private = "file")
M68K_IL_FPU_REGISTERS := [?]cstring{"fp0", "fp1", "fp2", "fp3", "fp4", "fp5", "fp6", "fp7"}

@(private = "file")
ignore_label :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
}

m68k_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(M68K_ADDR_BITS, true, M68K_ADDR_BITS)
	if config == nil {
		return nil
	}
	config.reg_bindings = raw_data(M68K_IL_REGISTERS[:])
	for name in M68K_IL_LABELS {
		label := il.rz_il_effect_label_new(name, .Syscall)
		if label == nil {
			rz_analysis_il_config_free(config)
			return nil
		}
		label.target.hook = rawptr(ignore_label)
		rz_analysis_il_config_add_label(config, label)
	}
	config.init_state = rz_analysis_il_init_state_new()
	if config.init_state == nil {
		rz_analysis_il_config_free(config)
		return nil
	}
	set_register :: proc "contextless" (config: ^Analysis_IL_Config, name: cstring, bits: u32, value: u64) {
		rz_analysis_il_init_state_set_var(
			config.init_state,
			name,
			il.rz_il_value_new_bitv(util.rz_bv_new_from_ut64(bits, value)),
		)
	}
	set_register(config, "sr", 16, 0)
	set_register(config, "mask", 32, M68K_MAC_MASK_RESET)
	set_register(config, "macsr", 32, 0)
	set_register(config, "cp_external_data", 32, 0)
	set_register(config, "fpu_state", 32, 0)
	set_register(config, "fpu_excp_frame", 96, 0)
	for name in M68K_IL_FPU_REGISTERS {
		set_register(config, name, 80, 0)
	}
	return config
}

// Preserve the illegal-instruction effect for rejected FPU operands.
//
// Only handle general FPU commands whose operand is known to be illegal
// from the opcode and command words. A missing data extension on a legal
// memory read is insufficient evidence for a trap (M68000PRM, FMOVE).
m68k_il_invalid_fpu :: proc "contextless" (buf: [^]u8, len: u32) -> ^il.Effect {
	FPU_GENERAL :: 0xf200
	FPU_EA_MASK :: 0x003f
	FPU_EA_A7 :: 0x000f
	FPU_EA_PC :: 0x003a
	FPU_CLASS_MASK :: 0xe000
	FPU_LOAD :: 0x4000
	FPU_STORE :: 0x6000
	if len < 4 {
		return nil
	}
	opcode := endian.unchecked_get_u16be(buf[:len])
	if opcode &~ FPU_EA_MASK != FPU_GENERAL {
		return nil
	}
	ea := opcode & FPU_EA_MASK
	command := endian.unchecked_get_u16be(buf[2:len]) & FPU_CLASS_MASK
	if (ea <= FPU_EA_A7 && (command == FPU_LOAD || command == FPU_STORE)) ||
	   (command == FPU_STORE && ea >= FPU_EA_PC) {
		return m68k_label("m68k_illegal")
	}
	return nil
}

// Lifts the general FPU instructions which Capstone decodes, but which are not
// implemented or not supported. done is false for all others.
@(private = "file")
lift_fpu_encoding :: proc "contextless" (ctx: ^M68k_Lifter) -> (effect: ^il.Effect, done: bool) {
	extension := m68k_insn_extension_word(ctx.insn) or_return
	is_general := ctx.insn.bytes[0] == 0xf2 && ctx.insn.bytes[1] & 0xc0 == 0
	is_arithmetic := extension & 0xa000 == 0 && extension & 0xfc00 != 0x5c00
	if !is_general || !is_arithmetic {
		return nil, false
	}
	if extension & 0x40 != 0 {
		// Rounds the result to a single or double.
		if ctx.mode == cs.CS_MODE_M68K_020 || ctx.mode == cs.CS_MODE_M68K_030 {
			return m68k_label("m68k_illegal"), true
		}
		switch extension & 0x3b {
		case 0x00, 0x01, 0x18, 0x1a, 0x20, 0x22, 0x23, 0x28:
			// FMOVE, FSQRT, FABS, FNEG, FDIV, FADD, FMUL and FSUB
		case:
			return m68k_label("m68k_illegal"), true
		}
	}
	if extension & 0xfc00 == 0x4c00 && ctx.insn.id != cs.M68K_INS_FMOVE {
		// Capstone reports a packed source as an extended one.
		return m68k_finish_fpu_instruction(ctx, m68k_lift_fpu_unmodeled_address_effects(ctx), true), true
	}
	return nil, false
}

// ANDI, ORI and EORI, which also change SR and CCR
@(private = "file")
m68k_lift_logic_immediate :: proc "contextless" (ctx: ^M68k_Lifter, operation: il.Pure_Code) -> ^il.Effect {
	if m68k_op_is_status_reg(&ctx.detail.operands[1]) {
		return m68k_lift_status_binop(ctx, operation)
	}
	return m68k_lift_binop(ctx, operation, false, false)
}

// Lifts MOVE from and to a register of the MAC unit. done is false for all
// other operands.
@(private = "file")
lift_move_mac :: proc "contextless" (ctx: ^M68k_Lifter) -> (effect: ^il.Effect, done: bool) {
	if ctx.detail.op_count < 2 {
		return nil, false
	}
	src, dst := &ctx.detail.operands[0], &ctx.detail.operands[1]
	if m68k_op_is_acc_reg(src) && m68k_op_is_acc_reg(dst) {
		return m68k_lift_move_acc_to_acc(ctx), true
	}
	if m68k_mac_op_is_macsr(src) && m68k_mac_op_is_ccr(dst) {
		return m68k_lift_move_macsr_to_ccr(ctx), true
	}
	from_mac := m68k_op_is_gpr(dst)
	to_mac := m68k_op_is_gpr(src) || src.type == cs.M68K_OP_IMM
	switch {
	case from_mac && m68k_op_is_acc_reg(src):
		return m68k_lift_move_from_acc(ctx), true
	case to_mac && m68k_op_is_acc_reg(dst):
		return m68k_lift_move_to_acc(ctx), true
	case from_mac && m68k_mac_op_is_accext(src), to_mac && m68k_mac_op_is_accext(dst):
		return m68k_lift_move_accext(ctx), true
	case from_mac && m68k_mac_op_is_mask(src), to_mac && m68k_mac_op_is_mask(dst):
		return m68k_lift_move_mask(ctx), true
	case from_mac && m68k_mac_op_is_macsr(src), to_mac && m68k_mac_op_is_macsr(dst):
		return m68k_lift_move_macsr(ctx), true
	}
	return nil, false
}

m68k_il_op :: proc "contextless" (
	handle: cs.csh,
	mode: cs.cs_mode,
	insn: ^cs.cs_insn,
	addr: u64,
) -> ^il.Effect {
	ctx := M68k_Lifter {
		handle       = handle,
		mode         = mode,
		insn         = insn,
		detail       = &insn.detail.m68k,
		addr         = addr,
		next_address = addr + u64(insn.size),
	}
	// Only the disassembler of the 68020 returns it.
	if m68k_insn_is_pmmu_branch(insn) &&
	   ctx.detail.op_count == 1 &&
	   ctx.detail.operands[0].type == cs.M68K_OP_BR_DISP {
		return m68k_guard_supervisor(m68k_label("m68k_mmu"))
	}
	if mode == cs.CS_MODE_M68K_CPU32 && insn.bytes[0] & 0xfe == 0xf2 {
		// It has no FPU.
		return m68k_label("m68k_illegal")
	}
	if effect, done := lift_fpu_encoding(&ctx); done {
		return effect
	}
	for &op in ctx.detail.operands[:ctx.detail.op_count] {
		if m68k_op_detail_is_invalid(&op) {
			return nil
		}
	}

	if effect := m68k_lift_fpu_data(&ctx); effect != nil {
		return m68k_finish_fpu_instruction(&ctx, effect, insn.id != cs.M68K_INS_FMOVEM)
	}
	if m68k_insn_uses_fpu_operand(ctx.detail) {
		return m68k_finish_fpu_instruction(&ctx, m68k_lift_fpu_unmodeled_address_effects(&ctx), true)
	}
	if fpu_cond := m68k_fpu_cond_code(insn.id); fpu_cond != nil {
		conditional := m68k_lift_fpu_conditional(&ctx, fpu_cond)
		return m68k_finish_fpu_instruction(&ctx, conditional, m68k_fpu_cond_offset(insn.id) >= 16)
	}

	switch insn.id {
	case cs.M68K_INS_INVALID:
		return nil
	case cs.M68K_INS_NOP:
		return il_nop()
	case cs.M68K_INS_HALT:
		return m68k_lift_privileged_system(.Halt)
	case cs.M68K_INS_MOVE:
		if effect, done := lift_move_mac(&ctx); done {
			return effect
		}
		return m68k_lift_move(&ctx, false)
	case cs.M68K_INS_MOVEC:
		return m68k_lift_movec(&ctx)
	case cs.M68K_INS_MOVES:
		return m68k_lift_moves(&ctx)
	case cs.M68K_INS_MOVEP:
		return m68k_lift_movep(&ctx)
	case cs.M68K_INS_MOVEM:
		return m68k_lift_movem(&ctx)
	case cs.M68K_INS_MOVE16:
		return m68k_lift_move16(&ctx)
	case cs.M68K_INS_MOVEA:
		return m68k_lift_move(&ctx, true)
	case cs.M68K_INS_MOVEQ:
		return m68k_lift_moveq(&ctx)
	case cs.M68K_INS_MOV3Q:
		return m68k_lift_mov3q(&ctx)
	case cs.M68K_INS_MOVCLR:
		return m68k_lift_movclr(&ctx)
	case cs.M68K_INS_MVS:
		return m68k_lift_mvs_mvz(&ctx, true)
	case cs.M68K_INS_MVZ:
		return m68k_lift_mvs_mvz(&ctx, false)
	case cs.M68K_INS_BITREV, cs.M68K_INS_BYTEREV, cs.M68K_INS_FF1:
		return m68k_lift_coldfire_bitop_reg(&ctx)
	case cs.M68K_INS_REMS:
		return m68k_lift_rem(&ctx, true)
	case cs.M68K_INS_REMU:
		return m68k_lift_rem(&ctx, false)
	case cs.M68K_INS_SATS:
		return m68k_lift_sats(&ctx)
	case cs.M68K_INS_MAAAC:
		return m68k_lift_mac_dual_acc(&ctx, false, false)
	case cs.M68K_INS_MAC:
		return m68k_lift_mac_msac(&ctx, false)
	case cs.M68K_INS_MASAC:
		return m68k_lift_mac_dual_acc(&ctx, false, true)
	case cs.M68K_INS_MSAAC:
		return m68k_lift_mac_dual_acc(&ctx, true, false)
	case cs.M68K_INS_MSAC:
		return m68k_lift_mac_msac(&ctx, true)
	case cs.M68K_INS_MSSAC:
		return m68k_lift_mac_dual_acc(&ctx, true, true)
	case cs.M68K_INS_BGND:
		return m68k_explicit_trap_effect(&ctx, .Bgnd, false)
	case cs.M68K_INS_PULSE:
		return m68k_lift_privileged_system(.Pulse)
	case cs.M68K_INS_TPF:
		return il_nop()
	case cs.M68K_INS_CP0NOP, cs.M68K_INS_CP1NOP:
		return m68k_lift_coprocessor_nop(&ctx)
	case cs.M68K_INS_INTOUCH:
		return m68k_lift_cache_address_effects(&ctx)
	case cs.M68K_INS_STRLDSR:
		return m68k_lift_strldsr(&ctx)
	case cs.M68K_INS_WDDATA:
		return m68k_lift_coldfire_debug_transfer(&ctx, m68k_detail_op_bits(ctx.detail, 32))
	case cs.M68K_INS_WDEBUG:
		return m68k_lift_coldfire_debug_transfer(&ctx, 32)
	case cs.M68K_INS_CP0BCBUSY, cs.M68K_INS_CP1BCBUSY:
		return m68k_lift_coprocessor_branch(&ctx)
	case cs.M68K_INS_CP0LD, cs.M68K_INS_CP0ST, cs.M68K_INS_CP1LD, cs.M68K_INS_CP1ST:
		return m68k_lift_coprocessor_transfer(&ctx)
	case cs.M68K_INS_LEA:
		return m68k_lift_lea(&ctx)
	case cs.M68K_INS_PEA:
		return m68k_lift_pea(&ctx)
	case cs.M68K_INS_ADD, cs.M68K_INS_ADDI:
		return m68k_lift_binop(&ctx, .Add, false, false)
	case cs.M68K_INS_ADDQ:
		return m68k_lift_binop(&ctx, .Add, m68k_op_is_addr_reg(&ctx.detail.operands[1]), false)
	case cs.M68K_INS_ADDX:
		return m68k_lift_addx_subx(&ctx, false)
	case cs.M68K_INS_ABCD:
		return m68k_lift_abcd_sbcd(&ctx, false)
	case cs.M68K_INS_PACK:
		return m68k_lift_pack_unpk(&ctx, false)
	case cs.M68K_INS_ADDA:
		return m68k_lift_binop(&ctx, .Add, true, false)
	case cs.M68K_INS_SUB, cs.M68K_INS_SUBI:
		return m68k_lift_binop(&ctx, .Sub, false, false)
	case cs.M68K_INS_SUBQ:
		return m68k_lift_binop(&ctx, .Sub, m68k_op_is_addr_reg(&ctx.detail.operands[1]), false)
	case cs.M68K_INS_SUBX:
		return m68k_lift_addx_subx(&ctx, true)
	case cs.M68K_INS_SBCD:
		return m68k_lift_abcd_sbcd(&ctx, true)
	case cs.M68K_INS_UNPK:
		return m68k_lift_pack_unpk(&ctx, true)
	case cs.M68K_INS_SUBA:
		return m68k_lift_binop(&ctx, .Sub, true, false)
	case cs.M68K_INS_CMP, cs.M68K_INS_CMPI, cs.M68K_INS_CMPM:
		return m68k_lift_binop(&ctx, .Sub, false, true)
	case cs.M68K_INS_CMPA:
		return m68k_lift_binop(&ctx, .Sub, true, true)
	case cs.M68K_INS_CMP2:
		return m68k_lift_cmp2_chk2(&ctx, false)
	case cs.M68K_INS_AND:
		return m68k_lift_binop(&ctx, .Logand, false, false)
	case cs.M68K_INS_ANDI:
		return m68k_lift_logic_immediate(&ctx, .Logand)
	case cs.M68K_INS_OR:
		return m68k_lift_binop(&ctx, .Logor, false, false)
	case cs.M68K_INS_ORI:
		return m68k_lift_logic_immediate(&ctx, .Logor)
	case cs.M68K_INS_EOR:
		return m68k_lift_binop(&ctx, .Logxor, false, false)
	case cs.M68K_INS_EORI:
		return m68k_lift_logic_immediate(&ctx, .Logxor)
	case cs.M68K_INS_CLR:
		return m68k_lift_clr(&ctx)
	case cs.M68K_INS_TST:
		return m68k_lift_tst(&ctx)
	case cs.M68K_INS_NOT:
		return m68k_lift_not(&ctx)
	case cs.M68K_INS_NEG:
		return m68k_lift_neg(&ctx, false)
	case cs.M68K_INS_NEGX:
		return m68k_lift_neg(&ctx, true)
	case cs.M68K_INS_NBCD:
		return m68k_lift_nbcd(&ctx)
	case cs.M68K_INS_EXT, cs.M68K_INS_EXTB:
		return m68k_lift_ext(&ctx)
	case cs.M68K_INS_TAS:
		return m68k_lift_tas(&ctx)
	case cs.M68K_INS_SWAP:
		return m68k_lift_swap(&ctx)
	case cs.M68K_INS_EXG:
		return m68k_lift_exg(&ctx)
	case cs.M68K_INS_MULS:
		return m68k_lift_mul(&ctx, true)
	case cs.M68K_INS_MULU:
		return m68k_lift_mul(&ctx, false)
	case cs.M68K_INS_DIVS, cs.M68K_INS_DIVSL:
		return m68k_lift_div(&ctx, true)
	case cs.M68K_INS_DIVU, cs.M68K_INS_DIVUL:
		return m68k_lift_div(&ctx, false)
	case cs.M68K_INS_TBLS ..= cs.M68K_INS_TBLUN:
		return m68k_lift_tbl(&ctx)
	case cs.M68K_INS_LSL:
		return m68k_lift_shift(&ctx, true, false)
	case cs.M68K_INS_ASL:
		return m68k_lift_shift(&ctx, true, true)
	case cs.M68K_INS_ASR:
		return m68k_lift_shift(&ctx, false, true)
	case cs.M68K_INS_LSR:
		return m68k_lift_shift(&ctx, false, false)
	case cs.M68K_INS_ROL:
		return m68k_lift_rotate(&ctx, true, false)
	case cs.M68K_INS_ROR:
		return m68k_lift_rotate(&ctx, false, false)
	case cs.M68K_INS_ROXL:
		return m68k_lift_rotate(&ctx, true, true)
	case cs.M68K_INS_ROXR:
		return m68k_lift_rotate(&ctx, false, true)
	case cs.M68K_INS_BRA:
		return m68k_lift_branch(&ctx, true, false)
	case cs.M68K_INS_BSR:
		return m68k_lift_branch(&ctx, true, true)
	case cs.M68K_INS_CALLM:
		return m68k_lift_callm_address_effects(&ctx)
	case cs.M68K_INS_BHS ..= cs.M68K_INS_BLE:
		return m68k_lift_branch(&ctx, false, false)
	case cs.M68K_INS_JMP:
		return m68k_lift_jmp_jsr(&ctx, false)
	case cs.M68K_INS_JSR:
		return m68k_lift_jmp_jsr(&ctx, true)
	case cs.M68K_INS_RTS:
		return m68k_lift_rts(&ctx)
	case cs.M68K_INS_LINK:
		return m68k_lift_link(&ctx)
	case cs.M68K_INS_UNLK:
		return m68k_lift_unlk(&ctx)
	case cs.M68K_INS_CINVL ..= cs.M68K_INS_CPUSHA:
		return m68k_guard_supervisor(m68k_lift_cache_address_effects(&ctx))
	case cs.M68K_INS_PFLUSHA, cs.M68K_INS_PFLUSHAN:
		return m68k_guard_supervisor(m68k_lift_mmu_flush_all(&ctx))
	case cs.M68K_INS_PFLUSH, cs.M68K_INS_PFLUSHN ..= cs.M68K_INS_PLPAW:
		return m68k_guard_supervisor(m68k_lift_mmu_address_effects(&ctx, 32))
	case cs.M68K_INS_PMOVE, cs.M68K_INS_PMOVEFD:
		return m68k_guard_supervisor(m68k_lift_pmove(&ctx))
	case cs.M68K_INS_PTESTR, cs.M68K_INS_PTESTW:
		return m68k_guard_supervisor(m68k_lift_mmu_address_effects(&ctx, 32))
	case cs.M68K_INS_FSAVE, cs.M68K_INS_FRESTORE:
		return m68k_lift_fpu_state_address_effects(&ctx)
	case cs.M68K_INS_FNOP:
		return m68k_finish_fpu_instruction(&ctx, il_nop(), false)
	case cs.M68K_INS_FMOVE:
		effect := m68k_lift_fmove_control(&ctx)
		return m68k_finish_fpu_instruction(&ctx, effect if effect != nil else m68k_label("m68k_fpu"), false)
	case cs.M68K_INS_ST ..= cs.M68K_INS_SLE:
		return m68k_lift_scc(&ctx)
	case cs.M68K_INS_DBT ..= cs.M68K_INS_DBRA:
		return m68k_lift_dbcc(&ctx)
	case cs.M68K_INS_CHK:
		return m68k_lift_chk(&ctx)
	case cs.M68K_INS_CHK2:
		return m68k_lift_cmp2_chk2(&ctx, true)
	case cs.M68K_INS_CAS:
		return m68k_lift_cas(&ctx)
	case cs.M68K_INS_CAS2:
		return m68k_lift_cas2(&ctx)
	case cs.M68K_INS_BCHG ..= cs.M68K_INS_BTST:
		return m68k_lift_bitop(&ctx, insn.id)
	case cs.M68K_INS_BFCHG ..= cs.M68K_INS_BFTST:
		return m68k_lift_bitfield(&ctx, insn.id)
	case cs.M68K_INS_TRAPT ..= cs.M68K_INS_TRAPLE:
		return m68k_lift_trapcc(&ctx)
	case cs.M68K_INS_BKPT, cs.M68K_INS_TRAP:
		return m68k_lift_trap_vector(&ctx)
	case cs.M68K_INS_TRAPV:
		return m68k_lift_trapv(&ctx)
	case cs.M68K_INS_ILLEGAL:
		return m68k_label("m68k_illegal")
	case cs.M68K_INS_RTR:
		return m68k_lift_rtr(&ctx)
	case cs.M68K_INS_RTD:
		return m68k_lift_rtd(&ctx)
	case cs.M68K_INS_RTE:
		return m68k_lift_rte(&ctx)
	case cs.M68K_INS_RTM:
		return m68k_lift_rtm(&ctx)
	case cs.M68K_INS_LPSTOP, cs.M68K_INS_STOP:
		return m68k_lift_stop(&ctx)
	case cs.M68K_INS_RESET:
		return m68k_lift_privileged_system(.Reset)
	case:
		if insn.id >= cs.M68K_INS_FABS && insn.id <= cs.M68K_INS_FTWOTOX {
			return m68k_finish_fpu_instruction(&ctx, m68k_lift_fpu_unmodeled_address_effects(&ctx), false)
		}
		return m68k_label("m68k_unimplemented")
	}
}
