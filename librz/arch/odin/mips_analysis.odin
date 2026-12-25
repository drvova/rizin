// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of single MIPS instructions. Position independent code loads the
// address of a function from the GOT to $t9 before it calls it, so the slots of the
// GOT in the registers are tracked between the instructions.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
UNKNOWN :: max(u64)

@(private = "file")
State :: struct {
	using capstone: Capstone,
	// The base of the last memory operand. Values point to it.
	base:           regs.Item,
	// The address of the slot whose value is in $t9, or UNKNOWN
	t9_slot:        u64,
	// What was added to that value
	t9_offset:      u64,
	// The address of the slot whose value is in a register, or UNKNOWN
	slots:          [cs.MIPS_REG_ENDING]u64,
}

@(private = "file")
Analyzer :: struct {
	using instruction: Mips_Instruction,
	analysis:          ^Analysis,
	state:             ^State,
	op:                ^Analysis_Op,
	// The register whose slot was set by this instruction
	tracked:           cs.mips_reg,
	is_t9_tracked:     bool,
}

mips_analysis_init :: proc "c" (user: ^rawptr) -> c.bool {
	state := (^State)(util.calloc(1, size_of(State)))
	if state == nil {
		return false
	}
	set_t9(state, UNKNOWN)
	for &slot in state.slots {
		slot = UNKNOWN
	}
	user^ = state
	return true
}

mips_analysis_fini :: proc "c" (user: rawptr) -> c.bool {
	state := (^State)(user)
	if state != nil && state.handle != 0 {
		cs.cs_close(&state.handle)
	}
	util.free(state)
	return true
}

@(private = "file")
is_ra :: proc "contextless" (register: cs.mips_reg) -> bool {
	return register == cs.MIPS_REG_RA || register == cs.MIPS_REG_RA_64 || register == cs.MIPS_REG_RA_NM
}

@(private = "file")
is_gp :: proc "contextless" (register: cs.mips_reg) -> bool {
	return register == cs.MIPS_REG_GP || register == cs.MIPS_REG_GP_64 || register == cs.MIPS_REG_GP_NM
}

@(private = "file")
is_sp :: proc "contextless" (register: cs.mips_reg) -> bool {
	return register == cs.MIPS_REG_SP || register == cs.MIPS_REG_SP_64 || register == cs.MIPS_REG_SP_NM
}

@(private = "file")
is_t9 :: proc "contextless" (register: cs.mips_reg) -> bool {
	return register == cs.MIPS_REG_T9 || register == cs.MIPS_REG_T9_64 || register == cs.MIPS_REG_T9_NM
}

// The state between instructions

@(private = "file")
set_t9 :: proc "contextless" (state: ^State, slot: u64, offset: u64 = 0) {
	state.t9_slot = slot
	state.t9_offset = offset
}

@(private = "file")
get_slot :: proc "contextless" (state: ^State, register: cs.mips_reg) -> u64 {
	if register > cs.MIPS_REG_INVALID && register < cs.MIPS_REG_ENDING {
		return state.slots[register]
	}
	return UNKNOWN
}

@(private = "file")
set_slot :: proc "contextless" (state: ^State, register: cs.mips_reg, slot: u64) {
	if register > cs.MIPS_REG_INVALID && register < cs.MIPS_REG_ENDING {
		state.slots[register] = slot
	}
}

// Whether the instruction writes to its first operand, if that is a register.
@(private = "file")
writes_first_operand :: proc "contextless" (type: u32) -> bool {
	switch type & OP_TYPE_MASK {
	case OP_TYPE_NULL,
	     OP_TYPE_MUL,
	     OP_TYPE_DIV,
	     OP_TYPE_LOAD,
	     OP_TYPE_MOV,
	     OP_TYPE_ADD,
	     OP_TYPE_SUB,
	     OP_TYPE_AND,
	     OP_TYPE_OR,
	     OP_TYPE_XOR,
	     OP_TYPE_NOT,
	     OP_TYPE_SHL,
	     OP_TYPE_SHR,
	     OP_TYPE_SAR,
	     OP_TYPE_ROL,
	     OP_TYPE_ROR:
		return true
	}
	return false
}

// Forgets the slot of the register which the instruction overwrites, otherwise a
// later addiu would use an old address.
@(private = "file")
forget_written_register :: proc "contextless" (a: ^Analyzer) {
	register := mips_register(a, 0)
	if !mips_is_register(a, 0) || register == a.tracked || !writes_first_operand(a.op.type) {
		return
	}
	set_slot(a.state, register, UNKNOWN)
	if is_t9(register) && !a.is_t9_tracked {
		set_t9(a.state, UNKNOWN)
	}
}

// Reads a pointer, for example from the GOT.
@(private = "file")
read_pointer :: proc "contextless" (analysis: ^Analysis, address: u64) -> (pointer: u64, ok: bool) {
	io := &analysis.iob
	if address == 0 || address == UNKNOWN || io.read_at == nil {
		return
	}
	bytes: [8]u8
	size: c.size_t = 8 if analysis.bits == 64 else 4
	if !io.read_at(io.io, address, raw_data(bytes[:]), size) {
		return
	}
	is_big_endian := analysis.big_endian != 0
	if size == 8 {
		pointer = u64(transmute(u64be)bytes if is_big_endian else u64be(transmute(u64le)bytes))
	} else {
		word := [4]u8{bytes[0], bytes[1], bytes[2], bytes[3]}
		pointer = u64(transmute(u32be)word if is_big_endian else u32be(transmute(u32le)word))
	}
	return pointer, pointer != UNKNOWN
}

// Sets the target of a call or jump through $t9. For a function in this file, the
// slot has only its page and the rest was added to $t9.
@(private = "file")
resolve_t9 :: proc "contextless" (a: ^Analyzer) {
	target, ok := read_pointer(a.analysis, a.state.t9_slot)
	if ok && target != 0 {
		target += a.state.t9_offset
		if a.analysis.bits != 64 {
			target = u64(u32(target))
		}
		if target != UNKNOWN {
			// The core creates the reference from ptr.
			a.op.ptr = i64(target)
			a.op.jump = target
		}
	}
	set_t9(a.state, UNKNOWN)
}

// Copies the slot of the second operand to $t9.
@(private = "file")
track_move_to_t9 :: proc "contextless" (a: ^Analyzer) {
	if is_t9(mips_register(a, 0)) {
		set_t9(a.state, get_slot(a.state, mips_register(a, 1)))
		a.is_t9_tracked = true
	}
}

// Jumps, calls and branches

@(private = "file")
analyze_jump_register :: proc "contextless" (a: ^Analyzer, register: cs.mips_reg) {
	a.op.type = OP_TYPE_RJMP
	if is_ra(register) {
		a.op.type = OP_TYPE_RET
		set_t9(a.state, UNKNOWN)
	} else if is_t9(register) {
		resolve_t9(a)
	}
}

// Whether the instruction does not write the address after it.
@(private = "file")
has_no_link :: proc "contextless" (a: ^Analyzer) -> bool {
	if a.is_alias && a.alias_id == cs.MIPS_INS_ALIAS_JR {
		return true
	}
	return len(a.operands) == 2 && mips_is_zero_register(a, 0)
}

@(private = "file")
analyze_jump_link_register :: proc "contextless" (a: ^Analyzer) {
	is_compact := a.id == cs.MIPS_INS_JALRC || a.id == cs.MIPS_INS_JALRC_HB || mips_is_compact_jalr(a)
	a.op.delay = 0 if is_compact else 1
	target := mips_register(a, len(a.operands) - 1)
	switch {
	case has_no_link(a):
		analyze_jump_register(a, target)
	case is_t9(target):
		a.op.type = OP_TYPE_RCALL
		resolve_t9(a)
	case:
		a.op.type = OP_TYPE_UCALL
	}
}

@(private = "file")
analyze_call :: proc "contextless" (a: ^Analyzer, delay: c.int) {
	a.op.type = OP_TYPE_CALL
	a.op.jump = u64(mips_immediate(a, 0))
	a.op.delay = delay
}

// slot_size is the size of the delay slot in bytes.
@(private = "file")
analyze_conditional_call :: proc "contextless" (a: ^Analyzer, slot_size: u64) {
	delay: c.int = 1 if slot_size != 0 else 0
	if mips_is_immediate(a, 0) {
		// The condition is always true.
		analyze_call(a, delay)
		return
	}
	a.op.type = OP_TYPE_CCALL
	a.op.jump = u64(mips_immediate(a, 1))
	a.op.fail = a.op.addr + u64(a.size) + slot_size
	a.op.delay = delay
}

@(private = "file")
analyze_branch :: proc "contextless" (a: ^Analyzer, delay: c.int, is_conditional := true) {
	// The operands before the target can be constants, too.
	if last := len(a.operands) - 1; mips_is_immediate(a, last) {
		a.op.jump = u64(mips_immediate(a, last))
	}
	a.op.type = OP_TYPE_CJMP if is_conditional else OP_TYPE_JMP
	a.op.fail = a.op.addr + u64(a.size) if is_conditional else max(u64)
	a.op.delay = delay
}

// Other instructions

@(private = "file")
analyze_load :: proc "contextless" (a: ^Analyzer, size: c.int) {
	a.op.type = OP_TYPE_LOAD
	a.op.refptr = size
	source := mips_operand(a, 1)
	switch source.type {
	case cs.MIPS_OP_IMM:
		a.op.ptr = source.imm
	case cs.MIPS_OP_MEM:
		if !is_gp(source.mem.base) || mips_is_indexed_memory(a) {
			return
		}
		a.op.ptr = i64(a.analysis.gp) + i64(source.mem.disp)
		if a.id == cs.MIPS_INS_LW || a.id == cs.MIPS_INS_LD {
			a.tracked = mips_register(a, 0)
			set_slot(a.state, a.tracked, u64(a.op.ptr))
			if is_t9(a.tracked) {
				set_t9(a.state, u64(a.op.ptr))
				a.is_t9_tracked = true
			}
		}
	}
}

@(private = "file")
set_type_and_value :: proc "contextless" (a: ^Analyzer, type: u32, index := 2) {
	a.op.type = type
	if mips_is_immediate(a, index) {
		a.op.val = u64(mips_immediate(a, index))
	}
}

@(private = "file")
analyze_add :: proc "contextless" (a: ^Analyzer, is_signed: bool) {
	set_type_and_value(a, OP_TYPE_ADD)
	a.op.sign = is_signed
	target := mips_register(a, 0)
	count := len(a.operands)
	last := count - 1
	switch {
	case is_t9(target):
		if (a.id == cs.MIPS_INS_ADDU || a.id == cs.MIPS_INS_DADDU) && count == 2 {
			track_move_to_t9(a)
		} else if count == 3 && mips_is_immediate(a, 2) {
			offset := u64(mips_immediate(a, 2))
			if is_t9(mips_register(a, 1)) {
				a.state.t9_offset += offset
			} else {
				set_t9(a.state, get_slot(a.state, mips_register(a, 1)), offset)
			}
			a.is_t9_tracked = true
		}
	case count == 3 && mips_is_immediate(a, 2):
		// The slot has the page of data in this file. Its address is not set for
		// $t9, because that is the address of code.
		if page, ok := read_pointer(a.analysis, get_slot(a.state, mips_register(a, 1))); ok {
			a.op.ptr = i64(page) + mips_immediate(a, 2)
		}
	}
	if is_sp(target) && mips_is_immediate(a, last) && (count == 2 || (count == 3 && is_sp(mips_register(a, 1)))) {
		a.op.stackop = .Inc
		a.op.stackptr = -mips_immediate(a, last)
	}
}

@(private = "file")
analyze_instruction :: proc "contextless" (a: ^Analyzer) {
	op := a.op
	switch a.id {
	case cs.MIPS_INS_INVALID:
		op.type = OP_TYPE_ILL
	case cs.MIPS_INS_NOP:
		op.type = OP_TYPE_NOP
	case cs.MIPS_INS_SYSCALL:
		op.type = OP_TYPE_SWI
	case cs.MIPS_INS_BREAK, cs.MIPS_INS_BREAK16:
		op.type = OP_TYPE_TRAP

	case cs.MIPS_INS_LB, cs.MIPS_INS_LBU, cs.MIPS_INS_LBUX:
		analyze_load(a, 1)
	case cs.MIPS_INS_LH, cs.MIPS_INS_LHU, cs.MIPS_INS_LHX:
		analyze_load(a, 2)
	case cs.MIPS_INS_LW,
	     cs.MIPS_INS_LWU,
	     cs.MIPS_INS_LWX,
	     cs.MIPS_INS_LWC1,
	     cs.MIPS_INS_LWC2,
	     cs.MIPS_INS_LWL,
	     cs.MIPS_INS_LWR,
	     cs.MIPS_INS_LWXC1:
		analyze_load(a, 4)
	case cs.MIPS_INS_LD,
	     cs.MIPS_INS_LDC1,
	     cs.MIPS_INS_LDC2,
	     cs.MIPS_INS_LDL,
	     cs.MIPS_INS_LDR,
	     cs.MIPS_INS_LDXC1:
		analyze_load(a, 8)
	case cs.MIPS_INS_SD,
	     cs.MIPS_INS_SW,
	     cs.MIPS_INS_SB,
	     cs.MIPS_INS_SH,
	     cs.MIPS_INS_SWC1,
	     cs.MIPS_INS_SWC2,
	     cs.MIPS_INS_SWL,
	     cs.MIPS_INS_SWR,
	     cs.MIPS_INS_SWXC1:
		op.type = OP_TYPE_STORE

	// Calls
	case cs.MIPS_INS_JALR,
	     cs.MIPS_INS_JALR_HB,
	     cs.MIPS_INS_JALRC,
	     cs.MIPS_INS_JALRC_HB,
	     cs.MIPS_INS_JALRS,
	     cs.MIPS_INS_JALRS16:
		analyze_jump_link_register(a)
	case cs.MIPS_INS_BALRSC, cs.MIPS_INS_JIALC:
		op.type = OP_TYPE_UCALL
	case cs.MIPS_INS_JAL, cs.MIPS_INS_JALS, cs.MIPS_INS_JALX, cs.MIPS_INS_BAL:
		analyze_call(a, 1)
	case cs.MIPS_INS_BALC:
		analyze_call(a, 0)
	case cs.MIPS_INS_BGEZALS, cs.MIPS_INS_BLTZALS:
		analyze_conditional_call(a, 2)
	case cs.MIPS_INS_BGEZAL, cs.MIPS_INS_BLTZAL, cs.MIPS_INS_BLTZALL, cs.MIPS_INS_BGEZALL:
		analyze_conditional_call(a, u64(a.size))
	case cs.MIPS_INS_BGEZALC,
	     cs.MIPS_INS_BEQZALC,
	     cs.MIPS_INS_BNEZALC,
	     cs.MIPS_INS_BLTZALC,
	     cs.MIPS_INS_BLEZALC,
	     cs.MIPS_INS_BGTZALC:
		analyze_conditional_call(a, 0)

	// Jumps
	case cs.MIPS_INS_J:
		op.type = OP_TYPE_JMP
		op.jump = u64(mips_immediate(a, 0))
		op.delay = 1
	case cs.MIPS_INS_JR, cs.MIPS_INS_JR16, cs.MIPS_INS_JR_HB:
		op.delay = 1
		analyze_jump_register(a, mips_register(a, 0))
	case cs.MIPS_INS_JRC, cs.MIPS_INS_JRC16:
		analyze_jump_register(a, mips_register(a, 0))
	case cs.MIPS_INS_JIC:
		is_return := is_ra(mips_register(a, 0)) && mips_immediate(a, 1) == 0
		op.type = OP_TYPE_RET if is_return else OP_TYPE_RJMP
	case cs.MIPS_INS_BRSC:
		op.type = OP_TYPE_RJMP
	case cs.MIPS_INS_JRADDIUSP, cs.MIPS_INS_JRCADDIUSP, cs.MIPS_INS_RESTORE_JRC:
		// These jump to $ra.
		op.type = OP_TYPE_RET
		set_t9(a.state, UNKNOWN)

	// Branches
	case cs.MIPS_INS_B, cs.MIPS_INS_B16:
		analyze_branch(a, 1, false)
	case cs.MIPS_INS_BC, cs.MIPS_INS_BC16:
		analyze_branch(a, 0, false)
	case cs.MIPS_INS_BEQ:
		analyze_branch(a, 1, len(a.operands) != 1)
	case cs.MIPS_INS_BBEQZC,
	     cs.MIPS_INS_BBNEZC,
	     cs.MIPS_INS_BC1EQZC,
	     cs.MIPS_INS_BC1NEZC,
	     cs.MIPS_INS_BC2EQZC,
	     cs.MIPS_INS_BC2NEZC,
	     cs.MIPS_INS_BEQC,
	     cs.MIPS_INS_BEQIC,
	     cs.MIPS_INS_BEQZC,
	     cs.MIPS_INS_BEQZC16,
	     cs.MIPS_INS_BGEC,
	     cs.MIPS_INS_BGEIC,
	     cs.MIPS_INS_BGEIUC,
	     cs.MIPS_INS_BGEUC,
	     cs.MIPS_INS_BGEZC,
	     cs.MIPS_INS_BGTZC,
	     cs.MIPS_INS_BLEZC,
	     cs.MIPS_INS_BLTC,
	     cs.MIPS_INS_BLTIC,
	     cs.MIPS_INS_BLTIUC,
	     cs.MIPS_INS_BLTUC,
	     cs.MIPS_INS_BLTZC,
	     cs.MIPS_INS_BNEC,
	     cs.MIPS_INS_BNEIC,
	     cs.MIPS_INS_BNEZC,
	     cs.MIPS_INS_BNEZC16,
	     cs.MIPS_INS_BNVC,
	     cs.MIPS_INS_BOVC,
	     cs.MIPS_INS_BPOSGE32C:
		analyze_branch(a, 0)
	case cs.MIPS_INS_BBIT0,
	     cs.MIPS_INS_BBIT032,
	     cs.MIPS_INS_BBIT1,
	     cs.MIPS_INS_BBIT132,
	     cs.MIPS_INS_BC1EQZ,
	     cs.MIPS_INS_BC1F,
	     cs.MIPS_INS_BC1FL,
	     cs.MIPS_INS_BC1NEZ,
	     cs.MIPS_INS_BC1T,
	     cs.MIPS_INS_BC1TL,
	     cs.MIPS_INS_BC2EQZ,
	     cs.MIPS_INS_BC2NEZ,
	     cs.MIPS_INS_BEQL,
	     cs.MIPS_INS_BEQZ,
	     cs.MIPS_INS_BEQZ16,
	     cs.MIPS_INS_BGE,
	     cs.MIPS_INS_BGEL,
	     cs.MIPS_INS_BGEU,
	     cs.MIPS_INS_BGEUL,
	     cs.MIPS_INS_BGEZ,
	     cs.MIPS_INS_BGEZL,
	     cs.MIPS_INS_BGT,
	     cs.MIPS_INS_BGTL,
	     cs.MIPS_INS_BGTU,
	     cs.MIPS_INS_BGTUL,
	     cs.MIPS_INS_BGTZ,
	     cs.MIPS_INS_BGTZL,
	     cs.MIPS_INS_BLE,
	     cs.MIPS_INS_BLEL,
	     cs.MIPS_INS_BLEU,
	     cs.MIPS_INS_BLEUL,
	     cs.MIPS_INS_BLEZ,
	     cs.MIPS_INS_BLEZL,
	     cs.MIPS_INS_BLT,
	     cs.MIPS_INS_BLTL,
	     cs.MIPS_INS_BLTU,
	     cs.MIPS_INS_BLTUL,
	     cs.MIPS_INS_BLTZ,
	     cs.MIPS_INS_BLTZL,
	     cs.MIPS_INS_BNE,
	     cs.MIPS_INS_BNEL,
	     cs.MIPS_INS_BNEZ,
	     cs.MIPS_INS_BNEZ16,
	     cs.MIPS_INS_BNZ_B,
	     cs.MIPS_INS_BNZ_D,
	     cs.MIPS_INS_BNZ_H,
	     cs.MIPS_INS_BNZ_V,
	     cs.MIPS_INS_BNZ_W,
	     cs.MIPS_INS_BPOSGE32,
	     cs.MIPS_INS_BTEQZ,
	     cs.MIPS_INS_BTNEZ,
	     cs.MIPS_INS_BZ_B,
	     cs.MIPS_INS_BZ_D,
	     cs.MIPS_INS_BZ_H,
	     cs.MIPS_INS_BZ_V,
	     cs.MIPS_INS_BZ_W:
		analyze_branch(a, 1)

	// Moves
	case cs.MIPS_INS_LI, cs.MIPS_INS_LUI:
		set_type_and_value(a, OP_TYPE_MOV, 1)
	case cs.MIPS_INS_MOVE:
		op.type = OP_TYPE_MOV
		track_move_to_t9(a)

	// Arithmetic
	case cs.MIPS_INS_ADD, cs.MIPS_INS_ADDI, cs.MIPS_INS_DADD, cs.MIPS_INS_DADDI:
		analyze_add(a, true)
	case cs.MIPS_INS_ADDU, cs.MIPS_INS_ADDIU, cs.MIPS_INS_DADDU, cs.MIPS_INS_DADDIU:
		analyze_add(a, false)
	case cs.MIPS_INS_SUB:
		set_type_and_value(a, OP_TYPE_SUB)
		op.sign = true
	case cs.MIPS_INS_SUBU,
	     cs.MIPS_INS_DSUBU,
	     cs.MIPS_INS_DSUB,
	     cs.MIPS_INS_SUBV_B,
	     cs.MIPS_INS_SUBV_D,
	     cs.MIPS_INS_SUBV_H,
	     cs.MIPS_INS_SUBV_W,
	     cs.MIPS_INS_SUBVI_B,
	     cs.MIPS_INS_SUBVI_D,
	     cs.MIPS_INS_SUBVI_H,
	     cs.MIPS_INS_SUBVI_W,
	     cs.MIPS_INS_FSUB_D,
	     cs.MIPS_INS_FSUB_W,
	     cs.MIPS_INS_FMSUB_D,
	     cs.MIPS_INS_FMSUB_W,
	     cs.MIPS_INS_SUBS_S_B,
	     cs.MIPS_INS_SUBS_S_D,
	     cs.MIPS_INS_SUBS_S_H,
	     cs.MIPS_INS_SUBS_S_W,
	     cs.MIPS_INS_SUBS_U_B,
	     cs.MIPS_INS_SUBS_U_D,
	     cs.MIPS_INS_SUBS_U_H,
	     cs.MIPS_INS_SUBS_U_W,
	     cs.MIPS_INS_SUBUH_QB,
	     cs.MIPS_INS_SUBUH_R_QB:
		set_type_and_value(a, OP_TYPE_SUB)
	case cs.MIPS_INS_MULV_B,
	     cs.MIPS_INS_MULV_D,
	     cs.MIPS_INS_MULV_H,
	     cs.MIPS_INS_MULV_W,
	     cs.MIPS_INS_MULSA_W_PH,
	     cs.MIPS_INS_MULSAQ_S_W_PH,
	     cs.MIPS_INS_FMUL_D,
	     cs.MIPS_INS_FMUL_W,
	     cs.MIPS_INS_MULT,
	     cs.MIPS_INS_MUL,
	     cs.MIPS_INS_DMULT,
	     cs.MIPS_INS_DMULTU:
		op.type = OP_TYPE_MUL
	case cs.MIPS_INS_DIV,
	     cs.MIPS_INS_DIVU,
	     cs.MIPS_INS_DDIV,
	     cs.MIPS_INS_DDIVU,
	     cs.MIPS_INS_FDIV_D,
	     cs.MIPS_INS_FDIV_W,
	     cs.MIPS_INS_DIV_U_B,
	     cs.MIPS_INS_DIV_U_D,
	     cs.MIPS_INS_DIV_U_H,
	     cs.MIPS_INS_DIV_U_W,
	     cs.MIPS_INS_DIV_S:
		op.type = OP_TYPE_DIV

	// Logic
	case cs.MIPS_INS_XOR, cs.MIPS_INS_XORI:
		set_type_and_value(a, OP_TYPE_XOR)
	case cs.MIPS_INS_AND, cs.MIPS_INS_ANDI:
		set_type_and_value(a, OP_TYPE_AND)
		if is_sp(mips_register(a, 0)) {
			op.stackop = .Align
		}
	case cs.MIPS_INS_OR:
		set_type_and_value(a, OP_TYPE_OR)
		if len(a.operands) == 2 {
			// move
			track_move_to_t9(a)
		}
	case cs.MIPS_INS_ORI:
		set_type_and_value(a, OP_TYPE_OR)
	case cs.MIPS_INS_NOT:
		op.type = OP_TYPE_NOT

	// Shifts
	case cs.MIPS_INS_SRA,
	     cs.MIPS_INS_SHRA_PH,
	     cs.MIPS_INS_SHRA_QB,
	     cs.MIPS_INS_SHRA_R_PH,
	     cs.MIPS_INS_SHRA_R_QB,
	     cs.MIPS_INS_SHRA_R_W,
	     cs.MIPS_INS_SHRAV_PH,
	     cs.MIPS_INS_SHRAV_QB,
	     cs.MIPS_INS_SHRAV_R_PH,
	     cs.MIPS_INS_SHRAV_R_QB,
	     cs.MIPS_INS_SHRAV_R_W,
	     cs.MIPS_INS_SRA_B,
	     cs.MIPS_INS_SRA_D,
	     cs.MIPS_INS_SRA_H,
	     cs.MIPS_INS_SRA_W,
	     cs.MIPS_INS_SRAI_B,
	     cs.MIPS_INS_SRAI_D,
	     cs.MIPS_INS_SRAI_H,
	     cs.MIPS_INS_SRAI_W,
	     cs.MIPS_INS_SRAR_B,
	     cs.MIPS_INS_SRAR_D,
	     cs.MIPS_INS_SRAR_H,
	     cs.MIPS_INS_SRAR_W,
	     cs.MIPS_INS_SRARI_B,
	     cs.MIPS_INS_SRARI_D,
	     cs.MIPS_INS_SRARI_H,
	     cs.MIPS_INS_SRARI_W,
	     cs.MIPS_INS_SRAV:
		set_type_and_value(a, OP_TYPE_SAR)
	case cs.MIPS_INS_SHRL_PH,
	     cs.MIPS_INS_SHRL_QB,
	     cs.MIPS_INS_SHRLV_PH,
	     cs.MIPS_INS_SHRLV_QB,
	     cs.MIPS_INS_SRLV,
	     cs.MIPS_INS_SRL:
		set_type_and_value(a, OP_TYPE_SHR)
	case cs.MIPS_INS_SLLV, cs.MIPS_INS_SLL:
		if mips_register(a, 0) == cs.MIPS_REG_INVALID {
			op.type = OP_TYPE_NOP
		} else {
			set_type_and_value(a, OP_TYPE_SHL)
		}

	// Comparisons
	case cs.MIPS_INS_SLT, cs.MIPS_INS_SLTI:
		set_type_and_value(a, op.type)
		op.sign = true
	case cs.MIPS_INS_SLTIU:
		set_type_and_value(a, op.type)
	case cs.MIPS_INS_CMPU_EQ_QB,
	     cs.MIPS_INS_CMPGU_EQ_QB,
	     cs.MIPS_INS_CMPGDU_EQ_QB,
	     cs.MIPS_INS_CMPI,
	     cs.MIPS_INS_CMP:
		op.type = OP_TYPE_CMP
	}
}

@(private = "file")
Family_Group :: struct {
	group:  u32,
	family: Analysis_Op_Family,
}

// The first group which an instruction has gives its family.
@(rodata, private = "file")
family_groups := [?]Family_Group {
	{cs.MIPS_GRP_PRIVILEGE, .Priv},
	{cs.MIPS_FEATURE_ISFP64BIT, .Fpu},
	{cs.MIPS_FEATURE_ISSINGLEFLOAT, .Fpu},
	{cs.MIPS_FEATURE_HASMIPS3D, .Mmx},
	{cs.MIPS_FEATURE_HASDSP, .Mmx},
	{cs.MIPS_FEATURE_HASDSPR2, .Mmx},
	{cs.MIPS_FEATURE_HASDSPR3, .Mmx},
	{cs.MIPS_FEATURE_HASMSA, .Mmx},
	{cs.MIPS_FEATURE_HASVIRT, .Virt},
	{cs.MIPS_FEATURE_HASEVA, .Virt},
	{cs.MIPS_FEATURE_HASMT, .Thread},
	{cs.MIPS_FEATURE_HASCRC, .Crypto},
}

@(private = "file")
find_family :: proc "contextless" (a: ^Analyzer) -> Analysis_Op_Family {
	for &entry in family_groups {
		if mips_has_group(a, entry.group) {
			return entry.family
		}
	}
	return .Cpu
}

@(private = "file")
find_direction :: proc "contextless" (op: ^Analysis_Op) -> c.uint {
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD:
		return OP_DIR_READ
	case OP_TYPE_STORE:
		return OP_DIR_WRITE
	case OP_TYPE_LEA:
		return OP_DIR_REF
	case OP_TYPE_CALL, OP_TYPE_JMP, OP_TYPE_UJMP, OP_TYPE_UCALL:
		return OP_DIR_EXEC
	}
	return op.direction
}

// Values

@(private = "file")
new_register :: proc "contextless" (
	a: ^Analyzer,
	index: int,
	type: Analysis_Value_Type = .Unk,
) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.type = type
		value.reg = regs.rz_reg_get(a.analysis.reg, mips_register_name(a, index), c.int(regs.Register_Type.Gpr))
	}
	return value
}

@(private = "file")
new_immediate :: proc "contextless" (a: ^Analyzer, index: int) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.type = .Imm
		value.imm = mips_immediate(a, index)
	}
	return value
}

@(private = "file")
new_memory :: proc "contextless" (a: ^Analyzer) -> ^Analysis_Value {
	memory := &mips_operand(a, 1).mem
	a.state.base = {}
	if memory.base != cs.MIPS_REG_INVALID {
		a.state.base.name = cs.cs_reg_name(a.handle, memory.base)
	}
	value := rz_analysis_value_new()
	if value != nil {
		value.type = .Mem
		value.reg = &a.state.base
		value.delta = 0 if mips_is_indexed_memory(a) else i64(memory.disp)
	}
	return value
}

@(private = "file")
set_register_values :: proc "contextless" (a: ^Analyzer) {
	a.op.src[0] = new_register(a, 1, .Reg)
	a.op.src[1] = new_register(a, 2, .Reg)
	a.op.dst = new_register(a, 0, .Reg)
}

// The values of an instruction with a target and one or two sources.
@(private = "file")
set_operand_values :: proc "contextless" (a: ^Analyzer) {
	op := a.op
	if len(a.operands) == 2 {
		if !mips_is_register(a, 0) {
			return
		}
		switch mips_operand(a, 1).type {
		case cs.MIPS_OP_REG:
			op.src[0] = new_register(a, 1)
		case cs.MIPS_OP_IMM:
			op.src[0] = new_immediate(a, 1)
		case:
			op.src[0] = rz_analysis_value_new()
		}
		op.dst = new_register(a, 0)
		return
	}
	if mips_is_immediate(a, 2) {
		op.src[0] = new_register(a, 1, .Reg)
		op.src[1] = new_immediate(a, 2)
		op.dst = new_register(a, 0, .Reg)
	} else if mips_is_register(a, 2) {
		set_register_values(a)
	}
}

@(private = "file")
set_values :: proc "contextless" (a: ^Analyzer) {
	op := a.op
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD:
		if mips_operand(a, 1).type == cs.MIPS_OP_MEM {
			op.src[0] = new_memory(a)
		}
	case OP_TYPE_STORE:
		if mips_operand(a, 1).type == cs.MIPS_OP_MEM {
			op.dst = new_memory(a)
		}
	case OP_TYPE_SHL,
	     OP_TYPE_SHR,
	     OP_TYPE_SAR,
	     OP_TYPE_XOR,
	     OP_TYPE_SUB,
	     OP_TYPE_AND,
	     OP_TYPE_ADD,
	     OP_TYPE_OR,
	     OP_TYPE_MOV:
		set_operand_values(a)
	case OP_TYPE_DIV:
		if !mips_is_register(a, 0) || !mips_is_register(a, 1) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "mips: unknown div opcode at 0x%08llx\n", op.addr)
		} else if mips_is_register(a, 2) {
			set_register_values(a)
		} else {
			op.src[0] = new_register(a, 1)
			op.dst = new_register(a, 0)
		}
	}
	if a.id == cs.MIPS_INS_SLTI || a.id == cs.MIPS_INS_SLTIU {
		set_operand_values(a)
	}
}

@(private = "file")
new_opex :: proc "contextless" (a: ^Analyzer) -> ^util.Structured_Data {
	// Capstone has some operands without a valid register.
	add_register :: proc "contextless" (
		a: ^Analyzer,
		operand: ^util.Structured_Data,
		key: cstring,
		register: cs.mips_reg,
	) {
		if name := cs.cs_reg_name(a.handle, register); name != nil {
			util.rz_structured_data_map_add_string(operand, key, name)
		}
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	for &operand in a.operands {
		entry := util.rz_structured_data_array_add_map(operands)
		switch operand.type {
		case cs.MIPS_OP_REG:
			util.rz_structured_data_map_add_string(entry, "type", "reg")
			add_register(a, entry, "value", operand.reg)
		case cs.MIPS_OP_IMM:
			util.rz_structured_data_map_add_string(entry, "type", "imm")
			util.rz_structured_data_map_add_signed(entry, "value", operand.imm)
		case cs.MIPS_OP_MEM:
			util.rz_structured_data_map_add_string(entry, "type", "mem")
			add_register(a, entry, "base", operand.mem.base)
			util.rz_structured_data_map_add_signed(entry, "disp", i64(operand.mem.disp))
		case:
			util.rz_structured_data_map_add_string(entry, "type", "invalid")
		}
	}
	return root
}

mips_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	state := (^State)(analysis.plugin_data)
	mode, gpr_size, ok := mips_analysis_mode(analysis)
	if !ok {
		return -1
	}
	op.addr = address
	if length < mips_minimal_size(analysis) {
		return -1
	}
	op.size = 4
	if !capstone_open(state, cs.CS_ARCH_MIPS, mode, true) {
		return -1
	}
	raw := capstone_disassemble_one(state, data, length, address)
	if raw == nil {
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		if mask & OP_MASK_ESIL != 0 {
			util.rz_strbuf_init(&op.esil)
			util.rz_strbuf_set(&op.esil, "")
		}
		op.direction = find_direction(op)
		return -1
	}
	defer cs.cs_free(raw, 1)
	a := Analyzer {
		instruction = mips_instruction(raw, state.handle, gpr_size, analysis.big_endian != 0),
		analysis    = analysis,
		state       = state,
		op          = op,
		tracked     = cs.MIPS_REG_INVALID,
	}
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(raw)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = mips_il(&a)
	}
	op.family = find_family(&a)
	op.id = c.int(raw.id)
	op.size = c.int(raw.size)
	op.refptr = 0
	analyze_instruction(&a)
	forget_written_register(&a)
	op.direction = find_direction(op)
	if mask & OP_MASK_OPEX != 0 && raw.detail != nil {
		op.opex = new_opex(&a)
	}
	if mask & OP_MASK_ESIL != 0 {
		mips_esil(op, &a)
	}
	if mask & OP_MASK_VAL != 0 {
		set_values(&a)
	}
	return op.size
}

mips_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	_, gpr_size, ok := mips_analysis_mode(analysis)
	if !ok {
		return nil
	}
	// The general registers hold the addresses.
	return rz_analysis_il_config_new(gpr_size, analysis.big_endian != 0, gpr_size)
}
