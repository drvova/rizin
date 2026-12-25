// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of an instruction: its type, targets, stack and access of memory
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"

@(private = "file")
READ_WRITE :: OP_DIR_READ | OP_DIR_WRITE

// The constant part of an address relative to PC. The index is not included. An
// address which is itself read from memory has none.
m68k_pc_address :: proc "contextless" (
	insn: ^cs.cs_insn,
	operand: ^cs.cs_m68k_op,
) -> (
	address: u32,
	ok: bool,
) {
	switch operand.address_mode {
	case cs.M68K_AM_PCI_DISP, cs.M68K_AM_PCI_INDEX_8_BIT_DISP:
		return m68k_pc_relative_base(insn, operand) + u32(operand.mem.disp), true
	case cs.M68K_AM_PCI_INDEX_BASE_DISP:
		return m68k_pc_relative_base(insn, operand) + u32(operand.mem.in_disp), true
	}
	return 0, false
}

// FMOVE.P FPn,<ea>{#k} has the format after the destination.
m68k_is_packed_store :: proc "contextless" (detail: ^cs.cs_m68k) -> bool {
	return detail.op_count == 3 && m68k_fpu_size_is_packed(detail)
}

@(private = "file")
set_branch :: proc "contextless" (op: ^Analysis_Op, insn: ^cs.cs_insn, type: u32, index := 0) {
	detail := &insn.detail.m68k
	if index >= int(detail.op_count) || detail.operands[index].type != cs.M68K_OP_BR_DISP {
		return
	}
	op.type = type
	op.jump = u64(u32(insn.address) + u32(detail.operands[index].br_disp.disp) + 2)
	op.fail = u64(u32(insn.address) + u32(op.size))
}

@(private = "file")
set_jump :: proc "contextless" (op: ^Analysis_Op, insn: ^cs.cs_insn, type, indirect_type: u32) {
	detail := &insn.detail.m68k
	op.type = type
	if detail.op_count < 1 {
		return
	}
	operand := &detail.operands[0]
	op.fail = u64(u32(insn.address) + u32(op.size))
	if target, ok := m68k_pc_address(insn, operand); ok && operand.mem.index_reg == cs.M68K_REG_INVALID {
		op.jump = u64(target)
	} else if operand.type == cs.M68K_OP_IMM {
		op.jump = u64(u32(operand.imm))
	} else if m68k_op_is_absolute_mem(operand) {
		op.jump = u64(u32(m68k_op_absolute_mem_address(operand)))
	} else {
		op.type = indirect_type
	}
}

// The type of a move depends on which side is in memory.
@(private = "file")
move_type :: proc "contextless" (detail: ^cs.cs_m68k, register_type: u32 = OP_TYPE_MOV) -> u32 {
	if detail.op_count < 2 {
		return register_type
	}
	dst := 1 if m68k_is_packed_store(detail) else int(detail.op_count) - 1
	if detail.operands[dst].type == cs.M68K_OP_MEM {
		return OP_TYPE_STORE
	}
	if detail.operands[0].type == cs.M68K_OP_MEM {
		return OP_TYPE_LOAD
	}
	return register_type
}

// Sets how the first operand in memory is accessed. This is also needed if no
// values were requested.
@(private = "file")
set_memory_access :: proc "contextless" (op: ^Analysis_Op, insn: ^cs.cs_insn, direction: c.uint) {
	detail := &insn.detail.m68k
	for &operand in detail.operands[:detail.op_count] {
		if operand.type != cs.M68K_OP_MEM {
			continue
		}
		op.direction = direction
		if direction != OP_DIR_REF {
			op.refptr = m68k_operand_memref(insn, &operand)
		}
		if _, is_reg := m68k_bitfield_register(operand.mem.offset); is_reg && operand.mem.bitfield != 0 {
			return
		}
		offset := m68k_bitfield_byte_offset(&operand)
		if address, ok := m68k_pc_address(insn, &operand); ok && operand.mem.index_reg == cs.M68K_REG_INVALID {
			op.ptr = i64(address + offset)
		} else if m68k_op_is_absolute_mem(&operand) {
			op.ptr = i64(u32(m68k_op_absolute_mem_address(&operand)) + offset)
		}
		return
	}
}

@(private = "file")
set_direction_by_type :: proc "contextless" (op: ^Analysis_Op) {
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD:
		op.direction = OP_DIR_READ
	case OP_TYPE_STORE:
		op.direction = OP_DIR_WRITE
	case OP_TYPE_LEA:
		op.direction = OP_DIR_REF
	case OP_TYPE_JMP, OP_TYPE_CJMP, OP_TYPE_UJMP, OP_TYPE_CALL, OP_TYPE_UCALL:
		op.direction = OP_DIR_EXEC
	}
}

@(private = "file")
analyze_fpu :: proc "contextless" (op: ^Analysis_Op, insn: ^cs.cs_insn) {
	op.family = .Fpu
	switch insn.id {
	case cs.M68K_INS_FMOVE ..= cs.M68K_INS_FMOVEM:
		op.type = move_type(&insn.detail.m68k)
	case cs.M68K_INS_FADD ..= cs.M68K_INS_FDADD:
		op.type = OP_TYPE_ADD
	case cs.M68K_INS_FSUB ..= cs.M68K_INS_FDSUB, cs.M68K_INS_FNEG ..= cs.M68K_INS_FDNEG:
		op.type = OP_TYPE_SUB
	case cs.M68K_INS_FMUL ..= cs.M68K_INS_FDMUL, cs.M68K_INS_FSGLMUL, cs.M68K_INS_FSCALE:
		op.type = OP_TYPE_MUL
	case cs.M68K_INS_FDIV ..= cs.M68K_INS_FDDIV, cs.M68K_INS_FSGLDIV:
		op.type = OP_TYPE_DIV
	case cs.M68K_INS_FMOD, cs.M68K_INS_FREM:
		op.type = OP_TYPE_MOD
	case cs.M68K_INS_FCMP, cs.M68K_INS_FTST:
		op.type = OP_TYPE_CMP
	case cs.M68K_INS_FABS ..= cs.M68K_INS_FDABS:
		op.type = OP_TYPE_ABS
	case cs.M68K_INS_FINT, cs.M68K_INS_FINTRZ:
		op.type = OP_TYPE_CAST
	case cs.M68K_INS_FNOP:
		op.type = OP_TYPE_NOP
	case cs.M68K_INS_FSAVE:
		op.type = OP_TYPE_STORE
	case cs.M68K_INS_FRESTORE:
		op.type = OP_TYPE_LOAD
	case cs.M68K_INS_FTRAPF ..= cs.M68K_INS_FTRAPST:
		op.type = OP_TYPE_TRAP
	case cs.M68K_INS_FBF ..= cs.M68K_INS_FBST:
		set_branch(op, insn, OP_TYPE_CJMP)
	case cs.M68K_INS_FDBF ..= cs.M68K_INS_FDBST:
		set_branch(op, insn, OP_TYPE_CJMP, 1)
	case:
		// Functions of one operand, and the sets on a condition
		op.type = OP_TYPE_MOV
	}
}

@(private = "file")
analyze_instruction :: proc "contextless" (op: ^Analysis_Op, insn: ^cs.cs_insn, mode: cs.cs_mode) {
	detail := &insn.detail.m68k
	switch insn.id {
	case cs.M68K_INS_INVALID, cs.M68K_INS_ILLEGAL:
		op.type = OP_TYPE_ILL
	case cs.M68K_INS_ABCD ..= cs.M68K_INS_ADDX:
		op.type = OP_TYPE_ADD
	case cs.M68K_INS_NBCD ..= cs.M68K_INS_NEGX, cs.M68K_INS_SBCD, cs.M68K_INS_SUB ..= cs.M68K_INS_SUBX:
		op.type = OP_TYPE_SUB
	case cs.M68K_INS_MULS,
	     cs.M68K_INS_MULU,
	     cs.M68K_INS_MAC,
	     cs.M68K_INS_MSAC,
	     cs.M68K_INS_MAAAC ..= cs.M68K_INS_MSSAC:
		op.type = OP_TYPE_MUL
	case cs.M68K_INS_DIVS ..= cs.M68K_INS_DIVUL:
		op.type = OP_TYPE_DIV
	case cs.M68K_INS_REMS, cs.M68K_INS_REMU:
		op.type = OP_TYPE_MOD
	case cs.M68K_INS_AND, cs.M68K_INS_ANDI:
		op.type = OP_TYPE_AND
	case cs.M68K_INS_OR, cs.M68K_INS_ORI, cs.M68K_INS_TAS:
		op.type = OP_TYPE_OR
	case cs.M68K_INS_EOR, cs.M68K_INS_EORI:
		op.type = OP_TYPE_XOR
	case cs.M68K_INS_NOT:
		op.type = OP_TYPE_NOT
	case cs.M68K_INS_ASL, cs.M68K_INS_LSL:
		op.type = OP_TYPE_SHL
	case cs.M68K_INS_ASR:
		op.type = OP_TYPE_SAR
	case cs.M68K_INS_LSR:
		op.type = OP_TYPE_SHR
	case cs.M68K_INS_ROL, cs.M68K_INS_ROXL:
		op.type = OP_TYPE_ROL
		set_memory_access(op, insn, READ_WRITE)
	case cs.M68K_INS_ROR, cs.M68K_INS_ROXR:
		op.type = OP_TYPE_ROR
		set_memory_access(op, insn, READ_WRITE)
	case cs.M68K_INS_BCHG, cs.M68K_INS_BFCHG:
		op.type = OP_TYPE_XOR
		set_memory_access(op, insn, READ_WRITE)
	case cs.M68K_INS_BCLR, cs.M68K_INS_BFCLR:
		op.type = OP_TYPE_AND
		set_memory_access(op, insn, READ_WRITE)
	case cs.M68K_INS_BSET, cs.M68K_INS_BFSET:
		op.type = OP_TYPE_OR
		set_memory_access(op, insn, READ_WRITE)
	case cs.M68K_INS_BTST, cs.M68K_INS_BFTST:
		op.type = OP_TYPE_ACMP
		set_memory_access(op, insn, OP_DIR_READ)
	case cs.M68K_INS_BFEXTS, cs.M68K_INS_BFEXTU:
		op.type = OP_TYPE_CAST
		op.sign = insn.id == cs.M68K_INS_BFEXTS
		set_memory_access(op, insn, OP_DIR_READ)
	case cs.M68K_INS_BFFFO:
		op.type = OP_TYPE_BCNT
		set_memory_access(op, insn, OP_DIR_READ)
	case cs.M68K_INS_BFINS:
		op.type = OP_TYPE_MOV
		set_memory_access(op, insn, READ_WRITE)
	case cs.M68K_INS_FF1:
		op.type = OP_TYPE_BCNT
	case cs.M68K_INS_BITREV, cs.M68K_INS_BYTEREV:
		op.type = OP_TYPE_REV
	case cs.M68K_INS_EXT, cs.M68K_INS_EXTB, cs.M68K_INS_SATS:
		op.type = OP_TYPE_CAST
	case cs.M68K_INS_CMP ..= cs.M68K_INS_CMPM, cs.M68K_INS_TST:
		op.type = OP_TYPE_CMP
	case cs.M68K_INS_CHK, cs.M68K_INS_CHK2, cs.M68K_INS_CMP2:
		op.type = OP_TYPE_CMP
		op.sign = true
		set_memory_access(op, insn, OP_DIR_READ)
	case cs.M68K_INS_EXG:
		op.type = OP_TYPE_XCHG
	case cs.M68K_INS_CAS:
		op.type = OP_TYPE_XCHG
		op.family = .Thread
		set_memory_access(op, insn, READ_WRITE)
	case cs.M68K_INS_CAS2:
		op.type = OP_TYPE_XCHG
		op.family = .Thread
		op.direction = READ_WRITE
		op.refptr = m68k_op_memref(detail)
	case cs.M68K_INS_BHS ..= cs.M68K_INS_BLE, cs.M68K_INS_CP0BCBUSY, cs.M68K_INS_CP1BCBUSY:
		set_branch(op, insn, OP_TYPE_CJMP)
	case cs.M68K_INS_BRA:
		set_branch(op, insn, OP_TYPE_JMP)
	case cs.M68K_INS_BSR:
		set_branch(op, insn, OP_TYPE_CALL)
	case cs.M68K_INS_DBT ..= cs.M68K_INS_DBRA:
		set_branch(op, insn, OP_TYPE_CJMP, 1)
	case cs.M68K_INS_JMP:
		set_jump(op, insn, OP_TYPE_JMP, OP_TYPE_IJMP)
	case cs.M68K_INS_JSR:
		set_jump(op, insn, OP_TYPE_CALL, OP_TYPE_ICALL)
	case cs.M68K_INS_CALLM:
		op.type = OP_TYPE_UCALL
		if detail.op_count > 1 {
			op.type = OP_TYPE_ICALL
			op.fail = u64(u32(insn.address) + u32(op.size))
		}
	case cs.M68K_INS_RTD ..= cs.M68K_INS_RTS:
		op.type = OP_TYPE_RET
	case cs.M68K_INS_BKPT, cs.M68K_INS_TRAP ..= cs.M68K_INS_TRAPLE, cs.M68K_INS_BGND, cs.M68K_INS_TPF:
		op.type = OP_TYPE_TRAP
	case cs.M68K_INS_HALT, cs.M68K_INS_LPSTOP, cs.M68K_INS_STOP:
		op.type = OP_TYPE_TRAP
		op.family = .Priv
		op.eob = true
	case cs.M68K_INS_FABS ..= cs.M68K_INS_FTWOTOX:
		analyze_fpu(op, insn)
	case cs.M68K_INS_LINK:
		op.type = OP_TYPE_PUSH
		op.stackop = .Inc
		// The frame pointer is pushed before the displacement is added.
		op.stackptr = 4
		if detail.op_count > 1 {
			displacement := i64(i32(detail.operands[1].imm))
			if m68k_detail_op_bits(detail, 16) == 16 {
				displacement = i64(i16(displacement))
			}
			op.stackptr -= displacement
		}
	case cs.M68K_INS_UNLK:
		op.type = OP_TYPE_POP
		op.stackop = .Set
		op.stackptr = 0
	case cs.M68K_INS_STRLDSR:
		op.type = OP_TYPE_MOV
		op.stackop = .Inc
		op.stackptr = 4
	case cs.M68K_INS_PEA, cs.M68K_INS_LEA:
		op.type = OP_TYPE_LEA
	case cs.M68K_INS_CLR, cs.M68K_INS_SWAP, cs.M68K_INS_WDDATA, cs.M68K_INS_WDEBUG:
		op.type = OP_TYPE_MOV
	case cs.M68K_INS_MOVE ..= cs.M68K_INS_MOVCLR, cs.M68K_INS_TBLS ..= cs.M68K_INS_TBLUN:
		op.type = move_type(detail)
	case cs.M68K_INS_PMOVE, cs.M68K_INS_PMOVEFD:
		op.type = move_type(detail)
		op.family = .Priv
	case cs.M68K_INS_MVS, cs.M68K_INS_MVZ:
		op.type = move_type(detail, OP_TYPE_CAST)
		op.sign = insn.id == cs.M68K_INS_MVS
	case cs.M68K_INS_PACK, cs.M68K_INS_UNPK:
		op.type = OP_TYPE_MOV
		if detail.op_count > 0 && m68k_op_is_predec_areg(&detail.operands[0]) {
			op.direction = READ_WRITE
			op.refptr = 1 if insn.id == cs.M68K_INS_PACK else 2
		}
	case cs.M68K_INS_ST ..= cs.M68K_INS_SLE:
		op.type = OP_TYPE_CMOV
	case cs.M68K_INS_CP0LD, cs.M68K_INS_CP1LD:
		op.type = OP_TYPE_LOAD
	case cs.M68K_INS_CP0ST, cs.M68K_INS_CP1ST:
		op.type = OP_TYPE_STORE
	case cs.M68K_INS_NOP, cs.M68K_INS_CP0NOP, cs.M68K_INS_CP1NOP:
		op.type = OP_TYPE_NOP
	case cs.M68K_INS_PULSE:
		op.type = OP_TYPE_NOP
		// It is a user instruction of the ColdFire (CFPRM 4-69).
		if !m68k_mode_is_coldfire(mode) {
			op.family = .Priv
		}
	case cs.M68K_INS_CINVL ..= cs.M68K_INS_CPUSHA,
	     cs.M68K_INS_INTOUCH,
	     cs.M68K_INS_PFLUSH ..= cs.M68K_INS_PLOADW,
	     cs.M68K_INS_RESET:
		op.type = OP_TYPE_SYNC
		op.family = .Priv
		set_memory_access(op, insn, OP_DIR_REF)
	case cs.M68K_INS_PLPAR, cs.M68K_INS_PLPAW:
		op.type = OP_TYPE_LEA
		op.family = .Priv
	case cs.M68K_INS_PTESTR, cs.M68K_INS_PTESTW:
		op.type = OP_TYPE_CMP
		op.family = .Priv
		set_memory_access(op, insn, OP_DIR_REF)
	}
	set_direction_by_type(op)
}

m68k_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	addr: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	state := cast(^Capstone)analysis.plugin_data
	mode := m68k_cs_mode(rz_analysis_get_cpu(analysis))
	if length < M68K_MIN_OP_SIZE || !capstone_open(state, cs.CS_ARCH_M68K, mode, true) {
		return -1
	}
	insn := m68k_disassemble_one(state, data, length, addr)
	defer if insn != nil {
		cs.cs_free(insn, 1)
	}
	lifts := mask & OP_MASK_IL != 0
	if insn == nil {
		op.type = OP_TYPE_ILL
		op.size = M68K_MIN_OP_SIZE
	} else {
		op.id = c.int(insn.id)
		op.size = c.int(insn.size)
		if mask & OP_MASK_OPEX != 0 {
			op.opex = m68k_operands_data(state.handle, insn)
		}
		if lifts && insn.id != cs.M68K_INS_INVALID {
			op.il_op = m68k_il_op(state.handle, mode, insn, addr)
		}
		detail := &insn.detail.m68k
		if m68k_insn_is_pmmu_branch(insn) &&
		   detail.op_count == 1 &&
		   detail.operands[0].type == cs.M68K_OP_BR_DISP {
			op.family = .Priv
			set_branch(op, insn, OP_TYPE_CJMP)
			set_direction_by_type(op)
			return op.size
		}
		analyze_instruction(op, insn, mode)
		if mask & OP_MASK_VAL != 0 {
			m68k_fill_values(analysis, op, state.handle, insn)
		}
	}
	if lifts && op.type == OP_TYPE_ILL && op.il_op == nil {
		op.il_op = m68k_il_invalid_fpu(data, u32(length))
	}
	return op.size
}
