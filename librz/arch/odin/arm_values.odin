// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The values that an instruction of ARM or AArch64 reads and writes
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
MAX_SOURCES :: 3

@(private = "file")
Operation :: enum {
	Other,
	// The first operand is the destination.
	Calculation,
	// The last operand is the destination.
	Store,
}

@(private = "file")
find_operation :: proc "contextless" (type: u32) -> Operation {
	switch type & OP_TYPE_MASK {
	case OP_TYPE_MOV,
	     OP_TYPE_CMP,
	     OP_TYPE_ADD,
	     OP_TYPE_SUB,
	     OP_TYPE_MUL,
	     OP_TYPE_DIV,
	     OP_TYPE_SHR,
	     OP_TYPE_SHL,
	     OP_TYPE_SAL,
	     OP_TYPE_SAR,
	     OP_TYPE_OR,
	     OP_TYPE_AND,
	     OP_TYPE_XOR,
	     OP_TYPE_NOR,
	     OP_TYPE_NOT,
	     OP_TYPE_LOAD,
	     OP_TYPE_LEA,
	     OP_TYPE_ROR,
	     OP_TYPE_ROL,
	     OP_TYPE_CAST:
		return .Calculation
	case OP_TYPE_STORE:
		return .Store
	}
	return .Other
}

@(private = "file")
new_values :: proc "contextless" (op: ^Analysis_Op) {
	for index in 0 ..< MAX_SOURCES {
		op.src[index] = rz_analysis_value_new()
	}
	op.dst = rz_analysis_value_new()
}

// Finds the registers of a register operand, or of a memory operand with a base, an
// index or both.
@(private = "file")
set_registers :: proc "contextless" (
	value: ^Analysis_Value,
	registers: ^regs.Reg,
	handle: cs.csh,
	first, second: u32,
) {
	find :: proc "contextless" (registers: ^regs.Reg, handle: cs.csh, id: u32) -> ^regs.Item {
		return regs.rz_reg_get(registers, cs.cs_reg_name(handle, id), c.int(regs.Register_Type.Any))
	}
	if first == 0 || second == 0 {
		if first | second != 0 {
			value.reg = find(registers, handle, first | second)
		}
		return
	}
	value.reg = find(registers, handle, first)
	value.regdelta = find(registers, handle, second)
}

@(private = "file")
set_value :: proc "contextless" (
	value: ^Analysis_Value,
	registers: ^regs.Reg,
	insn: ^Arm_Instruction,
	index: int,
) {
	operand := arm_operand(insn, index)
	switch operand.type {
	case cs.ARM_OP_REG:
		value.type = .Reg
		set_registers(value, registers, insn.handle, u32(operand.reg), 0)
	case cs.ARM_OP_MEM:
		value.type = .Mem
		set_registers(value, registers, insn.handle, operand.mem.base, operand.mem.index)
		value.mul = u64(operand.mem.scale) << operand.shift.value
		value.delta = i64(arm_displacement(operand))
	case cs.ARM_OP_IMM:
		value.type = .Imm
		value.imm = operand.imm
	}
}

arm_set_values :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, registers: ^regs.Reg) {
	new_values(op)
	count := int(insn.op_count)
	switch find_operation(op.type) {
	case .Calculation:
		first := 1
		for first < count && insn.operands[first].access == cs.CS_AC_WRITE {
			first += 1
		}
		for index in 0 ..< MAX_SOURCES {
			set_value(op.src[index], registers, insn, first + index)
		}
		set_value(op.dst, registers, insn, 0)
	case .Store:
		if count > 2 && insn.operands[count - 1].type == cs.ARM_OP_IMM {
			count -= 1
		}
		set_value(op.dst, registers, insn, count - 1)
		for index in 0 ..< min(count - 1, MAX_SOURCES) {
			set_value(op.src[index], registers, insn, index)
		}
	case .Other:
	}
}

// The register of 64 bits which has a register of 32 bits as its lower half
@(private = "file")
widen :: proc "contextless" (registers: ^regs.Reg, item: ^regs.Item) -> ^regs.Item {
	if item == nil || ([^]u8)(item.name)[0] != 'w' {
		return item
	}
	if item.name == "wsp" {
		return regs.rz_reg_get(registers, "sp", c.int(regs.Register_Type.Any))
	}
	name: [8]u8
	util.snprintf(raw_data(name[:]), len(name), "x%s", ([^]u8)(item.name)[1:])
	return regs.rz_reg_get(registers, cstring(raw_data(name[:])), c.int(regs.Register_Type.Any))
}

// The size of one element in memory before any extension, 0 if it is not known
@(private = "file")
access_size :: proc "contextless" (insn: ^Arm64_Instruction) -> c.int {
	switch insn.id {
	case cs.AARCH64_INS_LDRB,
	     cs.AARCH64_INS_LDURB,
	     cs.AARCH64_INS_LDRSB,
	     cs.AARCH64_INS_LDURSB,
	     cs.AARCH64_INS_STRB,
	     cs.AARCH64_INS_STURB:
		return 1
	case cs.AARCH64_INS_LDRH,
	     cs.AARCH64_INS_LDURH,
	     cs.AARCH64_INS_LDRSH,
	     cs.AARCH64_INS_LDURSH,
	     cs.AARCH64_INS_STRH,
	     cs.AARCH64_INS_STURH:
		return 2
	case cs.AARCH64_INS_LDRSW, cs.AARCH64_INS_LDURSW, cs.AARCH64_INS_LDPSW:
		return 4
	case cs.AARCH64_INS_LDR,
	     cs.AARCH64_INS_LDUR,
	     cs.AARCH64_INS_LDP,
	     cs.AARCH64_INS_LDNP,
	     cs.AARCH64_INS_STR,
	     cs.AARCH64_INS_STUR,
	     cs.AARCH64_INS_STP,
	     cs.AARCH64_INS_STNP:
		switch arm64_register(insn, 0) {
		case cs.AARCH64_REG_W0 ..= cs.AARCH64_REG_W30,
		     cs.AARCH64_REG_WZR,
		     cs.AARCH64_REG_S0 ..= cs.AARCH64_REG_S31:
			return 4
		case cs.AARCH64_REG_X0 ..= cs.AARCH64_REG_X28,
		     cs.AARCH64_REG_X29,
		     cs.AARCH64_REG_X30,
		     cs.AARCH64_REG_XZR,
		     cs.AARCH64_REG_D0 ..= cs.AARCH64_REG_D31:
			return 8
		case cs.AARCH64_REG_Q0 ..= cs.AARCH64_REG_Q31:
			return 16
		}
	}
	return 0
}

@(private = "file")
set_value64 :: proc "contextless" (
	value: ^Analysis_Value,
	registers: ^regs.Reg,
	insn: ^Arm64_Instruction,
	index: int,
) {
	operand := arm64_operand(insn, index)
	if index == 2 && int(insn.op_count) == index {
		if distance := arm64_distance_register(insn); distance != cs.AARCH64_REG_INVALID {
			value.type = .Reg
			set_registers(value, registers, insn.handle, distance, 0)
			value.reg = widen(registers, value.reg)
		}
		return
	}
	switch operand.type {
	case cs.AARCH64_OP_REG:
		value.type = .Reg
		set_registers(value, registers, insn.handle, operand.reg, 0)
	case cs.AARCH64_OP_MEM:
		value.type = .Mem
		set_registers(value, registers, insn.handle, operand.mem.base, operand.mem.index)
		value.delta = operand.mem.disp
		value.memref = access_size(insn)
	case cs.AARCH64_OP_IMM:
		value.type = .Imm
		value.imm = operand.imm
	}
	value.reg = widen(registers, value.reg)
}

arm64_set_values :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction, registers: ^regs.Reg) {
	new_values(op)
	count := int(insn.op_count)
	switch find_operation(op.type) {
	case .Calculation:
		first := 1
		for first < count && insn.operands[first].access == cs.CS_AC_WRITE {
			first += 1
		}
		for index in 0 ..< MAX_SOURCES {
			set_value64(op.src[index], registers, insn, first + index)
		}
		set_value64(op.dst, registers, insn, 0)
	case .Store:
		if count > 2 && insn.operands[count - 1].type == cs.AARCH64_OP_IMM {
			count -= 1
		}
		set_value64(op.dst, registers, insn, count - 1)
		for index in 0 ..< min(count - 1, MAX_SOURCES) {
			set_value64(op.src[index], registers, insn, index)
		}
	case .Other:
	}
}
