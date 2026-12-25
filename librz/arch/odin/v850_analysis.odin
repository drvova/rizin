// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The operations of the V850 for the analysis.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// OP_TYPE_NULL if there is no fitting type.
@(private = "file")
type_of :: proc "contextless" (instruction: ^V850_Instruction) -> u32 {
	#partial switch instruction.opcode {
	case .Mov, .Movea, .Movhi:
		return OP_TYPE_MOV
	case .Sld_B, .Sld_Bu, .Sld_H, .Sld_Hu, .Sld_W, .Ld_B, .Ld_Bu, .Ld_H, .Ld_Hu, .Ld_W, .Ld_Dw:
		return OP_TYPE_LOAD
	case .Sst_B, .Sst_H, .Sst_W, .St_B, .St_H, .St_W, .St_Dw:
		return OP_TYPE_STORE
	case .Not, .Not1:
		return OP_TYPE_NOT
	case .Div, .Divu, .Divh, .Divhu, .Divq, .Divqu:
		return OP_TYPE_DIV
	case .Or, .Ori:
		return OP_TYPE_OR
	case .Mulh:
		return OP_TYPE_MUL
	case .Xor, .Xori:
		return OP_TYPE_XOR
	case .And, .Andi:
		return OP_TYPE_AND
	case .Cmp, .Tst, .Tst1:
		return OP_TYPE_CMP
	case .Sub, .Subr, .Satsub, .Satsubi, .Satsubr:
		return OP_TYPE_SUB
	case .Add, .Addi, .Satadd:
		return OP_TYPE_ADD
	case .Shr:
		return OP_TYPE_SHR
	case .Sar:
		return OP_TYPE_SAR
	case .Shl:
		return OP_TYPE_SHL
	case .Jmp:
		returns := instruction.reg1 == V850_LINK_POINTER && instruction.number == 0
		return OP_TYPE_RET if returns else OP_TYPE_RJMP
	case .Dispose:
		return OP_TYPE_RET if instruction.reg1 != V850_ZERO else OP_TYPE_NULL
	case .Ctret, .Eiret, .Feret:
		return OP_TYPE_RET
	case .Callt, .Syscall:
		return OP_TYPE_IRCALL
	case .Trap, .Fetrap:
		return OP_TYPE_CALL
	case .Jarl:
		return OP_TYPE_RCALL if instruction.operands == .Indirect_1_Register_3 else OP_TYPE_CALL
	case .Switch:
		return OP_TYPE_IJMP
	case .Jr:
		return OP_TYPE_JMP
	case .Loop:
		return OP_TYPE_CJMP
	case .Branch:
		return OP_TYPE_JMP if instruction.condition == .Always else OP_TYPE_CJMP
	}
	return OP_TYPE_NULL
}

@(private = "file")
set_targets :: proc "contextless" (op: ^Analysis_Op, instruction: ^V850_Instruction) {
	next := op.addr + u64(instruction.size)
	#partial switch instruction.opcode {
	case .Jmp:
		op.jump = max(u64)
		op.fail = next
		op.reg = v850_register(instruction.reg1)
		op.disp = u64(i64(instruction.number))
	case .Switch:
		op.jump = max(u64)
	case .Callt, .Syscall:
		op.disp = max(u64)
	case .Trap:
		op.jump = 0x40 if instruction.number < 0x10 else 0x50
		op.fail = next
	case .Fetrap:
		op.jump = 0x30
		op.fail = next
	case .Loop:
		op.jump = u64(instruction.address - u32(instruction.number))
		op.fail = next
	case .Jarl:
		if instruction.operands == .Indirect_1_Register_3 {
			op.reg = v850_register(instruction.reg1)
		} else {
			op.jump = u64(v850_target(instruction))
		}
		op.fail = next
	case .Jr, .Branch:
		op.jump = u64(v850_target(instruction))
		op.fail = next
	}
}

@(private = "file")
new_value :: proc "contextless" (analysis: ^Analysis, type: Analysis_Value_Type, register: u8) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.type = type
		value.reg = regs.rz_reg_get(analysis.reg, v850_register(register), c.int(regs.Register_Type.Any))
	}
	return value
}

// Describe the memory which an instruction reads or writes. The short loads and
// stores only have a direction.
@(private = "file")
set_access :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^V850_Instruction) {
	size: c.int
	#partial switch instruction.opcode {
	case .Ld_B, .Ld_Bu, .St_B:
		size = 1
	case .Ld_H, .Ld_Hu, .St_H:
		size = 2
	case .Ld_W, .St_W:
		size = 4
	case .Ld_Dw, .St_Dw:
		size = 8
	}
	is_load := op.type == OP_TYPE_LOAD
	op.direction = OP_DIR_READ if is_load else OP_DIR_WRITE
	if size == 0 {
		return
	}
	memory := new_value(analysis, .Mem, instruction.reg1)
	if memory != nil {
		memory.delta = i64(instruction.number)
	}
	register := new_value(analysis, .Reg, instruction.reg2)
	op.src[0], op.dst = memory, register
	if !is_load {
		op.src[0], op.dst = register, memory
	}
	if instruction.reg1 == V850_STACK_POINTER {
		op.stackop = .Get if is_load else .Set
		op.ptr = 0
		op.ptrsize = size
		if is_load {
			op.stackptr = 0
			op.refptr = size
		} else {
			op.stackptr = i64(size)
		}
	}
}

@(private = "file")
is_stack_adjustment :: proc "contextless" (instruction: ^V850_Instruction) -> bool {
	if instruction.reg2 != V850_STACK_POINTER {
		return false
	}
	#partial switch instruction.opcode {
	case .Add, .Satadd:
		return instruction.operands == .Number_2
	case .Addi:
		return instruction.reg1 == V850_STACK_POINTER
	}
	return false
}

v850_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if length < 1 {
		return -1
	}
	// Erased memory
	is_erased := true
	for value in data[:min(length, 6)] {
		is_erased &&= value == 0xff
	}
	if is_erased {
		return -1
	}
	instruction, ok := v850_decode(data[:length], u32(address))
	if !ok {
		op.size = -1
		return -1
	}
	op.size = instruction.size
	op.addr = address
	if type := type_of(&instruction); type != OP_TYPE_NULL {
		op.type = type
	}
	set_targets(op, &instruction)
	if instruction.operands == .Load || instruction.operands == .Store {
		set_access(analysis, op, &instruction)
	}
	if is_stack_adjustment(&instruction) {
		op.stackop = .Inc
		op.stackptr = -i64(instruction.number)
		op.val = u64(op.stackptr)
	}
	if mask & OP_MASK_ESIL != 0 {
		v850_append_esil(&op.esil, &instruction)
	}
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		v850_print(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = v850_lift(&instruction)
	}
	return op.size
}
