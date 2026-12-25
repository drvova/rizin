// SPDX-FileCopyrightText: 2026 godcodehunter
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions encode the index of a word, but Rizin uses the address of a
// byte: it is twice as large.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The opcodes whose meaning does not follow from the format and the type.
MILSTD1750_BR :: 0x7400
MILSTD1750_BEZ :: 0x7500
MILSTD1750_BLT :: 0x7600
MILSTD1750_BEX :: 0x7700
MILSTD1750_BLE :: 0x7800
MILSTD1750_BGT :: 0x7900
MILSTD1750_BNZ :: 0x7a00
MILSTD1750_BGE :: 0x7b00
MILSTD1750_BIF :: 0x4f00
MILSTD1750_JC :: 0x7000
MILSTD1750_JCI :: 0x7100
MILSTD1750_JS :: 0x7200
MILSTD1750_SOJ :: 0x7300
MILSTD1750_LSTI :: 0x7c00
MILSTD1750_LST :: 0x7d00
MILSTD1750_SJS :: 0x7e00
MILSTD1750_URS :: 0x7f00
MILSTD1750_LIM :: 0x8500
MILSTD1750_POPM :: 0x8f00
MILSTD1750_PSHM :: 0x9f00
MILSTD1750_XIO :: 0x4800
MILSTD1750_VIO :: 0x4900
MILSTD1750_BPT :: 0xffff

@(rodata, private = "file")
REGISTERS := [16]cstring{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}

@(private = "file")
Operand_Kind :: enum {
	Load,
	Store,
	Compare,
	Compute,
}

// Conditions 0 (never), 7 and 15 (always) are handled by the caller. The upper
// half means the same as the lower one, or that the carry flag is set.
@(private = "file")
jump_condition :: proc "contextless" (condition: u8) -> types.Condition {
	switch condition {
	case 0x1, 0x9:
		return .Lt
	case 0x2, 0xa:
		return .Eq
	case 0x3, 0xb:
		return .Le
	case 0x4, 0xc:
		return .Gt
	case 0x5, 0xd:
		return .Ne
	case 0x6, 0xe:
		return .Ge
	case 0x8:
		return .Hs
	}
	return .Al
}

@(private = "file")
has_memory_operand :: proc "contextless" (format: Milstd1750_Format) -> bool {
	#partial switch format {
	case .Memory, .Base, .Base_Indexed, .Address, .Memory_Immediate, .Memory_Count:
		return true
	}
	return false
}

@(private = "file")
memory_size :: proc "contextless" (operand: Milstd1750_Operand) -> c.int {
	switch operand {
	case .Word:
		return 2
	case .Byte:
		return 1
	case .Double, .Float:
		return 4
	case .Extended:
		return 6
	}
	return 0
}

@(private = "file")
is_control_flow :: proc "contextless" (type: u32) -> bool {
	switch type & OP_TYPE_MASK {
	case OP_TYPE_JMP, OP_TYPE_CJMP, OP_TYPE_CALL, OP_TYPE_UCALL, OP_TYPE_RET:
		return true
	}
	return false
}

@(private = "file")
set_control_flow :: proc "contextless" (op: ^Analysis_Op, instruction: ^Milstd1750_Instruction) {
	next := op.addr + u64(instruction.size)
	relative := op.addr + u64(i64(i8(instruction.number)) * 2)
	absolute := u64(instruction.word) * 2
	switch instruction.opcode {
	case MILSTD1750_BPT, MILSTD1750_URS, MILSTD1750_BEX:
		op.eob = true
	case MILSTD1750_BR:
		op.cond = .Al
		op.jump = relative
		op.eob = true
	case MILSTD1750_BEZ, MILSTD1750_BLT, MILSTD1750_BLE, MILSTD1750_BGT, MILSTD1750_BNZ, MILSTD1750_BGE:
		switch instruction.opcode {
		case MILSTD1750_BEZ:
			op.cond = .Eq
		case MILSTD1750_BLT:
			op.cond = .Lt
		case MILSTD1750_BLE:
			op.cond = .Le
		case MILSTD1750_BGT:
			op.cond = .Gt
		case MILSTD1750_BNZ:
			op.cond = .Ne
		case MILSTD1750_BGE:
			op.cond = .Ge
		}
		op.jump = relative
		op.fail = next
	case MILSTD1750_BIF:
		op.fail = next
	case MILSTD1750_JC, MILSTD1750_JCI:
		// JCI reads its target from memory
		indirect := instruction.opcode == MILSTD1750_JCI
		switch instruction.condition {
		case 0x0:
			op.type = OP_TYPE_NOP
			return
		case 0x7, 0xf:
			op.type = OP_TYPE_MJMP if indirect else OP_TYPE_JMP
			op.cond = .Al
			op.eob = true
		case:
			op.cond = jump_condition(instruction.condition)
			op.fail = next
		}
		if !indirect {
			op.jump = absolute
		}
	case MILSTD1750_JS, MILSTD1750_SJS:
		op.jump = absolute
		op.fail = next
	case MILSTD1750_SOJ:
		// Decrement the register, and jump unless it is zero
		op.cond = .Ne
		op.jump = absolute
		op.fail = next
	case MILSTD1750_LST, MILSTD1750_LSTI:
		// Load the interrupt mask, the status and the instruction counter
		op.family = .Priv
		op.eob = true
	case MILSTD1750_XIO, MILSTD1750_VIO:
		op.family = .Io
	}
}

// The stack pointer is r15, and the stack grows towards lower addresses. The
// size is in bytes, and positive if the stack grows.
@(private = "file")
set_stack :: proc "contextless" (op: ^Analysis_Op, instruction: ^Milstd1750_Instruction) {
	// The registers from ra to rb, which continue with r0 after r15
	count := i64((instruction.rb - instruction.ra) & 0xf) + 1
	switch instruction.opcode {
	case MILSTD1750_PSHM:
		op.stackptr = count * 2
	case MILSTD1750_POPM:
		op.stackptr = -count * 2
	case MILSTD1750_SJS:
		op.stackptr = 2
	case MILSTD1750_URS:
		op.stackptr = -2
	case:
		return
	}
	op.stackop = .Inc
}

@(private = "file")
set_direction :: proc "contextless" (op: ^Analysis_Op, format: Milstd1750_Format) {
	if is_control_flow(op.type) {
		op.direction = OP_DIR_EXEC
		return
	}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD, OP_TYPE_POP:
		op.direction = OP_DIR_READ
	case OP_TYPE_STORE, OP_TYPE_PUSH:
		op.direction = OP_DIR_WRITE
	case OP_TYPE_CMP:
		if has_memory_operand(format) {
			op.direction = OP_DIR_READ
		}
	case OP_TYPE_ADD, OP_TYPE_SUB, OP_TYPE_MUL, OP_TYPE_DIV, OP_TYPE_AND, OP_TYPE_OR, OP_TYPE_XOR, OP_TYPE_NOT:
		if format == .Memory_Immediate || format == .Memory_Count {
			op.direction = OP_DIR_READ | OP_DIR_WRITE
		} else if has_memory_operand(format) {
			op.direction = OP_DIR_READ
		}
	}
}

// The immediate operand. A displacement is not one.
@(private = "file")
set_value :: proc "contextless" (op: ^Analysis_Op, instruction: ^Milstd1750_Instruction) {
	#partial switch instruction.format {
	case .Short_Immediate, .Immediate_Register, .Register_Immediate, .Memory_Immediate, .Memory_Count:
		op.val = u64(instruction.number)
	case .Immediate, .Io:
		op.val = u64(instruction.word)
	}
}

// The address of the memory operand if the instruction contains it. The refptr
// of the indirect instructions stays 0, because it would be followed as the
// address of a byte.
@(private = "file")
set_pointer :: proc "contextless" (op: ^Analysis_Op, instruction: ^Milstd1750_Instruction) {
	#partial switch instruction.format {
	case .Memory, .Memory_Immediate, .Memory_Count:
		if instruction.opcode != MILSTD1750_LIM && !is_control_flow(op.type) {
			op.ptr = i64(instruction.word) * 2
			op.ptrsize = memory_size(instruction.operand)
		}
	}
	switch {
	case instruction.operand == .Float || instruction.operand == .Extended:
		op.datatype = .Float
	case op.ptrsize == 2:
		op.datatype = .Int16
	case op.ptrsize == 4:
		op.datatype = .Int32
	}
}

@(private = "file")
set_registers :: proc "contextless" (op: ^Analysis_Op, instruction: ^Milstd1750_Instruction) {
	#partial switch instruction.format {
	case .Memory, .Memory_Immediate, .Memory_Count, .Address:
		if instruction.rx != 0 {
			op.ireg = REGISTERS[instruction.rx & 0xf]
		}
	case .Base_Indexed:
		op.ireg = REGISTERS[(instruction.rx if instruction.rx != 0 else instruction.base) & 0xf]
	case .Base:
		op.ireg = REGISTERS[instruction.base & 0xf]
	}
	if is_control_flow(op.type) {
		return
	}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_CMP, OP_TYPE_STORE, OP_TYPE_PUSH, OP_TYPE_POP:
		return
	}
	#partial switch instruction.format {
	case .Registers, .Register, .Short_Immediate, .Immediate, .Memory:
		op.reg = REGISTERS[instruction.ra & 0xf]
	case .Immediate_Register, .Register_Immediate:
		op.reg = REGISTERS[instruction.rb & 0xf]
	}
}

@(private = "file")
find_register :: proc "contextless" (analysis: ^Analysis, register: u8) -> ^regs.Item {
	return regs.rz_reg_get(analysis.reg, REGISTERS[register & 0xf], c.int(regs.Register_Type.Any))
}

@(private = "file")
register_value :: proc "contextless" (analysis: ^Analysis, register: u8, access: c.uint) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.type = .Reg
		value.access = access
		value.reg = find_register(analysis, register)
	}
	return value
}

@(private = "file")
immediate_value :: proc "contextless" (number: i64) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.type = .Imm
		value.access = ACC_R
		value.imm = number
	}
	return value
}

@(private = "file")
memory_value :: proc "contextless" (analysis: ^Analysis, instruction: ^Milstd1750_Instruction, access: c.uint) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	value.type = .Mem
	value.access = access
	value.memref = memory_size(instruction.operand)
	is_relative := instruction.format == .Base || instruction.format == .Base_Indexed
	if is_relative {
		value.reg = find_register(analysis, instruction.base)
		value.delta = i64(instruction.number)
	} else {
		value.base = u64(instruction.word) * 2
	}
	if instruction.rx != 0 {
		value.regdelta = find_register(analysis, instruction.rx)
		value.mul = 1 if is_relative else 2
	}
	return value
}

@(private = "file")
operand_kind :: proc "contextless" (type: u32) -> Operand_Kind {
	switch type & OP_TYPE_MASK {
	case OP_TYPE_LOAD:
		return .Load
	case OP_TYPE_STORE:
		return .Store
	case OP_TYPE_CMP:
		return .Compare
	}
	return .Compute
}

// Set the operands of an instruction which has the given register as
// accumulator, and takes ownership of the other operand.
@(private = "file")
set_accumulator_operands :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, kind: Operand_Kind, register: u8, operand: ^Analysis_Value) {
	#partial switch kind {
	case .Load:
		op.dst = register_value(analysis, register, ACC_W)
		op.src[0] = operand
	case .Compare:
		op.src[0] = register_value(analysis, register, ACC_R)
		op.src[1] = operand
	case:
		op.dst = register_value(analysis, register, ACC_W)
		op.src[0] = register_value(analysis, register, ACC_R)
		op.src[1] = operand
	}
}

@(private = "file")
set_operands :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^Milstd1750_Instruction) {
	kind := operand_kind(op.type)
	ra, rb := instruction.ra, instruction.rb
	switch instruction.format {
	case .None, .Relative, .Special, .Io, .Address, .Jump:
	case .Registers:
		if instruction.opcode == MILSTD1750_PSHM || instruction.opcode == MILSTD1750_POPM {
			break
		}
		if kind == .Store {
			kind = .Compute
		}
		set_accumulator_operands(analysis, op, kind, ra, register_value(analysis, rb, ACC_R))
	case .Register:
		set_accumulator_operands(analysis, op, .Load, ra, register_value(analysis, ra, ACC_R))
	case .Short_Immediate:
		set_accumulator_operands(analysis, op, kind, ra, immediate_value(i64(instruction.number)))
	case .Immediate_Register, .Register_Immediate:
		set_accumulator_operands(analysis, op, kind, rb, immediate_value(i64(instruction.number)))
	case .Immediate:
		set_accumulator_operands(analysis, op, kind, ra, immediate_value(i64(instruction.word)))
	case .Memory:
		switch {
		case is_control_flow(op.type):
		case instruction.opcode == MILSTD1750_LIM:
			set_accumulator_operands(analysis, op, kind, ra, immediate_value(i64(instruction.word)))
		case kind == .Store:
			op.dst = memory_value(analysis, instruction, ACC_W)
			op.src[0] = register_value(analysis, ra, ACC_R)
		case:
			set_accumulator_operands(analysis, op, kind, ra, memory_value(analysis, instruction, ACC_R))
		}
	case .Memory_Immediate, .Memory_Count:
		number := i64(instruction.number)
		switch kind {
		case .Load:
			// LM loads as many registers as the number says
			op.src[0] = memory_value(analysis, instruction, ACC_R)
		case .Compare:
			op.src[0] = memory_value(analysis, instruction, ACC_R)
			op.src[1] = immediate_value(number)
		case .Store:
			op.dst = memory_value(analysis, instruction, ACC_W)
			op.src[0] = immediate_value(number)
		case .Compute:
			op.dst = memory_value(analysis, instruction, ACC_R | ACC_W)
			op.src[0] = immediate_value(number)
		}
	case .Base, .Base_Indexed:
		// The accumulator is implied by the opcode, and left out
		if kind == .Store {
			op.dst = memory_value(analysis, instruction, ACC_W)
		} else {
			op.src[0] = memory_value(analysis, instruction, ACC_R)
		}
	}
	set_access(op)
}

// The list owns copies of the operands, because both are released.
@(private = "file")
set_access :: proc "contextless" (op: ^Analysis_Op) {
	if op.dst == nil && op.src[0] == nil {
		return
	}
	op.access = util.rz_list_newf(util.free)
	if op.access == nil {
		return
	}
	if op.dst != nil {
		util.rz_list_append(op.access, rz_analysis_value_copy(op.dst))
	}
	for source in op.src {
		if source != nil {
			util.rz_list_append(op.access, rz_analysis_value_copy(source))
		}
	}
}

milstd1750_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.addr = address
	instruction, ok := milstd1750_decode(data[:max(length, 0)])
	if !ok {
		op.family = .Unknown
		op.type = OP_TYPE_ILL
		op.size = 2
		op.nopcode = 1
		op.eob = true
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return -1
	}
	op.size = instruction.size
	op.family = .Cpu
	op.type = instruction.type
	op.sign = instruction.signed
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		milstd1750_print(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	set_control_flow(op, &instruction)
	set_stack(op, &instruction)
	set_direction(op, instruction.format)
	set_value(op, &instruction)
	set_pointer(op, &instruction)
	set_registers(op, &instruction)
	if mask & OP_MASK_VAL != 0 {
		set_operands(analysis, op, &instruction)
	}
	return op.size
}
