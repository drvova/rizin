// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The operands of the instructions of x86, and what they access.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

// The operands are zero after the last one.
X86_Instruction :: struct {
	using decoded: zydis.ZydisDecodedInstruction,
	address:       u64,
	// The sizes are bytes, not bits as in Zydis
	operands:      [zydis.ZYDIS_MAX_OPERAND_COUNT]zydis.ZydisDecodedOperand,
}

x86_is_register :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> bool {
	return operand.type == zydis.ZYDIS_OPERAND_TYPE_REGISTER
}

x86_is_memory :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> bool {
	return operand.type == zydis.ZYDIS_OPERAND_TYPE_MEMORY
}

x86_is_immediate :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> bool {
	return operand.type == zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE
}

// An address without registers
x86_is_absolute :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> bool {
	return(
		x86_is_memory(operand) &&
		operand.mem.base == zydis.ZYDIS_REGISTER_NONE &&
		operand.mem.index == zydis.ZYDIS_REGISTER_NONE \
	)
}

// The value of an immediate operand, with the size of the operand. A relative
// one is an address.
x86_immediate :: proc "contextless" (instruction: ^X86_Instruction, operand: ^zydis.ZydisDecodedOperand) -> u64 {
	value := operand.imm.value.u
	if operand.imm.is_relative != 0 {
		value += instruction.address + u64(instruction.length)
	}
	return value & x86_mask(u32(operand.size) * 8)
}

// The lowest bits
x86_mask :: proc "contextless" (bits: u32) -> u64 {
	return max(u64) if bits >= 64 else 1 << bits - 1
}

// Change the sizes from bits to bytes.
x86_convert_sizes :: proc "contextless" (analysis: ^Analysis, instruction: ^X86_Instruction) {
	for &operand in instruction.operands[:instruction.operand_count] {
		operand.size /= 8
	}
	first, second := &instruction.operands[0], &instruction.operands[1]
	if x86_is_immediate(first) && first.imm.is_relative != 0 {
		// The instruction pointer is cut to an operand size of 16 bits.
		is_short := analysis.bits != 64 && instruction.operand_width == 16
		first.size = 2 if is_short else u16(analysis.bits / 8)
	}
	if !x86_is_immediate(second) {
		return
	}
	// The immediate is extended to the size of the other operand.
	switch instruction.mnemonic {
	case zydis.ZYDIS_MNEMONIC_XOR,
	     zydis.ZYDIS_MNEMONIC_ADD,
	     zydis.ZYDIS_MNEMONIC_AND,
	     zydis.ZYDIS_MNEMONIC_SUB,
	     zydis.ZYDIS_MNEMONIC_MOV,
	     zydis.ZYDIS_MNEMONIC_CMP,
	     zydis.ZYDIS_MNEMONIC_TEST:
		second.size = first.size
	}
}

@(private = "file")
find_register :: proc "contextless" (reg: ^regs.Reg, register: zydis.ZydisRegister) -> ^regs.Item {
	if register == zydis.ZYDIS_REGISTER_NONE {
		return nil
	}
	return regs.rz_reg_get(reg, zydis.ZydisRegisterGetString(register), -1)
}

// The name of the flags depends on the register profile.
@(private = "file")
find_flags :: proc "contextless" (reg: ^regs.Reg) -> ^regs.Item {
	for name in ([?]cstring{"rflags", "eflags", "flags"}) {
		if item := regs.rz_reg_get(reg, name, -1); item != nil {
			return item
		}
	}
	return nil
}

// The register which holds the base of the segment of a memory operand. Only the
// segments fs and gs have a base other than 0 in the flat memory model. In 64
// bit mode the register profile has their bases, else only their selectors are
// known.
@(private = "file")
find_segment_base :: proc "contextless" (reg: ^regs.Reg, operand: ^zydis.ZydisDecodedOperand) -> ^regs.Item {
	base: cstring
	switch operand.mem.segment {
	case zydis.ZYDIS_REGISTER_FS:
		base = "fs_base"
	case zydis.ZYDIS_REGISTER_GS:
		base = "gs_base"
	case:
		return nil
	}
	item := regs.rz_reg_get(reg, base, -1)
	return item if item != nil else find_register(reg, operand.mem.segment)
}

@(private = "file")
is_stack_pointer :: proc "contextless" (register: zydis.ZydisRegister) -> bool {
	switch register {
	case zydis.ZYDIS_REGISTER_RSP, zydis.ZYDIS_REGISTER_ESP, zydis.ZYDIS_REGISTER_SP:
		return true
	}
	return false
}

// Fill in a value for a memory operand, without its segment.
@(private = "file")
set_memory_value :: proc "contextless" (
	reg: ^regs.Reg,
	value: ^Analysis_Value,
	operand: ^zydis.ZydisDecodedOperand,
) {
	value.type = .Mem
	value.mul = u64(operand.mem.scale)
	value.delta = operand.mem.disp.value
	value.memref = c.int(operand.size)
	value.reg = find_register(reg, operand.mem.base)
	value.regdelta = find_register(reg, operand.mem.index)
}

// The number of the role in the register profile
@(private = "file")
ROLE_PC :: 0

// Describe all registers and the memory which an instruction reads and writes,
// implicit ones included.
x86_set_accesses :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^X86_Instruction) {
	accesses := util.rz_list_newf(util.free)
	if accesses == nil {
		return
	}
	// The program counter is changed by every instruction.
	value := rz_analysis_value_new()
	value.type = .Reg
	value.access = ACC_W
	value.reg = regs.rz_reg_get_by_role(analysis.reg, ROLE_PC)
	util.rz_list_append(accesses, value)

	for &operand in instruction.operands[:instruction.operand_count] {
		class: zydis.ZydisRegisterClass = zydis.ZYDIS_REGCLASS_INVALID
		if x86_is_register(&operand) {
			class = zydis.ZydisRegisterGetClass(operand.reg.value)
			if class == zydis.ZYDIS_REGCLASS_IP {
				continue
			}
		} else if !x86_is_memory(&operand) {
			continue
		}
		is_written := operand.actions & zydis.ZYDIS_OPERAND_ACTION_MASK_WRITE != 0
		value = rz_analysis_value_new()
		if operand.actions & zydis.ZYDIS_OPERAND_ACTION_MASK_READ != 0 {
			value.access |= ACC_R
		}
		if is_written {
			value.access |= ACC_W
		}
		util.rz_list_append(accesses, value)
		if x86_is_register(&operand) {
			value.type = .Reg
			if class == zydis.ZYDIS_REGCLASS_FLAGS {
				value.reg = find_flags(analysis.reg)
			} else {
				value.reg = find_register(analysis.reg, operand.reg.value)
			}
			continue
		}
		set_memory_value(analysis.reg, value, &operand)
		value.seg = find_segment_base(analysis.reg, &operand)
		is_hidden := operand.visibility == zydis.ZYDIS_OPERAND_VISIBILITY_HIDDEN
		if operand.mem.base == zydis.ZYDIS_REGISTER_RIP || operand.mem.base == zydis.ZYDIS_REGISTER_EIP {
			value.delta += i64(instruction.length)
		} else if is_hidden && is_written && is_stack_pointer(operand.mem.base) {
			// A push writes below the stack pointer.
			value.delta -= i64(operand.size)
		}
	}
	op.access = accesses
}

// A value for the operand with this index. It has no type if the operand is not
// visible.
@(private = "file")
new_value :: proc "contextless" (
	analysis: ^Analysis,
	instruction: ^X86_Instruction,
	index: int,
) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil || index >= int(instruction.operand_count_visible) {
		return value
	}
	operand := &instruction.operands[index]
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		set_memory_value(analysis.reg, value, operand)
		value.seg = find_register(analysis.reg, operand.mem.segment)
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		value.type = .Reg
		value.reg = find_register(analysis.reg, operand.reg.value)
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		value.type = .Imm
		value.imm = i64(x86_immediate(instruction, operand))
	}
	return value
}

// Set the destination and the sources.
x86_set_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^X86_Instruction) {
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_MOV,
	     OP_TYPE_CMP,
	     OP_TYPE_LEA,
	     OP_TYPE_CMOV,
	     OP_TYPE_SHL,
	     OP_TYPE_SHR,
	     OP_TYPE_SAL,
	     OP_TYPE_SAR,
	     OP_TYPE_ROL,
	     OP_TYPE_ROR,
	     OP_TYPE_ADD,
	     OP_TYPE_AND,
	     OP_TYPE_OR,
	     OP_TYPE_XOR,
	     OP_TYPE_SUB,
	     OP_TYPE_XCHG,
	     OP_TYPE_POP,
	     OP_TYPE_NOT,
	     OP_TYPE_ACMP:
		op.dst = new_value(analysis, instruction, 0)
		for i in 0 ..< 3 {
			op.src[i] = new_value(analysis, instruction, i + 1)
		}
	case OP_TYPE_UPUSH:
		if op.type & OP_TYPE_REG != 0 {
			op.src[0] = new_value(analysis, instruction, 0)
			op.src[1] = rz_analysis_value_new()
			op.src[2] = rz_analysis_value_new()
			op.dst = rz_analysis_value_new()
		}
	}
}

// Show the flags as the operand of the instructions which push and pop them.
@(private = "file")
reveal_flags :: proc "contextless" (instruction: ^X86_Instruction, bits: c.int) {
	is_push := false
	switch instruction.mnemonic {
	case zydis.ZYDIS_MNEMONIC_PUSHF, zydis.ZYDIS_MNEMONIC_PUSHFD, zydis.ZYDIS_MNEMONIC_PUSHFQ:
		is_push = true
	case zydis.ZYDIS_MNEMONIC_POPF, zydis.ZYDIS_MNEMONIC_POPFD, zydis.ZYDIS_MNEMONIC_POPFQ:
	case:
		return
	}
	mode, _ := x86_machine_mode(bits)
	instruction.operand_count_visible = 1
	operand := &instruction.operands[0]
	operand.type = zydis.ZYDIS_OPERAND_TYPE_REGISTER
	operand.reg.value = zydis.ZYDIS_REGISTER_EFLAGS
	operand.actions = zydis.ZYDIS_OPERAND_ACTION_READ if is_push else zydis.ZYDIS_OPERAND_ACTION_WRITE
	switch mode {
	case zydis.ZYDIS_MACHINE_MODE_LONG_64:
		operand.size = 8
	case zydis.ZYDIS_MACHINE_MODE_LONG_COMPAT_16:
		operand.size = 2
	case:
		operand.size = 4
	}
}

@(private = "file")
describe_operand :: proc "contextless" (
	output: ^util.Structured_Data,
	instruction: ^X86_Instruction,
	operand: ^zydis.ZydisDecodedOperand,
) {
	add_register :: proc "contextless" (output: ^util.Structured_Data, key: cstring, register: zydis.ZydisRegister) {
		if register != zydis.ZYDIS_REGISTER_NONE {
			util.rz_structured_data_map_add_string(output, key, zydis.ZydisRegisterGetString(register))
		}
	}
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		util.rz_structured_data_map_add_string(output, "type", "reg")
		util.rz_structured_data_map_add_string(output, "value", zydis.ZydisRegisterGetString(operand.reg.value))
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		util.rz_structured_data_map_add_string(output, "type", "imm")
		util.rz_structured_data_map_add_signed(output, "value", i64(x86_immediate(instruction, operand)))
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		util.rz_structured_data_map_add_string(output, "type", "mem")
		add_register(output, "segment", operand.mem.segment)
		add_register(output, "base", operand.mem.base)
		add_register(output, "index", operand.mem.index)
		util.rz_structured_data_map_add_signed(output, "scale", i64(operand.mem.scale))
		util.rz_structured_data_map_add_signed(output, "disp", operand.mem.disp.value)
	case:
		util.rz_structured_data_map_add_string(output, "type", "invalid")
	}
	Action :: struct {
		mask: zydis.ZydisOperandActions,
		key:  cstring,
	}
	actions := [?]Action {
		{zydis.ZYDIS_OPERAND_ACTION_READ, "read"},
		{zydis.ZYDIS_OPERAND_ACTION_WRITE, "write"},
		{zydis.ZYDIS_OPERAND_ACTION_CONDREAD, "cond_read"},
		{zydis.ZYDIS_OPERAND_ACTION_CONDWRITE, "cond_write"},
	}
	for action in actions {
		if operand.actions & action.mask != 0 {
			util.rz_structured_data_map_add_boolean(output, action.key, true)
		}
	}
	util.rz_structured_data_map_add_unsigned(output, "nbits", u64(operand.size) * 8, false)
}

// The details of an instruction. This makes the flags a visible operand.
x86_new_opex :: proc "contextless" (instruction: ^X86_Instruction, bits: c.int) -> ^util.Structured_Data {
	if instruction.operand_count_visible == 0 {
		reveal_flags(instruction, bits)
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	if opex == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	for &operand in instruction.operands[:instruction.operand_count_visible] {
		describe_operand(util.rz_structured_data_array_add_map(operands), instruction, &operand)
	}
	if instruction.attributes & zydis.ZYDIS_ATTRIB_HAS_REX != 0 {
		util.rz_structured_data_map_add_boolean(opex, "rex", true)
	}
	if instruction.raw.modrm.mod != 0 {
		util.rz_structured_data_map_add_boolean(opex, "modrm", true)
	}
	has_sib := instruction.raw.sib.offset != 0
	if has_sib {
		sib := instruction.raw.sib.scale << 6 | instruction.raw.sib.index << 3 | instruction.raw.sib.base
		util.rz_structured_data_map_add_signed(opex, "sib", i64(sib))
	}
	if instruction.raw.disp.value != 0 {
		util.rz_structured_data_map_add_signed(opex, "disp", instruction.raw.disp.value)
	}
	if !has_sib {
		return root
	}
	for &operand in instruction.operands[:instruction.operand_count_visible] {
		if !x86_is_memory(&operand) {
			continue
		}
		if operand.mem.index != zydis.ZYDIS_REGISTER_NONE {
			util.rz_structured_data_map_add_signed(opex, "sib_scale", i64(operand.mem.scale))
			name := zydis.ZydisRegisterGetString(operand.mem.index)
			util.rz_structured_data_map_add_string(opex, "sib_index", name)
		}
		if operand.mem.base != zydis.ZYDIS_REGISTER_NONE {
			name := zydis.ZydisRegisterGetString(operand.mem.base)
			util.rz_structured_data_map_add_string(opex, "sib_base", name)
		}
		break
	}
	return root
}
