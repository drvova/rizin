// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of an instruction of x86: what it does, and the addresses, the
// stack and the values which it uses.
package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

// The cycles are estimated by the accesses to the memory and the jumps.
@(private = "file")
CYCLES_MEMORY :: 1
@(private = "file")
CYCLES_JUMP :: 2

@(private = "file")
MNEMONIC_SIZE :: 256

// The address of a memory operand which is relative to the next instruction
@(private = "file")
relative_address :: proc "contextless" (instruction: ^X86_Instruction, operand: ^zydis.ZydisDecodedOperand) -> i64 {
	return i64(instruction.address) + i64(instruction.length) + operand.mem.disp.value
}

// The address of a memory operand whose registers are ignored or missing. Zydis
// extends the sign of the displacement to 64 bits.
@(private = "file")
displacement_address :: proc "contextless" (instruction: ^X86_Instruction, operand: ^zydis.ZydisDecodedOperand) -> i64 {
	if operand.mem.base != zydis.ZYDIS_REGISTER_NONE {
		return operand.mem.disp.value
	}
	return i64(u64(operand.mem.disp.value) & x86_mask(u32(instruction.address_width)))
}

// The target of a relative jump or call, which stays in its segment in real mode
@(private = "file")
near_address :: proc "contextless" (analysis: ^Analysis, instruction: ^X86_Instruction) -> u64 {
	target := x86_immediate(instruction, &instruction.operands[0])
	if analysis.bits == 16 {
		return target & 0xffff | instruction.address & 0xffffffffffff0000
	}
	return target
}

@(private = "file")
is_frame_pointer :: proc "contextless" (register: zydis.ZydisRegister) -> bool {
	return register == zydis.ZYDIS_REGISTER_RBP || register == zydis.ZYDIS_REGISTER_EBP
}

@(private = "file")
is_wide_stack_pointer :: proc "contextless" (register: zydis.ZydisRegister) -> bool {
	return register == zydis.ZYDIS_REGISTER_RSP || register == zydis.ZYDIS_REGISTER_ESP
}

@(private = "file")
is_absolute_data :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> bool {
	return x86_is_absolute(operand) && operand.mem.segment == zydis.ZYDIS_REGISTER_DS && operand.mem.scale == 0
}

@(private = "file")
describe_destination :: proc "contextless" (op: ^Analysis_Op, instruction: ^X86_Instruction, register_size: i64) {
	destination, source := &instruction.operands[0], &instruction.operands[1]
	op.ptr = -1
	if x86_is_memory(destination) {
		displacement := destination.mem.disp.value
		op.disp = u64(displacement) if displacement != 0 else max(u64)
		op.refptr = c.int(destination.size)
		if destination.mem.base == zydis.ZYDIS_REGISTER_RIP {
			op.ptr = relative_address(instruction, destination)
		} else if is_frame_pointer(destination.mem.base) {
			op.type |= OP_TYPE_REG
			op.stackop = .Set
			op.stackptr = register_size
		} else if is_absolute_data(destination) {
			FIRST_PAGE_END :: 0x1000
			if address := displacement_address(instruction, destination); u64(address) >= FIRST_PAGE_END {
				op.ptr = address
			}
		}
	} else if !x86_is_register(destination) {
		return
	}
	if x86_is_immediate(source) {
		op.val = x86_immediate(instruction, source)
	}
}

// The destination has precedence if it is an address.
@(private = "file")
describe_source :: proc "contextless" (op: ^Analysis_Op, instruction: ^X86_Instruction, register_size: i64) {
	if op.refptr >= 1 && op.ptr != -1 {
		return
	}
	SMALL :: 10
	source := &instruction.operands[1]
	switch source.type {
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		op.disp = u64(source.mem.disp.value)
		op.refptr = c.int(source.size)
		if source.mem.base == zydis.ZYDIS_REGISTER_RIP {
			op.ptr = relative_address(instruction, source)
		} else if is_frame_pointer(source.mem.base) {
			op.stackop = .Get
			op.stackptr = register_size
		} else if is_absolute_data(source) {
			op.ptr = displacement_address(instruction, source)
		}
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		value := x86_immediate(instruction, source)
		destination := &instruction.operands[0]
		if value > SMALL && !(x86_is_register(destination) && is_wide_stack_pointer(destination.reg.value)) {
			op.ptr = i64(value)
		}
	}
}

// The stack grows if a value is subtracted from the stack pointer.
@(private = "file")
describe_stack_change :: proc "contextless" (op: ^Analysis_Op, instruction: ^X86_Instruction, is_subtraction: bool) {
	destination, source := &instruction.operands[0], &instruction.operands[1]
	if !x86_is_register(destination) ||
	   !x86_is_immediate(source) ||
	   !is_wide_stack_pointer(destination.reg.value) {
		return
	}
	value := x86_immediate(instruction, source)
	op.stackop = .Inc
	op.stackptr = i64(value) if is_subtraction else i64(-c.int(value))
}

@(private = "file")
describe_comparison :: proc "contextless" (op: ^Analysis_Op, instruction: ^X86_Instruction, register_size: i64) {
	first, second := &instruction.operands[0], &instruction.operands[1]
	memory := first if x86_is_memory(first) else second
	if x86_is_memory(memory) {
		op.disp = u64(memory.mem.disp.value)
		op.refptr = c.int(memory.size)
		if memory.mem.base == zydis.ZYDIS_REGISTER_RIP {
			op.ptr = relative_address(instruction, memory)
		} else if is_frame_pointer(memory.mem.base) {
			op.stackop = .Set
			op.stackptr = register_size
			op.type |= OP_TYPE_REG
		} else if is_absolute_data(memory) {
			op.ptr = displacement_address(instruction, memory)
		}
	}
	if x86_is_immediate(second) {
		op.val = x86_immediate(instruction, second)
		if memory != first {
			op.ptr = i64(op.val)
		}
	}
}

@(private = "file")
describe_address :: proc "contextless" (op: ^Analysis_Op, instruction: ^X86_Instruction, register_size: i64) {
	source := &instruction.operands[1]
	op.disp = u64(source.mem.disp.value)
	op.refptr = c.int(source.size)
	if x86_is_absolute(source) {
		op.ptr = displacement_address(instruction, source)
	} else if source.mem.base == zydis.ZYDIS_REGISTER_RIP {
		op.ptr = relative_address(instruction, source)
	} else if is_frame_pointer(source.mem.base) {
		op.stackop = .Get
		op.stackptr = register_size
	}
}

@(private = "file")
describe_push :: proc "contextless" (op: ^Analysis_Op, instruction: ^X86_Instruction, register_size: i64) {
	op.stackop = .Inc
	op.stackptr = register_size
	op.cycles = CYCLES_MEMORY
	operand := &instruction.operands[0]
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		op.type = OP_TYPE_UPUSH
		if x86_is_absolute(operand) && operand.mem.disp.value != 0 {
			op.ptr = displacement_address(instruction, operand)
			op.val = u64(op.ptr)
			op.type = OP_TYPE_PUSH
		}
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		op.val = x86_immediate(instruction, operand)
		op.ptr = i64(op.val)
		op.type = OP_TYPE_PUSH
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		op.type = OP_TYPE_RPUSH
	case:
		op.type = OP_TYPE_UPUSH
		op.cycles = 2 * CYCLES_MEMORY
	}
}

// Only in real mode the segment is a part of the address, else it selects a
// descriptor, whose base is 0 in the flat memory model.
@(private = "file")
far_address :: proc "contextless" (analysis: ^Analysis, operand: ^zydis.ZydisDecodedOperand) -> u64 {
	base := u64(operand.ptr.segment) << u32(analysis.seggrn) if analysis.bits == 16 else 0
	return base + u64(operand.ptr.offset)
}

// The registers and the address of a pointer to the target of a jump or a call
@(private = "file")
describe_pointer :: proc "contextless" (op: ^Analysis_Op, instruction: ^X86_Instruction) {
	operand := &instruction.operands[0]
	op.disp = u64(operand.mem.disp.value)
	op.ptr = displacement_address(instruction, operand)
	op.reg = nil
	op.ireg = nil
	if operand.mem.index != zydis.ZYDIS_REGISTER_NONE {
		op.ireg = zydis.ZydisRegisterGetString(operand.mem.index)
		op.scale = u64(operand.mem.scale)
	}
	if operand.mem.base == zydis.ZYDIS_REGISTER_RIP {
		op.ptr = relative_address(instruction, operand)
		op.refptr = 8
	}
}

@(private = "file")
describe_call :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^X86_Instruction) {
	op.cycles = CYCLES_JUMP + CYCLES_MEMORY
	operand := &instruction.operands[0]
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		op.type = OP_TYPE_CALL
		op.jump = near_address(analysis, instruction)
		op.fail = instruction.address + u64(op.size)
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		op.type = OP_TYPE_UCALL
		op.jump = max(u64)
		op.cycles += CYCLES_MEMORY
		describe_pointer(op, instruction)
		if operand.mem.index == zydis.ZYDIS_REGISTER_NONE && operand.mem.base != zydis.ZYDIS_REGISTER_NONE {
			op.type = OP_TYPE_IRCALL
			op.reg = zydis.ZydisRegisterGetString(operand.mem.base)
		}
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		op.type = OP_TYPE_RCALL
		op.reg = zydis.ZydisRegisterGetString(operand.reg.value)
		op.ptr = -1
	case zydis.ZYDIS_OPERAND_TYPE_POINTER:
		op.type = OP_TYPE_UCALL
		op.jump = far_address(analysis, operand)
		op.ptr = i64(op.jump)
		op.disp = op.jump
		op.reg = nil
		op.ireg = nil
		op.cycles += CYCLES_MEMORY
		op.fail = instruction.address + u64(op.size)
	case:
		op.type = OP_TYPE_UCALL
		op.jump = max(u64)
	}
}

@(private = "file")
describe_jump :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^X86_Instruction) {
	operand := &instruction.operands[0]
	op.cycles = CYCLES_JUMP
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		op.type = OP_TYPE_JMP
		op.jump = near_address(analysis, instruction)
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		op.type = OP_TYPE_MJMP
		op.cycles += CYCLES_MEMORY
		describe_pointer(op, instruction)
		if operand.mem.base != zydis.ZYDIS_REGISTER_NONE {
			op.type = OP_TYPE_IRJMP
			op.reg = zydis.ZydisRegisterGetString(operand.mem.base)
		}
		if operand.mem.index != zydis.ZYDIS_REGISTER_NONE {
			op.type = OP_TYPE_UJMP
		}
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		op.type = OP_TYPE_RJMP
		op.reg = zydis.ZydisRegisterGetString(operand.reg.value)
		op.ptr = -1
	case zydis.ZYDIS_OPERAND_TYPE_POINTER:
		op.type = OP_TYPE_JMP
		op.jump = far_address(analysis, operand)
	case:
		op.type = OP_TYPE_UJMP
		op.ptr = -1
	}
}

@(private = "file")
describe_operation :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^X86_Instruction) {
	op.type, op.family = x86_operation_type(instruction.mnemonic)
	register_size: i64 = 4
	switch analysis.bits {
	case 16:
		register_size = 2
	case 64:
		register_size = 8
	}
	first, second := &instruction.operands[0], &instruction.operands[1]

	switch instruction.mnemonic {
	case zydis.ZYDIS_MNEMONIC_ADD, zydis.ZYDIS_MNEMONIC_SUB:
		describe_stack_change(op, instruction, instruction.mnemonic == zydis.ZYDIS_MNEMONIC_SUB)
		describe_destination(op, instruction, register_size)
		describe_source(op, instruction, register_size)
	case zydis.ZYDIS_MNEMONIC_MOV,
	     zydis.ZYDIS_MNEMONIC_MOVAPD,
	     zydis.ZYDIS_MNEMONIC_MOVAPS,
	     zydis.ZYDIS_MNEMONIC_MOVBE,
	     zydis.ZYDIS_MNEMONIC_MOVD,
	     zydis.ZYDIS_MNEMONIC_MOVDQ2Q,
	     zydis.ZYDIS_MNEMONIC_MOVHPD,
	     zydis.ZYDIS_MNEMONIC_MOVHPS,
	     zydis.ZYDIS_MNEMONIC_MOVLPD,
	     zydis.ZYDIS_MNEMONIC_MOVLPS,
	     zydis.ZYDIS_MNEMONIC_MOVQ,
	     zydis.ZYDIS_MNEMONIC_MOVSB,
	     zydis.ZYDIS_MNEMONIC_MOVSD,
	     zydis.ZYDIS_MNEMONIC_MOVSQ,
	     zydis.ZYDIS_MNEMONIC_MOVSS,
	     zydis.ZYDIS_MNEMONIC_MOVSW,
	     zydis.ZYDIS_MNEMONIC_MOVSX,
	     zydis.ZYDIS_MNEMONIC_MOVSXD,
	     zydis.ZYDIS_MNEMONIC_MOVUPS,
	     zydis.ZYDIS_MNEMONIC_MOVZX,
	     zydis.ZYDIS_MNEMONIC_XOR,
	     zydis.ZYDIS_MNEMONIC_OR,
	     zydis.ZYDIS_MNEMONIC_AND:
		describe_destination(op, instruction, register_size)
		describe_source(op, instruction, register_size)
	case zydis.ZYDIS_MNEMONIC_SHR, zydis.ZYDIS_MNEMONIC_SHRD, zydis.ZYDIS_MNEMONIC_SHRX:
		if x86_is_immediate(second) {
			op.val = x86_immediate(instruction, second)
		}
	case zydis.ZYDIS_MNEMONIC_CMP,
	     zydis.ZYDIS_MNEMONIC_CMPPD,
	     zydis.ZYDIS_MNEMONIC_CMPPS,
	     zydis.ZYDIS_MNEMONIC_CMPSB,
	     zydis.ZYDIS_MNEMONIC_CMPSD,
	     zydis.ZYDIS_MNEMONIC_CMPSQ,
	     zydis.ZYDIS_MNEMONIC_CMPSS,
	     zydis.ZYDIS_MNEMONIC_CMPSW,
	     zydis.ZYDIS_MNEMONIC_TEST:
		describe_comparison(op, instruction, register_size)
	case zydis.ZYDIS_MNEMONIC_LEA:
		describe_address(op, instruction, register_size)
	case zydis.ZYDIS_MNEMONIC_ENTER,
	     zydis.ZYDIS_MNEMONIC_PUSH,
	     zydis.ZYDIS_MNEMONIC_PUSHAD,
	     zydis.ZYDIS_MNEMONIC_PUSHF,
	     zydis.ZYDIS_MNEMONIC_PUSHFD,
	     zydis.ZYDIS_MNEMONIC_PUSHFQ:
		describe_push(op, instruction, register_size)
	case zydis.ZYDIS_MNEMONIC_LEAVE:
		// This is "mov rsp, rbp; pop rbp", which usually ends a function.
		op.stackop = .Reset
	case zydis.ZYDIS_MNEMONIC_POP,
	     zydis.ZYDIS_MNEMONIC_POPF,
	     zydis.ZYDIS_MNEMONIC_POPFD,
	     zydis.ZYDIS_MNEMONIC_POPFQ:
		op.stackop = .Inc
		op.stackptr = -register_size
	case zydis.ZYDIS_MNEMONIC_IRET,
	     zydis.ZYDIS_MNEMONIC_IRETD,
	     zydis.ZYDIS_MNEMONIC_IRETQ,
	     zydis.ZYDIS_MNEMONIC_POPAD,
	     zydis.ZYDIS_MNEMONIC_RET,
	     zydis.ZYDIS_MNEMONIC_SYSRET:
		op.stackop = .Inc
		op.stackptr = -register_size
		op.cycles = CYCLES_MEMORY + CYCLES_JUMP
	case zydis.ZYDIS_MNEMONIC_INC, zydis.ZYDIS_MNEMONIC_DEC, zydis.ZYDIS_MNEMONIC_INT1:
		op.val = 1
	case zydis.ZYDIS_MNEMONIC_INT:
		op.val = x86_immediate(instruction, first)
	case zydis.ZYDIS_MNEMONIC_INTO:
		// The interrupt depends on the overflow flag.
		op.type |= OP_TYPE_COND
	case zydis.ZYDIS_MNEMONIC_SYSCALL, zydis.ZYDIS_MNEMONIC_SYSENTER:
		op.cycles = CYCLES_JUMP
	case zydis.ZYDIS_MNEMONIC_CALL:
		describe_call(analysis, op, instruction)
	case zydis.ZYDIS_MNEMONIC_JMP:
		describe_jump(analysis, op, instruction)
	case zydis.ZYDIS_MNEMONIC_IN,
	     zydis.ZYDIS_MNEMONIC_INSB,
	     zydis.ZYDIS_MNEMONIC_INSD,
	     zydis.ZYDIS_MNEMONIC_INSW:
		op.type2 = 0
	case zydis.ZYDIS_MNEMONIC_OUT,
	     zydis.ZYDIS_MNEMONIC_OUTSB,
	     zydis.ZYDIS_MNEMONIC_OUTSD,
	     zydis.ZYDIS_MNEMONIC_OUTSW:
		op.type2 = 1
	case zydis.ZYDIS_MNEMONIC_IMUL:
		op.sign = true
	case:
		if op.type != OP_TYPE_CJMP {
			return
		}
		op.jump = near_address(analysis, instruction)
		op.fail = instruction.address + u64(op.size)
		op.cycles = CYCLES_JUMP
		switch instruction.mnemonic {
		case zydis.ZYDIS_MNEMONIC_JL,
		     zydis.ZYDIS_MNEMONIC_JLE,
		     zydis.ZYDIS_MNEMONIC_JNL,
		     zydis.ZYDIS_MNEMONIC_JNLE,
		     zydis.ZYDIS_MNEMONIC_JS:
			op.sign = true
		}
	}
}

@(private = "file")
direction :: proc "contextless" (type: u32, instruction: ^X86_Instruction) -> c.uint {
	switch type & OP_TYPE_MASK {
	case OP_TYPE_MOV:
		if x86_is_memory(&instruction.operands[0]) {
			return OP_DIR_WRITE
		}
		if x86_is_register(&instruction.operands[0]) && x86_is_memory(&instruction.operands[1]) {
			return OP_DIR_READ
		}
	case OP_TYPE_LEA:
		return OP_DIR_REF
	case OP_TYPE_CALL, OP_TYPE_JMP, OP_TYPE_UJMP, OP_TYPE_UCALL:
		return OP_DIR_EXEC
	}
	return 0
}

// The condition of a jump, or always if there is no name for it.
@(private = "file")
condition :: proc "contextless" (mnemonic: zydis.ZydisMnemonic) -> types.Condition {
	switch mnemonic {
	case zydis.ZYDIS_MNEMONIC_JZ:
		return .Eq
	case zydis.ZYDIS_MNEMONIC_JNZ:
		return .Ne
	case zydis.ZYDIS_MNEMONIC_JB, zydis.ZYDIS_MNEMONIC_JL:
		return .Lt
	case zydis.ZYDIS_MNEMONIC_JBE, zydis.ZYDIS_MNEMONIC_JLE:
		return .Le
	case zydis.ZYDIS_MNEMONIC_JNLE, zydis.ZYDIS_MNEMONIC_JNBE:
		return .Gt
	case zydis.ZYDIS_MNEMONIC_JNB:
		return .Ge
	}
	return .Al
}

// The bytes F2 and F3 are often a part of the opcode, a hint or ignored.
@(private = "file")
prefixes :: proc "contextless" (attributes: zydis.ZydisInstructionAttributes) -> (prefixes: c.uint) {
	if attributes & zydis.ZYDIS_ATTRIB_HAS_REPNE != 0 {
		prefixes |= OP_PREFIX_REPNE
	} else if attributes & (zydis.ZYDIS_ATTRIB_HAS_REP | zydis.ZYDIS_ATTRIB_HAS_REPE) != 0 {
		prefixes |= OP_PREFIX_REP
	}
	if attributes & zydis.ZYDIS_ATTRIB_HAS_LOCK != 0 {
		prefixes |= OP_PREFIX_LOCK
	}
	return
}

@(private = "file")
write_text :: proc "contextless" (output: cstring, instruction: ^X86_Instruction) {
	formatter: zydis.ZydisFormatter = ---
	zydis.ZydisFormatterInit(&formatter, zydis.ZYDIS_FORMATTER_STYLE_INTEL)
	zydis.ZydisFormatterFormatInstruction(
		&formatter,
		&instruction.decoded,
		raw_data(instruction.operands[:]),
		instruction.operand_count,
		output,
		MNEMONIC_SIZE,
		instruction.address,
		nil,
	)
}

x86_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	mode, width := x86_machine_mode(analysis.bits)
	instruction: X86_Instruction = ---
	if !x86_decode(mode, width, data, length, &instruction.decoded, &instruction.operands) {
		op.type = OP_TYPE_ILL
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return 0
	}
	instruction.address = address
	x86_convert_sizes(analysis, &instruction)

	op.mnemonic = cstring(util.calloc(MNEMONIC_SIZE, 1))
	if mask & OP_MASK_DISASM != 0 && op.mnemonic != nil {
		write_text(op.mnemonic, &instruction)
	}
	op.cycles = 1
	op.nopcode = c.int(instruction.raw.prefix_count) + c.int(instruction.opcode_map)
	op.size = c.int(instruction.length)
	op.id = c.int(instruction.mnemonic)
	op.cond = condition(instruction.mnemonic)
	op.prefix = prefixes(instruction.attributes)
	describe_operation(analysis, op, &instruction)
	if op.prefix & OP_PREFIX_LOCK != 0 {
		op.family = .Thread
	}
	if direction := direction(op.type, &instruction); direction != 0 {
		op.direction = direction
	}

	if mask & OP_MASK_ESIL != 0 {
		x86_write_esil(analysis, op, &instruction)
	}
	if mask & OP_MASK_VAL != 0 {
		x86_set_accesses(analysis, op, &instruction)
		x86_set_values(analysis, op, &instruction)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = x86_new_opex(&instruction, analysis.bits)
	}
	if mask & OP_MASK_IL != 0 {
		lifted := X86_Il_Instruction {
			structure = &instruction.decoded,
			operands  = raw_data(instruction.operands[:]),
			mnemonic  = instruction.mnemonic,
			size      = u8(op.size),
		}
		rz_x86_il_opcode(analysis, op, address + u64(op.size), &lifted)
	}
	return op.size
}
