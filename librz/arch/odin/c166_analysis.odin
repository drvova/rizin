// SPDX-FileCopyrightText: 2023 Jairus Martin <frmdstryr@protonmail.com>
// SPDX-FileCopyrightText: 2025 Alexandru Aioanei <alex03aioanei@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Address of the general purpose registers after a reset, as in the register profile.
@(private = "file")
REGISTER_BANK :: 0xfc00

// The type of the operations which always have the same one. OP_TYPE_NULL leaves
// the type unset.
@(rodata, private = "file")
OPERATION_TYPES := #partial [C166_Operation]u32 {
	.Add ..= .Addcb = OP_TYPE_ADD,
	.Sub ..= .Subcb = OP_TYPE_SUB,
	.Mul ..= .Mulu = OP_TYPE_MUL,
	.Div ..= .Divlu = OP_TYPE_DIV,
	.And ..= .Andb = OP_TYPE_AND,
	.Or ..= .Orb = OP_TYPE_OR,
	.Xor ..= .Xorb = OP_TYPE_XOR,
	.Neg ..= .Negb = OP_TYPE_CPL,
	.Prior = OP_TYPE_LOAD,
	.Cmp ..= .Cmpi2 = OP_TYPE_CMP,
	.Shl = OP_TYPE_SHL,
	.Shr ..= .Ashr = OP_TYPE_SHR,
	.Rol = OP_TYPE_ROL,
	.Ror = OP_TYPE_ROR,
	.Mov ..= .Movbz = OP_TYPE_MOV,
	.Bmov ..= .Bmovn = OP_TYPE_MOV,
	.Bcmp = OP_TYPE_CMP,
	.Band = OP_TYPE_AND,
	.Bor = OP_TYPE_OR,
	.Bxor = OP_TYPE_XOR,
	.Bclr ..= .Bfldh = OP_TYPE_STORE,
	.Jmps = OP_TYPE_JMP,
	.Jb ..= .Jnbs = OP_TYPE_CJMP,
	.Callr ..= .Calls = OP_TYPE_CALL,
	.Pcall = OP_TYPE_UCALL,
	.Calli = OP_TYPE_IRCALL,
	.Trap = OP_TYPE_TRAP,
	.Ret ..= .Reti = OP_TYPE_RET,
	.Push = OP_TYPE_PUSH,
	.Pop = OP_TYPE_POP,
	.Scxt = OP_TYPE_PUSH,
	.Nop = OP_TYPE_NOP,
	.Atomic ..= .Stallew = OP_TYPE_UNK,
	.Mac_Move = OP_TYPE_MOV,
	.Mac_Store = OP_TYPE_STORE,
}

@(private = "file")
get_register :: proc "contextless" (analysis: ^Analysis, name: cstring) -> ^regs.Item {
	return regs.rz_reg_get(analysis.reg, name, c.int(regs.Register_Type.Gpr))
}

@(private = "file")
get_register_at :: proc "contextless" (analysis: ^Analysis, address: u16) -> ^regs.Item {
	return regs.rz_reg_get_at(analysis.reg, c.int(regs.Register_Type.Gpr), 16, c.int(address))
}

@(private = "file")
read_register :: proc "contextless" (analysis: ^Analysis, name: cstring) -> u64 {
	value := regs.rz_reg_get_value(analysis.reg, get_register(analysis, name))
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "`%s` reg value: 0x%08llx\n", name, value)
	}
	return value
}

@(private = "file")
write_register :: proc "contextless" (analysis: ^Analysis, name: cstring, value: u64) -> bool {
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "`%s` reg new value: 0x%08llx\n", name, value)
	}
	if !regs.rz_reg_set_value(analysis.reg, get_register(analysis, name), value) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Error setting reg `%s` value `%llu`\n", name, value)
		return false
	}
	return true
}

// If the CSP is not used, the SGTDIS bit of CPUCON1 is set.
@(private = "file")
is_segmented :: proc "contextless" (analysis: ^Analysis) -> bool {
	return u8(read_register(analysis, "SGTDIS")) == 0
}

@(private = "file")
add_mmio :: proc "contextless" (op: ^Analysis_Op, address: u16) {
	op.mmios[op.mmios_count] = u64(address)
	op.mmios_count += 1
}

@(private = "file")
new_gpr_value :: proc "contextless" (analysis: ^Analysis, index: u8, is_byte: bool) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	value.type = .Reg
	value.reg = get_register(analysis, C166_BYTE_REGISTERS[index] if is_byte else C166_WORD_REGISTERS[index])
	value.base = REGISTER_BANK + (1 if is_byte else 2) * u64(index)
	return value
}

// The operand `reg`. The address of a special function register is also an MMIO.
@(private = "file")
new_reg_value :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	instruction: ^C166_Instruction,
) -> ^Analysis_Value {
	reg := instruction.bytes[1]
	if c166_is_gpr(reg) {
		return new_gpr_value(analysis, c166_low(reg), c166_is_byte_operation(instruction.operation))
	}
	address := c166_reg_address(instruction.extension, reg)
	value := rz_analysis_value_new()
	value.type = .Reg
	value.base = u64(address)
	value.reg = get_register_at(analysis, address)
	add_mmio(op, address)
	return value
}

@(private = "file")
new_memory_value :: proc "contextless" (analysis: ^Analysis, instruction: ^C166_Instruction) -> ^Analysis_Value {
	@(rodata, static)
	DATA_PAGE_POINTERS := [4]cstring{"DPP0", "DPP1", "DPP2", "DPP3"}
	address := c166_word(instruction)
	page_offset := u64(address & 0x3fff)
	extension := &instruction.extension
	value := rz_analysis_value_new()
	value.type = .Mem
	switch extension.mode {
	case .Segment:
		value.base = u64(extension.value) << 16 | u64(address)
	case .Page:
		value.base = u64(extension.value) << 14 | page_offset
	case .Segment_Register:
		value.reg = get_register(analysis, C166_WORD_REGISTERS[extension.value])
		value.base = u64(address)
	case .Page_Register:
		value.reg = get_register(analysis, C166_WORD_REGISTERS[extension.value])
		value.base = page_offset
	case .None, .Atomic:
		value.reg = get_register(analysis, DATA_PAGE_POINTERS[address >> 14])
		value.base = page_offset
	}
	return value
}

@(private = "file")
new_immediate_value :: proc "contextless" (data: u16, is_absolute: bool) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	value.type = .Imm
	value.imm = i64(data)
	value.absolute = c.int(is_absolute)
	return value
}

// The operand `#data16`, or `#data8` in the lower byte.
@(private = "file")
immediate_data :: proc "contextless" (instruction: ^C166_Instruction) -> u16 {
	if c166_is_byte_operation(instruction.operation) {
		return u16(instruction.bytes[2])
	}
	return c166_word(instruction)
}

// The operand `bitoff`. The address of a word in memory is also an MMIO.
@(private = "file")
new_bit_value :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	instruction: ^C166_Instruction,
	short_address: u8,
) -> ^Analysis_Value {
	if c166_is_gpr(short_address) {
		return new_gpr_value(analysis, c166_low(short_address), false)
	}
	address := c166_bit_address(instruction.extension, short_address)
	value := rz_analysis_value_new()
	value.type = .Mem
	value.base = u64(address)
	value.reg = get_register_at(analysis, address)
	add_mmio(op, address)
	return value
}

@(private = "file")
set_near_target :: proc "contextless" (op: ^Analysis_Op, instruction: ^C166_Instruction) {
	// Branches to odd addresses are not possible
	target := op.addr & 0xff0000 | u64(c166_word(instruction) & 0xfffe)
	op.disp = target
	op.jump = target
	op.ptr = i64(target)
	op.fail = op.addr + u64(op.size)
}

@(private = "file")
set_far_target :: proc "contextless" (op: ^Analysis_Op, instruction: ^C166_Instruction) {
	target := u64(instruction.bytes[1]) << 16 | u64(c166_word(instruction))
	op.jump = target
	op.ptr = i64(target)
	op.fail = op.addr + u64(op.size)
	op.eob = true
}

// A positive size is the number of bytes which the instruction pushes.
@(private = "file")
set_stack_change :: proc "contextless" (op: ^Analysis_Op, kind: Analysis_Stack_Op, size: i64) {
	op.stackop = kind
	op.stackptr = size
}

@(private = "file")
set_branch :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^C166_Instruction) {
	next := op.addr + u64(op.size)
	op.eob = true
	#partial switch instruction.operation {
	case .Trap:
		op.fail = next
		set_stack_change(op, .Dec, 6 if is_segmented(analysis) else 4)
	case .Jb, .Jbc, .Jnb, .Jnbs:
		is_taken_if_set := instruction.operation == .Jb || instruction.operation == .Jbc
		op.cond = .Eq if is_taken_if_set else .Ne
		op.jump = c166_relative_target(instruction, op.addr)
		op.ptr = i64(op.jump)
		op.fail = next
		op.src[0] = new_bit_value(analysis, op, instruction, instruction.bytes[1])
	case .Jmpi:
		op.cond = c166_condition_type(instruction.condition)
		if op.cond == .Al {
			op.type = OP_TYPE_RJMP
		} else {
			op.type = OP_TYPE_UCJMP
			op.fail = next
		}
		op.ireg = C166_WORD_REGISTERS[c166_low(instruction.bytes[1])]
	case .Jmpr:
		op.cond = c166_condition_type(instruction.condition)
		op.type = OP_TYPE_JMP if op.cond == .Al else OP_TYPE_CJMP
		op.jump = c166_relative_target(instruction, op.addr)
		write_register(analysis, "IP", op.jump)
		op.fail = next
	case .Jmpa:
		op.cond = c166_condition_type(instruction.condition)
		op.type = OP_TYPE_JMP if op.cond == .Al else OP_TYPE_CJMP
		set_near_target(op, instruction)
	case .Jmps:
		segment := instruction.bytes[1]
		if is_segmented(analysis) && !write_register(analysis, "CSP", u64(segment)) {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Error setting reg value\n")
		}
		set_far_target(op, instruction)
		op.src[0] = new_immediate_value(u16(segment), false)
		op.src[1] = new_immediate_value(c166_word(instruction), false)
	case .Calla:
		op.cond = c166_condition_type(instruction.condition)
		if op.cond == .Al {
			op.type = OP_TYPE_CALL
			set_stack_change(op, .Dec, 2)
		} else {
			op.type = OP_TYPE_CCALL
		}
		set_near_target(op, instruction)
	case .Calli:
		op.cond = c166_condition_type(instruction.condition)
		op.reg = C166_WORD_REGISTERS[c166_low(instruction.bytes[1])]
		op.fail = next
	case .Callr:
		op.jump = c166_relative_target(instruction, op.addr)
		op.fail = next
		set_stack_change(op, .Dec, 2)
	case .Calls:
		set_far_target(op, instruction)
		set_stack_change(op, .Dec, 4)
	case .Pcall:
		set_near_target(op, instruction)
		set_stack_change(op, .Dec, 4)
	case .Ret:
		set_stack_change(op, .Inc, -2)
	case .Rets:
		set_stack_change(op, .Inc, -4)
	case .Retp:
		set_stack_change(op, .Inc, -4)
		op.dst = new_reg_value(analysis, op, instruction)
	case .Reti:
		set_stack_change(op, .Inc, -6)
	}
}

// The values of the instructions with a short address of a register and a long
// address, or data.
@(private = "file")
set_reg_operands :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^C166_Instruction) {
	reg := instruction.bytes[1]
	data_page_pointer := c166_dpp_address(c166_word(instruction))
	#partial switch instruction.format {
	case .Reg_Memory:
		#partial switch instruction.operation {
		case .Mov, .Movb:
			op.dst = new_reg_value(analysis, op, instruction)
			op.src[0] = new_memory_value(analysis, instruction)
			add_mmio(op, data_page_pointer)
		case .Add, .Addb, .Addc, .Addcb:
			op.src[0] = new_memory_value(analysis, instruction)
			op.src[1] = new_reg_value(analysis, op, instruction)
			add_mmio(op, data_page_pointer)
		case .Or, .Orb, .Xor, .Xorb, .Scxt:
			op.src[0] = new_reg_value(analysis, op, instruction)
			op.src[1] = new_memory_value(analysis, instruction)
			add_mmio(op, data_page_pointer)
		}
	case .Memory_Reg:
		#partial switch instruction.operation {
		case .Mov, .Movb, .Movbs, .Movbz:
			op.dst = new_memory_value(analysis, instruction)
			add_mmio(op, data_page_pointer)
			op.src[0] = new_reg_value(analysis, op, instruction)
		case .Add, .Addb, .Addc, .Addcb, .Or, .Orb, .Xor, .Xorb:
			op.src[0] = new_reg_value(analysis, op, instruction)
			op.src[1] = new_memory_value(analysis, instruction)
			add_mmio(op, data_page_pointer)
		}
	case .Reg_Data:
		data := immediate_data(instruction)
		#partial switch instruction.operation {
		case .Mov, .Movb:
			op.dst = new_reg_value(analysis, op, instruction)
			op.src[0] = new_immediate_value(data, true)
			if !c166_is_gpr(reg) {
				op.ptr = i64(op.dst.base)
			}
		case .Add, .Addc:
			if c166_is_gpr(reg) {
				op.reg = C166_WORD_REGISTERS[c166_low(reg)]
			} else {
				add_mmio(op, c166_reg_address(instruction.extension, reg))
			}
			op.val = u64(data)
		case .Addb, .Addcb:
			if c166_is_gpr(reg) {
				op.reg = C166_BYTE_REGISTERS[c166_low(reg)]
			}
			op.val = u64(data)
		case .And, .Or, .Orb:
			op.src[0] = new_reg_value(analysis, op, instruction)
			op.src[1] = new_immediate_value(data, true)
		case .Scxt:
			op.src[0] = new_reg_value(analysis, op, instruction)
			op.val = u64(data)
		}
	}
}

@(private = "file")
set_operands :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^C166_Instruction) {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	is_byte := c166_is_byte_operation(instruction.operation)
	#partial switch instruction.format {
	case .Gpr_Gpr:
		if instruction.operation == .Movb || instruction.operation == .Prior {
			return
		}
		op.dst = new_gpr_value(analysis, n, is_byte)
		op.src[0] = new_gpr_value(analysis, m, is_byte)
	case .Gpr_Short:
		if instruction.operation == .Cmp || instruction.operation == .Cmpb {
			op.reg = C166_BYTE_REGISTERS[n] if is_byte else C166_WORD_REGISTERS[n]
			return
		}
		op.dst = new_gpr_value(analysis, n, is_byte)
		if m < 8 {
			op.src[0] = new_immediate_value(u16(m), true)
		} else {
			op.src[0] = new_gpr_value(analysis, m & 3, false)
			op.src[0].memref = 1 if is_byte else 2
		}
	case .Gpr:
		#partial switch instruction.operation {
		case .Neg, .Negb:
			op.dst = new_gpr_value(analysis, n, is_byte)
		case .Cpl:
			op.reg = C166_WORD_REGISTERS[n]
		case .Cplb:
			op.reg = C166_BYTE_REGISTERS[n]
		}
	case .Gpr_Data4, .Gpr_Data16, .Gpr_Memory:
		#partial switch instruction.operation {
		case .Cmpd1, .Cmpd2, .Cmpi1, .Cmpi2:
			op.reg = C166_WORD_REGISTERS[m]
			if instruction.format == .Gpr_Memory {
				add_mmio(op, c166_dpp_address(c166_word(instruction)))
			}
		}
	case .Memory_Indirect:
		op.dst = new_memory_value(analysis, instruction)
		add_mmio(op, c166_dpp_address(c166_word(instruction)))
	case .Indirect_Memory:
		op.src[0] = new_memory_value(analysis, instruction)
		add_mmio(op, c166_dpp_address(c166_word(instruction)))
	case .Reg_Memory, .Memory_Reg, .Reg_Data:
		set_reg_operands(analysis, op, instruction)
	case .Bit:
		op.dst = new_bit_value(analysis, op, instruction, operand)
	case .Bit_Field:
		op.dst = new_bit_value(analysis, op, instruction, operand)
		if !c166_is_gpr(operand) {
			op.ptr = i64(op.dst.base)
		}
	case .Bit_Bit:
		#partial switch instruction.operation {
		case .Bmov, .Bmovn:
			op.dst = new_bit_value(analysis, op, instruction, instruction.bytes[2])
			op.src[0] = new_bit_value(analysis, op, instruction, operand)
		case .Bxor:
			op.src[0] = new_bit_value(analysis, op, instruction, instruction.bytes[2])
			op.src[1] = new_bit_value(analysis, op, instruction, operand)
		}
	}
	#partial switch instruction.operation {
	case .Push:
		set_stack_change(op, .Inc, 2)
	case .Pop:
		set_stack_change(op, .Inc, -2)
	case .Scxt:
		set_stack_change(op, .Inc, 2)
		op.eob = true
	case .Mac_Store:
		add_mmio(op, c166_decode_mac_register(instruction))
	}
}

@(private = "file")
is_branch :: proc "contextless" (operation: C166_Operation) -> bool {
	return operation >= .Jmpr && operation <= .Reti
}

@(private = "file")
set_mnemonic :: proc "contextless" (op: ^Analysis_Op, instruction: ^C166_Instruction) {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	c166_print(&text, instruction)
	op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
}

c166_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if analysis == nil || op == nil || data == nil || length < 1 {
		return -1
	}
	if analysis.big_endian != 0 {
		util.rz_log(#procedure, #file, #line, .Fatal, nil, "Analysis big_endian for C16x cannot be big endian")
		return -1
	}
	if analysis.pcalign == 0 {
		analysis.pcalign = 2
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Analysis pcalign equals 0. Setting to %d",
			analysis.pcalign,
		)
	}
	state := (^C166_State)(analysis.plugin_data)
	if state == nil {
		util.rz_log(#procedure, #file, #line, .Fatal, nil, "C166State was NULL.")
		return -1
	}
	code := data[:length]
	op.addr = address
	op.id = c.int(code[0])

	if len(code) >= 2 && C166_OPCODES[code[0]].operation == .Unused {
		op.family = .Unknown
		op.type = OP_TYPE_ILL
		op.nopcode = 1
		op.cycles = 1
		op.size = 2
		op.eob = true
		op.mnemonic = util.rz_str_newf(".word 0x%02x%02x", c.int(code[0]), c.int(code[1]))
		return op.size
	}

	instruction, ok := c166_decode(state, u32(address), code)
	if !ok {
		size := c166_instruction_size(code[0])
		op.type = OP_TYPE_ILL
		op.mnemonic = util.rz_str_dup("invalid")
		op.eob = true
		op.size = size if int(size) <= len(code) else -1
		return op.size
	}
	op.size = instruction.size
	if type := OPERATION_TYPES[instruction.operation]; type != OP_TYPE_NULL {
		op.type = type
	}
	if is_branch(instruction.operation) {
		set_branch(analysis, op, &instruction)
	} else {
		set_operands(analysis, op, &instruction)
	}
	if mask & OP_MASK_DISASM != 0 {
		set_mnemonic(op, &instruction)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = c166_lift(&instruction, address)
	}
	c166_advance_extension(state, instruction.address)
	return op.size
}
