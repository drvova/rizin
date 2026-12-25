// SPDX-FileCopyrightText: 2015-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2025 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Intel MCS-96 family.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
SIGNED_PREFIX :: 0xfe

@(private = "file")
SHLL :: 0x0d

@(private = "file")
Operand_Kind :: enum u8 {
	None,
	Register,
	Immediate,
	Memory,
}

@(private = "file")
Operand :: struct {
	kind:           Operand_Kind,
	// The digits of the immediate or of the displacement, 0 if there is none
	digits:         u8,
	// The register, which is the base of a memory operand
	register:       u8,
	is_incremented: bool,
	// The immediate or the displacement
	value:          i32,
}

@(private = "file")
Operands :: [3]Operand

// The low bits of the opcode, for the formats Two and Three
@(private = "file")
Addressing_Mode :: enum u8 {
	Register,
	Immediate,
	Indirect,
	Indexed,
}

@(private = "file")
get_model :: proc "contextless" (cpu: cstring) -> MCS96_Model {
	if !util.str_is_empty(cpu) {
		if util.strstr(cpu, "80296") != nil {
			return .M80296
		}
		if util.strstr(cpu, "80196") != nil {
			return .M80196
		}
	}
	return .M8096
}

// Returns 0 if the instruction is cut off, and -1 if the model does not have it.
@(private = "file")
get_size :: proc "contextless" (model: MCS96_Model, data: []u8) -> int {
	if len(data) == 0 {
		return 0
	}
	instruction := &MCS96_INSTRUCTIONS[data[0]]
	if model not_in instruction.models {
		return -1
	}
	start := 0
	if data[0] == SIGNED_PREFIX {
		if model == .M80296 {
			return -1
		}
		if len(data) < 2 {
			return 0
		}
		if signed := &MCS96_INSTRUCTIONS[data[1]]; signed.signed != nil {
			instruction = signed
			start = 1
		}
	}
	size := start + int(instruction.size)
	if instruction.is_long {
		if len(data) < start + 2 {
			return 0
		}
		size += int(data[start + 1] & 1)
	}
	return size if size <= len(data) else 0
}

// The names of the repeat instructions of the 80296, which are an `and` with
// the destination 4. The index is the third byte.
@(rodata, private = "file")
REPEAT := [0x40]cstring {
	0x00 = "rpt",
	0x10 = "rptnst",
	0x11 = "rptnh",
	0x12 = "rptgt",
	0x13 = "rptnc",
	0x14 = "rptnvt",
	0x15 = "rptnv",
	0x16 = "rptge",
	0x17 = "rptne",
	0x18 = "rptst",
	0x19 = "rpth",
	0x1a = "rptle",
	0x1b = "rptc",
	0x1c = "rptvt",
	0x1d = "rptv",
	0x1e = "rptlt",
	0x1f = "rpte",
	0x20 = "rpti",
	0x30 = "rptinst",
	0x31 = "rptinh",
	0x32 = "rptigt",
	0x33 = "rptinc",
	0x34 = "rptinvt",
	0x35 = "rptinv",
	0x36 = "rptige",
	0x37 = "rptine",
	0x38 = "rptist",
	0x39 = "rptih",
	0x3a = "rptile",
	0x3b = "rptic",
	0x3c = "rptivt",
	0x3d = "rptiv",
	0x3e = "rptilt",
	0x3f = "rptie",
}

// Returns nil if it is another instruction.
@(private = "file")
get_repeat :: proc "contextless" (model: MCS96_Model, code: []u8) -> cstring {
	if model == .M80296 && len(code) == 4 && code[0] == 0x40 && code[3] == 4 && code[2] < len(REPEAT) {
		return REPEAT[code[2]]
	}
	return nil
}

// code is one whole instruction.
@(private = "file")
get_mnemonic :: proc "contextless" (model: MCS96_Model, code: []u8) -> cstring {
	if repeat := get_repeat(model, code); repeat != nil {
		return repeat
	}
	if code[0] == SHLL && model == .M80296 {
		// The low bits of the operand select the instruction.
		switch code[2] & 3 {
		case 0:
			return "shll"
		case 1:
			return "mvac"
		case 3:
			return "msac"
		}
		return "invalid"
	}
	if code[0] == SIGNED_PREFIX && len(code) > 1 {
		return MCS96_INSTRUCTIONS[code[1]].signed
	}
	return MCS96_INSTRUCTIONS[code[0]].mnemonic
}

@(private = "file")
read_word :: #force_inline proc "contextless" (code: []u8, index: int) -> u16 {
	return u16(code[index]) | u16(code[index + 1]) << 8
}

@(private = "file")
read_long :: #force_inline proc "contextless" (code: []u8, index: int) -> i32 {
	return i32(read_word(code, index)) | i32(code[index + 2]) << 16
}

@(private = "file")
register_operand :: #force_inline proc "contextless" (register: u8) -> Operand {
	return {kind = .Register, register = register}
}

@(private = "file")
immediate_operand :: #force_inline proc "contextless" (value: i32, digits: u8) -> Operand {
	return {kind = .Immediate, digits = digits, value = value}
}

// A base register, which is even, and a displacement of 8 or 16 bits.
@(private = "file")
indexed_operand :: #force_inline proc "contextless" (code: []u8, is_long: bool) -> Operand {
	return {
		kind = .Memory,
		digits = 4 if is_long else 2,
		register = code[1] & 0xfe,
		value = i32(read_word(code, 2)) if is_long else i32(code[2]),
	}
}

@(private = "file")
decode_source :: proc "contextless" (code: []u8, size: int) -> Operand {
	switch Addressing_Mode(code[0] & 3) {
	case .Register:
		return register_operand(code[1])
	case .Immediate:
		return immediate_operand(i32(read_word(code, 1)), 4) if size == 3 else immediate_operand(i32(code[1]), 2)
	case .Indirect:
		return {kind = .Memory, register = code[1] & 0xfe, is_incremented = code[1] & 1 != 0}
	case .Indexed:
		return indexed_operand(code, size == 4)
	}
	return {}
}

// The distance of the jumps with 11 bits.
@(private = "file")
get_distance_11 :: #force_inline proc "contextless" (code: []u8) -> i32 {
	return i32(code[0] & 7) << 29 >> 21 | i32(code[1])
}

// The instructions with a prefix have no operands here.
@(private = "file")
decode_operands :: proc "contextless" (code: []u8) -> (operands: Operands) {
	last := code[len(code) - 1]
	switch MCS96_INSTRUCTIONS[code[0]].format {
	case .None:
	case .Register:
		operands[0] = register_operand(code[1])
	case .Registers:
		operands[0] = register_operand(code[2])
		operands[1] = register_operand(code[1])
	case .Two:
		operands[0] = register_operand(last)
		operands[1] = decode_source(code, len(code) - 1)
	case .Three:
		operands[0] = register_operand(last)
		operands[1] = register_operand(code[len(code) - 2])
		operands[2] = decode_source(code, len(code) - 2)
	case .Jump_11:
		operands[0] = immediate_operand(get_distance_11(code), 4)
	case .Bit_Jump:
		operands[0] = register_operand(code[1])
		operands[1] = immediate_operand(i32(code[0] & 7), 2)
		operands[2] = immediate_operand(i32(i8(code[2])), 4)
	case .Word:
		operands[0] = immediate_operand(i32(i16(read_word(code, 1))), 4)
	case .Long:
		operands[0] = immediate_operand(read_long(code, 1), 6)
	case .Table_Jump:
		operands[0] = register_operand(code[3])
		operands[1] = register_operand(code[1])
		operands[2] = immediate_operand(i32(code[2]), 2)
	case .Indexed:
		operands[0] = indexed_operand(code, len(code) == 4)
	case .Extended_Indexed:
		operands[0] = register_operand(last)
		operands[1] = {
			kind     = .Memory,
			digits   = 6,
			register = code[1],
			value    = read_long(code, 2),
		}
	}
	return
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, operand: Operand) {
	digits := c.int(operand.digits)
	value := operand.value
	if digits == 4 {
		value &= 0xffff
	}
	switch operand.kind {
	case .None:
	case .Register:
		util.rz_strbuf_appendf(text, " 0x%02x", c.int(operand.register))
	case .Immediate:
		util.rz_strbuf_appendf(text, " 0x%0*x", digits, value)
	case .Memory:
		if digits != 0 {
			util.rz_strbuf_appendf(text, " 0x%0*x[0x%02x]", digits, value, c.int(operand.register))
		} else {
			format: cstring = " [0x%02x]+" if operand.is_incremented else " [0x%02x]"
			util.rz_strbuf_appendf(text, format, c.int(operand.register))
		}
	}
}

@(private = "file")
initialize :: proc "c" (user: ^rawptr) -> c.bool {
	Pattern :: struct {
		type:    util.Asm_Token_Type,
		pattern: cstring,
	}
	patterns := [?]Pattern {
		{.Meta, "(\\[|\\])"},
		{.Operator, "(\\+)"},
		{.Number, "(0x[[:digit:]abcdef]+)"},
		{.Mnemonic, "([[:alpha:]]+)"},
		{.Separator, "([[:blank:]]+)"},
	}
	vector := util.rz_pvector_new(rz_asm_token_pattern_free)
	if vector == nil {
		return false
	}
	for pattern in patterns {
		token := (^Asm_Token_Pattern)(util.calloc(1, size_of(Asm_Token_Pattern)))
		if token == nil {
			util.rz_pvector_free(vector)
			return false
		}
		token.type = pattern.type
		token.pattern = util.rz_str_dup(pattern.pattern)
		util.rz_vector_push(&vector.v, &token)
	}
	rz_asm_compile_token_patterns(vector)
	user^ = vector
	return true
}

@(private = "file")
finish :: proc "c" (user: rawptr) -> c.bool {
	if user != nil {
		util.rz_pvector_free((^util.Pointer_Vector)(user))
	}
	return true
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length > 1 && data[0] == 0xff && data[1] == 0xff {
		return -1
	}
	if a.plugin_data == nil {
		return -1
	}
	model := get_model(a.cpu)
	size := get_size(model, data[:max(length, 0)])
	op.size = c.int(size)
	text := &op.buf_asm
	if size > 0 {
		code := data[:size]
		mnemonic := get_mnemonic(model, code)
		util.rz_strbuf_set(text, mnemonic)
		operands := decode_operands(code)
		if MCS96_INSTRUCTIONS[code[0]].format == .Table_Jump {
			// base index[mask]
			append_operand(text, operands[0])
			util.rz_strbuf_appendf(
				text,
				" 0x%02x[0x%02x]",
				c.int(operands[1].register),
				operands[2].value,
			)
		} else if mnemonic != "invalid" {
			for operand in operands {
				append_operand(text, operand)
			}
		}
	}
	op.asm_toks = rz_asm_tokenize_asm_regex(text, (^util.Pointer_Vector)(a.plugin_data))
	return op.size
}

@(private = "file")
describe_operands :: proc "contextless" (code: []u8) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	if opex == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	list := util.rz_structured_data_map_add_array(opex, "operands")
	for operand in decode_operands(code) {
		if operand.kind == .None {
			break
		}
		item := util.rz_structured_data_array_add_map(list)
		switch operand.kind {
		case .None:
		case .Register:
			util.rz_structured_data_map_add_string(item, "type", "reg")
			util.rz_structured_data_map_add_unsigned(item, "value", u64(operand.register), false)
		case .Immediate:
			util.rz_structured_data_map_add_string(item, "type", "imm")
			util.rz_structured_data_map_add_signed(item, "value", i64(operand.value))
		case .Memory:
			util.rz_structured_data_map_add_string(item, "type", "mem")
			util.rz_structured_data_map_add_unsigned(item, "value", u64(operand.register), false)
			if operand.value != 0 {
				util.rz_structured_data_map_add_signed(item, "disp", i64(operand.value))
			}
			if operand.is_incremented {
				util.rz_structured_data_map_add_boolean(item, "autoincrement", true)
			}
		}
	}
	return root
}

// The count is an immediate below 16, otherwise it is in a register.
@(private = "file")
set_shift_count :: proc "contextless" (op: ^Analysis_Op, count: u8) {
	if count < 16 {
		op.val = u64(count)
	} else {
		op.ptr = i64(count)
	}
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	model := get_model(rz_analysis_get_cpu(analysis))
	size := get_size(model, data[:max(length, 0)])
	if size <= 0 {
		return -1
	}
	code := data[:size]
	opcode := code[0]
	instruction := &MCS96_INSTRUCTIONS[opcode]
	op.size = c.int(size)
	op.addr = address
	op.nopcode = 1
	op.id = c.int(opcode)
	op.family = .Cpu
	op.type = instruction.type

	next := address + u64(size)
	switch opcode {
	case SHLL:
		if model == .M80296 && code[2] & 3 != 0 {
			op.type = OP_TYPE_ILL if code[2] & 3 == 2 else OP_TYPE_MOV
			break
		}
		op.sign = false
		set_shift_count(op, code[1])
	case 0x08, 0x09, 0x0a, 0x0c, 0x0e, 0x18, 0x19, 0x1a: // the other shifts
		op.sign = op.type == OP_TYPE_SAR
		set_shift_count(op, code[1])
	case 0x1c ..= 0x1f: // est
		if model == .M8096 {
			op.type = OP_TYPE_ILL
		}
	case 0x20 ..= 0x2f: // sjmp, scall
		op.id = c.int(opcode & 0xf8)
		op.val = u64(get_distance_11(code))
		op.jump = next + op.val
	case 0x30 ..= 0x3f: // jbc, jbs
		op.val = u64(i8(code[2]))
		op.jump = next + op.val
		op.fail = next
	case 0x40:
		if get_repeat(model, code) != nil {
			op.type = OP_TYPE_UNK
		}
	case 0xc0: // st
		op.ptr = i64(code[1])
	case 0xd0 ..= 0xdf, 0xe0, 0xe1: // conditional jumps, djnz
		op.jump = next + u64(i8(code[size - 1]))
		op.fail = next
	case 0xe7, 0xef: // ljmp, lcall
		op.val = u64(i16(read_word(code, 1)))
		op.jump = next + op.val
	case SIGNED_PREFIX:
		if size > 1 {
			op.type = MCS96_INSTRUCTIONS[code[1]].type
		}
	}

	switch op.type {
	case OP_TYPE_JMP, OP_TYPE_CJMP:
		op.eob = true
	case OP_TYPE_CALL:
		op.eob = true
		op.stackptr = -2
	case OP_TYPE_RET:
		op.eob = true
		op.stackptr = 2
	case OP_TYPE_PUSH:
		op.stackptr = -4 if opcode == 0xf4 else -2 // pusha
	case OP_TYPE_POP:
		op.stackptr = 4 if opcode == 0xf5 else 2 // popa
	}

	if instruction.width != 0 {
		#partial switch Addressing_Mode(opcode & 3) {
		case .Register:
			op.ptr = i64(code[1])
			op.refptr = c.int(instruction.width)
		case .Immediate:
			op.val = u64(read_word(code, 1)) if instruction.width == 2 else u64(code[1])
		}
	}

	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = util.rz_str_dup(get_mnemonic(model, code))
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = describe_operands(code)
	}
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 7 // with the prefix
	case .Data_Align:
		return 2
	}
	return -1
}

@(export)
rz_asm_plugin_mcs96: Asm_Plugin = {
	name        = "mcs96",
	desc        = "Intel MCS-96 disassembler",
	cpus        = "8096,80196,80296",
	arch        = "mcs96",
	license     = "LGPL3",
	author      = "condret",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	init        = initialize,
	fini        = finish,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_mcs96: Analysis_Plugin = {
	name            = "mcs96",
	desc            = "Intel MCS-96 analyzer",
	license         = "LGPL3",
	arch            = "mcs96",
	author          = "bubblepipe",
	bits            = 16,
	archinfo        = get_info,
	get_reg_profile = get_register_profile,
	op              = analyze,
}

@(private = "file")
REGISTER_PROFILE :: `=PC   pc
=SP   sp
=SR   psw
=A0   garbage
=A1   garbage
=A2   garbage
gpr   pc       .16  0   0
gpr   sp       .16  2   0
gpr   psw      .16  4   0
gpr   garbage  .16  6   0
gpr   garbage  .16  8   0
gpr   garbage  .16  10  0
`
