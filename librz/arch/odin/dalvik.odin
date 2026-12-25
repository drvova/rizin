// SPDX-FileCopyrightText: 2021-2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2009-2019 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 h4ng3r
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the bytecode of the Dalvik virtual machine of Android.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The first word of the tables which belong to an instruction. They are
// disassembled like an instruction, because they are between the others.
@(private = "file")
PACKED_SWITCH :: 0x100

@(private = "file")
SPARSE_SWITCH :: 0x200

@(private = "file")
ARRAY_DATA :: 0x300

@(private = "file")
read :: #force_inline proc "contextless" ($T: typeid, data: [^]u8, offset: int = 0) -> T {
	return intrinsics.unaligned_load((^T)(data[offset:]))
}

// Returns the size without the entries of the table, 0 if it is a nop and -1 if
// it is cut off.
@(private = "file")
disassemble_payload :: proc "contextless" (op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	kind := read(u16le, data)
	if kind != PACKED_SWITCH && kind != SPARSE_SWITCH && kind != ARRAY_DATA {
		return 0
	}
	header_size: c.int = 4 if kind == SPARSE_SWITCH else 8
	if length < header_size {
		rz_asm_op_set_asm(op, "invalid")
		return -1
	}
	count := c.int(read(u16le, data, 2))
	payload: u64
	switch kind {
	case PACKED_SWITCH:
		// The first key, and the distances
		rz_asm_op_setf_asm(op, "packed-switch-payload %d, %d", count, i32(read(i32le, data, 4)))
		payload = u64(count) * 4
	case SPARSE_SWITCH:
		// All keys, and the distances
		rz_asm_op_setf_asm(op, "sparse-switch-payload %d", count)
		payload = u64(count) * 8
	case ARRAY_DATA:
		// count is the size of an element. The data ends with a whole word.
		elements := u32(read(u32le, data, 4))
		rz_asm_op_setf_asm(op, "fill-array-data-payload %d, %u", count, elements)
		payload = (u64(count) * u64(elements) + 1) &~ 1
		if payload > u64(max(i32) - header_size) {
			rz_asm_op_set_asm(op, "invalid")
			return -1
		}
	}
	op.payload = c.int(payload)
	op.size = header_size + op.payload
	return header_size
}

@(private = "file")
get_offset :: #force_inline proc "contextless" (bind: ^$T, type: rune, index: u32) -> u64 {
	if bind.bin == nil || bind.get_offset == nil {
		return max(u64)
	}
	return bind.get_offset(bind.bin, c.int(type), c.int(index))
}

@(private = "file")
Registers :: struct {
	numbers: [5]c.int,
	count:   int,
}

// The registers of the instructions with a list: the first four are the nibbles
// of the third word.
@(private = "file")
get_registers :: proc "contextless" (data: [^]u8) -> Registers {
	word := c.int(read(u16le, data, 4))
	count := int(data[1] >> 4)
	return {
		{word & 15, word >> 4 & 15, word >> 8 & 15, word >> 12, c.int(data[1] & 15)},
		count if count <= 5 else 0,
	}
}

@(private = "file")
append_list :: proc "contextless" (text: ^util.String_Buffer, registers: Registers) {
	registers := registers
	util.rz_strbuf_append(text, " {")
	for number, i in registers.numbers[:registers.count] {
		util.rz_strbuf_appendf(text, ", v%i" if i > 0 else "v%i", number)
	}
	util.rz_strbuf_append(text, "}")
}

@(private = "file")
append_range :: proc "contextless" (text: ^util.String_Buffer, data: [^]u8) {
	first := c.int(read(u16le, data, 4))
	util.rz_strbuf_appendf(text, " {v%i..v%i}", first, first + c.int(data[1]) - 1)
}

// Append the name of the item index of the table type, or fallback.
@(private = "file")
append_name :: proc "contextless" (
	a: ^Asm,
	text: ^util.String_Buffer,
	type: rune,
	fallback: cstring,
	index: c.int,
) {
	name: cstring
	if a.binb.bin != nil && a.binb.get_name != nil {
		name = a.binb.get_name(a.binb.bin, c.int(type), index)
	}
	if !util.str_is_empty(name) {
		util.rz_strbuf_append(text, ", ")
		util.rz_strbuf_append(text, name)
	} else {
		util.rz_strbuf_appendf(text, ", %s+%i", fallback, index)
	}
	util.free(rawptr(name))
}

@(private = "file")
append_item :: proc "contextless" (a: ^Asm, text: ^util.String_Buffer, opcode: u8, index: c.int) {
	switch opcode {
	case 0x1c, 0x1f, 0x20, 0x22 ..= 0x25:
		append_name(a, text, 'c', "class", index)
	case 0x6e ..= 0x78, 0xf0:
		append_name(a, text, 'm', "method", index)
	case 0xfc, 0xfd:
		append_name(a, text, 's', "call_site", index)
	case:
		append_name(a, text, 'f', "field", index)
	}
}

@(private = "file")
append_target :: proc "contextless" (a: ^Asm, text: ^util.String_Buffer, distance: i64) {
	util.rz_strbuf_appendf(text, " 0x%08llx", a.pc + u64(distance) * 2)
}

@(private = "file")
append_operands :: proc "contextless" (a: ^Asm, text: ^util.String_Buffer, data: [^]u8) {
	opcode := data[0]
	instruction := &DALVIK_INSTRUCTIONS[opcode]
	byte := c.int(data[1])
	low, high := byte & 15, byte >> 4
	// The second word of the instruction, if it has one
	word: c.int
	if instruction.size > 2 {
		word = c.int(read(u16le, data, 2))
	}

	// Where the registers are the same, write them first.
	#partial switch instruction.format {
	case .Registers, .Registers_Constant_16, .Registers_Jump, .Registers_Item, .Registers_Offset:
		util.rz_strbuf_appendf(text, " v%i, v%i", low, high)
	case .Register, .Register_Jump, .Register_Payload, .Register_Item, .Register_String, .Thing:
		util.rz_strbuf_appendf(text, " v%i", byte)
	case .List_Item, .List_Inline, .List_Virtual:
		append_list(text, get_registers(data))
	case .Range_Item, .Range_Inline, .Range_Virtual, .Range_Prototype:
		append_range(text, data)
	}

	switch instruction.format {
	case .Unused, .None, .Register, .Registers:
	case .Register_Constant:
		util.rz_strbuf_appendf(text, " v%i, %#x", low, high)
	case .Registers_16:
		util.rz_strbuf_appendf(text, " v%i, v%i", byte, word)
	case .Registers_16_16:
		util.rz_strbuf_appendf(text, " v%i, v%i", word, c.int(read(u16le, data, 4)))
	case .Three_Registers:
		util.rz_strbuf_appendf(text, " v%i, v%i, v%i", byte, c.int(data[2]), c.int(data[3]))
	case .Registers_Constant_8:
		util.rz_strbuf_appendf(text, " v%i, v%i, %#x", byte, c.int(data[2]), c.int(data[3]))
	case .Registers_Constant_16:
		util.rz_strbuf_appendf(text, ", %#x", word)
	case .Register_Constant_16:
		util.rz_strbuf_appendf(text, " v%i, %#04x", byte, word)
	case .Register_Constant_32, .Register_Constant_High:
		constant := u32(word) << 16 if instruction.format == .Register_Constant_High else u32(read(u32le, data, 2))
		if opcode == 0x17 || opcode == 0x19 { // const-wide/32, const-wide/high16
			util.rz_strbuf_appendf(text, " v%i:v%i, 0x%08x", byte, byte + 1, constant)
		} else {
			util.rz_strbuf_appendf(text, " v%i, 0x%08x", byte, constant)
		}
	case .Register_Constant_64:
		util.rz_strbuf_appendf(text, " v%i:v%i, 0x%llx", byte, byte + 1, u64(read(u64le, data, 2)))
	case .Jump:
		append_target(a, text, i64(i8(byte)))
	case .Jump_16:
		append_target(a, text, i64(i16(word)))
	case .Jump_32:
		append_target(a, text, i64(read(i32le, data, 2)))
	case .Register_Jump, .Registers_Jump:
		util.rz_strbuf_append(text, ",")
		append_target(a, text, i64(i16(word)))
	case .Register_Payload:
		util.rz_strbuf_append(text, ",")
		append_target(a, text, i64(read(i32le, data, 2)))
	case .Thing:
		if offset := get_offset(&a.binb, 't', u32(word)); offset != max(u64) {
			util.rz_strbuf_appendf(text, ", 0x%llx", offset)
		} else {
			util.rz_strbuf_appendf(text, ", thing+%i", word)
		}
	case .Register_Item, .Registers_Item, .List_Item, .Range_Item:
		if opcode == 0x1a { // const-string
			append_string(a, text, u32(word))
		} else {
			append_item(a, text, opcode, word)
		}
	case .Register_String:
		append_string(a, text, u32(read(u32le, data, 2)))
	case .Registers_Offset:
		if offset := get_offset(&a.binb, 'o', u32(word)); offset != max(u64) {
			util.rz_strbuf_appendf(text, ", [0x%llx]", offset)
		} else {
			util.rz_strbuf_appendf(text, ", [obj+%04x]", word)
		}
	case .List_Inline, .Range_Inline:
		// The index in the table of the inlined methods, which has no names
		util.rz_strbuf_appendf(text, ", method+%i", word)
	case .List_Virtual, .Range_Virtual:
		util.rz_strbuf_appendf(text, ", [%04x]", word)
	case .List_Prototype, .Range_Prototype:
		if instruction.format == .List_Prototype {
			registers := get_registers(data)
			if registers.count > 0 {
				append_list(text, registers)
			} else {
				util.rz_strbuf_appendf(text, " %d", registers.numbers[0])
			}
		}
		append_name(a, text, 'm', "method", word)
		append_name(a, text, 'p', "proto", c.int(read(u16le, data, 6)))
	}
}

@(private = "file")
append_string :: proc "contextless" (a: ^Asm, text: ^util.String_Buffer, index: u32) {
	if offset := get_offset(&a.binb, 's', index); offset != max(u64) {
		util.rz_strbuf_appendf(text, ", 0x%llx", offset)
	} else {
		util.rz_strbuf_appendf(text, ", string+%u", index)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(a != nil && op != nil && data != nil && length > 0) {
		return -1
	}
	if data[0] == 0 {
		if length < 2 {
			return -1
		}
		if size := disassemble_payload(op, data, length); size != 0 {
			return size
		}
	}
	instruction := &DALVIK_INSTRUCTIONS[data[0]]
	op.payload = 0
	op.size = min(c.int(instruction.size), length)
	if c.int(instruction.size) > length || instruction.format == .Unused {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		return op.size
	}
	util.rz_strbuf_set(&op.buf_asm, instruction.mnemonic)
	append_operands(a, &op.buf_asm, data)
	return op.size
}

// Only the opcode is supported, the operands are 0.
@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	for &instruction, opcode in DALVIK_INSTRUCTIONS {
		if instruction.format != .Unused && instruction.mnemonic == text {
			bytes := [10]u8 {
				0 = u8(opcode),
			}
			op.size = c.int(instruction.size)
			util.rz_strbuf_setbin(&op.buf, raw_data(&bytes), c.size_t(op.size))
			return op.size
		}
	}
	return 0
}

// The callback of the analysis fills gaps, but a gap cannot be a case.
// Therefore it is only used without IO.
@(private = "file")
read_payload :: proc "contextless" (analysis: ^Analysis, address: u64, data: [^]u8, length: c.int) -> bool {
	io := &analysis.iob
	if io.nread_at != nil {
		return io.nread_at(io.io, address, data, c.size_t(length)) == length
	}
	return analysis.cb.read_at != nil && bool(analysis.cb.read_at(analysis, address, data, length))
}

// The distances in the table are relative to the instruction at address.
// Returns nil if the table is not whole or has no cases.
@(private = "file")
parse_switch :: proc "contextless" (
	analysis: ^Analysis,
	address, payload_address, default: u64,
	is_packed: bool,
) -> ^Analysis_Switch_Op {
	header: [8]u8
	header_size: c.int = 8 if is_packed else 4
	if !read_payload(analysis, payload_address, raw_data(&header), header_size) {
		return nil
	}
	if read(u16le, raw_data(&header)) != (PACKED_SWITCH if is_packed else SPARSE_SWITCH) {
		return nil
	}
	count := int(read(u16le, raw_data(&header), 2))
	first_key := i64(read(i32le, raw_data(&header), 4))
	if count == 0 || (is_packed && first_key + i64(count) - 1 > i64(max(i32))) {
		return nil
	}
	// The table of a sparse switch starts with the keys.
	keys := 0 if is_packed else count
	table_size := (keys + count) * 4
	table := ([^]u8)(util.malloc(c.size_t(table_size)))
	if table == nil {
		return nil
	}
	defer util.free(table)
	if !read_payload(analysis, payload_address + u64(header_size), table, c.int(table_size)) {
		return nil
	}
	last_key := first_key + i64(count) - 1
	if !is_packed {
		first_key = i64(read(i32le, table))
		last_key = i64(read(i32le, table, (count - 1) * 4))
	}
	switch_op := rz_analysis_switch_op_new(address, u64(first_key), u64(last_key), default)
	if switch_op == nil {
		return nil
	}
	for i in 0 ..< count {
		key := first_key + i64(i) if is_packed else i64(read(i32le, table, i * 4))
		distance := i64(read(i32le, table, (keys + i) * 4))
		if rz_analysis_switch_op_add_case(switch_op, address, u64(key), address + u64(distance) * 2) == nil {
			rz_analysis_switch_op_free(switch_op)
			return nil
		}
	}
	return switch_op
}

@(private = "file")
is_float :: proc "contextless" (opcode: u8) -> bool {
	switch opcode {
	case 0x82, 0x83, 0x85 ..= 0x8c:
		return true
	case 0x90 ..= 0xcf:
		// 11 operations for int and long, and 5 for float and double. The same
		// follow with the suffix /2addr.
		return opcode & 31 >= 6 && opcode & 31 < 16
	}
	return false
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
	size := c.int(DALVIK_INSTRUCTIONS[data[0]].size) if length > 0 else 1
	if size > length {
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return -1
	}
	opcode := data[0]
	instruction := &DALVIK_INSTRUCTIONS[opcode]
	op.size = size
	op.nopcode = 1
	op.id = c.int(opcode)
	op.type = instruction.type
	if is_float(opcode) {
		op.family = .Fpu
	}

	word: u16
	dword: u32
	if size > 2 {
		word = u16(read(u16le, data, 2))
	}
	if size > 4 {
		dword = u32(read(u32le, data, 2))
	}
	next := address + u64(size)
	#partial switch instruction.format {
	case .Jump:
		op.jump = address + u64(i8(data[1])) * 2
	case .Jump_16:
		op.jump = address + u64(i16(word)) * 2
	case .Jump_32:
		op.jump = address + u64(i32(dword)) * 2
	case .Register_Jump, .Registers_Jump:
		op.jump = address + u64(i16(word)) * 2
		op.fail = next
	}
	switch opcode {
	case 0x01, 0x04, 0x07: // move
		if data[1] & 15 == data[1] >> 4 {
			op.type = OP_TYPE_NOP
		}
	case 0x02, 0x03, 0x05, 0x06, 0x08, 0x09, 0x13: // move/from16, move/16, const/16
		op.val = u64(word)
	case 0x0e ..= 0x11, 0xf1: // return
		op.eob = true
	case 0x12: // const/4
		op.val = u64(data[1] >> 4)
		op.nopcode = 2
	case 0x14, 0x17: // const, const-wide/32
		op.val = u64(dword)
		op.nopcode = 2
	case 0x15: // const/high16
		op.val = u64(word) << 16
		op.nopcode = 2
	case 0x16: // const-wide/16
		op.val = u64(word)
		op.nopcode = 2
	case 0x1a: // const-string
		op.datatype = .String
		op.ptr = i64(get_offset(&analysis.binb, 's', u32(word)))
	case 0x1b: // const-string/jumbo
		op.datatype = .String
		op.ptr = i64(get_offset(&analysis.binb, 's', dword))
		op.nopcode = 2
	case 0x1c: // const-class
		op.datatype = .Class
	case 0x1d, 0x1e: // monitor-enter, monitor-exit
		op.stackop = .Inc
		op.stackptr = 1 if opcode == 0x1d else -1
	case 0x21: // array-length
		op.datatype = .Array
	case 0x22, 0x24, 0x25: // new-instance, filled-new-array
		op.ptr = i64(get_offset(&analysis.binb, 't', u32(word)))
	case 0x2b, 0x2c: // packed-switch, sparse-switch
		op.fail = next
		op.eob = true
		op.switch_op = parse_switch(analysis, address, address + u64(i32(dword)) * 2, next, opcode == 0x2b)
	case 0x3e ..= 0x43: // unused opcodes
		op.size = 1
		op.eob = true
	case 0x59 ..= 0x5f, 0x67 ..= 0x6d, 0xe4, 0xe6, 0xe9, 0xeb, 0xfe: // iput, sput
		op.ptr = i64(get_offset(&analysis.binb, 'f', u32(word)))
	case 0x62: // sget-object
		op.datatype = .Object
		op.ptr = i64(get_offset(&analysis.binb, 'f', u32(word)))
	case 0x63: // sget-boolean
		op.datatype = .Boolean
	case 0x6e ..= 0x72, 0x74 ..= 0x78, 0xf0, 0xfa, 0xfb: // invoke
		if target := get_offset(&analysis.binb, 'm', u32(word)); target != max(u64) {
			op.type = OP_TYPE_CALL
			op.jump = target
		}
		op.fail = next
	case 0xf8, 0xf9, 0xfc, 0xfd:
		// An index in the table of virtual methods or a call site, not a method
		op.fail = next
	}

	if (op.type == OP_TYPE_JMP || op.type == OP_TYPE_RET) && length > op.size && data[op.size] == 0x0d {
		// A move-exception follows: the function has a try block, therefore the
		// analysis has to continue.
		op.eob = false
		op.cond = .Exception
	}
	return size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size:
		return 1
	case .Max_Op_Size:
		return 32
	case .Can_Use_Pointers:
		return 0
	}
	return -1
}

@(export)
rz_asm_plugin_dalvik: Asm_Plugin = {
	name        = "dalvik",
	arch        = "dalvik",
	license     = "LGPL3",
	desc        = "Dalvik (Android VM) bytecode disassembler",
	bits        = 32 | 64,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
	assemble    = assemble,
}

@(export)
rz_analysis_plugin_dalvik: Analysis_Plugin = {
	name            = "dalvik",
	arch            = "dalvik",
	get_reg_profile = get_register_profile,
	license         = "LGPL3",
	bits            = 32,
	desc            = "Dalvik (Android VM) bytecode analysis plugin",
	op              = analyze,
	archinfo        = get_info,
}

@(private = "file")
REGISTER_PROFILE :: `=PC	ip
=SP	sp
=BP	bp
=A0	v0
=A1	v1
=A2	v2
=A3	v3
=SN	v0
gpr	v0	.32	0	0
gpr	v1	.32	4	0
gpr	v2	.32	8	0
gpr	v3	.32	12	0
gpr	v4	.32	16	0
gpr	v5	.32	20	0
gpr	v6	.32	24	0
gpr	v7	.32	28	0
gpr	v8	.32	32	0
gpr	v9	.32	36	0
gpr	v10	.32	40	0
gpr	v11	.32	44	0
gpr	v12	.32	48	0
gpr	v13	.32	52	0
gpr	v14	.32	56	0
gpr	v15	.32	60	0
gpr	v16	.32	64	0
gpr	v17	.32	68	0
gpr	v18	.32	72	0
gpr	v19	.32	76	0
gpr	v20	.32	80	0
gpr	v21	.32	84	0
gpr	v22	.32	88	0
gpr	v23	.32	92	0
gpr	v24	.32	96	0
gpr	v25	.32	100	0
gpr	v26	.32	104	0
gpr	v27	.32	108	0
gpr	v28	.32	112	0
gpr	v29	.32	116	0
gpr	v30	.32	120	0
gpr	v31	.32	124	0
gpr	v32	.32	128	0
gpr	v33	.32	132	0
gpr	v34	.32	136	0
gpr	ip	.32	140	0
gpr	sp	.32	144	0
gpr	bp	.32	148	0
`
