// SPDX-FileCopyrightText: 2017-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017-2020 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

// The plugins for WebAssembly: decoder, disassembler, assembler and pseudo code.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The bytes after it are prefixes or reserved.
@(private = "file")
WASM_LAST_CORE_OPCODE :: 0xd2

// The type of a block without parameters and results
@(private = "file")
EMPTY_BLOCK :: -0x40

Wasm_Kind :: enum u8 {
	Core,
	Atomic,
	Vector,
	Misc,
}

Wasm_Instruction :: struct {
	// Nil if the instruction is invalid
	definition: ^Wasm_Definition,
	kind:       Wasm_Kind,
	// Without the prefix. The control flow instructions are in Wasm_Control
	opcode:     u16,
	size:       c.int,
	// Minimum input length for an incomplete branch table, otherwise 0
	needed:     c.int,
}

@(private = "file")
Cursor :: struct {
	data: [^]u8,
	at:   c.int,
	end:  c.int,
}

@(private = "file")
read_number :: proc "contextless" (cursor: ^Cursor, number: ^$T) -> bool {
	data, end := cursor.data[cursor.at:], cursor.data[cursor.end:]
	when T == u32 {
		size := util.read_u32_leb128(data, end, number)
	} else when T == u64 {
		size := util.read_u64_leb128(data, end, number)
	} else when T == i32 {
		size := util.read_i32_leb128(data, end, number)
	} else {
		size := util.read_i64_leb128(data, end, number)
	}
	cursor.at += c.int(size)
	return size > 0
}

@(private = "file")
read_fixed :: proc "contextless" (cursor: ^Cursor, $T: typeid) -> (value: T, ok: bool) {
	if cursor.end - cursor.at < size_of(T) {
		return
	}
	value = intrinsics.unaligned_load((^T)(cursor.data[cursor.at:]))
	cursor.at += size_of(T)
	return value, true
}

// The operands of an instruction, of which its definition tells the used ones.
@(private = "file")
Values :: struct {
	first, second: u32,
	memory:        Memory_Argument,
	number:        i64,
	real:          f64,
	// Position of the labels, types or bytes
	start:         c.int,
}

@(private = "file")
Memory_Argument :: struct {
	// The index of the memory is encoded. It is 0 otherwise.
	has_index: bool,
	index:     u32,
	align:     u32,
	offset:    u64,
}

// The bit 6 of the alignment tells that the index of the memory follows. Values from
// 128 on are not valid.
@(private = "file")
read_memory_argument :: proc "contextless" (cursor: ^Cursor, memory: ^Memory_Argument) -> bool {
	read_number(cursor, &memory.align) or_return
	if memory.align >= 0x40 && memory.align < 0x80 {
		memory.has_index = true
		memory.align -= 0x40
		read_number(cursor, &memory.index) or_return
	}
	return read_number(cursor, &memory.offset)
}

// Tells if a number in the encoding of a value type or heap type stands for an abstract
// heap type.
@(private = "file")
is_abstract_heap_type :: proc "contextless" (type: i64) -> bool {
	return type >= -0x17 && type <= -0xc
}

// Reads a heap type, which is the index of a type or an abstract type, and appends it
// to text, which can be nil.
@(private = "file")
read_heap_type :: proc "contextless" (cursor: ^Cursor, text: ^util.String_Buffer) -> bool {
	type: i64
	read_number(cursor, &type) or_return
	if type < 0 && !is_abstract_heap_type(type) {
		return false
	}
	if text == nil {
		return true
	}
	switch {
	case type >= 0:
		util.rz_strbuf_appendf(text, "%lld", c.longlong(type))
	case type == -0x10:
		util.rz_strbuf_append(text, "func")
	case type == -0x11:
		util.rz_strbuf_append(text, "extern")
	case:
		util.rz_strbuf_append(text, "?")
	}
	return true
}

// Reads a value type: a number, vector or reference. Appends it to text, which can be nil.
@(private = "file")
read_value_type :: proc "contextless" (cursor: ^Cursor, text: ^util.String_Buffer) -> bool {
	type := read_fixed(cursor, u8) or_return
	name: cstring = "?"
	switch type {
	case 0x7f:
		name = "i32"
	case 0x7e:
		name = "i64"
	case 0x7d:
		name = "f32"
	case 0x7c:
		name = "f64"
	case 0x7b:
		name = "v128"
	case 0x70:
		name = "funcref"
	case 0x6f:
		name = "externref"
	case 0x63: // may be null
		name = "(ref null "
	case 0x64:
		name = "(ref "
	case:
		if !is_abstract_heap_type(i64(type) - 0x80) {
			return false
		}
	}
	if text != nil {
		util.rz_strbuf_append(text, name)
	}
	if type == 0x63 || type == 0x64 {
		read_heap_type(cursor, text) or_return
		if text != nil {
			util.rz_strbuf_append(text, ")")
		}
	}
	return true
}

// Returns the needed input length if the branch table is incomplete.
@(private = "file")
skip_labels :: proc "contextless" (cursor: ^Cursor, count: u32) -> (needed: c.int, ok: bool) {
	if count >= 0xffff {
		return
	}
	// Each target and the default label require at least one more byte.
	for left := c.int(count) + 1; left > 0; left -= 1 {
		remaining := cursor.end - cursor.at
		if remaining < left {
			return cursor.at + left, false
		}
		label: u32
		if !read_number(cursor, &label) {
			return cursor.end + left if remaining < 5 else 0, false
		}
	}
	return 0, true
}

@(private = "file")
decode_operands :: proc "contextless" (
	cursor: ^Cursor,
	operands: Wasm_Operands,
	values: ^Values,
) -> (
	needed: c.int,
	ok: bool,
) {
	switch operands {
	case .None:
	case .Block_Type:
		number: i32
		values.start = cursor.at
		read_number(cursor, &number) or_return
		values.number = i64(number)
		// The value types are negative numbers with one byte, others are the index of a
		// function type.
		if number < 0 && number != EMPTY_BLOCK && cursor.at == values.start + 1 {
			values.first = 1
			cursor.at = values.start
			read_value_type(cursor, nil) or_return
		}
	case .Value_Types:
		read_number(cursor, &values.first) or_return
		values.start = cursor.at
		for _ in 0 ..< values.first {
			read_value_type(cursor, nil) or_return
		}
	case .Heap_Type:
		values.start = cursor.at
		read_heap_type(cursor, nil) or_return
	case .I32:
		number: i32
		read_number(cursor, &number) or_return
		values.number = i64(number)
	case .I64:
		read_number(cursor, &values.number) or_return
	case .Index:
		read_number(cursor, &values.first) or_return
	case .Labels:
		if !read_number(cursor, &values.first) {
			return cursor.end + 1 if cursor.end < 6 else 0, false
		}
		values.start = cursor.at
		return skip_labels(cursor, values.first)
	case .Memory, .Vector_Memory:
		read_memory_argument(cursor, &values.memory) or_return
	case .Two_Indices:
		read_number(cursor, &values.first) or_return
		read_number(cursor, &values.second) or_return
	case .Segment_And_Index:
		read_number(cursor, &values.second) or_return
		read_number(cursor, &values.first) or_return
	case .Vector_Memory_And_Lane:
		read_memory_argument(cursor, &values.memory) or_return
		values.number = i64(read_fixed(cursor, u8) or_return)
	case .Zero:
		return 0, (read_fixed(cursor, u8) or_return) == 0
	case .Vector_Bytes:
		values.start = cursor.at
		_ = read_fixed(cursor, [16]u8) or_return
	case .Lane:
		values.first = u32(read_fixed(cursor, u8) or_return)
	case .F32:
		values.real = f64(read_fixed(cursor, f32le) or_return)
	case .F64:
		values.real = f64(read_fixed(cursor, f64le) or_return)
	}
	return 0, true
}

@(private = "file")
print_memory_index :: proc "contextless" (text: ^util.String_Buffer, name: cstring, memory: ^Memory_Argument) {
	util.rz_strbuf_set(text, name)
	if memory.has_index {
		util.rz_strbuf_appendf(text, " %u", memory.index)
	}
}

@(private = "file")
print :: proc "contextless" (
	text: ^util.String_Buffer,
	definition: ^Wasm_Definition,
	values: ^Values,
	data: [^]u8,
	size: c.int,
) {
	name := definition.name
	switch definition.operands {
	case .None, .Zero:
		util.rz_strbuf_set(text, name)
	case .Block_Type:
		util.rz_strbuf_set(text, name)
		if values.number == EMPTY_BLOCK {
			return
		}
		util.rz_strbuf_append(text, " (result ")
		if values.first != 0 { // set for value types
			cursor := Cursor{data, values.start, size}
			read_value_type(&cursor, text)
		} else {
			util.rz_strbuf_append(text, "?")
		}
		util.rz_strbuf_append(text, ")")
	case .Value_Types:
		util.rz_strbuf_setf(text, "%s (result", name)
		cursor := Cursor{data, values.start, size}
		for _ in 0 ..< values.first {
			util.rz_strbuf_append(text, " ")
			read_value_type(&cursor, text)
		}
		util.rz_strbuf_append(text, ")")
	case .Heap_Type:
		util.rz_strbuf_setf(text, "%s ", name)
		cursor := Cursor{data, values.start, size}
		read_heap_type(&cursor, text)
	case .Index, .Lane:
		util.rz_strbuf_setf(text, "%s %u", name, values.first)
	case .Labels:
		util.rz_strbuf_setf(text, "%s %u", name, values.first)
		cursor := Cursor{data, values.start, size}
		for cursor.at < size {
			label: u32
			read_number(&cursor, &label)
			util.rz_strbuf_appendf(text, " %u", label)
		}
	case .Memory:
		print_memory_index(text, name, &values.memory)
		util.rz_strbuf_appendf(text, " %u %llu", values.memory.align, c.ulonglong(values.memory.offset))
	case .Two_Indices, .Segment_And_Index:
		util.rz_strbuf_setf(text, "%s %u %u", name, values.first, values.second)
	case .Vector_Memory, .Vector_Memory_And_Lane:
		print_memory_index(text, name, &values.memory)
		util.rz_strbuf_appendf(text, " o:%llu a:2^%u", c.ulonglong(values.memory.offset), values.memory.align)
		if definition.operands == .Vector_Memory_And_Lane {
			util.rz_strbuf_appendf(text, " %d", c.int(values.number))
		}
	case .Vector_Bytes:
		util.rz_strbuf_set(text, name)
		for byte in data[values.start:size] {
			util.rz_strbuf_appendf(text, " %02x", c.int(byte))
		}
	case .I32, .I64:
		util.rz_strbuf_setf(text, "%s %lld", name, c.longlong(values.number))
	case .F32, .F64:
		util.rz_strbuf_setf(text, "%s %f", name, values.real)
	}
}

@(private = "file")
decode_opcode :: proc "contextless" (cursor: ^Cursor, instruction: ^Wasm_Instruction) -> ^Wasm_Definition {
	first, ok := read_fixed(cursor, u8)
	if !ok {
		return nil
	}
	definition: ^Wasm_Definition
	switch first {
	case 0xfc:
		instruction.kind = .Misc
		opcode: u32
		if !read_number(cursor, &opcode) || opcode >= len(wasm_misc) {
			return nil
		}
		instruction.opcode = u16(opcode)
		definition = &wasm_misc[opcode]
	case 0xfd:
		if cursor.at == cursor.end {
			return nil
		}
		instruction.kind = .Vector
		opcode: u32
		if !read_number(cursor, &opcode) || opcode >= len(wasm_vector) {
			return nil
		}
		instruction.opcode = u16(opcode)
		definition = &wasm_vector[opcode]
	case 0xfe:
		instruction.kind = .Atomic
		opcode, is_complete := read_fixed(cursor, u8)
		if !is_complete {
			return nil
		}
		instruction.opcode = u16(opcode)
		definition = &wasm_atomic[opcode]
	case:
		if first > WASM_LAST_CORE_OPCODE {
			return nil
		}
		instruction.opcode = u16(first)
		definition = &wasm_core[first]
	}
	return definition if definition.name != nil else nil
}

// Decodes one instruction and writes it to text, which can be nil.
wasm_decode :: proc "contextless" (
	data: [^]u8,
	length: c.int,
	text: ^util.String_Buffer,
) -> (
	instruction: Wasm_Instruction,
) {
	cursor := Cursor{data, 0, length}
	if definition := decode_opcode(&cursor, &instruction); definition != nil {
		values: Values
		ok: bool
		if instruction.needed, ok = decode_operands(&cursor, definition.operands, &values); ok {
			if text != nil {
				print(text, definition, &values, data, cursor.at)
			}
			instruction.definition = definition
			instruction.size = cursor.at
			return
		}
	}
	if text != nil {
		util.rz_strbuf_set(text, "invalid")
	}
	instruction.size = 1
	return
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = wasm_decode(data, length, &op.buf_asm).size
	return op.size
}

@(private = "file")
find_name :: proc "contextless" (definitions: []Wasm_Definition, name: string) -> (opcode: u8, ok: bool) {
	for &definition, i in definitions {
		if definition.name != nil && string(definition.name) == name {
			return u8(i), true
		}
	}
	return
}

// Writes only the opcode, the operands are not supported.
@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	name := string(text)
	for character, i in transmute([]u8)name {
		if character == ' ' {
			name = name[:i]
			break
		}
	}
	bytes: [2]u8
	op.size = -1
	if opcode, ok := find_name(wasm_core[:], name); ok {
		bytes[0] = opcode
		op.size = 1
	} else if opcode, ok = find_name(wasm_atomic[:], name); ok {
		bytes = {0xfe, opcode}
		op.size = 2
	} else if opcode, ok = find_name(wasm_misc[:], name); ok {
		bytes = {0xfc, opcode}
		op.size = 2
	}
	if op.size > 0 {
		util.rz_strbuf_setbin(&op.buf, raw_data(bytes[:]), c.size_t(op.size))
	}
	return op.size
}

@(private = "file")
function_name :: proc "contextless" (analysis: ^Analysis, index: u32) -> cstring {
	if analysis == nil || analysis.coreb.cmdstrf == nil {
		return nil
	}
	core := &analysis.coreb
	core.consPush(core.core)
	name := core.cmdstrf(core.core, "is~FUNC[6:%u]", index)
	core.consPop(core.core)
	return name
}

// Replaces the index of a called function with its name.
@(private = "file")
substitute :: proc "c" (
	parse: ^Parse,
	function: ^Analysis_Function,
	op: ^Analysis_Op,
	data, output: cstring,
	size: c.int,
) -> c.bool {
	out := ([^]u8)(rawptr(output))
	out[0] = 0
	source := string(data)
	CALLS := [?]cstring{"call", "return_call"}
	call: cstring
	for name in CALLS {
		if len(source) > len(name) && source[:len(name)] == string(name) && source[len(name)] == ' ' {
			call = name
		}
	}
	if call == nil {
		return false
	}
	index := util.rz_num_get(nil, cstring(raw_data(source[len(call) + 1:])))
	name := function_name(parse.analb.analysis, u32(index))
	defer util.free(rawptr(name))
	if util.str_is_empty(name) {
		return false
	}
	// The last character is the newline of the command.
	util.snprintf(out, c.size_t(size), "%s sym.%.*s", call, c.int(len(name) - 1), name)
	return true
}

@(export)
rz_asm_plugin_wasm: Asm_Plugin = {
	name        = "wasm",
	author      = "cgvwzq",
	version     = "0.1.0",
	arch        = "wasm",
	license     = "MIT",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_LITTLE,
	desc        = "WebAssembly disassembler",
	disassemble = disassemble,
	assemble    = assemble,
}

@(export)
rz_parse_plugin_wasm_pseudo: Parse_Plugin = {
	name   = "wasm.pseudo",
	desc   = "WASM pseudo syntax",
	subvar = substitute,
}
