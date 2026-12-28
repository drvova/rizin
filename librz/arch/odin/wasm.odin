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
WASM_LAST_CORE_OPCODE :: 0xc4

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
	} else when T == i32 {
		size := util.read_i32_leb128(data, end, number)
	} else {
		size := util.read_i64_leb128(data, end, number)
	}
	cursor.at += c.int(size)
	return size > 0
}

// The reserved operands are LEB128 numbers which must have only one byte.
@(private = "file")
read_reserved :: proc "contextless" (cursor: ^Cursor) -> (index: u32, ok: bool) {
	start := cursor.at
	read_number(cursor, &index) or_return
	return index & 1, cursor.at == start + 1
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
	number:        i64,
	real:          f64,
	// Position of the labels or bytes
	start:         c.int,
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
	case .Block_Type, .I32:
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
	case .Type_And_Table:
		read_number(cursor, &values.first) or_return
		values.second = read_reserved(cursor) or_return
	case .Memory, .Vector_Memory, .Two_Indices:
		read_number(cursor, &values.first) or_return
		read_number(cursor, &values.second) or_return
	case .Segment_And_Index:
		read_number(cursor, &values.second) or_return
		read_number(cursor, &values.first) or_return
	case .Vector_Memory_And_Lane:
		read_number(cursor, &values.first) or_return
		read_number(cursor, &values.second) or_return
		values.number = i64(read_fixed(cursor, u8) or_return)
	case .Reserved:
		values.first = read_reserved(cursor) or_return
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

// The value types are negative numbers, others are the index of a function type.
@(private = "file")
block_result :: proc "contextless" (type: i64) -> cstring {
	switch -type {
	case 1:
		return " (result i32)"
	case 2:
		return " (result i64)"
	case 3:
		return " (result f32)"
	case 4:
		return " (result f64)"
	case 5:
		return " (result v128)"
	case 0x40:
		return ""
	}
	return " (result ?)"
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
		util.rz_strbuf_setf(text, "%s%s", name, block_result(values.number))
	case .Index, .Lane, .Reserved:
		util.rz_strbuf_setf(text, "%s %u", name, values.first)
	case .Labels:
		util.rz_strbuf_setf(text, "%s %u", name, values.first)
		cursor := Cursor{data, values.start, size}
		for cursor.at < size {
			label: u32
			read_number(&cursor, &label)
			util.rz_strbuf_appendf(text, " %u", label)
		}
	case .Type_And_Table, .Memory, .Two_Indices, .Segment_And_Index:
		util.rz_strbuf_setf(text, "%s %u %u", name, values.first, values.second)
	case .Vector_Memory:
		util.rz_strbuf_setf(text, "%s o:%u a:2^%u", name, values.second, values.first)
	case .Vector_Memory_And_Lane:
		lane := c.int(values.number)
		util.rz_strbuf_setf(text, "%s o:%u a:2^%u %d", name, values.second, values.first, lane)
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
find_name :: proc "contextless" (definitions: ^[256]Wasm_Definition, name: string) -> (opcode: u8, ok: bool) {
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
	if opcode, ok := find_name(&wasm_core, name); ok {
		bytes[0] = opcode
		op.size = 1
	} else if opcode, ok = find_name(&wasm_atomic, name); ok {
		bytes = {0xfe, opcode}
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
	PREFIX :: "call "
	out := ([^]u8)(rawptr(output))
	out[0] = 0
	source := string(data)
	if len(source) < len(PREFIX) || source[:len(PREFIX)] != PREFIX {
		return false
	}
	index := util.rz_num_get(nil, cstring(raw_data(source[len(PREFIX):])))
	name := function_name(parse.analb.analysis, u32(index))
	defer util.free(rawptr(name))
	if util.str_is_empty(name) {
		return false
	}
	// The last character is the newline of the command.
	util.snprintf(out, c.size_t(size), "call sym.%.*s", c.int(len(name) - 1), name)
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
