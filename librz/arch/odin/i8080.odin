// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2012-2018 Alexander Demin <alexander@demin.ws>
// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only AND MIT

// The plugin for the Intel 8080. The table of the instructions is a part of the
// Radio-86RK Tools project, https://github.com/begoon/rk86-tools, which has the
// following license:
//
// Copyright (C) 2012 Alexander Demin <alexander@demin.ws>
//
// Permission is hereby granted, free of charge, to any person obtaining
// a copy of this software and associated documentation files
// (the "Software"), to deal in the Software without restriction,
// including without limitation the rights to use, copy, modify, merge,
// publish, distribute, sublicense, and/or sell copies of the Software,
// and to permit persons to whom the Software is furnished to do so,
// subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included
// in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
// EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
// IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
// CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
// TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
// SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Operand :: enum u8 {
	None,
	// The byte or word after the opcode
	Byte,
	Word,
	// The others are a field of the opcode
	Destination,
	Source,
	Pair,
	// Only bc and de
	Index_Pair,
	Stack_Pair,
	Condition,
	Vector,
}

@(private = "file")
Field :: struct {
	shift, mask: u8,
	// The names of the values
	names:       [8]cstring,
}

@(rodata, private = "file")
FIELDS := [Operand]Field {
	.None        = {},
	.Byte        = {},
	.Word        = {},
	.Destination = {3, 7, {"b", "c", "d", "e", "h", "l", "m", "a"}},
	.Source      = {0, 7, {"b", "c", "d", "e", "h", "l", "m", "a"}},
	.Pair        = {4, 3, {0 = "b", 1 = "d", 2 = "h", 3 = "sp"}},
	.Index_Pair  = {4, 1, {0 = "b", 1 = "d"}},
	.Stack_Pair  = {4, 3, {0 = "b", 1 = "d", 2 = "h", 3 = "psw"}},
	.Condition   = {3, 7, {"nz", "z", "nc", "c", "po", "pe", "p", "m"}},
	.Vector      = {3, 7, {"0", "1", "2", "3", "4", "5", "6", "7"}},
}

@(private = "file")
Instruction :: struct {
	// The opcode with all fields being zero
	opcode:        u8,
	size:          u8,
	mnemonic:      cstring,
	type:          u32,
	first, second: Operand,
}

// The first instruction whose fixed bits match is the right one.
@(rodata, private = "file")
INSTRUCTIONS := [?]Instruction {
	{0x76, 1, "hlt", OP_TYPE_TRAP, .None, .None},
	{0x06, 2, "mvi", OP_TYPE_UNK, .Destination, .Byte},
	{0xc3, 3, "jmp", OP_TYPE_JMP, .Word, .None},
	{0x40, 1, "mov", OP_TYPE_UNK, .Destination, .Source},
	{0x01, 3, "lxi", OP_TYPE_UNK, .Pair, .Word},
	{0x32, 3, "sta", OP_TYPE_UNK, .Word, .None},
	{0x3a, 3, "lda", OP_TYPE_UNK, .Word, .None},
	{0x2a, 3, "lhld", OP_TYPE_UNK, .Word, .None},
	{0x22, 3, "shld", OP_TYPE_UNK, .Word, .None},
	{0x0a, 1, "ldax", OP_TYPE_UNK, .Index_Pair, .None},
	{0x02, 1, "stax", OP_TYPE_UNK, .Index_Pair, .None},
	{0xeb, 1, "xchg", OP_TYPE_UNK, .None, .None},
	{0xf9, 1, "sphl", OP_TYPE_UNK, .None, .None},
	{0xe3, 1, "xthl", OP_TYPE_UNK, .None, .None},
	{0xc5, 1, "push", OP_TYPE_PUSH, .Stack_Pair, .None},
	{0xc1, 1, "pop", OP_TYPE_POP, .Stack_Pair, .None},
	{0xdb, 2, "in", OP_TYPE_UNK, .Byte, .None},
	{0xd3, 2, "out", OP_TYPE_UNK, .Byte, .None},
	{0x03, 1, "inx", OP_TYPE_ADD, .Pair, .None},
	{0x0b, 1, "dcx", OP_TYPE_SUB, .Pair, .None},
	{0x04, 1, "inr", OP_TYPE_ADD, .Destination, .None},
	{0x05, 1, "dcr", OP_TYPE_SUB, .Destination, .None},
	{0x09, 1, "dad", OP_TYPE_ADD, .Pair, .None},
	{0x2f, 1, "cma", OP_TYPE_UNK, .None, .None},
	{0x07, 1, "rlc", OP_TYPE_UNK, .None, .None},
	{0x0f, 1, "rrc", OP_TYPE_UNK, .None, .None},
	{0x17, 1, "ral", OP_TYPE_UNK, .None, .None},
	{0x1f, 1, "rar", OP_TYPE_UNK, .None, .None},
	{0xfb, 1, "ei", OP_TYPE_UNK, .None, .None},
	{0xf3, 1, "di", OP_TYPE_UNK, .None, .None},
	{0x00, 1, "nop", OP_TYPE_NOP, .None, .None},
	{0x37, 1, "stc", OP_TYPE_UNK, .None, .None},
	{0x3f, 1, "cmc", OP_TYPE_UNK, .None, .None},
	{0xe9, 1, "pchl", OP_TYPE_RJMP, .None, .None},
	{0x27, 1, "daa", OP_TYPE_UNK, .None, .None},
	{0xcd, 3, "call", OP_TYPE_CALL, .Word, .None},
	{0xc9, 1, "ret", OP_TYPE_RET, .None, .None},
	{0xc7, 1, "rst", OP_TYPE_CALL, .Vector, .None},
	{0xc0, 1, "r", OP_TYPE_CRET, .Condition, .None},
	{0xc2, 3, "j", OP_TYPE_CJMP, .Condition, .Word},
	{0xc4, 3, "c", OP_TYPE_CCALL, .Condition, .Word},
	{0x80, 1, "add", OP_TYPE_ADD, .Source, .None},
	{0xc6, 2, "adi", OP_TYPE_ADD, .Byte, .None},
	{0x88, 1, "adc", OP_TYPE_UNK, .Source, .None},
	{0xce, 2, "aci", OP_TYPE_UNK, .Byte, .None},
	{0x90, 1, "sub", OP_TYPE_SUB, .Source, .None},
	{0xd6, 2, "sui", OP_TYPE_SUB, .Byte, .None},
	{0x98, 1, "sbb", OP_TYPE_UNK, .Source, .None},
	{0xde, 2, "sbi", OP_TYPE_UNK, .Byte, .None},
	{0xa0, 1, "ana", OP_TYPE_UNK, .Source, .None},
	{0xe6, 2, "ani", OP_TYPE_UNK, .Byte, .None},
	{0xa8, 1, "xra", OP_TYPE_UNK, .Source, .None},
	{0xee, 2, "xri", OP_TYPE_UNK, .Byte, .None},
	{0xb0, 1, "ora", OP_TYPE_UNK, .Source, .None},
	{0xf6, 2, "ori", OP_TYPE_UNK, .Byte, .None},
	{0xb8, 1, "cmp", OP_TYPE_UNK, .Source, .None},
	{0xfe, 2, "cpi", OP_TYPE_UNK, .Byte, .None},
}

@(private = "file")
field_bits :: #force_inline proc "contextless" (operand: Operand) -> u8 {
	return FIELDS[operand].mask << FIELDS[operand].shift
}

// Returns nil for an unknown or incomplete instruction.
@(private = "file")
decode :: proc "contextless" (data: [^]u8, length: c.int) -> ^Instruction {
	for &instruction in INSTRUCTIONS {
		fields := field_bits(instruction.first) | field_bits(instruction.second)
		if data[0] &~ fields == instruction.opcode {
			return &instruction if c.int(instruction.size) <= length else nil
		}
	}
	return nil
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, operand: Operand, data: [^]u8) {
	switch operand {
	case .None:
	case .Byte:
		util.rz_strbuf_appendf(text, "0x%02x", c.uint(data[1]))
	case .Word:
		util.rz_strbuf_appendf(text, "0x%04x", c.uint(data[1]) | c.uint(data[2]) << 8)
	case .Destination, .Source, .Pair, .Index_Pair, .Stack_Pair, .Condition, .Vector:
		field := &FIELDS[operand]
		util.rz_strbuf_append(text, field.names[data[0] >> field.shift & field.mask])
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	instruction := decode(data, length)
	if instruction == nil {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		op.size = 1
		return 1
	}
	text := &op.buf_asm
	util.rz_strbuf_set(text, instruction.mnemonic)
	// The condition is a part of the mnemonic.
	is_conditional := instruction.first == .Condition
	if !is_conditional {
		util.rz_strbuf_append(text, " ")
	}
	append_operand(text, instruction.first, data)
	if instruction.second != .None {
		util.rz_strbuf_append(text, " " if is_conditional else ", ")
		append_operand(text, instruction.second, data)
	}
	op.size = c.int(instruction.size)
	return op.size
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if length < 1 {
		return -1
	}
	op.addr = address
	op.type = OP_TYPE_UNK
	op.size = 1
	instruction := decode(data, length)
	if instruction == nil {
		return op.size
	}
	op.type = instruction.type
	op.size = c.int(instruction.size)
	if instruction.first == .Vector {
		// The number of the vector is in the bits of its address.
		op.jump = u64(data[0] & field_bits(.Vector))
		op.fail = address + u64(instruction.size)
		return op.size
	}
	switch op.type {
	case OP_TYPE_JMP:
		op.jump = u64(data[1]) | u64(data[2]) << 8
	case OP_TYPE_CJMP, OP_TYPE_CALL, OP_TYPE_CCALL:
		op.jump = u64(data[1]) | u64(data[2]) << 8
		op.fail = address + u64(instruction.size)
	}
	return op.size
}

@(export)
rz_asm_plugin_i8080: Asm_Plugin = {
	name        = "i8080",
	desc        = "Intel 8080 disassembler",
	arch        = "i8080",
	license     = "BSD",
	bits        = 8,
	endian      = SYSTEM_ENDIAN_NONE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_i8080: Analysis_Plugin = {
	name    = "i8080",
	desc    = "I8080 CPU code analysis plugin",
	license = "LGPL3",
	arch    = "i8080",
	bits    = 16,
	op      = analyze,
}
