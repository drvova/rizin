// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the DCPU-16 of Mojang.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// An instruction has one word, and up to two operands of a word each.
DCPU16_MAX_SIZE :: 6

// The bits of an instruction. Its low four are 0 if it is not a basic one.
Dcpu16_Basic :: bit_field u16 {
	opcode: u8 | 4,
	a:      u8 | 6,
	b:      u8 | 6,
}
Dcpu16_Extended :: bit_field u16 {
	basic_opcode: u8 | 4,
	opcode:       u8 | 6,
	a:            u8 | 6,
}

// The operands from 0x00 to 0x1f. Higher ones are a literal from 0 to 0x1f. The
// first three groups are one operand for each register.
DCPU16_REGISTER :: 0x00
DCPU16_MEMORY :: 0x08
DCPU16_MEMORY_OFFSET :: 0x10
DCPU16_SPECIAL :: 0x18
DCPU16_PEEK :: 0x19
DCPU16_SP :: 0x1b
DCPU16_MEMORY_WORD :: 0x1e
DCPU16_WORD :: 0x1f
DCPU16_LITERAL :: 0x20

@(rodata)
DCPU16_REGISTERS := [8]cstring{"a", "b", "c", "x", "y", "z", "i", "j"}

// The operands from DCPU16_SPECIAL on
@(rodata)
DCPU16_SPECIAL_OPERANDS := [6]cstring{"pop", "peek", "push", "sp", "pc", "o"}

// By opcode, the first one is not a basic instruction.
@(rodata)
DCPU16_BASIC_INSTRUCTIONS := [16]cstring {
	1 = "set",
	2 = "add",
	3 = "sub",
	4 = "mul",
	5 = "div",
	6 = "mod",
	7 = "shl",
	8 = "shr",
	9 = "and",
	10 = "bor",
	11 = "xor",
	12 = "ife",
	13 = "ifn",
	14 = "ifg",
	15 = "ifb",
}

DCPU16_JSR :: 1

@(rodata, private = "file")
EXTENDED_INSTRUCTIONS := [2]cstring{0 = "reserved", DCPU16_JSR = "jsr"}

@(private = "file")
has_word :: proc "contextless" (operand: u8) -> bool {
	switch operand {
	case DCPU16_MEMORY_OFFSET ..< DCPU16_SPECIAL, DCPU16_MEMORY_WORD, DCPU16_WORD:
		return true
	}
	return false
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, operand: u8, word: u16) {
	register := DCPU16_REGISTERS[operand & 7]
	switch operand {
	case DCPU16_REGISTER ..< DCPU16_MEMORY:
		util.rz_strbuf_append(text, register)
	case DCPU16_MEMORY ..< DCPU16_MEMORY_OFFSET:
		util.rz_strbuf_appendf(text, "[%s]", register)
	case DCPU16_MEMORY_OFFSET ..< DCPU16_SPECIAL:
		util.rz_strbuf_appendf(text, "[%s + %#x]", register, c.uint(word))
	case DCPU16_SPECIAL ..< DCPU16_MEMORY_WORD:
		util.rz_strbuf_append(text, DCPU16_SPECIAL_OPERANDS[operand - DCPU16_SPECIAL])
	case DCPU16_MEMORY_WORD:
		util.rz_strbuf_appendf(text, "[%#x]", c.uint(word))
	case DCPU16_WORD:
		util.rz_strbuf_appendf(text, "%#x", c.uint(word))
	case:
		util.rz_strbuf_appendf(text, "%#x", c.uint(operand - DCPU16_LITERAL))
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < size_of(u16) {
		return -1
	}
	first := u16(intrinsics.unaligned_load((^u16le)(data)))
	basic, extended := Dcpu16_Basic(first), Dcpu16_Extended(first)
	is_basic := basic.opcode != 0
	name: cstring
	operands: [2]u8
	if is_basic {
		name = DCPU16_BASIC_INSTRUCTIONS[basic.opcode]
		operands = {basic.a, basic.b}
	} else {
		if int(extended.opcode) < len(EXTENDED_INSTRUCTIONS) {
			name = EXTENDED_INSTRUCTIONS[extended.opcode]
		}
		operands[0] = extended.a
	}
	count := 2 if is_basic else 1

	words: [2]u16
	size: c.int = size_of(u16)
	for operand, i in operands[:count] {
		if !has_word(operand) {
			continue
		}
		if size + size_of(u16) > length {
			util.rz_strbuf_set(&op.buf_asm, "invalid")
			op.size = size_of(u16)
			return op.size
		}
		words[i] = u16(intrinsics.unaligned_load((^u16le)(&data[size])))
		size += size_of(u16)
	}
	op.size = size
	text := &op.buf_asm
	if name == nil {
		util.rz_strbuf_set(text, "invalid")
		return size
	}
	util.rz_strbuf_setf(text, "%s ", name)
	for operand, i in operands[:count] {
		if i > 0 {
			util.rz_strbuf_append(text, ", ")
		}
		append_operand(text, operand, words[i])
	}
	return size
}

@(export)
rz_asm_plugin_dcpu16: Asm_Plugin = {
	name        = "dcpu16",
	arch        = "dcpu16",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	desc        = "Mojang's DCPU-16 disassembler",
	license     = "PD",
	disassemble = disassemble,
	assemble    = dcpu16_assemble,
}
