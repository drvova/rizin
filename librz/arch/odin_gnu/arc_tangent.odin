// SPDX-FileCopyrightText: 1994-2012 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2008-2012 Synopsys Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The disassembler for ARCtangent-A4, whose instructions have 32 bits, and
// possibly a long immediate behind them.
package rz_arch_gnu

import "core:encoding/endian"
import util "rz:util/odin"

ARC_TANGENT_NOP :: 0x7fffffff

@(private = "file")
CONDITION_COUNT :: 16

// From this number of a register on it stands for an immediate.
@(private = "file")
FIRST_IMMEDIATE :: 61

// The short immediate, if the instruction sets the flags. 63 is the one which does not.
@(private = "file")
SHORT_IMMEDIATE_FLAGS :: 61

@(private = "file")
Instruction :: struct {
	word:             u32,
	long:             u32, // the long immediate
	address:          u32,
	// The short immediate takes the bits of the condition, the delay slot and
	// the flag. Its register number says whether the flags are set.
	has_short:        bool,
	short_sets_flags: bool,
}

@(private = "file", rodata)
arithmetic_names := [16]cstring {
	0x0 ..= 0x7 = "",
	0x8 = "add",
	0x9 = "adc",
	0xa = "sub",
	0xb = "sbc",
	0xc = "and",
	0xd = "or",
	0xe = "bic",
	0xf = "xor",
}

@(private = "file", rodata)
single_names := [9]cstring{"flag", "asr", "lsr", "ror", "rrc", "sexb", "sexw", "extb", "extw"}

@(private = "file", rodata)
special_names := [3]cstring{"brk", "sleep", "swi"}

// Loads and stores by the major opcode and the size.
@(private = "file", rodata)
transfer_names := [3][4]cstring {
	{"ld", "ldb", "ldw", "??? (0[3])"},
	{"ld", "ldb", "ldw", "??? (1[3])"},
	{"st", "stb", "stw", "??? (2[3])"},
}

@(private = "file", rodata)
branch_names := [3]cstring{"b", "bl", "lp"}

@(private = "file", rodata)
auxiliary_names := [6]cstring{"status", "semaphore", "lp_start", "lp_end", "identity", "debug"}

@(private = "file")
field_a :: proc "contextless" (word: u32) -> u32 {
	return word >> 21 & 0x3f
}

@(private = "file")
field_b :: proc "contextless" (word: u32) -> u32 {
	return word >> 15 & 0x3f
}

@(private = "file")
field_c :: proc "contextless" (word: u32) -> u32 {
	return word >> 9 & 0x3f
}

@(private = "file")
short_immediate :: proc "contextless" (word: u32) -> u32 {
	return arc_sign_extend(word & 0x1ff, 9)
}

// Whether a long immediate follows the instruction.
arc_tangent_has_long :: proc "contextless" (word: u32) -> bool {
	b := field_b(word) == ARC_LONG_IMMEDIATE
	c := field_c(word) == ARC_LONG_IMMEDIATE
	switch word >> 27 {
	case 1, 7:
		// ld and lr with other bits in c, and jumps
		return b
	case 3:
		// c is a part of the opcode
		return b && field_c(word) != 0x3f
	case 4 ..= 6:
		return false
	}
	return b || c
}

// The target of a jump to an immediate, or false if it is in a register.
arc_tangent_jump_target :: proc "contextless" (word, long: u32) -> (target: u32, ok: bool) {
	b := field_b(word)
	if b < FIRST_IMMEDIATE {
		return 0, false
	}
	// It has the layout of the register status: flags and PC[25:2].
	status := long if b == ARC_LONG_IMMEDIATE else short_immediate(word)
	return (status & 0xffffff) << 2, true
}

@(private = "file")
source_of :: proc "contextless" (instruction: ^Instruction, number: u32) -> Arc_Operand {
	if number < FIRST_IMMEDIATE {
		return arc_register(number)
	}
	if number == ARC_LONG_IMMEDIATE {
		return arc_number(instruction.long)
	}
	instruction.has_short = true
	instruction.short_sets_flags = number == SHORT_IMMEDIATE_FLAGS
	return arc_number(short_immediate(instruction.word))
}

// The result is lost if the destination is an immediate.
@(private = "file")
destination :: proc "contextless" (word: u32) -> Arc_Operand {
	a := field_a(word)
	return arc_register(a) if a < FIRST_IMMEDIATE else arc_number(0)
}

// To be called after source_of(), as a short immediate takes the bits of the suffixes.
@(private = "file")
suffixes_of :: proc "contextless" (instruction: Instruction) -> Arc_Suffixes {
	if instruction.has_short {
		return {sets_flags = instruction.short_sets_flags}
	}
	word := instruction.word
	delay: cstring
	switch word >> 5 & 3 {
	case 1:
		delay = ".d"
	case 2:
		delay = ".jd"
	}
	return {condition = word & 0x1f, sets_flags = word & 0x100 != 0, delay = delay}
}

@(private = "file")
write_mnemonic :: proc "contextless" (text: ^util.String_Buffer, name: cstring, suffixes: Arc_Suffixes = {}) {
	arc_write_mnemonic(text, name, suffixes, CONDITION_COUNT)
}

@(private = "file")
write_number :: proc "contextless" (text: ^util.String_Buffer, value: u32) {
	util.rz_strbuf_appendf(text, "%d" if value < 10 else "0x%x", value)
}

@(private = "file")
write_operand :: proc "contextless" (text: ^util.String_Buffer, operand: Arc_Operand) {
	if operand.is_register {
		arc_write_register(text, operand.value)
	} else {
		write_number(text, operand.value)
	}
}

@(private = "file")
write_auxiliary :: proc "contextless" (text: ^util.String_Buffer, operand: Arc_Operand) {
	switch {
	case operand.is_register:
		arc_write_register(text, operand.value)
	case operand.value < len(auxiliary_names):
		util.rz_strbuf_append(text, auxiliary_names[operand.value])
	case:
		util.rz_strbuf_appendf(text, "0x%x", operand.value)
	}
}

@(private = "file")
write_operands :: proc "contextless" (text: ^util.String_Buffer, operands: ..Arc_Operand) {
	for operand, i in operands {
		if i > 0 {
			util.rz_strbuf_append(text, ", ")
		}
		write_operand(text, operand)
	}
}

// The address base + offset, which is one number if the base is an immediate.
@(private = "file")
write_memory :: proc "contextless" (text: ^util.String_Buffer, base: Arc_Operand, offset: u32) {
	util.rz_strbuf_append(text, ", [")
	if !base.is_register {
		write_number(text, base.value + offset)
	} else {
		arc_write_register(text, base.value)
		if offset != 0 {
			util.rz_strbuf_append(text, ", ")
			write_number(text, offset)
		}
	}
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_arithmetic :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction) {
	word := instruction.word
	name := arithmetic_names[word >> 27] if word >> 27 < 16 else "???"
	b := source_of(instruction, field_b(word))
	if field_b(word) == field_c(word) {
		// Instructions with one operand are encoded as those with it twice.
		single: cstring
		switch word >> 27 {
		case 0x8:
			single = "asl"
		case 0x9:
			single = "rlc"
		case 0xc:
			single = "mov"
		}
		if single != nil {
			write_mnemonic(text, single, suffixes_of(instruction^))
			write_operands(text, destination(word), b)
			return
		}
	}
	c := source_of(instruction, field_c(word))
	write_mnemonic(text, name, suffixes_of(instruction^))
	write_operands(text, destination(word), b, c)
}

@(private = "file")
write_single :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction) {
	word := instruction.word
	opcode := field_c(word)
	if opcode == 0x3f {
		special := word & 0x1ff
		write_mnemonic(text, special_names[special] if special < len(special_names) else "???")
		return
	}
	b := source_of(instruction, field_b(word))
	suffixes := suffixes_of(instruction^)
	name := single_names[opcode] if opcode < len(single_names) else "???"
	if opcode == 0 {
		suffixes.sets_flags = false
		write_mnemonic(text, name, suffixes)
		write_operand(text, b)
		return
	}
	write_mnemonic(text, name, suffixes)
	write_operands(text, destination(word), b)
}

@(private = "file")
write_branch :: proc "contextless" (text: ^util.String_Buffer, instruction: Instruction) {
	word := instruction.word
	suffixes := suffixes_of(instruction)
	suffixes.condition_in_name = true
	suffixes.sets_flags = false
	write_mnemonic(text, branch_names[word >> 27 - 4], suffixes)
	arc_write_address(text, instruction.address + 4 + arc_sign_extend(word >> 7 << 2, 22))
}

@(private = "file")
write_jump :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction) {
	word := instruction.word
	is_linked := word & 0x200 != 0
	b := source_of(instruction, field_b(word))
	suffixes := suffixes_of(instruction^)
	suffixes.condition_in_name = true
	target, is_immediate := arc_tangent_jump_target(word, instruction.long)
	if is_immediate && is_linked && word >> 5 & 3 == 2 {
		// jl to an immediate needs the mode .jd, which has no effect there.
		suffixes.delay = nil
	}
	write_mnemonic(text, "jl" if is_linked else "j", suffixes)
	if is_immediate {
		arc_write_address(text, target)
		return
	}
	util.rz_strbuf_append(text, "[")
	arc_write_register(text, b.value)
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_load_indexed :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction) {
	word := instruction.word
	b := source_of(instruction, field_b(word))
	c := source_of(instruction, field_c(word))
	write_mnemonic(text, transfer_names[0][word >> 1 & 3], {
		sets_flags   = instruction.short_sets_flags,
		sign_extends = word & 1 != 0,
		write_back   = ".a" if word & 8 != 0 else nil,
		uncached     = word & 0x20 != 0,
	})
	write_operand(text, destination(word))
	util.rz_strbuf_append(text, ", [")
	if b.is_register || b.value != 0 {
		write_operand(text, b)
		util.rz_strbuf_append(text, ", ")
	}
	write_operand(text, c)
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_load :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction) {
	word := instruction.word
	b := source_of(instruction, field_b(word))
	if word & 0x2000 != 0 {
		write_mnemonic(text, "lr", {sets_flags = instruction.short_sets_flags})
		write_operand(text, destination(word))
		util.rz_strbuf_append(text, ", [")
		write_auxiliary(text, b)
		util.rz_strbuf_append(text, "]")
		return
	}
	write_mnemonic(text, transfer_names[1][word >> 10 & 3], {
		sets_flags   = instruction.short_sets_flags,
		sign_extends = word & 0x200 != 0,
		write_back   = ".a" if word & 0x1000 != 0 else nil,
		uncached     = word & 0x4000 != 0,
	})
	write_operand(text, destination(word))
	write_memory(text, b, short_immediate(word))
}

@(private = "file")
write_store :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction) {
	word := instruction.word
	b := source_of(instruction, field_b(word))
	c := source_of(instruction, field_c(word))
	if word & 0x2000000 != 0 {
		write_mnemonic(text, "sr", {sets_flags = instruction.short_sets_flags})
		write_operand(text, c)
		util.rz_strbuf_append(text, ", [")
		write_auxiliary(text, b)
		util.rz_strbuf_append(text, "]")
		return
	}
	write_mnemonic(text, transfer_names[2][word >> 22 & 3], {
		sets_flags = instruction.short_sets_flags,
		write_back = ".a" if word & 0x1000000 != 0 else nil,
		uncached   = word & 0x4000000 != 0,
	})
	write_operand(text, c)
	write_memory(text, b, short_immediate(word))
}

// Writes the text of the first instruction of the code, and returns its size.
arc_tangent_disassemble :: proc "contextless" (
	text: ^util.String_Buffer,
	code: []u8,
	address: u32,
	big_endian: bool,
) -> (size: int, ok: bool) {
	order: endian.Byte_Order = .Big if big_endian else .Little
	word := endian.get_u32(code, order) or_return
	instruction := Instruction{word = word, address = address}
	size = 4
	if arc_tangent_has_long(word) {
		instruction.long = endian.get_u32(code[4:], order) or_return
		size = 8
	}
	switch word >> 27 {
	case 0:
		write_load_indexed(text, &instruction)
	case 1:
		write_load(text, &instruction)
	case 2:
		write_store(text, &instruction)
	case 3:
		write_single(text, &instruction)
	case 4 ..= 6:
		write_branch(text, instruction)
	case 7:
		write_jump(text, &instruction)
	case:
		if word == ARC_TANGENT_NOP {
			write_mnemonic(text, "nop")
		} else {
			write_arithmetic(text, &instruction)
		}
	}
	return size, true
}
