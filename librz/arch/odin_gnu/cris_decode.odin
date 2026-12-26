/* Disassembler code for CRIS.
   Copyright (C) 2000-2022 Free Software Foundation, Inc.
   Contributed by Axis Communications AB, Lund, Sweden.
   Written by Hans-Peter Nilsson. */
// SPDX-FileCopyrightText: 2000-2022 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2025 ahmed-kamal2004 <ahmedkamal200427@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package rz_arch_gnu

import "base:intrinsics"
import "core:encoding/endian"
import util "rz:util/odin"

// An instruction with its prefix and all numbers. The prefixes can be stacked,
// but no compiler does this.
CRIS_MAX_SIZE :: 8

Cris_Family :: enum u8 {
	V0, // v0 to v8
	V10,
	V32,
}

// The prefixes that make a difference for the instruction behind them. A push is
// a store behind the one that subtracts the size from sp.
Cris_Prefix_Kind :: enum u8 {
	None,
	Dip,
	Push_1,
	Push_2,
	Push_4,
	Other,
}

@(private = "file")
OPCODE_COUNT :: 0x10000

// What was found before for each word: its place in cris_opcodes plus 1, or
// one of the others. A table is allocated when it is needed.
@(private = "file")
Found :: ^[OPCODE_COUNT]u16

@(private = "file")
NOT_SEARCHED :: 0
@(private = "file")
NOT_FOUND :: max(u16)

Cris_Cache :: [Cris_Family][Cris_Prefix_Kind]Found

Cris_Special_Register :: struct {
	name: cstring,
	size: u8,
}

@(private = "file", rodata)
old_special_registers := [16]Cris_Special_Register {
	{"p0", 1},
	{"vr", 1},
	{"p2", 1},
	{"p3", 1},
	{"p4", 2},
	{"ccr", 2},
	{"dcr0", 2},
	{"dcr1/mof", 4},
	{"p8", 4},
	{"ibr", 4},
	{"irp", 4},
	{"srp", 4},
	{"bar/dtp0", 4},
	{"dccr/dtp1", 4},
	{"brp", 4},
	{"usp", 4},
}

@(private = "file", rodata)
new_special_registers := [16]Cris_Special_Register {
	{"bz", 1},
	{"vr", 1},
	{"pid", 1},
	{"srs", 1},
	{"wz", 2},
	{"exs", 4},
	{"eda", 4},
	{"mof", 4},
	{"dz", 4},
	{"ebp", 4},
	{"erp", 4},
	{"srp", 4},
	{"nrp", 4},
	{"ccs", 4},
	{"usp", 4},
	{"spc", 4},
}

Cris_Instruction :: struct {
	opcode:      ^Cris_Opcode, // nil if there is no such instruction
	prefix:      ^Cris_Opcode, // nil without a prefix, which changes the place in the memory
	word:        u16,
	prefix_word: u16,
	prefix_size: int, // Also the offset of the opcode
	size:        int,
	bytes:       [CRIS_MAX_SIZE]u8, // The rest is 0 if there are fewer.
}

@(private = "file")
contains :: proc "contextless" (text, part: string) -> bool {
	for i in 0 ..= len(text) - len(part) {
		if text[i:][:len(part)] == part {
			return true
		}
	}
	return false
}

// The version that is meant by the name of the CPU
cris_family :: proc "contextless" (cpu: cstring) -> Cris_Family {
	name := string(cpu)
	if len(name) == 0 || contains(name, "v32") {
		return .V32
	}
	return .V10 if contains(name, "v10") else .V0
}

cris_cache_fini :: proc "contextless" (cache: ^Cris_Cache) {
	for &family in cache {
		for &found in family {
			util.free(rawptr(found))
			found = nil
		}
	}
}

// A field of the opcode with 4 bits
cris_low_register :: #force_inline proc "contextless" (word: u16) -> u8 {
	return u8(word & 0xf)
}

cris_high_register :: #force_inline proc "contextless" (word: u16) -> u8 {
	return u8(word >> 12)
}

cris_is_incremented :: #force_inline proc "contextless" (word: u16) -> bool {
	return word & 0x400 != 0
}

// The next word or number behind the opcode is meant by incrementing pc.
cris_is_immediate :: #force_inline proc "contextless" (word: u16) -> bool {
	return cris_is_incremented(word) && cris_low_register(word) == 15
}

cris_special_register :: proc "contextless" (word: u16, family: Cris_Family) -> ^Cris_Special_Register {
	number := cris_high_register(word)
	return &new_special_registers[number] if family == .V32 else &old_special_registers[number]
}

// The size of the operand in the opcode, which is 8 for the size that does not
// exist.
@(private = "file")
field_size :: proc "contextless" (opcode: ^Cris_Opcode, word: u16) -> int {
	is_short := len(opcode.operands) > 0 && opcode.operands[0] == 'z'
	return 1 << (word >> 4 & (1 if is_short else 3))
}

// How many bytes a number for a place in the memory has. pc always stays even.
cris_immediate_size :: proc "contextless" (opcode: ^Cris_Opcode, word: u16, family: Cris_Family) -> int {
	size: int
	switch opcode.immediate {
	case .Fixed:
		return 4
	case .Special_Register:
		if family == .V32 {
			return 4
		}
		size = int(cris_special_register(word, family).size)
	case .None, .Field:
		size = field_size(opcode, word)
	}
	return (size + 1) &~ 1
}

@(private = "file")
prefix_kind :: proc "contextless" (prefix: ^Cris_Opcode, word: u16) -> Cris_Prefix_Kind {
	switch prefix.set {
	case CRIS_DIP:
		return .Dip
	case CRIS_BDAP_QUICK:
		switch i8(word) {
		case -1:
			return .Push_1
		case -2:
			return .Push_2
		case -4:
			return .Push_4
		}
	}
	return .Other
}

@(private = "file")
is_push :: proc "contextless" (value: u8, word: u16, kind: Cris_Prefix_Kind, family: Cris_Family) -> bool {
	size: u8
	#partial switch kind {
	case .Push_1:
		size = 1
	case .Push_2:
		size = 2
	case .Push_4:
		size = 4
	case:
		return false
	}
	if value == 'P' {
		return size == cris_special_register(word, family).size
	}
	return size == 4 && word & 0x30 == 0x20
}

// Whether the operands allow this instruction. The score is higher if they are
// more specific.
@(private = "file")
rate_operands :: proc "contextless" (
	operands: string,
	word: u16,
	kind: Cris_Prefix_Kind,
	family: Cris_Family,
) -> (
	score: int,
	ok: bool,
) {
	uses_prefix := kind == .None
	for i in 0 ..< len(operands) {
		switch operands[i] {
		case '!':
			if kind != .None || family != .V0 {
				return
			}
		case 'M':
			// The special registers that are always 0
			switch cris_high_register(word) {
			case 0, 4, 8:
			case:
				return
			}
		case 'm':
			if word & 0x30 == 0x30 {
				return
			}
		case 'S':
			if kind == .None || cris_is_incremented(word) {
				return
			}
			uses_prefix = true
		case 's', 'y', 'Y':
			if kind == .Dip && cris_is_incremented(word) {
				return
			}
			uses_prefix = true
		case 'B':
			if !is_push(operands[i + 1], word, kind, family) {
				return
			}
			uses_prefix = true
		case 'D':
			if cris_high_register(word) != cris_low_register(word) {
				return
			}
			score += 5
		case 'P':
			// Less than the 4 bits of an opcode for only one of the registers
			score += 3
		}
	}
	return score, uses_prefix
}

@(private = "file")
search_opcode :: proc "contextless" (word: u16, kind: Cris_Prefix_Kind, family: Cris_Family) -> ^Cris_Opcode {
	// Nothing is better than an opcode without any operands.
	PERFECT_SCORE :: 2 * 16

	excluded := Cris_Versions.Old if family == .V32 else Cris_Versions.New
	best: ^Cris_Opcode
	best_score := -1
	for &opcode in cris_opcodes {
		if opcode.versions == excluded || word & opcode.set != opcode.set || word & opcode.clear != 0 {
			continue
		}
		score, ok := rate_operands(opcode.operands, word, kind, family)
		if !ok {
			continue
		}
		// A bit of the opcode counts twice, otherwise "move p8, r10" would be
		// better than "clear.d r10".
		score += 2 * int(intrinsics.count_ones(opcode.set | opcode.clear))
		if score > best_score {
			best, best_score = &opcode, score
			if score >= PERFECT_SCORE {
				break
			}
		}
	}
	return best
}

@(private = "file")
find_opcode :: proc "contextless" (
	cache: ^Cris_Cache,
	word: u16,
	kind: Cris_Prefix_Kind,
	family: Cris_Family,
) -> ^Cris_Opcode {
	found := &cache[family][kind]
	if found^ == nil {
		found^ = Found(util.calloc(1, size_of([OPCODE_COUNT]u16)))
		if found^ == nil {
			// It only takes longer without a table.
			return search_opcode(word, kind, family)
		}
	}
	entry := &found^[word]
	switch entry^ {
	case NOT_SEARCHED:
		opcode := search_opcode(word, kind, family)
		entry^ = NOT_FOUND if opcode == nil else u16(intrinsics.ptr_sub(opcode, &cris_opcodes[0])) + 1
		return opcode
	case NOT_FOUND:
		return nil
	}
	return &cris_opcodes[entry^ - 1]
}

@(private = "file")
size_of_instruction :: proc "contextless" (opcode: ^Cris_Opcode, word: u16, has_prefix: bool, family: Cris_Family) -> int {
	size := 2
	for i in 0 ..< len(opcode.operands) {
		switch opcode.operands[i] {
		case 's', 'N', 'Y':
			if cris_is_immediate(word) && !has_prefix {
				size += cris_immediate_size(opcode, word, family)
			}
		case 'n':
			size += 4
		case 'b':
			size += 2
		}
	}
	return size
}

// Returns false if there are not enough bytes. The opcode is nil and the size the
// one of a word if there is no such instruction. A prefix without an instruction
// that needs it is an instruction itself.
cris_decode :: proc "contextless" (
	cache: ^Cris_Cache,
	family: Cris_Family,
	data: []u8,
) -> (
	instruction: Cris_Instruction,
	ok: bool,
) {
	if len(data) < 2 {
		return
	}
	copy(instruction.bytes[:], data)
	word := endian.unchecked_get_u16le(instruction.bytes[:])
	opcode := find_opcode(cache, word, .None, family)
	instruction.word = word
	instruction.opcode = opcode
	instruction.size = 2
	if opcode == nil {
		return instruction, true
	}
	instruction.size = size_of_instruction(opcode, word, false, family)
	is_prefix := len(opcode.operands) > 0 && opcode.operands[0] == 'p'
	if is_prefix && len(data) >= instruction.size + 2 {
		next := endian.unchecked_get_u16le(instruction.bytes[instruction.size:])
		main := find_opcode(cache, next, prefix_kind(opcode, word), family)
		if main != nil {
			instruction.prefix = opcode
			instruction.prefix_word = word
			instruction.prefix_size = instruction.size
			instruction.opcode = main
			instruction.word = next
			instruction.size += size_of_instruction(main, next, true, family)
		}
	}
	return instruction, instruction.size <= len(data)
}
