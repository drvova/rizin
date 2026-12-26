/* Disassembler code for CRIS.
   Copyright (C) 2000-2022 Free Software Foundation, Inc.
   Contributed by Axis Communications AB, Lund, Sweden.
   Written by Hans-Peter Nilsson. */
// SPDX-FileCopyrightText: 2000-2022 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2025 ahmed-kamal2004 <ahmedkamal200427@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

package rz_arch_gnu

import "core:c"
import "core:encoding/endian"
import util "rz:util/odin"

// A table that is indexed with a word cannot be longer.
@(private = "file")
MAX_CASES :: 0x10000

// "adds.w [pc+rN.w], pc", from its prefix without the register
@(private = "file")
CASE_JUMP :: 0xf83f
@(private = "file")
CASE_JUMP_PREFIX :: 0x055f

@(private = "file")
CONDITION_EXTENDED :: 15

// Printed for a size that does not exist
@(private = "file")
BUG_NUMBER :: 42

// The compilers write a switch as
//
//	sub* first, rN
//	bound* count, rN
//	adds.w [pc+rN.w], pc
//
// with a table of distances behind it, which are printed as the cases instead of
// instructions. The state is kept while the instructions are disassembled in
// their order.
Cris_Printer :: struct {
	cache:          Cris_Cache,
	in_table:       bool,
	table_address:  u32, // The distances are relative to it.
	first_case:     i64,
	case_count:     i64, // With the default case
	last_immediate: i64,
}

// The longest instruction has about 40 characters.
@(private = "file")
TEXT_SIZE :: 128

@(private = "file")
Text :: struct {
	bytes:  [TEXT_SIZE]u8,
	length: int,
}

@(private = "file")
Context :: struct {
	using text:    Text,
	printer:       ^Cris_Printer,
	instruction:   ^Cris_Instruction,
	family:        Cris_Family,
	address:       u32, // Of the opcode, behind the prefix
	has_dollars:   bool, // In front of the names of registers
	breaks_switch: bool,
}

@(private = "file", rodata)
general_registers := [16]string {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "sp", "pc",
}

@(private = "file", rodata)
support_registers := [16]string {
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15",
}

@(private = "file", rodata)
conditions := [16]string {
	"hs", "lo", "ne", "eq", "vc", "vs", "pl", "mi", "ls", "hi", "ge", "lt", "gt", "le", "a", "wf",
}

// From the lowest bit on
@(private = "file")
OLD_FLAGS :: "cvznxibm"
@(private = "file")
NEW_FLAGS :: "cvznxiup"

@(private = "file")
write_char :: #force_inline proc "contextless" (text: ^Text, character: u8) {
	if text.length < TEXT_SIZE {
		text.bytes[text.length] = character
		text.length += 1
	}
}

@(private = "file")
write_string :: proc "contextless" (text: ^Text, value: string) {
	for i in 0 ..< len(value) {
		write_char(text, value[i])
	}
}

@(private = "file")
write_digits :: proc "contextless" (text: ^Text, value: u64, base: u64, width: int) {
	letters := "0123456789abcdef"
	digits: [20]u8
	first := len(digits)
	rest := value
	for rest != 0 || len(digits) - first < width {
		first -= 1
		digits[first] = letters[rest % base]
		rest /= base
	}
	write_string(text, string(digits[first:]))
}

@(private = "file")
write_address :: proc "contextless" (text: ^Text, address: u32) {
	write_string(text, "0x")
	write_digits(text, u64(address), 16, 8)
}

@(private = "file")
write_hex :: proc "contextless" (ctx: ^Context, number: u32) {
	ctx.printer.last_immediate = i64(number)
	write_string(ctx, "0x")
	write_digits(ctx, u64(number), 16, 1)
}

@(private = "file")
write_decimal :: proc "contextless" (ctx: ^Context, number: i64) {
	ctx.printer.last_immediate = number
	if number < 0 {
		write_char(ctx, '-')
	}
	write_digits(ctx, u64(abs(number)), 10, 1)
}

@(private = "file")
write_register :: proc "contextless" (ctx: ^Context, name: string) {
	if ctx.has_dollars {
		write_char(ctx, '$')
	}
	write_string(ctx, name)
}

@(private = "file")
write_general :: proc "contextless" (ctx: ^Context, number: u8) {
	write_register(ctx, "acr" if number == 15 && ctx.family == .V32 else general_registers[number])
}

@(private = "file")
write_size :: proc "contextless" (text: ^Text, size: u16) {
	letters := "bwd?"
	write_char(text, '.')
	write_char(text, letters[size & 3])
}

@(private = "file")
write_flags :: proc "contextless" (ctx: ^Context, word: u16) {
	names := NEW_FLAGS if ctx.family == .V32 else OLD_FLAGS
	flags := word >> 8 & 0xf0 | word & 0xf
	for i in 0 ..< len(names) {
		if flags & (1 << uint(i)) != 0 {
			write_char(ctx, names[i])
		}
	}
}

// The number behind an opcode at the offset. One with 2 bytes gets the sign if it
// has one.
@(private = "file")
read_number :: proc "contextless" (instruction: ^Cris_Instruction, offset, size: int, is_signed: bool) -> i32 {
	data := instruction.bytes[offset + 2:]
	if size == 4 {
		return i32(endian.unchecked_get_u32le(data))
	}
	number := endian.unchecked_get_u16le(data)
	return i32(i16(number)) if is_signed else i32(number)
}

@(private = "file")
is_jump :: proc "contextless" (opcode: ^Cris_Opcode) -> bool {
	return ([^]u8)(opcode.name)[0] == 'j'
}

// The number that is used in place of [pc+]
@(private = "file")
print_immediate :: proc "contextless" (ctx: ^Context) {
	opcode, word := ctx.instruction.opcode, ctx.instruction.word
	is_signed := opcode.operands[0] == 'z' && word & 0x20 != 0
	size := cris_immediate_size(opcode, word, ctx.family)
	number: i32 = BUG_NUMBER
	if size <= 4 {
		number = read_number(ctx.instruction, ctx.instruction.prefix_size, size, is_signed)
	} else {
		write_string(ctx, "bug")
	}
	if is_signed {
		write_decimal(ctx, i64(number))
		return
	}
	// It is most likely an address if its highest byte is the one of the
	// instruction or neither 0 nor 0xff.
	high := u32(number) >> 24
	if size == 4 && (high == ctx.address >> 24 || high != 0 && high != 0xff || is_jump(opcode)) {
		write_address(ctx, u32(number))
	} else {
		write_hex(ctx, u32(number))
	}
}

// The place in the memory which is described by the prefix
@(private = "file")
print_prefix :: proc "contextless" (ctx: ^Context) {
	word := ctx.instruction.prefix_word
	low, high := cris_low_register(word), cris_high_register(word)
	switch ctx.instruction.prefix.set {
	case CRIS_DIP:
		if cris_is_immediate(word) {
			write_address(ctx, u32(read_number(ctx.instruction, 0, 4, false)))
			return
		}
		write_char(ctx, '[')
		write_general(ctx, low)
		if cris_is_incremented(word) {
			write_char(ctx, '+')
		}
		write_char(ctx, ']')
	case CRIS_BDAP_QUICK:
		number := i8(word)
		write_general(ctx, high)
		if number >= 0 {
			write_char(ctx, '+')
		}
		write_decimal(ctx, i64(number))
	case CRIS_BIAP:
		write_general(ctx, low)
		write_char(ctx, '+')
		write_general(ctx, high)
		write_size(ctx, word >> 4)
		if ctx.instruction.word == CASE_JUMP && word & 0x0fff == CASE_JUMP_PREFIX {
			count := ctx.printer.case_count
			ctx.printer.in_table = count > 0 && count <= MAX_CASES
		}
	case CRIS_BDAP_INDIRECT:
		write_general(ctx, high)
		if !cris_is_immediate(word) {
			write_string(ctx, "+[")
			write_general(ctx, low)
			if cris_is_incremented(word) {
				write_char(ctx, '+')
			}
			write_char(ctx, ']')
			write_size(ctx, word >> 4)
			return
		}
		size := cris_immediate_size(ctx.instruction.prefix, word, ctx.family)
		number := read_number(ctx.instruction, 0, size, true)
		if size == 4 {
			write_char(ctx, '+')
			write_address(ctx, u32(number))
			return
		}
		if number >= 0 {
			write_char(ctx, '+')
		}
		write_decimal(ctx, i64(number))
	}
}

@(private = "file")
print_memory :: proc "contextless" (ctx: ^Context) {
	word := ctx.instruction.word
	if ctx.instruction.prefix == nil && cris_is_immediate(word) {
		print_immediate(ctx)
		return
	}
	// The target of an indirect jump is not known, so the switch can go on.
	ctx.breaks_switch = false
	write_char(ctx, '[')
	if ctx.instruction.prefix != nil {
		if cris_is_incremented(word) {
			// The address is written back.
			write_general(ctx, cris_low_register(word))
			write_char(ctx, '=')
		}
		print_prefix(ctx)
	} else {
		write_general(ctx, cris_low_register(word))
		if cris_is_incremented(word) {
			write_char(ctx, '+')
		}
	}
	write_char(ctx, ']')
}

// The distance of a branch in the opcode or behind it. It is relative to the
// branch since v32, before that to the next instruction.
cris_branch_distance :: proc "contextless" (instruction: ^Cris_Instruction, family: Cris_Family) -> i32 {
	distance: i32
	if instruction.opcode.kind == .Long_Branch {
		distance = i32(i16(endian.unchecked_get_u16le(instruction.bytes[instruction.prefix_size + 2:])))
	} else {
		distance = i32(instruction.word & 0xfe) - i32(instruction.word & 1) << 8
	}
	return distance if family == .V32 else distance + i32(instruction.size - instruction.prefix_size)
}

@(private = "file")
print_operand :: proc "contextless" (ctx: ^Context, operand: u8) {
	word := ctx.instruction.word
	low, high := cris_low_register(word), cris_high_register(word)
	switch operand {
	case '[', ']':
		write_char(ctx, operand)
	case ',':
		write_string(ctx, ", ")
	case '!', 'd', 'B':
	case 'A':
		write_register(ctx, "acr")
	case 'T':
		write_register(ctx, support_registers[high])
	case 'P':
		write_register(ctx, string(cris_special_register(word, ctx.family).name))
	case 'D', 'r':
		write_general(ctx, low)
	case 'R':
		write_general(ctx, high)
	case 'x':
		write_general(ctx, high)
		write_size(ctx, word >> 4)
	case 'n':
		number := read_number(ctx.instruction, ctx.instruction.prefix_size, 4, false)
		write_address(ctx, ctx.address + u32(number))
	case 'u':
		write_address(ctx, ctx.address + u32(low) * 2)
	case 'N', 'y', 'Y', 'S', 's':
		print_memory(ctx)
	case 'I':
		write_decimal(ctx, i64(word & 0x3f))
	case 'i':
		// 6 bits with the sign
		write_decimal(ctx, i64(i8(word << 2) >> 2))
	case 'c':
		write_decimal(ctx, i64(word & 0x1f))
	case 'C':
		write_decimal(ctx, i64(word & 0xf))
	case 'O', 'Q':
		write_decimal(ctx, i64(i8(word)))
		write_char(ctx, ',')
		write_general(ctx, high)
	case 'f':
		write_flags(ctx, word)
	case 'b':
		// This is the only one whose name depends on the condition.
		is_sticky := high == CONDITION_EXTENDED && ctx.family == .V32
		write_string(ctx, "sb" if is_sticky else conditions[high])
		write_char(ctx, ' ')
		fallthrough
	case 'o':
		ctx.breaks_switch = true
		write_address(ctx, ctx.address + u32(cris_branch_distance(ctx.instruction, ctx.family)))
	}
}

@(private = "file")
print_instruction :: proc "contextless" (ctx: ^Context) {
	opcode, word := ctx.instruction.opcode, ctx.instruction.word
	ctx.breaks_switch = is_jump(opcode)
	write_string(ctx, string(opcode.name))

	operands := opcode.operands
	if len(operands) > 0 && operands[0] == 'p' {
		operands = operands[1:]
	}
	if len(operands) > 0 {
		has_size := true
		switch operands[0] {
		case 'M':
			// Of the special registers 0, 4 and 8
			write_size(ctx, word >> 14)
		case 'm':
			write_size(ctx, word >> 4)
		case 'z':
			write_size(ctx, word >> 4 & 1)
		case:
			has_size = false
		}
		if has_size {
			operands = operands[min(2, len(operands)):]
		}
	}
	if opcode.kind != .Long_Branch {
		write_char(ctx, ' ')
	}
	for i in 0 ..< len(operands) {
		print_operand(ctx, operands[i])
	}
	if ctx.bytes[ctx.length - 1] == ' ' {
		ctx.length -= 1
	}
}

@(private = "file")
has_prefix :: proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

// Collect the first case and the number of cases for a table that may follow. The
// last number counts, which can also be the one of a "move.d first, rN" in front
// of "sub.d rN, rM".
@(private = "file")
follow_switch :: proc "contextless" (ctx: ^Context) {
	printer, name := ctx.printer, string(ctx.instruction.opcode.name)
	switch {
	case has_prefix(name, "sub"):
		printer.first_case = printer.last_immediate
	case has_prefix(name, "add"):
		printer.first_case = -printer.last_immediate
	case has_prefix(name, "bound"):
		printer.case_count = printer.last_immediate + 1
	case ctx.breaks_switch:
		printer.first_case = 0
	}
}

@(private = "file")
print_case :: proc "contextless" (printer: ^Cris_Printer, output: ^util.String_Buffer, index: i64, data: []u8) {
	util.rz_strbuf_appendf(
		output,
		"case %lld%s: -> 0x%08x",
		printer.first_case + index,
		cstring("/default") if index == printer.case_count - 1 else cstring(""),
		printer.table_address + u32(i32(i16(endian.unchecked_get_u16le(data)))),
	)
}

// Returns the size, or -1 if there are not enough bytes.
cris_print :: proc "contextless" (
	printer: ^Cris_Printer,
	output: ^util.String_Buffer,
	address: u32,
	data: []u8,
	family: Cris_Family,
	has_dollars: bool,
) -> c.int {
	if len(data) < 2 {
		return -1
	}
	if printer.in_table {
		offset := address - printer.table_address
		if offset % 2 == 0 && i64(offset / 2) < printer.case_count {
			print_case(printer, output, i64(offset / 2), data)
			return 2
		}
		// Any other address is behind the table or has nothing to do with it.
		printer.in_table = false
		printer.first_case = 0
	}
	if data[0] == 0 && data[1] == 0 {
		// This is a branch to the next instruction, but it is more likely that
		// there is no code.
		util.rz_strbuf_append(output, "bcc ." if family == .V32 else "bcc .+2")
		return 2
	}
	instruction, ok := cris_decode(&printer.cache, family, data)
	if !ok {
		return -1
	}
	if instruction.opcode == nil {
		util.rz_strbuf_appendf(output, "??0x%x", u32(instruction.word))
		return c.int(instruction.size)
	}
	ctx: Context
	ctx.printer = printer
	ctx.instruction = &instruction
	ctx.family = family
	ctx.address = address + u32(instruction.prefix_size)
	ctx.has_dollars = has_dollars
	print_instruction(&ctx)
	util.rz_strbuf_append_n(output, raw_data(ctx.bytes[:]), uint(ctx.length))
	if printer.in_table {
		printer.table_address = address + u32(instruction.size)
	} else {
		follow_switch(&ctx)
	}
	return c.int(instruction.size)
}
