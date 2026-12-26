// SPDX-FileCopyrightText: 1994-2012 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2008-2012 Synopsys Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

// The disassembler for the 32-bit instructions of ARCompact, the instruction
// set of ARCtangent-A5, ARC 600 and ARC 700.
package rz_arch_gnu

import "core:encoding/endian"
import util "rz:util/odin"

@(private = "file")
NOP :: 0x264a7000

// The major opcodes below it have 32 bits, the others 16.
@(private = "file")
FIRST_SHORT_OPCODE :: 0x0c

// The second minor opcode, which selects instructions with one source.
@(private = "file")
MINOR_SINGLE :: 0x2f

// How the operands of an instruction are encoded and written.
@(private = "file")
Form :: enum u8 {
	None,
	Three, // a, b, c
	Two, // b, c
	Compare, // b, c without a result
	Multiply, // 0, b, c
	Flag, // c
	Jump, // [c]
	Loop, // address
	Branch, // address
	Compare_Branch, // b, c,address
	Move, // b, c with a condition
	Load, // a, [b, s9]
	Load_Indexed, // a, [b, c]
	Store, // c, [b, s9]
	Load_Auxiliary, // b, [c]
	Store_Auxiliary, // b, [c]
	Exchange, // b, [c]
	Sleep, // c
}

@(private = "file")
Description :: struct {
	name: cstring,
	form: Form,
}

// Minor opcodes of the major opcode 4.
@(private = "file", rodata)
base_instructions := [0x38]Description {
	0x00 = {"add", .Three},
	0x01 = {"adc", .Three},
	0x02 = {"sub", .Three},
	0x03 = {"sbc", .Three},
	0x04 = {"and", .Three},
	0x05 = {"or", .Three},
	0x06 = {"bic", .Three},
	0x07 = {"xor", .Three},
	0x08 = {"max", .Three},
	0x09 = {"min", .Three},
	0x0a = {"mov", .Move},
	0x0b = {"tst", .Compare},
	0x0c = {"cmp", .Compare},
	0x0d = {"rcmp", .Compare},
	0x0e = {"rsub", .Three},
	0x0f = {"bset", .Three},
	0x10 = {"bclr", .Three},
	0x11 = {"btst", .Compare},
	0x12 = {"bxor", .Three},
	0x13 = {"bmsk", .Three},
	0x14 = {"add1", .Three},
	0x15 = {"add2", .Three},
	0x16 = {"add3", .Three},
	0x17 = {"sub1", .Three},
	0x18 = {"sub2", .Three},
	0x19 = {"sub3", .Three},
	0x1a = {"mpy", .Three},
	0x1b = {"mpyh", .Three},
	0x1c = {"mpyhu", .Three},
	0x1d = {"mpyu", .Three},
	0x1e = {"mpyw", .Three},
	0x1f = {"mpyuw", .Three},
	0x20 = {"j", .Jump},
	0x21 = {"j", .Jump},
	0x22 = {"jl", .Jump},
	0x23 = {"jl", .Jump},
	0x24 ..= 0x27 = {"???", .Three},
	0x28 = {"lp", .Loop},
	0x29 = {"flag", .Flag},
	0x2a = {"lr", .Load_Auxiliary},
	0x2b = {"sr", .Store_Auxiliary},
	0x2c ..= 0x2f = {"???", .Three},
	0x30 ..= 0x31 = {"ld", .Load_Indexed},
	0x32 ..= 0x33 = {"ldb", .Load_Indexed},
	0x34 ..= 0x35 = {"ldw", .Load_Indexed},
	0x36 ..= 0x37 = {"???", .Load_Indexed},
}

@(private = "file", rodata)
single_instructions := [0x12]Description {
	0x00 = {"asl", .Two},
	0x01 = {"asr", .Two},
	0x02 = {"lsr", .Two},
	0x03 = {"ror", .Two},
	0x04 = {"rrc", .Two},
	0x05 = {"sexb", .Two},
	0x06 = {"sexw", .Two},
	0x07 = {"extb", .Two},
	0x08 = {"extw", .Two},
	0x09 = {"abs", .Two},
	0x0a = {"not", .Two},
	0x0b = {"rlc", .Two},
	0x0c = {"ex", .Exchange},
	0x0d ..= 0x0f = {"???", .Two},
	0x10 = {"llock", .Exchange},
	0x11 = {"scond", .Exchange},
}

// Minor opcodes of the major opcode 5.
@(private = "file", rodata)
extension_instructions := [0x2a]Description {
	0x00 = {"asl", .Three},
	0x01 = {"lsr", .Three},
	0x02 = {"asr", .Three},
	0x03 = {"ror", .Three},
	0x04 = {"mul64", .Multiply},
	0x05 = {"mulu64", .Multiply},
	0x06 = {"adds", .Three},
	0x07 = {"subs", .Three},
	0x08 = {"divaw", .Three},
	0x09 = {"???", .Three},
	0x0a = {"asls", .Three},
	0x0b = {"asrs", .Three},
	0x0c ..= 0x27 = {"???", .Three},
	0x28 = {"addsdw", .Three},
	0x29 = {"subsdw", .Three},
}

@(private = "file", rodata)
single_extension_names := [10]cstring {
	"swap", "norm", "sat16", "rnd16", "abssw", "abss", "negsw", "negs", "normw", "swape",
}

@(private = "file", rodata)
compare_branch_names := [16]cstring {
	"breq", "brne", "brlt", "brge", "brlo", "brhs", "???", "???",
	"???", "???", "???", "???", "???", "???", "bbit0", "bbit1",
}

// The fourth size of loads and stores.
@(private = "file")
INVALID_SIZE :: 3

@(private = "file", rodata)
load_names := [4]cstring{"ld", "ldb", "ldw", "???"}

@(private = "file", rodata)
store_names := [4]cstring{"st", "stb", "stw", "???"}

@(private = "file", rodata)
write_back_names := [4]cstring{"", ".a", ".ab", ".as"}

@(private = "file")
Instruction :: struct {
	word:    u32,
	long:    u32, // the long immediate
	address: u32, // of the instruction, a multiple of 4
}

// Which operand the bits of c are.
@(private = "file")
Format :: enum u32 {
	Register,
	Unsigned_6,
	Signed_12, // with the bits of a
	Conditional, // the bits of a have a condition, and 0x20 for Unsigned_6
}

@(private = "file")
format_of :: proc "contextless" (word: u32) -> Format {
	return Format(word >> 22 & 3)
}

@(private = "file")
field_a :: proc "contextless" (word: u32) -> u32 {
	return word & 0x3f
}

arc_compact_field_b :: proc "contextless" (word: u32) -> u32 {
	return word >> 24 & 7 | word >> 9 & 0x38
}

arc_compact_field_c :: proc "contextless" (word: u32) -> u32 {
	return word >> 6 & 0x3f
}

@(private = "file")
minor_opcode :: proc "contextless" (word: u32) -> u32 {
	return word >> 16 & 0x3f
}

@(private = "file")
is_c_register :: proc "contextless" (word: u32) -> bool {
	format := format_of(word)
	return format == .Register || format == .Conditional && word & 0x20 == 0
}

arc_compact_signed_12 :: proc "contextless" (word: u32) -> u32 {
	return arc_sign_extend(field_a(word) << 6 | arc_compact_field_c(word), 12)
}

// The offset of loads and stores, in bytes if the mode is not .as.
arc_compact_offset :: proc "contextless" (word: u32) -> u32 {
	return arc_sign_extend(word >> 16 & 0xff | word >> 7 & 0x100, 9)
}

// The distance of b and bl to their target. Far branches have more bits instead of a condition.
arc_compact_branch_offset :: proc "contextless" (word: u32) -> (offset: u32, is_far: bool) {
	is_linked := word >> 27 == 1
	is_far = word & (0x20000 if is_linked else 0x10000) != 0
	offset = word >> 18 & 0x1ff << 2 if is_linked else word >> 17 & 0x3ff << 1
	offset |= word >> 6 & 0x3ff << 11
	if is_far {
		offset |= word & 0xf << 21
	}
	return arc_sign_extend(offset, 25 if is_far else 21), is_far
}

arc_compact_compare_branch_offset :: proc "contextless" (word: u32) -> u32 {
	return arc_sign_extend(word >> 16 & 0xfe | word >> 7 & 0x100, 9)
}

// Whether a long immediate follows the instruction. Register 62 stands for it
// as a source, as a destination it only discards the result.
arc_compact_has_long :: proc "contextless" (word: u32) -> bool {
	b := arc_compact_field_b(word) == ARC_LONG_IMMEDIATE
	c := arc_compact_field_c(word) == ARC_LONG_IMMEDIATE
	is_register := is_c_register(word)
	major := word >> 27
	minor := minor_opcode(word)
	switch major {
	case 1:
		// Only a comparison has operands, 0x10 is for an immediate c.
		return word & 0x10000 != 0 && (b || c && word & 0x10 == 0)
	case 2:
		return b
	case 3:
		return b || c
	case 4 ..= 8:
	case:
		return false
	}
	if minor == MINOR_SINGLE {
		single := field_a(word)
		switch {
		case single == 0x3f:
			// Of the instructions without a destination, only sleep has an operand.
			return major == 4 && word >> 24 & 7 == 1 && c && format_of(word) == .Register
		case major == 4 && (single == 0x0c || single == 0x11):
			// ex and scond read b too.
			return b || c && format_of(word) != .Unsigned_6
		}
		return c && format_of(word) != .Unsigned_6
	}
	if major == 4 {
		switch minor {
		case 0x0a, 0x20 ..= 0x23, 0x29:
			// b is the destination of mov, and not used by jumps and flag.
			return c && is_register
		case 0x28:
			return false
		case 0x2a:
			return c && format_of(word) == .Register
		case 0x2b:
			return b || c && format_of(word) == .Register
		case 0x30 ..= 0x37:
			// The format of loads is the mode of the write-back.
			return b || c
		}
	}
	return b || c && is_register
}

@(private = "file")
describe_single :: proc "contextless" (word: u32) -> Description {
	single := field_a(word)
	if single == 0x3f {
		switch word >> 24 & 7 {
		case 1:
			return {"sleep", .Sleep}
		case 2:
			return {"swi", .None}
		case 3:
			if format_of(word) == .Unsigned_6 {
				return {"sync", .None}
			}
		case 4:
			return {"rtie", .None}
		case 5:
			return {"brk", .None}
		}
		return {"???", .None}
	}
	return single_instructions[single] if single < len(single_instructions) else {"???", .Two}
}

@(private = "file")
describe :: proc "contextless" (word: u32) -> Description {
	minor := minor_opcode(word)
	single := field_a(word)
	switch word >> 27 {
	case 0:
		return {"b", .Branch}
	case 1:
		if word & 0x10000 == 0 {
			return {"bl", .Branch}
		}
		return {compare_branch_names[word & 0xf], .Compare_Branch}
	case 2:
		return {load_names[word >> 7 & 3], .Load}
	case 3:
		return {store_names[word >> 1 & 3], .Store}
	case 4:
		switch {
		case word == NOP:
			return {"nop", .None}
		case minor == MINOR_SINGLE:
			return describe_single(word)
		case minor < len(base_instructions):
			return base_instructions[minor]
		}
	case 5:
		if minor == MINOR_SINGLE && single < len(single_extension_names) {
			return {single_extension_names[single], .Two}
		}
		if minor < len(extension_instructions) {
			return extension_instructions[minor]
		}
	case 6:
		if minor == MINOR_SINGLE && single == 0x1a {
			return {"rtsc", .Two}
		}
	case 7, 8:
	case:
		return {"???", .None}
	}
	if minor == MINOR_SINGLE {
		return {"???", .None if single == 0x3f else .Two}
	}
	return {"???", .Three}
}

@(private = "file")
source_of :: proc "contextless" (instruction: Instruction, number: u32) -> Arc_Operand {
	return arc_number(instruction.long) if number == ARC_LONG_IMMEDIATE else arc_register(number)
}

@(private = "file")
destination_of :: proc "contextless" (number: u32) -> Arc_Operand {
	return arc_number(0) if number == ARC_LONG_IMMEDIATE else arc_register(number)
}

@(private = "file")
second_source :: proc "contextless" (instruction: Instruction) -> Arc_Operand {
	word := instruction.word
	switch {
	case is_c_register(word):
		return source_of(instruction, arc_compact_field_c(word))
	case format_of(word) == .Signed_12:
		return arc_number(arc_compact_signed_12(word))
	}
	return arc_number(arc_compact_field_c(word))
}

@(private = "file")
single_source :: proc "contextless" (instruction: Instruction) -> Arc_Operand {
	word := instruction.word
	c := arc_compact_field_c(word)
	return arc_number(c) if format_of(word) == .Unsigned_6 else source_of(instruction, c)
}

@(private = "file")
condition_of :: proc "contextless" (word: u32) -> u32 {
	return word & 0x1f if format_of(word) == .Conditional else 0
}

@(private = "file")
write_hexadecimal :: proc "contextless" (text: ^util.String_Buffer, value: u32) {
	util.rz_strbuf_appendf(text, "0x%08x" if value > 0x10000 else "0x%x", value)
}

arc_compact_write_operand :: proc "contextless" (text: ^util.String_Buffer, operand: Arc_Operand) {
	value := i32(operand.value)
	switch {
	case operand.is_register:
		arc_write_register(text, operand.value)
	case value > -257 && value < 256:
		util.rz_strbuf_appendf(text, "%d", value)
	case:
		write_hexadecimal(text, operand.value)
	}
}

arc_compact_write_operands :: proc "contextless" (text: ^util.String_Buffer, operands: ..Arc_Operand) {
	for operand, i in operands {
		if i > 0 {
			util.rz_strbuf_append(text, ", ")
		}
		arc_compact_write_operand(text, operand)
	}
}

// Writes the operand in front of an address.
@(private = "file")
write_transferred :: proc "contextless" (text: ^util.String_Buffer, operand: Arc_Operand) {
	arc_compact_write_operand(text, operand)
	util.rz_strbuf_append(text, ", [" if operand.is_register else ",[")
}

@(private = "file")
write_auxiliary :: proc "contextless" (
	text: ^util.String_Buffer,
	name: cstring,
	instruction: Instruction,
	transferred: Arc_Operand,
) {
	word := instruction.word
	number: Arc_Operand
	switch format_of(word) {
	case .Register:
		number = source_of(instruction, arc_compact_field_c(word))
	case .Unsigned_6:
		number = arc_number(arc_compact_field_c(word))
	case .Signed_12:
		number = arc_number(arc_compact_signed_12(word))
	case .Conditional:
		// This format is reserved.
		number = arc_register(0)
	}
	arc_write_mnemonic(text, name)
	write_transferred(text, transferred)
	if number.is_register {
		arc_write_register(text, number.value)
	} else {
		write_hexadecimal(text, number.value)
	}
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_jump :: proc "contextless" (text: ^util.String_Buffer, name: cstring, instruction: Instruction) {
	word := instruction.word
	target := second_source(instruction)
	returns := target.is_register && target.value >= ARC_REGISTER_ILINK1 && target.value <= ARC_REGISTER_BLINK
	arc_write_mnemonic(text, name, {
		condition         = condition_of(word),
		condition_in_name = true,
		sets_flags        = returns && word & 0x8000 != 0,
		delay             = ".d" if word & 0x10000 != 0 else nil,
	})
	if !target.is_register {
		arc_write_address(text, target.value)
		return
	}
	util.rz_strbuf_append(text, "[")
	arc_write_register(text, target.value)
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_branch :: proc "contextless" (text: ^util.String_Buffer, name: cstring, instruction: Instruction) {
	word := instruction.word
	offset, is_far := arc_compact_branch_offset(word)
	arc_write_mnemonic(text, name, {
		condition         = 0 if is_far else word & 0x1f,
		condition_in_name = true,
		delay             = ".d" if word & 0x20 != 0 else nil,
	})
	arc_write_address(text, instruction.address + offset)
}

@(private = "file")
write_load :: proc "contextless" (text: ^util.String_Buffer, name: cstring, instruction: Instruction) {
	word := instruction.word
	b := source_of(instruction, arc_compact_field_b(word))
	a := field_a(word)
	size := word >> 7 & 3
	is_prefetch := a == ARC_LONG_IMMEDIATE && size != INVALID_SIZE
	arc_write_mnemonic(text, "prefetch" if is_prefetch else name, {
		sign_extends = word & 0x40 != 0,
		write_back   = write_back_names[word >> 9 & 3] if b.is_register else nil,
		uncached     = word & 0x800 != 0,
	})
	if a != ARC_LONG_IMMEDIATE {
		arc_write_register(text, a)
		util.rz_strbuf_append(text, ", ")
	}
	util.rz_strbuf_append(text, "[")
	offset := arc_compact_offset(word)
	if b.is_register {
		arc_compact_write_operands(text, b, arc_number(offset))
	} else {
		arc_compact_write_operand(text, arc_number(b.value + offset))
	}
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_load_indexed :: proc "contextless" (text: ^util.String_Buffer, name: cstring, instruction: Instruction) {
	word := instruction.word
	a := field_a(word)
	size := word >> 17 & 3
	is_prefetch := a == ARC_LONG_IMMEDIATE && size != INVALID_SIZE
	arc_write_mnemonic(text, "prefetch" if is_prefetch else name, {
		sign_extends = word & 0x10000 != 0,
		write_back   = write_back_names[word >> 22 & 3],
		uncached     = word & 0x8000 != 0,
	})
	if a != ARC_LONG_IMMEDIATE {
		arc_write_register(text, a)
		util.rz_strbuf_append(text, ", ")
	}
	util.rz_strbuf_append(text, "[")
	arc_compact_write_operands(
		text,
		source_of(instruction, arc_compact_field_b(word)),
		source_of(instruction, arc_compact_field_c(word)),
	)
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_store :: proc "contextless" (text: ^util.String_Buffer, name: cstring, instruction: Instruction) {
	word := instruction.word
	arc_write_mnemonic(text, name, {
		write_back = write_back_names[word >> 3 & 3],
		uncached   = word & 0x20 != 0,
	})
	write_transferred(text, source_of(instruction, arc_compact_field_c(word)))
	arc_compact_write_operand(text, source_of(instruction, arc_compact_field_b(word)))
	offset := arc_compact_offset(word)
	if offset != 0 {
		util.rz_strbuf_append(text, ", ")
		arc_compact_write_operand(text, arc_number(offset))
	}
	util.rz_strbuf_append(text, "]")
}

@(private = "file")
write_instruction :: proc "contextless" (text: ^util.String_Buffer, instruction: Instruction) {
	word := instruction.word
	b := arc_compact_field_b(word)
	sets_flags := word & 0x8000 != 0
	name, form := expand_values(describe(word))
	switch form {
	case .None:
		arc_write_mnemonic(text, name)
	case .Three:
		format := format_of(word)
		is_a_used := format == .Register || format == .Unsigned_6
		arc_write_mnemonic(text, name, {condition = condition_of(word), sets_flags = sets_flags})
		arc_compact_write_operands(
			text,
			destination_of(field_a(word) if is_a_used else b),
			source_of(instruction, b),
			second_source(instruction),
		)
	case .Two:
		arc_write_mnemonic(text, name, {sets_flags = sets_flags})
		arc_compact_write_operands(text, destination_of(b), single_source(instruction))
	case .Move:
		arc_write_mnemonic(text, name, {condition = condition_of(word), sets_flags = sets_flags})
		arc_compact_write_operands(text, destination_of(b), second_source(instruction))
	case .Compare:
		arc_write_mnemonic(text, name, {condition = condition_of(word)})
		arc_compact_write_operands(text, source_of(instruction, b), second_source(instruction))
	case .Multiply:
		arc_write_mnemonic(text, name, {condition = condition_of(word)})
		// The result is in other registers.
		arc_compact_write_operands(text, arc_number(0), source_of(instruction, b), second_source(instruction))
	case .Flag:
		arc_write_mnemonic(text, name, {condition = condition_of(word)})
		arc_compact_write_operand(text, second_source(instruction))
	case .Sleep:
		arc_write_mnemonic(text, name)
		c := arc_compact_field_c(word)
		mode := source_of(instruction, c) if format_of(word) == .Register else arc_number(c)
		if mode.is_register || mode.value != 0 {
			arc_compact_write_operand(text, mode)
		}
	case .Jump:
		write_jump(text, name, instruction)
	case .Loop:
		is_conditional := format_of(word) == .Conditional
		offset := (arc_compact_field_c(word) if is_conditional else arc_compact_signed_12(word)) << 1
		arc_write_mnemonic(text, name, {condition = condition_of(word), condition_in_name = true})
		arc_write_address(text, instruction.address + offset)
	case .Branch:
		write_branch(text, name, instruction)
	case .Compare_Branch:
		c := arc_compact_field_c(word)
		arc_write_mnemonic(text, name, {delay = ".d" if word & 0x20 != 0 else nil})
		arc_compact_write_operands(
			text,
			source_of(instruction, b),
			arc_number(c) if word & 0x10 != 0 else source_of(instruction, c),
		)
		util.rz_strbuf_append(text, ",")
		arc_write_address(text, instruction.address + arc_compact_compare_branch_offset(word))
	case .Load:
		write_load(text, name, instruction)
	case .Load_Indexed:
		write_load_indexed(text, name, instruction)
	case .Store:
		write_store(text, name, instruction)
	case .Load_Auxiliary:
		write_auxiliary(text, name, instruction, destination_of(b))
	case .Store_Auxiliary:
		write_auxiliary(text, name, instruction, source_of(instruction, b))
	case .Exchange:
		is_load := field_a(word) == 0x10
		arc_write_mnemonic(text, name, {uncached = sets_flags})
		write_transferred(text, destination_of(b) if is_load else source_of(instruction, b))
		arc_compact_write_operand(text, single_source(instruction))
		util.rz_strbuf_append(text, "]")
	}
}

// Reads 32 bits. In little endian, their halves are in the order of big endian.
arc_compact_read :: proc "contextless" (code: []u8, big_endian: bool) -> (word: u32, ok: bool) {
	if big_endian {
		return endian.get_u32(code, .Big)
	}
	word = endian.get_u32(code, .Little) or_return
	return word << 16 | word >> 16, true
}

// Writes the text of the first instruction of the code, and returns its size.
arc_compact_disassemble :: proc "contextless" (
	text: ^util.String_Buffer,
	code: []u8,
	address: u32,
	big_endian: bool,
) -> (size: int, ok: bool) {
	first := endian.get_u16(code, .Big if big_endian else .Little) or_return
	base := address &~ 3
	if first >> 11 >= FIRST_SHORT_OPCODE {
		long: u32
		size = 2
		if arc_compact16_has_long(first) {
			long = arc_compact_read(code[2:], big_endian) or_return
			size = 6
		}
		arc_compact16_write(text, first, long, base)
		return size, true
	}
	instruction := Instruction{address = base}
	instruction.word = arc_compact_read(code, big_endian) or_return
	size = 4
	if arc_compact_has_long(instruction.word) {
		instruction.long = arc_compact_read(code[4:], big_endian) or_return
		size = 8
	}
	write_instruction(text, instruction)
	return size, true
}
