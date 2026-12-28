// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for Java bytecode.
package rz_arch

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

JAVA_MAX_ASSEMBLED :: 6

@(private = "file")
find_definition :: proc "contextless" (text: cstring) -> (opcode, length: int, ok: bool) {
	// All names start with a small letter.
	first := ([^]u8)(rawptr(text))[0] | 0x20
	for &definition, i in java_definitions {
		if definition.name == nil || ([^]u8)(rawptr(definition.name))[0] != first {
			continue
		}
		// The longest name wins: "pop2" starts with "pop".
		name_length := len(definition.name)
		if name_length > length && util.rz_str_ncasecmp(text, definition.name, c.size_t(name_length)) == 0 {
			opcode, length, ok = i, name_length, true
		}
	}
	return
}

@(private = "file")
skip_pool_prefix :: proc "contextless" (text: cstring) -> cstring {
	if libc.strncmp(text, JAVA_POOL_PREFIX, len(JAVA_POOL_PREFIX)) == 0 {
		return cstring(([^]u8)(rawptr(text))[len(JAVA_POOL_PREFIX):])
	}
	return text
}

// Same as strtoll() with base 0 in C, which accepts the prefix 0b.
read_integer :: proc "contextless" (text: cstring) -> (number: i64, rest: cstring) {
	end: [^]u8
	digits, is_negative := util.binary_digits(text)
	if digits == nil {
		number = i64(libc.strtoll(text, &end, 0))
		return number, cstring(end)
	}
	LIMIT :: u64(max(i64))
	magnitude := u64(libc.strtoull(digits, &end, 2))
	number = i64(-min(magnitude, LIMIT + 1) if is_negative else min(magnitude, LIMIT))
	return number, cstring(end)
}

// The number is not checked against the range.
@(private = "file")
report_invalid_number :: proc "contextless" (input: cstring, low, high: c.int) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"[!] java_assembler: '%s' is not a valid number between %d and %d (inclusive).\n",
		input,
		low,
		high,
	)
}

@(private = "file")
parse_number :: proc "contextless" (text, input: cstring, low, high: c.int) -> (number: i64, ok: bool) {
	if !util.rz_is_valid_input_num_value(nil, text) {
		report_invalid_number(input, low, high)
		return
	}
	number, _ = read_integer(text)
	return number, true
}

// Parses the first of two numbers, which rz_is_valid_input_num_value() would
// take for one expression.
@(private = "file")
parse_first_number :: proc "contextless" (text: cstring, high: c.int) -> (number: i64, next: cstring, ok: bool) {
	rest: cstring
	number, rest = read_integer(text)
	if rawptr(rest) == rawptr(text) {
		report_invalid_number(text, 0, high)
		return
	}
	return number, util.rz_str_trim_head_ro(rest), true
}

@(private = "file")
put :: #force_inline proc "contextless" (output: []u8, number: $T) {
	intrinsics.unaligned_store((^T)(raw_data(output)), number)
}

@(private = "file")
encode_array_type :: proc "contextless" (text: cstring) -> (type: u8, ok: bool) {
	for name, i in java_array_types {
		if libc.strncmp(text, name, len(name)) == 0 {
			return u8(JAVA_FIRST_ARRAY_TYPE + i), true
		}
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"[!] java_assembler: '%s' is not a valid native type (accepted: bool, char, float, double, byte, short, int, long).\n",
		text,
	)
	return
}

// Writes the operands behind the opcode and returns the size of the instruction.
@(private = "file")
encode_operands :: proc "contextless" (
	output: ^[JAVA_MAX_ASSEMBLED]u8,
	operands: Java_Operands,
	text: cstring,
	pc: u64,
) -> (
	size: c.int,
	ok: bool,
) {
	#partial switch operands {
	case .None:
		return 1, true
	case .Switch:
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] java_assembler: not implemented.\n")
		return
	}
	if util.str_is_empty(text) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] java_assembler: the input is empty.\n")
		return
	}
	switch operands {
	case .None, .Switch:
	case .Signed_8, .Unsigned_8:
		number := parse_number(text, text, c.int(min(i8)), c.int(max(i8))) or_return
		output[1] = u8(number)
		size = 2
	case .Unsigned_8_Signed_8:
		first, next := parse_first_number(text, c.int(max(u8))) or_return
		second := parse_number(next, text, 0, c.int(max(u8))) or_return
		output[1], output[2] = u8(first), u8(second)
		size = 3
	case .Signed_16:
		number := parse_number(text, text, c.int(min(i16)), c.int(max(i16))) or_return
		put(output[1:], u16be(number))
		size = 3
	case .Pool_8:
		input := skip_pool_prefix(text)
		number := parse_number(input, input, 0, c.int(max(u8))) or_return
		output[1] = u8(number)
		size = 2
	case .Pool_16:
		input := skip_pool_prefix(text)
		number := parse_number(input, input, 0, c.int(max(u16))) or_return
		put(output[1:], u16be(number))
		size = 3
	case .Pool_16_And_8, .Invoke:
		input := skip_pool_prefix(text)
		first, next := parse_first_number(input, c.int(max(u16))) or_return
		second := parse_number(next, input, 0, c.int(max(u8))) or_return
		put(output[1:], u16be(first))
		output[3] = u8(second)
		size = 5 if operands == .Invoke else 4
	case .Address_16:
		number := parse_number(text, text, c.int(min(i16)), c.int(max(i16))) or_return
		put(output[1:], u16be(u64(number) - pc))
		size = 3
	case .Address_32:
		number := parse_number(text, text, c.int(min(i16)), c.int(max(i16))) or_return
		put(output[1:], u32be(u64(number) - pc))
		size = 5
	case .Array_Type:
		output[1] = encode_array_type(text) or_return
		size = 2
	}
	return size, true
}

// Encodes the instruction behind the prefix. Its operands have 16 bits then.
@(private = "file")
encode_wide :: proc "contextless" (output: ^[JAVA_MAX_ASSEMBLED]u8, text: cstring) -> (size: c.int, ok: bool) {
	opcode, length, found := find_definition(text)
	if !found || !java_can_be_wide(java_definitions[opcode].operands) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] java_assembler: '%s' cannot have the prefix wide.\n",
			text,
		)
		return
	}
	operands := util.rz_str_trim_head_ro(cstring(([^]u8)(rawptr(text))[length:]))
	if util.str_is_empty(operands) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] java_assembler: the input is empty.\n")
		return
	}
	output[1] = u8(opcode)
	if java_definitions[opcode].operands == .Unsigned_8 {
		index := parse_number(operands, operands, 0, c.int(max(u16))) or_return
		put(output[2:], u16be(index))
		return 4, true
	}
	index, next := parse_first_number(operands, c.int(max(u16))) or_return
	constant := parse_number(next, operands, 0, c.int(max(u16))) or_return
	put(output[2:], u16be(index))
	put(output[4:], u16be(constant))
	return 6, true
}

java_assemble :: proc "contextless" (
	text: cstring,
	pc: u64,
) -> (
	output: [JAVA_MAX_ASSEMBLED]u8,
	size: c.int,
	ok: bool,
) {
	if !util.precondition(!util.str_is_empty(text)) {
		return
	}
	opcode, length, found := find_definition(text)
	if !found {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] java_assembler: invalid assembly.\n")
		return
	}
	output[0] = u8(opcode)
	operands := util.rz_str_trim_head_ro(cstring(([^]u8)(rawptr(text))[length:]))
	if opcode == JAVA_WIDE && !util.str_is_empty(operands) {
		size, ok = encode_wide(&output, operands)
		return
	}
	size, ok = encode_operands(&output, java_definitions[opcode].operands, operands, pc)
	return
}
