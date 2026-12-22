// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

INVALID_HEX_DIGIT :: 0xff
INVALID_HEX_PAIR :: 0xffff

// A table is several times faster than comparisons in bulk decoding.
@(private = "file", rodata)
hex_digit_values := [256]u8 {
	0x00 ..< '0' = INVALID_HEX_DIGIT,
	'0' = 0,
	'1' = 1,
	'2' = 2,
	'3' = 3,
	'4' = 4,
	'5' = 5,
	'6' = 6,
	'7' = 7,
	'8' = 8,
	'9' = 9,
	':' ..< 'A' = INVALID_HEX_DIGIT,
	'A' = 10,
	'B' = 11,
	'C' = 12,
	'D' = 13,
	'E' = 14,
	'F' = 15,
	'G' ..< 'a' = INVALID_HEX_DIGIT,
	'a' = 10,
	'b' = 11,
	'c' = 12,
	'd' = 13,
	'e' = 14,
	'f' = 15,
	'g' ..= 0xff = INVALID_HEX_DIGIT,
}

@(private = "file")
is_digit :: proc "contextless" (character: u8) -> bool {
	return '0' <= character && character <= '9'
}

@(private = "file")
is_hex_digit :: proc "contextless" (character: u8) -> bool {
	return hex_digit_value(character) != INVALID_HEX_DIGIT
}

@(private = "file")
hex_digit_value :: proc "contextless" (character: u8) -> u8 {
	return hex_digit_values[character]
}

// Returns the value of a hexadecimal digit, or INVALID_HEX_DIGIT.
// The parameter is signed because C callers sign-extend a char.
@(export)
rz_hex_digit_to_byte :: proc "c" (character: i8) -> u8 {
	return hex_digit_value(u8(character))
}

// Returns the value of up to two hexadecimal digits, or INVALID_HEX_PAIR if the
// first character is none.
@(export)
rz_hex_digit_pair_to_byte :: proc "c" (pair: [^]u8) -> u16 {
	high := hex_digit_value(pair[0])
	if high == INVALID_HEX_DIGIT {
		return INVALID_HEX_PAIR
	}
	low := hex_digit_value(pair[1])
	if low == INVALID_HEX_DIGIT {
		return u16(high)
	}
	return u16(high << 4 | low)
}

// Append a digit to value. Returns true if character is not a digit.
@(export)
rz_hex_to_byte :: proc "c" (value: ^u8, character: u8) -> c.bool {
	digit := hex_digit_value(character)
	if digit == INVALID_HEX_DIGIT {
		return true
	}
	value^ = value^ << 4 | digit
	return false
}

// Convert up to two digits, where '.' stands for 0. A single digit becomes the
// high nibble. Returns -1 if there is an invalid character.
@(export)
rz_hex_pair2bin :: proc "c" (pair: [^]u8) -> c.int {
	value: u8
	for shift, i in ([2]uint{4, 0}) {
		character := pair[i]
		if character == 0 || character == ' ' {
			break
		}
		digit := hex_digit_value('0' if character == '.' else character)
		if digit == INVALID_HEX_DIGIT {
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"hex: invalid hexadecimal char '%c' (%s).\n",
				c.int(character),
				cstring(pair),
			)
			return -1
		}
		value |= digit << shift
	}
	return c.int(value)
}

// Write length bytes as lowercase digits and a NUL. Returns length, or 0 without
// writing anything if it is negative.
@(export)
rz_hex_bin2str :: proc "c" (data: [^]u8, length: c.int, output: [^]u8) -> c.int {
	if length < 0 {
		return 0
	}
	writer := Hex_Writer{output[:int(length) * 2 + 1], 0}
	for value in data[:length] {
		write_hex(&writer, value)
	}
	writer.output[writer.used] = 0
	return length
}

// Same as rz_hex_bin2str(), but allocates the output. Returns nil if length is
// negative.
@(export)
rz_hex_bin2strdup :: proc "c" (data: [^]u8, length: c.int) -> [^]u8 {
	if length < 0 {
		return nil
	}
	output := ([^]u8)(malloc(c.size_t(length) * 2 + 1))
	if output != nil {
		rz_hex_bin2str(data, length, output)
	}
	return output
}

// Write the negated value with a minus sign, e.g. 0xffffffff as "-0x1".
@(export)
rz_hex_ut2st_str :: proc "c" (value: u32, output: [^]u8, length: c.int) {
	if length < len("-0xffffffff") + 1 {
		rz_log(
			#procedure,
			#file,
			#line,
			.Fatal,
			nil,
			"Output buffer too small for negative 32bit value.\n",
		)
		return
	}
	snprintf(output, c.size_t(length), "-0x%x", -value)
}

// Convert digits with an optional "0x" prefix, stopping at the first other
// character. An odd number of digits is extended with a leading 0, and makes the
// result negative. Returns the number of bytes written.
@(export)
rz_hex_str2bin_msb :: proc "c" (source: [^]u8, output: [^]u8) -> c.int {
	if !precondition(source != nil && output != nil) || source[0] == 0 {
		return 0
	}
	input := source[:strlen(cstring(source))]
	if len(input) > 1 && input[0] == '0' && input[1] == 'x' {
		input = input[2:]
	}
	size: c.int
	odd := rz_str_ansi_len(cstring(raw_data(input))) % 2 == 1
	if odd {
		if len(input) == 0 || !is_hex_digit(input[0]) {
			return 0
		}
		output[0] = hex_digit_value(input[0])
		input = input[1:]
		size = 1
	}
	for len(input) > 0 {
		// The NUL after the input can be read as the second digit.
		value := rz_hex_digit_pair_to_byte(raw_data(input))
		if value == INVALID_HEX_PAIR {
			break
		}
		output[size] = u8(value)
		size += 1
		input = input[min(2, len(input)):]
	}
	return -size if odd else size
}

// Convert digits, ignoring whitespace, "0x" prefixes and comments in the style of
// C and Python. An odd number of digits is extended with a trailing 0, and makes
// the result negative. Returns the number of bytes written, or 0 if there is any
// other character.
@(export)
rz_hex_str2bin :: proc "c" (source: [^]u8, output: [^]u8) -> c.int {
	if !precondition(source != nil && output != nil) {
		return 0
	}
	input := source[:strlen(cstring(source))]
	digits := 0
	for i := 0; i < len(input); {
		if has_prefix(input[i:], "0x") {
			i += 2
		}
		for ; i < len(input); i += 1 {
			digit := hex_digit_value(input[i])
			if digit == INVALID_HEX_DIGIT {
				break
			}
			output[digits / 2] = output[digits / 2] << 4 | digit
			digits += 1
		}
		if i == len(input) {
			break
		}
		switch {
		case input[i] == '#', has_prefix(input[i:], "//"):
			i = min(find_byte(input, i, "\n") + 1, len(input))
		case has_prefix(input[i:], "/*"):
			i = skip_block_comment(input, i) or_else len(input)
		case input[i] == ' ', input[i] == '\t', input[i] == '\n':
			i += 1
		case:
			return 0
		}
	}
	if digits % 2 == 1 {
		output[digits / 2] <<= 4
		return c.int(-(digits + 1) / 2)
	}
	return c.int(digits / 2)
}

// Same as rz_hex_str2bin() if lsb_extend is set, otherwise the same as
// rz_hex_str2bin_msb(), but accepts '.' as a wildcard. Wildcards and the nibble
// added to an odd number of digits are 0 in output and in mask, which may be nil.
// Returns the number of bytes written to each.
@(export)
rz_hex_str2bin_mask :: proc "c" (source: [^]u8, output, mask: [^]u8, lsb_extend: c.bool) -> c.size_t {
	if !precondition(source != nil && output != nil) || source[0] == 0 {
		return 0
	}
	convert := rz_hex_str2bin if lsb_extend else rz_hex_str2bin_msb
	input := source[:strlen(cstring(source))]
	nibbles := ([^]u8)(calloc(c.size_t(len(input) + 1), 1))
	if nibbles == nil {
		return 0
	}
	defer free(nibbles)
	for character, i in input {
		nibbles[i] = '0' if character == '.' else character
	}
	size := convert(nibbles, output)
	if mask != nil {
		// Convert the mask in the same way as the data, so that they are aligned
		// whatever the prefix, whitespace or number of nibbles is.
		for character, i in input {
			if is_hex_digit(character) && !has_prefix(input[i:], "0x") {
				nibbles[i] = 'f'
			}
		}
		convert(nibbles, mask)
	}
	return c.size_t(abs(size))
}

// Sign-extend an integer of size bytes. Other sizes than 1, 2, 4 and 8 return it
// unchanged.
@(export)
rz_hex_bin_truncate :: proc "c" (value: u64, size: c.int) -> i64 {
	switch size {
	case 1:
		// Only negative values keep the bits above their size.
		return i64(value | 0xffffffffffffff00 if value & 0x80 != 0 else value & 0xff)
	case 2:
		return i64(value | 0xffffffffffff0000 if value & 0x8000 != 0 else value & 0xffff)
	case 4:
		return i64(value | 0xffffffff00000000 if value & 0x80000000 != 0 else value & 0xffffffff)
	}
	return i64(value)
}

// Returns the number of digits in text, or -1 if there is anything other than
// digits, blanks and, if allow_prefix is set, a leading "0x".
@(export)
rz_hex_str_is_valid :: proc "c" (text: [^]u8, allow_prefix: c.bool) -> c.int {
	input := text[:strlen(cstring(text))]
	if allow_prefix && has_prefix(input, "0x") {
		input = input[2:]
	}
	digits: c.int
	for character in input {
		if is_hex_digit(character) {
			digits += 1
		} else if character != ' ' && character != '\t' {
			return -1
		}
	}
	return digits
}

@(private = "file")
Hex_Writer :: struct {
	output: []u8,
	used:   int,
}

@(private = "file")
write_hex :: proc "contextless" (writer: ^Hex_Writer, value: u8) {
	digits := "0123456789abcdef"
	writer.output[writer.used] = digits[value >> 4]
	writer.output[writer.used + 1] = digits[value & 0xf]
	writer.used += 2
}

// Returns a writer with zeroed space for two digits per character and a NUL.
@(private = "file")
allocate_hex_writer :: proc "contextless" (code: []u8) -> (writer: Hex_Writer, ok: bool) {
	size := len(code) * 2 + 1
	output := ([^]u8)(calloc(c.size_t(size), 1))
	if output == nil {
		return
	}
	return {output[:size], 0}, true
}

// Returns the output of a parser for the C caller, or nil if it failed.
@(private = "file")
finish_hex :: proc "contextless" (writer: ^Hex_Writer, ok: bool) -> [^]u8 {
	if !ok {
		free(raw_data(writer.output))
		return nil
	}
	return raw_data(writer.output)
}

@(private = "file")
has_prefix :: proc "contextless" (text: []u8, prefix: string) -> bool {
	return len(text) >= len(prefix) && string(text[:len(prefix)]) == prefix
}

@(private = "file")
contains_byte :: proc "contextless" (characters: string, character: u8) -> bool {
	for candidate in transmute([]u8)characters {
		if candidate == character {
			return true
		}
	}
	return false
}

// Returns the position of the first of characters from start, or the length.
@(private = "file")
find_byte :: proc "contextless" (text: []u8, start: int, characters: string) -> int {
	for i in start ..< len(text) {
		if contains_byte(characters, text[i]) {
			return i
		}
	}
	return len(text)
}

@(private = "file")
skip_block_comment :: proc "contextless" (code: []u8, start: int) -> (end: int, ok: bool) {
	for i in start ..< len(code) {
		if has_prefix(code[i:], "*/") {
			return i + 2, true
		}
	}
	return
}

@(private = "file")
Code_Syntax :: enum {
	C,
	Python,
}

// Returns the position after the comment at start, or start if there is none.
@(private = "file")
skip_comment :: proc "contextless" (code: []u8, start: int, syntax: Code_Syntax) -> int {
	rest := code[start:]
	switch syntax {
	case .C:
		if has_prefix(rest, "/*") {
			end, closed := skip_block_comment(code, start)
			if !closed {
				rz_log(#procedure, #file, #line, .Error, nil, "hex: missing closing comment\n")
				return len(code)
			}
			return end
		}
		if has_prefix(rest, "//") {
			return find_byte(code, start, "\n")
		}
	case .Python:
		if has_prefix(rest, "#") {
			return find_byte(code, start, "\n")
		}
	}
	return start
}

// Same as find_byte(), but ignores comments.
@(private = "file")
find_outside_comments :: proc "contextless" (code: []u8, start: int, characters: string, syntax: Code_Syntax) -> int {
	i := start
	for i < len(code) && !contains_byte(characters, code[i]) {
		next := skip_comment(code, i, syntax)
		i = i + 1 if next == i else next
	}
	return i
}

@(private = "file")
skip_blank :: proc "contextless" (code: []u8, start: int, syntax: Code_Syntax) -> int {
	i := start
	for {
		next := i
		for next < len(code) && contains_byte(" \t\r\n", code[next]) {
			next += 1
		}
		next = skip_comment(code, next, syntax)
		if next == i {
			return i
		}
		i = next
	}
}

// Write the numbers of the array at the start of code, ignoring elements which
// do not start with a digit. Fails if there is no array.
@(private = "file")
parse_array :: proc "contextless" (writer: ^Hex_Writer, code: []u8, syntax: Code_Syntax) -> bool {
	open, close, separators: string
	switch syntax {
	case .C:
		open, close, separators = "{", "}", ",}"
	case .Python:
		open, close, separators = "[", "]", ",]"
	}
	if !has_prefix(code, open) || find_byte(code, 0, close) == len(code) {
		return false
	}
	i := 0
	for {
		i = skip_blank(code, i + 1, syntax)
		if i < len(code) && is_digit(code[i]) {
			end := i
			for end < len(code) && !contains_byte(separators, code[end]) && skip_comment(code, end, syntax) == end {
				end += 1
			}
			word := rz_str_ndup(raw_data(code[i:]), end - i)
			write_hex(writer, u8(rz_num_math_ut64(nil, word)))
			free(rawptr(word))
			i = end
		}
		i = find_outside_comments(code, i, separators, syntax)
		if i == len(code) || code[i] != ',' {
			return true
		}
	}
}

// Write the quoted string at the start of code. Returns the position of the
// closing quote, or the length if there is none. Fails if there is no string or
// if it has an unsupported escape sequence.
@(private = "file")
parse_string :: proc "contextless" (writer: ^Hex_Writer, code: []u8) -> (end: int, ok: bool) {
	if !has_prefix(code, "'") && !has_prefix(code, "\"") {
		return
	}
	quote := code[0]
	i := 1
	for ; i < len(code) && code[i] != quote; i += 1 {
		if code[i] != '\\' {
			write_hex(writer, code[i])
			continue
		}
		i += 1
		if i == len(code) {
			return
		}
		switch code[i] {
		case 'e':
			write_hex(writer, 0x1b)
		case 'r':
			write_hex(writer, '\r')
		case 'n':
			write_hex(writer, '\n')
		case 'x':
			if i + 2 >= len(code) || !is_hex_digit(code[i + 1]) || !is_hex_digit(code[i + 2]) {
				return
			}
			write_hex(writer, u8(rz_hex_digit_pair_to_byte(raw_data(code[i + 1:]))))
			i += 2
		case quote:
			write_hex(writer, quote)
		case:
			return
		}
	}
	return i, true
}

// View the arguments of an exported parser, which has no size for its output.
@(private = "file")
parser_arguments :: proc "contextless" (output, source: [^]u8) -> (writer: Hex_Writer, code: []u8) {
	code = source[:strlen(cstring(source))]
	return {output[:len(code) * 2], 0}, code
}

// The parsers below write to an output with space for two digits per character of
// the source. They return the end of the digits, which are not NUL-terminated, or
// nil on failure.

// source is set to the closing quote, or to the NUL if there is none.
@(export)
rz_hex_from_c_str :: proc "c" (output: [^]u8, source: ^[^]u8) -> [^]u8 {
	writer, code := parser_arguments(output, source^)
	end, ok := parse_string(&writer, code)
	if !ok {
		return nil
	}
	source^ = source^[end:]
	return output[writer.used:]
}

@(export)
rz_hex_from_c_array :: proc "c" (output: [^]u8, source: [^]u8) -> [^]u8 {
	if source == nil {
		return nil
	}
	writer, code := parser_arguments(output, source)
	return output[writer.used:] if parse_array(&writer, code, .C) else nil
}

@(export)
rz_hex_from_py_str :: proc "c" (output: [^]u8, source: [^]u8) -> [^]u8 {
	writer, code := parser_arguments(output, source)
	_, ok := parse_python_string(&writer, code)
	return output[writer.used:] if ok else nil
}

@(export)
rz_hex_from_py_array :: proc "c" (output: [^]u8, source: [^]u8) -> [^]u8 {
	writer, code := parser_arguments(output, source)
	return output[writer.used:] if parse_array(&writer, code, .Python) else nil
}

@(private = "file")
parse_python_string :: proc "contextless" (writer: ^Hex_Writer, code: []u8) -> (end: int, ok: bool) {
	if has_prefix(code, "'''") {
		return parse_string(writer, code[2:])
	}
	return parse_string(writer, code)
}

// Returns the bytes of the first array or string assigned in Python code as hex.
// The caller releases the result of this and the following with free().
@(export)
rz_hex_from_py :: proc "c" (source: [^]u8) -> [^]u8 {
	if source == nil {
		return nil
	}
	code := source[:strlen(cstring(source))]
	writer, ok := allocate_hex_writer(code)
	if !ok {
		return nil
	}
	code = code[find_literal(code, "['\"", .Python):]
	if has_prefix(code, "[") {
		ok = parse_array(&writer, code, .Python)
	} else if len(code) > 0 {
		_, ok = parse_python_string(&writer, code)
	}
	return finish_hex(&writer, ok)
}

// Returns the position of the first of characters after the first '=', if any.
@(private = "file")
find_literal :: proc "contextless" (code: []u8, characters: string, syntax: Code_Syntax) -> int {
	assignment := find_byte(code, 0, "=")
	return find_outside_comments(code, 0 if assignment == len(code) else assignment, characters, syntax)
}

// Returns the bytes of the first array or of the strings assigned in C code as
// hex. Strings are joined up to the next semicolon.
@(export)
rz_hex_from_c :: proc "c" (source: [^]u8) -> [^]u8 {
	if source == nil {
		return nil
	}
	code := source[:strlen(cstring(source))]
	writer, ok := allocate_hex_writer(code)
	if !ok {
		return nil
	}
	code = code[find_literal(code, "{\"", .C):]
	if has_prefix(code, "{") {
		return finish_hex(&writer, parse_array(&writer, code, .C))
	}
	for len(code) > 0 {
		end: int
		end, ok = parse_string(&writer, code)
		if !ok {
			break
		}
		semicolon := find_byte(code, end, ";")
		next := find_byte(code, end + 1, "\"")
		if semicolon == len(code) || next > semicolon {
			break
		}
		code = code[next:]
	}
	return finish_hex(&writer, ok)
}

// Returns the bytes of all strings in source as hex. Stops at the first invalid
// string, and only fails if that is the first one.
@(export)
rz_hex_no_code :: proc "c" (source: [^]u8) -> [^]u8 {
	if source == nil {
		return nil
	}
	code := source[:strlen(cstring(source))]
	writer, ok := allocate_hex_writer(code)
	if !ok {
		return nil
	}
	end: int
	end, ok = parse_string(&writer, code)
	if !ok {
		return finish_hex(&writer, false)
	}
	for ok {
		next := find_byte(code, end + 1, "\"")
		if next == len(code) {
			break
		}
		code = code[next:]
		end, ok = parse_string(&writer, code)
	}
	return finish_hex(&writer, true)
}

// Returns the bytes defined by a snippet of C or Python code, or by plain strings
// if there is no assignment.
@(export)
rz_hex_from_code :: proc "c" (source: [^]u8) -> [^]u8 {
	text := cstring(source)
	if strstr(text, "=") == nil {
		return rz_hex_no_code(source)
	}
	if strstr(text, "char") != nil || strstr(text, "int") != nil {
		return rz_hex_from_c(source)
	}
	return rz_hex_from_py(source)
}
