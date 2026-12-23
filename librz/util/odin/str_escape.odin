// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file")
ESCAPE :: 0x1b
// RZ_UNICODE_ESCAPED_STR_WIDTH in rz_unicode.h, the length of "\Uhhhhhhhh".
@(private = "file")
MAX_ESCAPED_SIZE :: 10

// Mirrors RzStrEscOptions in rz_str.h.
Escape_Options :: struct {
	show_asciidot:     c.bool,
	esc_bslash:        c.bool,
	esc_double_quotes: c.bool,
	dot_nl:            c.bool,
	keep_printable:    c.bool,
}

// test_rz_str_layout checks the C side of the same layout.
#assert(offset_of(Escape_Options, esc_bslash) == 1)
#assert(offset_of(Escape_Options, esc_double_quotes) == 2)
#assert(offset_of(Escape_Options, dot_nl) == 3)
#assert(offset_of(Escape_Options, keep_printable) == 4)
#assert(size_of(Escape_Options) == 5)

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_unicode_code_point_escape :: proc(code_point: Code_Point, output: ^[^]u8, options: ^Escape_Options) ---
	rz_unicode_byte_escape :: proc(value: i8, output: ^[^]u8, options: ^Escape_Options) ---
}

// Convert the escape sequences of C in place. A backslash is removed in front of
// other characters. Returns the length, in which converted NULs are counted, or
// 0 if a sequence like "\x41" is malformed, which is kept then.
@(export)
rz_str_unescape :: proc "c" (text: [^]u8) -> c.int {
	input := text
	used := 0
	for input[0] != 0 {
		value := input[0]
		if value != '\\' {
			text[used] = value
			used += 1
			input = input[1:]
			continue
		}
		size := 2
		value = input[1]
		switch value {
		case 0:
			text[used] = 0
			return c.int(used)
		case 'e':
			value = ESCAPE
		case 'r':
			value = '\r'
		case 'n':
			value = '\n'
		case 'a':
			value = '\a'
		case 'b':
			value = '\b'
		case 't':
			value = '\t'
		case 'v':
			value = '\v'
		case 'f':
			value = '\f'
		case 'x':
			message: cstring
			high, low: u8
			if input[2] == 0 || input[3] == 0 {
				message = "Unexpected end of string.\n"
			} else if rz_hex_to_byte(&high, input[2]) || rz_hex_to_byte(&low, input[3]) {
				message = "Error: Non-hexadecimal chars in input.\n"
			}
			if message != nil {
				libc.fprintf(libc.stderr, message)
				intrinsics.mem_copy(text[used:], input, int(strlen(cstring(input))) + 1)
				return 0
			}
			value = high << 4 | low
			size = 4
		case '0' ..= '7':
			value -= '0'
			for size < 4 && input[size] >= '0' && input[size] <= '7' {
				value = value * 8 + (input[size] - '0')
				size += 1
			}
		}
		text[used] = value
		used += 1
		input = input[size:]
	}
	text[used] = 0
	return c.int(used)
}

// Check if a code point, which was decoded from size bytes, needs an escape
// sequence. A size of 0 stands for a malformed character.
@(export)
rz_str_escape_code_point :: proc "c" (code_point: Code_Point, size: c.size_t, options: ^Escape_Options) -> c.bool {
	if !precondition(options != nil) || size == 0 || !options.keep_printable {
		return true
	}
	switch code_point {
	case '"':
		return options.esc_double_quotes
	case '\\':
		return options.esc_bslash
	}
	return !rz_unicode_code_point_is_printable(code_point)
}

@(private = "file")
Colors :: enum {
	// Escape sequences are text.
	Escape,
	// Color codes are kept, other sequences lose their first two characters.
	Keep,
	Remove,
}

@(private = "file")
escape_bytes :: proc "contextless" (text: cstring, colors: Colors, options: ^Escape_Options) -> [^]u8 {
	if !precondition(text != nil) {
		return nil
	}
	input := str_slice(text)
	output := ([^]u8)(malloc(c.size_t(len(input)) * 4 + 1))
	if output == nil {
		return nil
	}
	end := output
	for i := 0; i < len(input); i += 1 {
		value := input[i]
		if value == ESCAPE && colors != .Escape {
			start := i
			i += 1
			if i >= len(input) || input[i] != '[' {
				continue
			}
			for i < len(input) && input[i] != 'm' {
				i += 1
			}
			if i < len(input) && colors == .Keep {
				intrinsics.mem_copy_non_overlapping(end, &input[start], i + 1 - start)
				end = end[i + 1 - start:]
			}
		} else if value < 0x80 && !rz_str_escape_code_point(Code_Point(value), 1, options) {
			end[0] = value
			end = end[1:]
		} else {
			rz_unicode_byte_escape(i8(value), &end, options)
		}
	}
	end[0] = 0
	return output
}

// The following three functions are deprecated in favor of rz_str_escape_utf8().

@(export)
rz_str_escape :: proc "c" (text: cstring) -> [^]u8 {
	if !precondition(text != nil) {
		return nil
	}
	options := Escape_Options {
		esc_bslash     = true,
		keep_printable = true,
	}
	return escape_bytes(text, .Remove, &options)
}

@(export)
rz_str_escape_dot :: proc "c" (text: cstring) -> [^]u8 {
	options := Escape_Options {
		dot_nl         = true,
		esc_bslash     = true,
		keep_printable = true,
	}
	return escape_bytes(text, .Remove, &options)
}

@(export)
rz_str_escape_8bit :: proc "c" (text: cstring, colors: c.bool, options: ^Escape_Options) -> [^]u8 {
	return escape_bytes(text, .Keep if colors else .Escape, options)
}

// Put a backslash in front of every special character.
@(private = "file")
add_backslashes :: #force_inline proc "contextless" (text: cstring, $is_special: proc "contextless" (_: u8) -> bool) -> [^]u8 {
	input := str_slice(text)
	output := ([^]u8)(malloc(c.size_t(len(input)) * 2 + 1))
	if output == nil {
		return nil
	}
	used := 0
	for value in input {
		output[used] = '\\'
		used += int(is_special(value))
		output[used] = value
		used += 1
	}
	output[used] = 0
	return output
}

// Escape text for the shell, where the result must be in double quotes.
@(export)
rz_str_escape_sh :: proc "c" (text: cstring) -> [^]u8 {
	if !precondition(text != nil) {
		return nil
	}
	is_special :: #force_inline proc "contextless" (value: u8) -> bool {
		when ODIN_OS != .Windows {
			if value == '$' || value == '`' {
				return true
			}
		}
		return value == '\\' || value == '"'
	}
	return add_backslashes(text, is_special)
}

// Escape text such that rz_str_argv() returns it as one argument.
@(export)
rz_str_arg_escape :: proc "c" (text: cstring) -> [^]u8 {
	is_special :: #force_inline proc "contextless" (value: u8) -> bool {
		return value == '\'' || value == '"' || value == '\\' || value == ' '
	}
	return add_backslashes(text, is_special) if text != nil else nil
}

// Remove backslashes in place. Returns the new length.
@(export)
rz_str_arg_unescape :: proc "c" (text: [^]u8) -> c.int {
	if text == nil {
		return 0
	}
	used := 0
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == '\\' {
			i += 1
			if text[i] == 0 {
				break
			}
		}
		text[used] = text[i]
		used += 1
	}
	text[used] = 0
	return c.int(used)
}

@(export)
rz_str_path_escape :: proc "c" (path: cstring) -> [^]u8 {
	is_special :: #force_inline proc "contextless" (value: u8) -> bool {
		return value == ' '
	}
	return add_backslashes(path, is_special) if path != nil else nil
}

// Remove the backslashes in front of spaces in place. Returns the new length.
@(export)
rz_str_path_unescape :: proc "c" (path: [^]u8) -> c.int {
	used := 0
	for i := 0; path[i] != 0; i += 1 {
		if path[i] == '\\' && path[i + 1] == ' ' {
			i += 1
		}
		path[used] = path[i]
		used += 1
	}
	path[used] = 0
	return c.int(used)
}

@(private = "file")
Decode :: proc "contextless" (data: []u8, code_point: ^Code_Point) -> c.size_t

@(private = "file")
decode_utf8 :: proc "contextless" (data: []u8, code_point: ^Code_Point) -> c.size_t {
	return rz_utf8_decode(raw_data(data), c.size_t(len(data)), code_point, true)
}

// Escape the characters of data. A malformed one is written as single bytes, of
// which it has unit_size.
@(private = "file")
escape_characters :: #force_inline proc "contextless" (
	data: []u8,
	$unit_size: int,
	$decode: Decode,
	options: ^Escape_Options,
) -> [^]u8 {
	output := ([^]u8)(malloc(c.size_t(len(data)) * MAX_ESCAPED_SIZE + 1))
	if output == nil {
		return nil
	}
	end := output
	rest := data
	for len(rest) > 0 {
		code_point: Code_Point = LAST_CODE_POINT + 1
		size := int(decode(rest, &code_point))
		switch {
		case !rz_str_escape_code_point(code_point, c.size_t(size), options):
			end = end[rz_utf8_encode(end, code_point):]
		case size > 0:
			rz_unicode_code_point_escape(code_point, &end, options)
		case:
			size = min(unit_size, len(rest))
			for value in rest[:size] {
				rz_unicode_byte_escape(i8(value), &end, options)
			}
		}
		rest = rest[size:]
	}
	end[0] = 0
	return output
}

@(export)
rz_str_escape_utf8 :: proc "c" (text: cstring, options: ^Escape_Options) -> [^]u8 {
	if !precondition(text != nil && options != nil) {
		return nil
	}
	return escape_characters(str_slice(text), 1, decode_utf8, options)
}

// Escape a string of UTF-16 or UTF-32, which ends with a NUL or at size.
@(private = "file")
escape_wide :: proc "contextless" (
	data: [^]u8,
	size: c.size_t,
	$Unit: typeid,
	$decode: Decode,
	options: ^Escape_Options,
) -> [^]u8 {
	// The size is an int in the C API, which was never extended.
	limit := int(c.int(size))
	if limit < 0 {
		return nil
	}
	length := limit
	for i := 0; i + size_of(Unit) <= limit; i += size_of(Unit) {
		if intrinsics.unaligned_load((^Unit)(data[i:])) == 0 {
			length = i
			break
		}
	}
	return escape_characters(data[:length], size_of(Unit), decode, options)
}

@(export)
rz_str_escape_utf16le :: proc "c" (data: [^]u8, size: c.size_t, options: ^Escape_Options) -> [^]u8 {
	decode :: proc "contextless" (data: []u8, code_point: ^Code_Point) -> c.size_t {
		return rz_utf16_decode(raw_data(data), c.size_t(len(data)), code_point, true, false)
	}
	return escape_wide(data, size, u16, decode, options) if precondition(data != nil && options != nil) else nil
}

@(export)
rz_str_escape_utf16be :: proc "c" (data: [^]u8, size: c.size_t, options: ^Escape_Options) -> [^]u8 {
	decode :: proc "contextless" (data: []u8, code_point: ^Code_Point) -> c.size_t {
		return rz_utf16_decode(raw_data(data), c.size_t(len(data)), code_point, true, true)
	}
	return escape_wide(data, size, u16, decode, options) if precondition(data != nil && options != nil) else nil
}

@(export)
rz_str_escape_utf32le :: proc "c" (data: [^]u8, size: c.size_t, options: ^Escape_Options) -> [^]u8 {
	decode :: proc "contextless" (data: []u8, code_point: ^Code_Point) -> c.size_t {
		return rz_utf32_decode(raw_data(data), c.size_t(len(data)), code_point, true, false)
	}
	return escape_wide(data, size, u32, decode, options) if precondition(data != nil && options != nil) else nil
}

@(export)
rz_str_escape_utf32be :: proc "c" (data: [^]u8, size: c.size_t, options: ^Escape_Options) -> [^]u8 {
	decode :: proc "contextless" (data: []u8, code_point: ^Code_Point) -> c.size_t {
		return rz_utf32_decode(raw_data(data), c.size_t(len(data)), code_point, true, true)
	}
	return escape_wide(data, size, u32, decode, options) if precondition(data != nil && options != nil) else nil
}

// Write "\uhhhh" and return the rest of output.
@(private = "file")
put_json_unit :: proc "contextless" (output: [^]u8, unit: u16) -> [^]u8 {
	output[0], output[1] = '\\', 'u'
	output[2], output[3] = str_hex_digits(u8(unit >> 8))
	output[4], output[5] = str_hex_digits(u8(unit))
	return output[6:]
}

// Escape text for a JSON string and remove its malformed characters. A negative
// length means that text ends with a NUL.
@(private = "file")
escape_for_json :: #force_inline proc "contextless" (text: cstring, length: c.int, $decode: Decode) -> [^]u8 {
	if text == nil {
		return nil
	}
	rest := input_bytes(([^]u8)(text), int(length))
	output := ([^]u8)(malloc(c.size_t(len(rest)) * 6 + 1))
	if output == nil {
		return nil
	}
	end := output
	for len(rest) > 0 {
		if value := rest[0]; value < 0x80 {
			short: u8
			switch value {
			case '\n':
				short = 'n'
			case '\r':
				short = 'r'
			case '\t':
				short = 't'
			case '\f':
				short = 'f'
			case '\b':
				short = 'b'
			case '\\', '"':
				short = value
			}
			switch {
			case short != 0:
				end[0], end[1] = '\\', short
				end = end[2:]
			case str_is_printable(value):
				end[0] = value
				end = end[1:]
			case:
				end = put_json_unit(end, u16(value))
			}
			rest = rest[1:]
			continue
		}
		code_point: Code_Point
		size := decode(rest, &code_point)
		switch {
		case size == 0:
			size = 1
		case bool(rz_unicode_code_point_is_printable(code_point)):
			intrinsics.mem_copy_non_overlapping(end, raw_data(rest), int(size))
			end = end[size:]
		case size == 4:
			offset := code_point - 0x10000
			end = put_json_unit(end, u16(0xd800 + offset >> 10 & 0x3ff))
			end = put_json_unit(end, u16(0xdc00 + offset & 0x3ff))
		case:
			end = put_json_unit(end, u16(code_point))
		}
		rest = rest[size:]
	}
	end[0] = 0
	return output
}

@(export)
rz_str_escape_utf8_for_json :: proc "c" (text: cstring, length: c.int) -> [^]u8 {
	return escape_for_json(text, length, decode_utf8)
}

@(export)
rz_str_escape_mutf8_for_json :: proc "c" (text: cstring, length: c.int) -> [^]u8 {
	decode :: proc "contextless" (data: []u8, code_point: ^Code_Point) -> c.size_t {
		return c.size_t(rz_mutf8_decode(raw_data(data), c.int(min(len(data), int(max(c.int)))), code_point))
	}
	return escape_for_json(text, length, decode)
}
