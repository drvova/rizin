// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

// The values of rwx permissions. The following 8 with the "m" flag have the same
// names.
@(private = "file", rodata)
permission_names := [8]cstring{"---", "--x", "-w-", "-wx", "r--", "r-x", "rw-", "rwx"}

@(private = "file")
PERMISSION_COUNT :: 16

// Mirrors the RZ_SYS_BITS_* flags in rz_sys.h.
@(private = "file")
SYSTEM_BITS_8 :: 1
@(private = "file")
SYSTEM_BITS_16 :: 2
@(private = "file")
SYSTEM_BITS_32 :: 4
@(private = "file")
SYSTEM_BITS_64 :: 8

// Mirrors RzStrRangeCallback in rz_str.h.
@(private = "file")
Range_Callback :: proc "c" (user: rawptr, number: c.int) -> c.int

@(private = "file", rodata)
subscript_digits := [10]cstring{"₀", "₁", "₂", "₃", "₄", "₅", "₆", "₇", "₈", "₉"}
@(private = "file", rodata)
superscript_digits := [10]cstring{"⁰", "¹", "²", "³", "⁴", "⁵", "⁶", "⁷", "⁸", "⁹"}

// Write the bits of data as '0' and '1', most significant first. If names is not
// nil, write the names of the bits which are set in upper case, least significant
// first. Returns the length of output.
@(export)
rz_str_bits :: proc "c" (output, data: [^]u8, length: c.int, names: cstring) -> c.int {
	used: c.int
	if names == nil {
		for i in 0 ..< length {
			output[i] = '0' + data[i / 8] >> uint(7 - i % 8) & 1
		}
		used = max(length, 0)
	} else {
		name := ([^]u8)(names)
		for i: c.int = 0; i < length && name[i] != 0; i += 1 {
			if data[i / 8] >> uint(i % 8) & 1 != 0 {
				output[used] = u8(libc.toupper(c.int(name[i])))
				used += 1
			}
		}
	}
	output[used] = 0
	return used
}

// Write value in binary without leading zero bytes to output, which needs 65
// bytes. Always returns 64.
@(export)
rz_str_bits64 :: proc "c" (output: [^]u8, value: u64) -> c.int {
	bits: uint = 64
	for bits > 8 && value >> (bits - 8) == 0 {
		bits -= 8
	}
	for i in 0 ..< bits {
		output[i] = '0' + u8(value >> (bits - 1 - i) & 1)
	}
	output[bits] = 0
	return 64
}

// Returns the flags whose names are in text, or max(u64) if one is unknown. Bit
// i has the name names[i], whose case is ignored.
@(export)
rz_str_bits_from_string :: proc "c" (text, names: cstring) -> u64 {
	flags: u64
	for value in str_slice(text) {
		found := libc.strchr(names, libc.toupper(c.int(value)))
		if found == nil {
			found = libc.strchr(names, libc.tolower(c.int(value)))
			if found == nil {
				return max(u64)
			}
		}
		bit := uintptr(found) - uintptr(rawptr(names))
		if bit >= 64 {
			return max(u64)
		}
		flags |= 1 << bit
	}
	return flags
}

// Convert groups of 8 binary digits, which may be separated by spaces, to at
// most size bytes. An incomplete group is 0. Stops at other characters. Returns
// the number of bytes.
@(export)
rz_str_binstr2bin :: proc "c" (text: cstring, output: [^]u8, size: c.int) -> c.int {
	if size < 1 {
		return 0
	}
	input := str_slice(text)
	used: c.int
	for used < size && len(input) > 0 {
		for len(input) > 0 && input[0] == ' ' {
			input = input[1:]
		}
		value: u8
		if len(input) >= 8 {
			for digit in input[:8] {
				switch digit {
				case '1':
					value = value << 1 | 1
				case '0', ' ':
					value <<= 1
				case:
					return used
				}
			}
		}
		output[used] = value
		used += 1
		input = input[min(8, len(input)):]
	}
	return used
}

// Returns the permissions of a string like "r-x", which may also be a number.
@(export)
rz_str_rwx :: proc "c" (text: cstring) -> c.int {
	number := libc.atoi(text)
	if number != 0 {
		return number if number > 0 && number < PERMISSION_COUNT else 0
	}
	flags: c.int
	for value in str_slice(text) {
		switch value {
		case 'm':
			flags |= 16
		case 'r':
			flags |= 4
		case 'w':
			flags |= 2
		case 'x':
			flags |= 1
		}
	}
	return flags
}

@(export)
rz_str_rwx_i :: proc "c" (flags: c.int) -> cstring {
	return permission_names[flags % 8 if flags >= 0 && flags < PERMISSION_COUNT else 0]
}

@(export)
rz_str_sysbits :: proc "c" (flags: c.int) -> cstring {
	switch flags {
	case SYSTEM_BITS_8:
		return "8"
	case SYSTEM_BITS_16:
		return "16"
	case SYSTEM_BITS_32:
		return "32"
	case SYSTEM_BITS_64:
		return "64"
	case SYSTEM_BITS_16 | SYSTEM_BITS_32:
		return "16,32"
	case SYSTEM_BITS_16 | SYSTEM_BITS_32 | SYSTEM_BITS_64:
		return "16,32,64"
	case SYSTEM_BITS_32 | SYSTEM_BITS_64:
		return "32,64"
	}
	return "?"
}

// The rest of a list of numbers and ranges like "1-3,5".
@(private = "file")
Range_List :: struct {
	// Where the next number starts, and where to search for its end.
	number, position: [^]u8,
}

// Get the first and the last number of the next item, which are not parsed.
// last is nil if the item is a single number. Only the first two numbers of
// "1-3-5" are a range, the rest is parsed as "-5".
@(private = "file")
next_range :: proc "contextless" (list: ^Range_List) -> (first, last: cstring, ok: bool) {
	for list.position[0] != 0 {
		at := list.position
		list.position = at[1:]
		switch at[0] {
		case ',':
			first = cstring(list.number)
			list.number = at[1:]
			return first, nil, true
		case '-':
			first, last = cstring(list.number), cstring(at[1:])
			valid := list.number != at
			end := at[1:]
			for end[0] != 0 && end[0] != ',' && end[0] != '-' {
				end = end[1:]
			}
			list.number = end[1:] if end[0] == ',' else end
			list.position = end if end[0] == 0 else end[1:]
			if valid {
				return first, last, true
			}
			libc.fprintf(libc.stderr, "Invalid range\n")
		}
	}
	if list.number[0] == 0 {
		return nil, nil, false
	}
	first = cstring(list.number)
	list.number = list.position
	return first, nil, true
}

// Call callback with every number of a list like "1-3,5".
@(export)
rz_str_range_foreach :: proc "c" (text: cstring, callback: Range_Callback, user: rawptr) {
	list := Range_List{([^]u8)(text), ([^]u8)(text)}
	for {
		first, last, ok := next_range(&list)
		if !ok {
			break
		}
		if last == nil {
			callback(user, libc.atoi(first))
			continue
		}
		// i64, because the last number may be max(c.int).
		end := i64(libc.atoi(last))
		for number := i64(libc.atoi(first)); number <= end; number += 1 {
			callback(user, c.int(number))
		}
	}
}

// Evaluates the number at the start of the text, which ends at the next ',' or
// '-'.
@(private = "file")
range_number :: proc "contextless" (text: cstring) -> u64 {
	characters := ([^]u8)(text)
	length := 1 if characters[0] == '-' else 0
	for characters[length] != 0 && characters[length] != ',' && characters[length] != '-' {
		length += 1
	}
	number := rz_str_ndup(characters, length)
	defer free(rawptr(number))
	return rz_num_get(nil, number)
}

@(export)
rz_str_range_in :: proc "c" (text: cstring, address: u64) -> c.bool {
	if text == nil {
		return false
	}
	list := Range_List{([^]u8)(text), ([^]u8)(text)}
	for {
		first, last, ok := next_range(&list)
		if !ok {
			return false
		}
		start := range_number(first)
		if last == nil {
			if address == start {
				return true
			}
		} else if address >= start && address <= range_number(last) {
			return true
		}
	}
}

// Decode "%20" and the like in place. A '%' which is not followed by two
// hexadecimal digits is kept.
@(export)
rz_str_uri_decode :: proc "c" (text: [^]u8) {
	input, output := text, text
	for input[0] != 0 {
		value: u8
		if input[0] == '%' && !rz_hex_to_byte(&value, input[1]) && !rz_hex_to_byte(&value, input[2]) {
			output[0] = rz_hex_digit_to_byte(i8(input[1])) << 4 | rz_hex_digit_to_byte(i8(input[2]))
			input = input[3:]
		} else {
			output[0] = input[0]
			input = input[1:]
		}
		output = output[1:]
	}
	output[0] = 0
}

// Encode everything besides letters and digits.
@(export)
rz_str_uri_encode :: proc "c" (text: cstring) -> [^]u8 {
	if text == nil {
		return nil
	}
	input := str_slice(text)
	size := 1
	for value in input {
		size += 1 if is_alphanumeric(value) else 3
	}
	output := ([^]u8)(malloc(c.size_t(size)))
	if output == nil {
		return nil
	}
	used := 0
	for value in input {
		if is_alphanumeric(value) {
			output[used] = value
			used += 1
		} else {
			output[used] = '%'
			output[used + 1], output[used + 2] = str_hex_digits(value)
			used += 3
		}
	}
	output[used] = 0
	return output
}

@(private = "file")
is_alphanumeric :: #force_inline proc "contextless" (value: u8) -> bool {
	switch value {
	case '0' ..= '9', 'a' ..= 'z', 'A' ..= 'Z':
		return true
	}
	return false
}

// Returns the two lower case hexadecimal digits of value.
str_hex_digits :: #force_inline proc "contextless" (value: u8) -> (high, low: u8) {
	digit :: #force_inline proc "contextless" (nibble: u8) -> u8 {
		return nibble + ('0' if nibble < 10 else 'a' - 10)
	}
	return digit(value >> 4), digit(value & 0xf)
}

// Join arguments to a command line, which the C runtime of Windows splits into
// the same arguments. nil is an empty argument.
@(export)
rz_str_format_msvc_argv :: proc "c" (count: c.size_t, arguments: [^]cstring) -> [^]u8 {
	line: String_Buffer
	repeat :: proc "contextless" (line: ^String_Buffer, count: int) {
		for _ in 0 ..< count {
			rz_strbuf_append(line, "\\")
		}
	}
	for i in 0 ..< count {
		argument: []u8
		if arguments[i] != nil {
			argument = str_slice(arguments[i])
		}
		if line.length != 0 {
			rz_strbuf_append(&line, " ")
		}
		quoted := len(argument) == 0
		for value in argument {
			quoted ||= value == ' ' || value == '\t'
		}
		if quoted {
			rz_strbuf_append(&line, "\"")
		}
		// Backslashes are only special in front of a quote, then they are doubled.
		backslashes := 0
		for &value in argument {
			switch value {
			case '\\':
				backslashes += 1
			case '"':
				repeat(&line, backslashes + 1)
				backslashes = 0
			case:
				backslashes = 0
			}
			rz_strbuf_append_n(&line, &value, 1)
		}
		if quoted {
			repeat(&line, backslashes)
			rz_strbuf_append(&line, "\"")
		}
	}
	return rz_strbuf_drain_nofree(&line)
}

// Returns the number of arguments which format needs. "%%" counts as well.
@(export)
rz_str_fmtargs :: proc "c" (format: cstring) -> c.int {
	text := ([^]u8)(format)
	count: c.int
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == '%' {
			count += 2 if text[i + 1] == '*' else 1
		}
	}
	return count
}

// Returns a string of indent tabs, or an empty one if there are more than 9.
@(export)
rz_str_indent :: proc "c" (indent: c.int) -> cstring {
	tabs: cstring = "\t\t\t\t\t\t\t\t\t"
	if indent < 0 || indent > 9 {
		return ""
	}
	return cstring(([^]u8)(tabs)[9 - indent:])
}

@(private = "file")
append_digits :: proc "contextless" (buffer: ^String_Buffer, number: u32, digits: ^[10]cstring) -> c.bool {
	decimal: [10]u8 = ---
	start := len(decimal)
	for rest := number;; rest /= 10 {
		start -= 1
		decimal[start] = u8(rest % 10)
		if rest < 10 {
			break
		}
	}
	for digit in decimal[start:] {
		if !rz_strbuf_append(buffer, digits[digit]) {
			return false
		}
	}
	return true
}

@(export)
rz_str_append_num_subscript :: proc "c" (buffer: ^String_Buffer, number: u32) -> c.bool {
	return precondition(buffer != nil) && append_digits(buffer, number, &subscript_digits)
}

@(export)
rz_str_append_num_superscript :: proc "c" (buffer: ^String_Buffer, number: u32) -> c.bool {
	return precondition(buffer != nil) && append_digits(buffer, number, &superscript_digits)
}

@(export)
rz_str_num_subscript :: proc "c" (number: u32) -> [^]u8 {
	buffer: String_Buffer
	if !append_digits(&buffer, number, &subscript_digits) {
		rz_strbuf_fini(&buffer)
		return nil
	}
	return rz_strbuf_drain_nofree(&buffer)
}
