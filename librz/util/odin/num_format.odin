// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_ncpy :: proc(destination: [^]u8, source: cstring, size: c.size_t) -> c.size_t ---
}

// The number of significant digits which a decimal number keeps when converted
// to the type, and the number which every value of the type needs.
@(private = "file")
F64_DIGITS :: 15
@(private = "file")
F64_DECIMAL_DIGITS :: 17
@(private = "file")
F32_DIGITS :: 6
@(private = "file")
F32_DECIMAL_DIGITS :: 9

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return '0' <= character && character <= '9'
}

// Write bytes with a binary prefix, for example "512" or "1.5K". A decimal is
// only omitted if the f64 closest to the scaled number is an integer. A new
// buffer, which the caller releases with free(), is used if output is nil.
// Returns the buffer.
@(export)
rz_num_units :: proc "c" (output: [^]u8, size: c.size_t, bytes: u64) -> [^]u8 {
	@(static, rodata)
	units := [7]u8{0, 'K', 'M', 'G', 'T', 'P', 'E'}

	output := output
	if output == nil {
		output = ([^]u8)(malloc(size + 1))
		if output == nil {
			return nil
		}
		output[0] = 0
	}
	unit := (63 - intrinsics.count_leading_zeros(bytes | 1)) / 10
	unit_character := c.int(units[unit])
	shift := unit * 10
	scale: u64 = 1 << shift
	whole := bytes >> shift
	rest := bytes & (scale - 1)

	rounded_up := whole + 1 if rest != 0 else whole
	if f64(bytes) == f64(rounded_up) * f64(scale) {
		snprintf(output, size, "%llu%c", c.ulonglong(rounded_up), unit_character)
		return output
	}
	// Round to the nearest tenth, and to an even digit if both are as close.
	// 10 * rest fits, because rest is less than 2^60.
	tenths := whole * 10 + rest * 10 >> shift
	remainder := rest * 10 & (scale - 1)
	if remainder > scale / 2 || (remainder == scale / 2 && tenths & 1 != 0) {
		tenths += 1
	}
	// Let snprintf() choose the decimal point, which depends on the locale.
	snprintf(output, size, "%.1f%c", f64(tenths) / 10, unit_character)
	return output
}

@(export)
rz_num_get_float :: proc "c" (num: ^Num, text: cstring) -> (value: f64) {
	libc.sscanf(text, "%lf", &value)
	return
}

// Rewrite the result of "%g" as a number with a fraction and a '.', which JSON
// and YAML 1.1 read as a float. text needs room for 2 more characters.
@(private = "file")
normalize_float :: proc "contextless" (text: [^]u8) {
	exponent := -1
	i := 0
	scan: for ; text[i] != 0; i += 1 {
		switch text[i] {
		case 'e':
			exponent = i
		case '+', '-', '0' ..= '9':
		case:
			break scan
		}
	}
	if text[i] != 0 {
		// The decimal point can have several bytes in some locales.
		fraction := i
		for text[fraction] != 0 && !is_digit(text[fraction]) {
			fraction += 1
		}
		text[i] = '.'
		intrinsics.mem_copy(text[i + 1:], text[fraction:], int(strlen(cstring(text[fraction:]))) + 1)
		return
	}
	if exponent < 0 {
		exponent = i
	}
	intrinsics.mem_copy(text[exponent + 2:], text[exponent:], i - exponent + 1)
	text[exponent] = '.'
	text[exponent + 1] = '0'
}

// Write the number with the least digits, from F64_DIGITS on, that give the same
// value when read. It always has a decimal point, which is '.', unless it is
// "nan", "inf" or "-inf". Smaller buffers than 32 bytes can truncate the result.
// Returns output.
@(export)
rz_num_double_to_str :: proc "c" (output: [^]u8, size: c.size_t, value: f64) -> [^]u8 {
	if !precondition(output != nil && size != 0) {
		return output
	}
	switch {
	case value != value:
		rz_str_ncpy(output, "nan", size)
		return output
	case value - value != 0:
		rz_str_ncpy(output, "-inf" if value < 0 else "inf", size)
		return output
	}
	text: [64]u8 = ---
	for digits: c.int = F64_DIGITS; digits <= F64_DECIMAL_DIGITS; digits += 1 {
		snprintf(raw_data(&text), size_of(text), "%.*g", digits, value)
		if libc.strtod(cstring(raw_data(&text)), nil) == value {
			break
		}
	}
	normalize_float(raw_data(&text))
	rz_str_ncpy(output, cstring(raw_data(&text)), size)
	return output
}

// Same as rz_num_double_to_str() from F32_DIGITS on. The result also gives the
// same value when it is read as f64 and converted, like JSON readers do.
@(export)
rz_num_float_to_str :: proc "c" (output: [^]u8, size: c.size_t, value: f32) -> [^]u8 {
	if !precondition(output != nil && size != 0) {
		return output
	}
	if value - value != 0 {
		return rz_num_double_to_str(output, size, f64(value))
	}
	text: [64]u8 = ---
	for digits: c.int = F32_DIGITS; digits <= F32_DECIMAL_DIGITS; digits += 1 {
		snprintf(raw_data(&text), size_of(text), "%.*g", digits, f64(value))
		written := cstring(raw_data(&text))
		if libc.strtof(written, nil) == value && f32(libc.strtod(written, nil)) == value {
			break
		}
	}
	normalize_float(raw_data(&text))
	rz_str_ncpy(output, cstring(raw_data(&text)), size)
	return output
}

// Returns the length of the number at the start of text in the syntax of
// strtod() for the C locale, and the position of its '.', or -1. The number is
// not nan or inf.
@(private = "file")
scan_float :: proc "contextless" (text: [^]u8) -> (length, point: int) {
	skip_digits :: proc "contextless" (text: [^]u8, start: int, is_hex: bool) -> int {
		for i := start; ; i += 1 {
			switch text[i] {
			case '0' ..= '9':
				continue
			case 'a' ..= 'f', 'A' ..= 'F':
				if is_hex {
					continue
				}
			}
			return i
		}
	}

	i := 0
	is_hex := text[0] == '0' && text[1] | 0x20 == 'x'
	if is_hex {
		i = 2
	}
	i = skip_digits(text, i, is_hex)
	point = -1
	if text[i] == '.' {
		point = i
		i = skip_digits(text, i + 1, is_hex)
	}
	if text[i] | 0x20 == ('p' if is_hex else 'e') {
		exponent := i + 1
		if text[exponent] == '+' || text[exponent] == '-' {
			exponent += 1
		}
		if is_digit(text[exponent]) {
			i = skip_digits(text, exponent, false)
		}
	}
	return i, point
}

// Same as strtod(), but the decimal point is always '.', whatever the locale is.
// If the necessary memory cannot be allocated, nothing is read.
@(export)
rz_num_str_to_double :: proc "c" (text: cstring, end: ^[^]u8) -> f64 {
	if !precondition(text != nil) {
		return 0
	}
	// Unlike localeconv(), this does not write to shared memory.
	formatted: [16]u8 = ---
	formatted_length := int(snprintf(raw_data(&formatted), size_of(formatted), "%.1f", f64(0.5)))
	if formatted_length <= 2 ||
	   formatted_length >= len(formatted) ||
	   (formatted_length == 3 && formatted[1] == '.') {
		return libc.strtod(text, end)
	}
	locale_point := formatted[1:formatted_length - 1]

	characters := ([^]u8)(text)
	start := 0
	space: for {
		switch characters[start] {
		case ' ', '\t' ..= '\r':
			start += 1
		case:
			break space
		}
	}
	if characters[start] == '+' || characters[start] == '-' {
		start += 1
	}
	switch characters[start] {
	case 'a' ..= 'z', 'A' ..= 'Z':
		return libc.strtod(text, end)
	}
	length, point := scan_float(characters[start:])
	length += start
	head := length if point < 0 else start + point

	// Pass only the number, because the locale's decimal point could follow it.
	short: [64]u8 = ---
	size := length + len(locale_point) + 1
	copied := raw_data(&short)
	if size > len(short) {
		copied = ([^]u8)(malloc(c.size_t(size)))
		if copied == nil {
			if end != nil {
				end^ = characters
			}
			return 0
		}
	}
	copy(copied[:head], characters[:head])
	copied_length := head
	if point >= 0 {
		copied_length += copy(copied[copied_length:size], locale_point)
		copied_length += copy(copied[copied_length:size], characters[head + 1:length])
	}
	copied[copied_length] = 0

	copied_end: [^]u8
	value := libc.strtod(cstring(copied), &copied_end)
	used := int(uintptr(copied_end) - uintptr(copied))
	if used > head {
		used -= len(locale_point) - 1
	}
	if size > len(short) {
		// free() must not change the errno of strtod().
		errno := libc.errno()^
		free(copied)
		libc.errno()^ = errno
	}
	if end != nil {
		end^ = characters[used:]
	}
	return value
}

// Write the binary digits, up to 64 and a NUL, if output is not nil. Returns the
// size of the number in bits, which is one of 8, 16, 24, 32 and 64, or 64 for 0.
@(export)
rz_num_to_bits :: proc "c" (output: [^]u8, number: u64) -> c.int {
	digits := max(64 - int(intrinsics.count_leading_zeros(number)), 1)
	if output != nil {
		for i in 0 ..< digits {
			output[i] = '0' + u8(number >> uint(digits - 1 - i) & 1)
		}
		output[digits] = 0
	}
	if number == 0 || digits > 32 {
		return 64
	}
	return c.int(digits + 7) / 8 * 8
}

// Write the ternary digits, up to 41 and a NUL. Returns 0 if output is nil and 1
// otherwise.
@(export)
rz_num_to_trits :: proc "c" (output: [^]u8, number: u64) -> c.int {
	if output == nil {
		return 0
	}
	digits := 1
	for rest := number / 3; rest != 0; rest /= 3 {
		digits += 1
	}
	rest := number
	for i := digits - 1; i >= 0; i -= 1 {
		output[i] = '0' + u8(rest % 3)
		rest /= 3
	}
	output[digits] = 0
	return 1
}

// Write an escape sequence for character and return its length.
@(private = "file")
escape_character :: proc "contextless" (output: [^]u8, character: u8) -> int {
	NAMES :: "abtnvfr"
	HEX_DIGITS :: "0123456789abcdef"
	output[0] = '\\'
	if '\a' <= character && character <= '\r' {
		names := NAMES
		output[1] = names[character - '\a']
		return 2
	}
	hex_digits := HEX_DIGITS
	output[1] = 'x'
	output[2] = hex_digits[character >> 4]
	output[3] = hex_digits[character & 0xf]
	return 4
}

// Returns the bytes of number, starting with the lowest one, as a string which
// the caller releases with free(). NUL bytes are skipped. If printable_only is
// set, returns nil if number is 0 or has bytes which are not printable.
// Otherwise these are escaped, and 0 becomes "\0". num is not used.
@(export)
rz_num_as_string :: proc "c" (num: ^Num, number: u64, printable_only: c.bool) -> cstring {
	if number == 0 {
		return nil if printable_only else rz_str_dup("\\0")
	}
	text: [size_of(number) * 4 + 1]u8 = ---
	length := 0
	for rest := number; rest != 0; rest >>= 8 {
		character := u8(rest)
		switch character {
		case 0:
		case ' ' ..= '~':
			text[length] = character
			length += 1
		case:
			if printable_only {
				return nil
			}
			length += escape_character(raw_data(text[length:]), character)
		}
	}
	text[length] = 0
	return rz_str_dup(cstring(raw_data(&text)))
}
