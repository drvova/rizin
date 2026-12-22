// SPDX-FileCopyrightText: 2017 kazarmy <kazarmy@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

UTF16_SUPPLEMENTARY :: 0x10000
UTF16_HIGH_SURROGATE :: 0xd800
UTF16_LOW_SURROGATE :: 0xdc00
UTF16_SURROGATE_BITS :: 10
UTF16_SURROGATE_MASK :: 1 << UTF16_SURROGATE_BITS - 1

@(private = "file")
utf16_read_unit :: proc "contextless" (input: []u8, big_endian: bool) -> u32 {
	if big_endian {
		return u32(input[0]) << 8 | u32(input[1])
	}
	return u32(input[1]) << 8 | u32(input[0])
}

@(private = "file")
utf16_write_unit :: proc "contextless" (output: [^]u8, unit: u32, big_endian: bool) {
	high, low := u8(unit >> 8), u8(unit)
	output[0], output[1] = (high if big_endian else low), (low if big_endian else high)
}

// Decode the first code point of buffer. code_point may be nil and is only
// written on success. If check_defined is set, undefined code points are errors.
// Returns the number of bytes used, or 0 on failure.
@(export)
rz_utf16_decode :: proc "c" (
	buffer: [^]u8,
	length: c.size_t,
	code_point: ^Code_Point,
	check_defined, big_endian: c.bool,
) -> c.size_t {
	if !precondition(buffer != nil) || length < 2 {
		return 0
	}
	input := buffer[:length]
	decoded := utf16_read_unit(input, big_endian)
	used: c.size_t = 2
	if length >= 4 && decoded >> UTF16_SURROGATE_BITS == UTF16_HIGH_SURROGATE >> UTF16_SURROGATE_BITS {
		low := utf16_read_unit(input[2:], big_endian)
		if low >> UTF16_SURROGATE_BITS == UTF16_LOW_SURROGATE >> UTF16_SURROGATE_BITS {
			high_bits := (decoded & UTF16_SURROGATE_MASK) << UTF16_SURROGATE_BITS
			decoded = UTF16_SUPPLEMENTARY + (high_bits | low & UTF16_SURROGATE_MASK)
			used = 4
		}
	}
	if rz_unicode_code_point_is_surrogate(decoded) || (check_defined && !rz_unicode_code_point_is_defined(decoded)) {
		return 0
	}
	if code_point != nil {
		code_point^ = decoded
	}
	return used
}

@(export)
rz_utf16le_decode :: proc "c" (
	buffer: [^]u8,
	length: c.size_t,
	code_point: ^Code_Point,
	check_defined: c.bool,
) -> c.size_t {
	return rz_utf16_decode(buffer, length, code_point, check_defined, false)
}

@(export)
rz_utf16be_decode :: proc "c" (
	buffer: [^]u8,
	length: c.size_t,
	code_point: ^Code_Point,
	check_defined: c.bool,
) -> c.size_t {
	return rz_utf16_decode(buffer, length, code_point, check_defined, true)
}

// Encode code_point into buffer, which needs 4 bytes. Lone surrogates are
// encoded as they are. Returns the number of bytes written, or 0 if buffer is
// nil or code_point is beyond LAST_CODE_POINT.
@(export)
rz_utf16_encode :: proc "c" (buffer: [^]u8, code_point: Code_Point, big_endian: c.bool) -> c.size_t {
	if !precondition(buffer != nil) || code_point > LAST_CODE_POINT {
		return 0
	}
	if code_point < UTF16_SUPPLEMENTARY {
		utf16_write_unit(buffer, code_point, big_endian)
		return 2
	}
	offset := code_point - UTF16_SUPPLEMENTARY
	utf16_write_unit(buffer, UTF16_HIGH_SURROGATE + offset >> UTF16_SURROGATE_BITS, big_endian)
	utf16_write_unit(buffer[2:], UTF16_LOW_SURROGATE + offset & UTF16_SURROGATE_MASK, big_endian)
	return 4
}

// Check that buffer starts with lookahead printable code points. Almost any two
// bytes are valid UTF-16, so validity alone would not identify the encoding.
// Returns false if lookahead is 0 or buffer is too short.
@(export)
rz_utf16_is_printable_code_point :: proc "c" (
	buffer: [^]u8,
	length: c.size_t,
	big_endian: c.bool,
	lookahead: c.size_t,
) -> c.bool {
	if !precondition(buffer != nil && length > 0) || lookahead == 0 {
		return false
	}
	offset: c.size_t
	for _ in 0 ..< lookahead {
		code_point: Code_Point
		used := rz_utf16_decode(buffer[offset:], length - offset, &code_point, true, big_endian)
		if used == 0 || !rz_unicode_code_point_is_printable(code_point) {
			return false
		}
		offset += used
	}
	return true
}

// Convert length bytes, at least 2, to UTF-8 up to the first error.
// Returns a new NUL-terminated string that the caller releases with free(), or
// nil if source is nil or too short, or if the allocation fails.
@(export)
rz_str_utf16_to_utf8 :: proc "c" (source: [^]u8, length: c.size_t, big_endian: c.bool) -> [^]u8 {
	if !precondition(source != nil && length > 1) {
		return nil
	}
	// 2 bytes become at most 3, and 4 bytes become 4.
	output := cast([^]u8)calloc(length / 2 * 3 + 1, 1)
	if output == nil {
		return nil
	}
	written: c.size_t
	for offset: c.size_t = 0; offset < length; {
		code_point: Code_Point
		used := rz_utf16_decode(source[offset:], length - offset, &code_point, false, big_endian)
		if used == 0 {
			break
		}
		offset += used
		written += rz_utf8_encode(output[written:], code_point)
	}
	return output
}
