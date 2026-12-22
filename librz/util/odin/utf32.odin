// SPDX-FileCopyrightText: 2017 kazarmy <kazarmy@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

UTF32_WIDTH :: 4

@(private = "file")
utf32_read :: proc "contextless" (input: []u8, big_endian: bool) -> Code_Point {
	unit := [UTF32_WIDTH]u8{input[0], input[1], input[2], input[3]}
	return Code_Point(transmute(u32be)unit) if big_endian else Code_Point(transmute(u32le)unit)
}

// Decode the first code point of buffer. If code_point is nil, only the length
// is checked. Surrogates are errors, and so are undefined code points if
// check_defined is set, but the range is not checked otherwise.
// Returns the number of bytes used, which is 4, or 0 on failure.
@(export)
rz_utf32_decode :: proc "c" (
	buffer: [^]u8,
	length: c.size_t,
	code_point: ^Code_Point,
	check_defined, big_endian: c.bool,
) -> c.size_t {
	if !precondition(buffer != nil) || length < UTF32_WIDTH {
		return 0
	}
	if code_point == nil {
		return UTF32_WIDTH
	}
	decoded := utf32_read(buffer[:length], big_endian)
	if rz_unicode_code_point_is_surrogate(decoded) || (check_defined && !rz_unicode_code_point_is_defined(decoded)) {
		return 0
	}
	code_point^ = decoded
	return UTF32_WIDTH
}

@(export)
rz_utf32le_decode :: proc "c" (
	buffer: [^]u8,
	length: c.int,
	code_point: ^Code_Point,
	check_defined: c.bool,
) -> c.int {
	return c.int(rz_utf32_decode(buffer, c.size_t(max(length, 0)), code_point, check_defined, false))
}

@(export)
rz_utf32be_decode :: proc "c" (
	buffer: [^]u8,
	length: c.int,
	code_point: ^Code_Point,
	check_defined: c.bool,
) -> c.int {
	return c.int(rz_utf32_decode(buffer, c.size_t(max(length, 0)), code_point, check_defined, true))
}

// Check that buffer starts with lookahead code points in the range allowed by
// RFC 3629, whether they are defined or not.
// Returns false if lookahead is 0 or buffer is too short.
@(export)
rz_utf32_valid_code_point :: proc "c" (
	buffer: [^]u8,
	length: c.size_t,
	big_endian: c.bool,
	lookahead: c.size_t,
) -> c.bool {
	if !precondition(buffer != nil && length > 0) || lookahead == 0 || length / UTF32_WIDTH < lookahead {
		return false
	}
	input := buffer[:length]
	for index in 0 ..< lookahead {
		code_point := utf32_read(input[index * UTF32_WIDTH:], big_endian)
		if code_point > LAST_CODE_POINT || rz_unicode_code_point_is_surrogate(code_point) {
			return false
		}
	}
	return true
}

// Encode code_point into buffer, which needs 4 bytes. Returns the number of
// bytes written, or 0 if code_point is a surrogate or beyond LAST_CODE_POINT.
@(export)
rz_utf32_encode :: proc "c" (buffer: [^]u8, code_point: Code_Point, big_endian: c.bool) -> c.size_t {
	if code_point > LAST_CODE_POINT || rz_unicode_code_point_is_surrogate(code_point) {
		return 0
	}
	unit := transmute([UTF32_WIDTH]u8)u32be(code_point) if big_endian else transmute([UTF32_WIDTH]u8)u32le(code_point)
	copy(buffer[:UTF32_WIDTH], unit[:])
	return UTF32_WIDTH
}

// Convert length bytes, at least 4, to UTF-8 up to the first error.
// Returns a new NUL-terminated string that the caller releases with free(), or
// nil if source is nil or too short, or if the allocation fails.
@(export)
rz_str_utf32_to_utf8 :: proc "c" (source: [^]u8, length: c.size_t, big_endian: c.bool) -> [^]u8 {
	if !precondition(source != nil && length >= UTF32_WIDTH) {
		return nil
	}
	// A code point also takes at most 4 bytes in UTF-8.
	output := cast([^]u8)calloc(length + 1, 1)
	if output == nil {
		return nil
	}
	written: c.size_t
	for offset: c.size_t = 0; offset < length; offset += UTF32_WIDTH {
		code_point: Code_Point
		if rz_utf32_decode(source[offset:], length - offset, &code_point, false, big_endian) == 0 {
			break
		}
		size := rz_utf8_encode(output[written:], code_point)
		if size == 0 {
			break
		}
		written += size
	}
	return output
}
