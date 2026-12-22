// SPDX-FileCopyrightText: 2014-2018 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2014-2018 kazarmy <kazarmy@gmail.com>
// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The conversions to and from the Windows code page are only in utf8.c.
#assert(ODIN_OS != .Windows)

UTF8_MAX_BYTES :: 4

// The smallest code point which needs 2, 3 and 4 bytes.
UTF8_FIRST_2_BYTE :: 0x80
UTF8_FIRST_3_BYTE :: 0x800
UTF8_FIRST_4_BYTE :: 0x10000

@(private = "file")
utf8_is_continuation :: proc "contextless" (value: u8) -> bool {
	return value & 0xc0 == 0x80
}

// Decode the first code point of buffer. Returns the number of bytes used, or 0
// on failure. If check_defined is set, a failure leaves code_point untouched and
// undefined code points are errors. Otherwise code_point is set to an invalid
// value if the encoding is malformed, but not if it is overlong.
@(export)
rz_utf8_decode :: proc "c" (
	buffer: [^]u8,
	length: c.size_t,
	code_point: ^Code_Point,
	check_defined: c.bool,
) -> c.size_t {
	if !precondition(buffer != nil) || length < 1 {
		return 0
	}
	input := buffer[:min(length, UTF8_MAX_BYTES)]
	first := input[0]
	decoded, smallest: Code_Point
	size: int
	switch {
	case first < 0x80:
		decoded, smallest, size = Code_Point(first), 0, 1
	case first & 0xe0 == 0xc0:
		decoded, smallest, size = Code_Point(first & 0x1f), UTF8_FIRST_2_BYTE, 2
	case first & 0xf0 == 0xe0:
		decoded, smallest, size = Code_Point(first & 0x0f), UTF8_FIRST_3_BYTE, 3
	case first & 0xf8 == 0xf0:
		decoded, smallest, size = Code_Point(first & 0x07), UTF8_FIRST_4_BYTE, 4
	}
	if size > len(input) {
		size = 0
	}
	for i in 1 ..< size {
		if !utf8_is_continuation(input[i]) {
			size = 0
			break
		}
		decoded = decoded << 6 | Code_Point(input[i] & 0x3f)
	}
	if size == 0 {
		decoded = LAST_CODE_POINT + 1
	} else if decoded < smallest {
		return 0
	}
	if check_defined && !rz_unicode_code_point_is_legal_decode(decoded) {
		return 0
	}
	if code_point != nil {
		code_point^ = decoded
	}
	return c.size_t(size)
}

// Same as rz_utf8_decode(), but accepts the two byte encoding of NUL.
@(export)
rz_mutf8_decode :: proc "c" (buffer: [^]u8, length: c.int, code_point: ^Code_Point) -> c.int {
	if length < 1 {
		return 0
	}
	if length > 1 && buffer[0] == 0xc0 && buffer[1] == 0x80 {
		if code_point != nil {
			code_point^ = 0
		}
		return 2
	}
	return c.int(rz_utf8_decode(buffer, c.size_t(length), code_point, false))
}

// Encode code_point to output, which must have space for UTF8_MAX_BYTES.
// Returns the number of bytes written, or 0 if there is no such code point.
@(export)
rz_utf8_encode :: proc "c" (output: [^]u8, code_point: Code_Point) -> c.size_t {
	if !precondition(output != nil) || code_point > LAST_CODE_POINT {
		return 0
	}
	size := rz_utf8_byte_length(code_point)
	if size == 1 {
		output[0] = u8(code_point)
		return 1
	}
	rest := code_point
	#reverse for &value in output[1:size] {
		value = 0x80 | u8(rest & 0x3f)
		rest >>= 6
	}
	// The number of leading ones is the number of bytes.
	output[0] = ~u8(0xff >> uint(size)) | u8(rest)
	return size
}

// Convert zero-terminated code points to NUL-terminated UTF-8. Stops before the
// first code point which does not fit, and skips those above LAST_CODE_POINT.
// Returns the number of bytes written with the NUL, or -1 on invalid arguments.
@(export)
rz_utf8_encode_str :: proc "c" (code_points: [^]Code_Point, output: [^]u8, length: c.int) -> c.int {
	if code_points == nil || output == nil || length < 1 {
		return -1
	}
	out := output[:length]
	used := 0
	for i := 0; code_points[i] != 0; i += 1 {
		encoded: [UTF8_MAX_BYTES]u8
		size := int(rz_utf8_encode(raw_data(encoded[:]), code_points[i]))
		if size >= len(out) - used {
			break
		}
		copy(out[used:], encoded[:size])
		used += size
	}
	out[used] = 0
	return c.int(used + 1)
}

// Returns the size of an encoded code point from its first byte, or 0 if the
// byte is a continuation byte.
@(export)
rz_utf8_size :: proc "c" (buffer: [^]u8) -> c.int {
	switch buffer[0] {
	case 0x80 ..< 0xc0:
		return 0
	case 0xc0 ..< 0xe0:
		return 2
	case 0xe0 ..< 0xf0:
		return 3
	case 0xf0 ..= 0xff:
		return 4
	}
	return 1
}

// Returns the number of code points in the NUL-terminated text.
@(export)
rz_utf8_strlen :: proc "c" (text: [^]u8) -> c.size_t {
	return rz_utf8_strnlen(text, max(c.size_t))
}

// Same as rz_utf8_strlen(), but reads at most max_length bytes. A code point cut
// off by max_length is counted.
@(export)
rz_utf8_strnlen :: proc "c" (text: [^]u8, max_length: c.size_t) -> c.size_t {
	if text == nil {
		return 0
	}
	count: c.size_t
	for i: c.size_t = 0; i < max_length && text[i] != 0; i += 1 {
		if !utf8_is_continuation(text[i]) {
			count += 1
		}
	}
	return count
}

// Returns the number of bytes needed to encode code_point, always 1 to 4.
@(export)
rz_utf8_byte_length :: proc "c" (code_point: Code_Point) -> c.size_t {
	switch {
	case code_point < UTF8_FIRST_2_BYTE:
		return 1
	case code_point < UTF8_FIRST_3_BYTE:
		return 2
	case code_point < UTF8_FIRST_4_BYTE:
		return 3
	}
	return 4
}

@(private = "file")
unicode_blocks :: proc "contextless" () -> []Unicode_Block {
	return ([^]Unicode_Block)(&rz_unicode_blocks)[:rz_unicode_blocks_count]
}

@(export)
rz_utf_block_name :: proc "c" (index: c.int) -> cstring {
	blocks := unicode_blocks()
	if index < 0 || int(index) >= len(blocks) {
		return nil
	}
	return blocks[index].name
}

// Returns the index of the block with code_point, or of the last block if it is
// not in any.
@(export)
rz_utf_block_idx :: proc "c" (code_point: Code_Point) -> c.int {
	blocks := unicode_blocks()
	low, high := 0, len(blocks)
	for low < high {
		middle := (low + high) / 2
		switch {
		case code_point < blocks[middle].from:
			high = middle
		case code_point > blocks[middle].to:
			low = middle + 1
		case:
			return c.int(middle)
		}
	}
	return c.int(len(blocks) - 1)
}

// Returns the indices of the blocks used in text in order of appearance, ended
// by -1. If frequencies is not nil, it receives a list with the number of code
// points in each. Invalid bytes count towards the last block. A negative length
// means that text is NUL-terminated. The caller releases both with free().
@(export)
rz_utf_block_list :: proc "c" (text: [^]u8, length: c.int, frequencies: ^[^]c.int) -> [^]c.int {
	if text == nil {
		return nil
	}
	input := input_bytes(text, int(length))
	counts := ([^]c.int)(calloc(rz_unicode_blocks_count, size_of(c.int)))
	if counts == nil {
		return nil
	}
	defer free(counts)
	list := ([^]c.int)(calloc(c.size_t(len(input) + 1), size_of(c.int)))
	if list == nil {
		return nil
	}
	if frequencies != nil {
		frequencies^ = ([^]c.int)(calloc(c.size_t(len(input) + 1), size_of(c.int)))
		if frequencies^ == nil {
			free(list)
			return nil
		}
	}

	used := 0
	for len(input) > 0 {
		index := c.int(rz_unicode_blocks_count) - 1
		code_point: Code_Point
		size := rz_utf8_decode(raw_data(input), c.size_t(len(input)), &code_point, true)
		if size > 0 {
			index = rz_utf_block_idx(code_point)
		}
		if counts[index] == 0 {
			list[used] = index
			used += 1
		}
		counts[index] += 1
		input = input[max(size, 1):]
	}
	list[used] = -1
	if frequencies != nil {
		for index, i in list[:used] {
			frequencies^[i] = counts[index]
		}
		frequencies^[used] = -1
	}
	return list
}
