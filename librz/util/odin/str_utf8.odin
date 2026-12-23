// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The longest byte sequence which rz_str_utf8_charsize() reads as a character.
@(private = "file")
MAX_CHARACTER_SIZE :: 4

@(private = "file")
UTF16_FIRST_SURROGATE_PAIR :: 0x10000

str_is_continuation :: #force_inline proc "contextless" (value: u8) -> bool {
	return value & 0xc0 == 0x80
}

// Check for a lead byte of a character with size bytes and its continuation
// bytes. Stops at the end of text.
@(private = "file")
is_character_of_size :: #force_inline proc "contextless" (text: cstring, $size: int) -> bool {
	input := ([^]u8)(text)
	when size == 2 {
		is_lead := input[0] & 0xe0 == 0xc0
	} else when size == 3 {
		is_lead := input[0] & 0xf0 == 0xe0
	} else {
		is_lead := input[0] & 0xf8 == 0xf0
	}
	if !is_lead {
		return false
	}
	for i in 1 ..< size {
		if !str_is_continuation(input[i]) {
			return false
		}
	}
	return true
}

@(export)
rz_str_is2utf8 :: proc "c" (text: cstring) -> c.bool {
	return precondition(text != nil) && is_character_of_size(text, 2)
}

@(export)
rz_str_is3utf8 :: proc "c" (text: cstring) -> c.bool {
	return precondition(text != nil) && is_character_of_size(text, 3)
}

@(export)
rz_str_is4utf8 :: proc "c" (text: cstring) -> c.bool {
	return precondition(text != nil) && is_character_of_size(text, 4)
}

// Check if text starts with a character of size bytes. The end of text counts as
// a character of 1 byte.
@(export)
rz_str_isXutf8 :: proc "c" (text: cstring, size: u8) -> c.bool {
	if !precondition(text != nil) {
		return false
	}
	switch size {
	case 1:
		return ([^]u8)(text)[0] < 0x80
	case 2:
		return is_character_of_size(text, 2)
	case 3:
		return is_character_of_size(text, 3)
	case 4:
		return is_character_of_size(text, 4)
	}
	return false
}

// Decode the multi-byte character at the beginning of text, which has left more
// bytes. Returns 0 for ASCII and malformed characters. Overlong encodings are
// accepted.
@(export)
rz_str_utf8_codepoint :: proc "c" (text: cstring, left: c.size_t) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	input := ([^]u8)(text)
	lead := input[0]
	size: c.size_t
	code_point: Code_Point
	switch lead {
	case 0xc0 ..= 0xdf:
		size, code_point = 2, Code_Point(lead & 0x1f)
	case 0xe0 ..= 0xef:
		size, code_point = 3, Code_Point(lead & 0x0f)
	case 0xf0 ..= 0xf7:
		size, code_point = 4, Code_Point(lead & 0x07)
	case:
		return 0
	}
	if left < size - 1 {
		return 0
	}
	for i in 1 ..< size {
		if !str_is_continuation(input[i]) {
			return 0
		}
		code_point = code_point << 6 | Code_Point(input[i] & 0x3f)
	}
	return c.size_t(code_point)
}

// Check if the character at the beginning of text takes two console columns.
@(export)
rz_str_char_fullwidth :: proc "c" (text: cstring, left: c.size_t) -> c.bool {
	switch rz_str_utf8_codepoint(text, left) {
	case 0x303f:
		return false
	case 0x1100 ..= 0x115f, // initial consonants of Hangul Jamo
	     0x2329 ..= 0x232a,
	     0x2e80 ..= 0x303e, // CJK to Yi
	     0x3040 ..= 0xa4cf,
	     0xac00 ..= 0xd7a3, // Hangul syllables
	     0xf900 ..= 0xfaff, // CJK compatibility ideographs
	     0xfe10 ..= 0xfe19, // vertical forms
	     0xfe30 ..= 0xfe6f, // CJK compatibility forms
	     0xff00 ..= 0xff60, // fullwidth forms
	     0xffe0 ..= 0xffe6,
	     0x20000 ..= 0x2fffd,
	     0x30000 ..= 0x3fffd:
		return true
	}
	return false
}

// Returns the size of the character at the beginning of text, whose lead byte is
// not checked. This is 0 at the end of text and if there are too many
// continuation bytes.
@(export)
rz_str_utf8_charsize :: proc "c" (text: cstring) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	input := ([^]u8)(text)
	if input[0] == 0 {
		return 0
	}
	for size in 1 ..= MAX_CHARACTER_SIZE {
		if !str_is_continuation(input[size]) {
			return c.size_t(size)
		}
	}
	return 0
}

// Returns the size of the character in front of text, which has length bytes
// there. A negative length does not limit the search.
@(export)
rz_str_utf8_charsize_prev :: proc "c" (text: cstring, length: c.int) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	start := uintptr(rawptr(text))
	limit := int(length) if length >= 0 else max(int)
	size := 0
	for size < min(limit, MAX_CHARACTER_SIZE + 1) {
		size += 1
		if !str_is_continuation((^u8)(start - uintptr(size))^) {
			break
		}
	}
	return c.size_t(size) if size <= MAX_CHARACTER_SIZE else 0
}

@(export)
rz_str_utf8_charsize_last :: proc "c" (text: cstring) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	length := strlen(text)
	return rz_str_utf8_charsize_prev(cstring(([^]u8)(text)[length:]), c.int(length))
}

// Returns the distance to the next continuation byte behind the first byte, or
// to the end of text, or to left if that is not 0.
@(export)
rz_str_len_utf8char :: proc "c" (text: cstring, left: c.int) -> c.size_t {
	input := ([^]u8)(text)
	limit := c.size_t(left) if left != 0 else max(c.size_t)
	i: c.size_t = 1
	for input[i] != 0 && i < limit && !str_is_continuation(input[i]) {
		i += 1
	}
	return i
}

// Returns the number of console columns of text. ANSI sequences are counted, see
// rz_str_utf8_ansi_cols().
@(export)
rz_str_utf8_cols :: proc "c" (text: cstring) -> c.size_t {
	input := ([^]u8)(text)
	columns: c.size_t
	for i := 0; input[i] != 0; i += 1 {
		if input[i] < 0x80 {
			columns += 1
		} else if !str_is_continuation(input[i]) {
			columns += 2 if rz_str_char_fullwidth(cstring(input[i:]), 4) else 1
		}
	}
	return columns
}

// Returns the number of console columns of text without its ANSI sequences.
// Fullwidth characters are counted once, on which the layout of tables relies.
@(export)
rz_str_utf8_ansi_cols :: proc "c" (text: cstring) -> c.size_t {
	input := ([^]u8)(text)
	columns: c.size_t
	for i := 0; input[i] != 0; {
		length := str_ansi_length(input[i:])
		if length == 1 && !str_is_continuation(input[i]) {
			columns += 1
		}
		i += length
	}
	return columns
}

// Returns the number of code points in text, including its end.
@(export)
rz_str_utf8_num_ucp :: proc "c" (text: cstring) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	input := ([^]u8)(text)
	count: c.size_t = 1
	for i := 0; input[i] != 0; i += 1 {
		count += c.size_t(!str_is_continuation(input[i]))
	}
	return count
}

// Returns the size of text in UTF-16, including its end.
@(export)
rz_str_utf8_get_width_utf16 :: proc "c" (text: cstring) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	input := ([^]u8)(text)
	size: c.size_t = 2
	continuations := 0
	for i := 0; input[i] != 0; i += 1 {
		if !str_is_continuation(input[i]) {
			size += 2
			continuations = 0
			continue
		}
		continuations += 1
		if continuations == 3 && i >= 3 {
			continuations = 0
			code_point: Code_Point
			rz_utf8_decode(input[i - 3:], 4, &code_point, false)
			size += 2 if code_point >= UTF16_FIRST_SURROGATE_PAIR else 0
		}
	}
	return size
}

// Returns a new UTF-16 string. It ends at the first invalid character.
@(export)
rz_str_utf8_to_utf16 :: proc "c" (text: cstring, big_endian: c.bool) -> [^]u16 {
	if !precondition(text != nil) {
		return nil
	}
	output := ([^]u8)(calloc(1, rz_str_utf8_get_width_utf16(text)))
	if output == nil {
		return nil
	}
	input := str_slice(text)
	used: c.size_t
	for len(input) > 0 {
		code_point: Code_Point
		size := rz_utf8_decode(raw_data(input), c.size_t(len(input)), &code_point, true)
		if size == 0 {
			break
		}
		used += rz_utf16_encode(output[used:], code_point, big_endian)
		input = input[size:]
	}
	return ([^]u16)(output)
}

// Returns a new UTF-32 string. It ends at the first invalid character.
@(export)
rz_str_utf8_to_utf32 :: proc "c" (text: cstring, big_endian: c.bool) -> [^]u32 {
	if !precondition(text != nil) {
		return nil
	}
	output := ([^]u8)(calloc(rz_str_utf8_num_ucp(text), size_of(u32)))
	if output == nil {
		return nil
	}
	input := str_slice(text)
	used: c.size_t
	for len(input) > 0 {
		code_point: Code_Point
		size := rz_utf8_decode(raw_data(input), c.size_t(len(input)), &code_point, true)
		if size == 0 {
			break
		}
		used += rz_utf32_encode(output[used:], code_point, big_endian)
		input = input[size:]
	}
	return ([^]u32)(output)
}

// Convert UTF-16LE to ASCII, in which other code units are "\u" and their two
// bytes in memory order. Stops at the end of the string.
@(export)
rz_str_utf16_decode :: proc "c" (data: [^]u8, length: c.int) -> [^]u8 {
	if data == nil {
		return nil
	}
	size, end := 1, 0
	for end + 1 < int(length) && (data[end] != 0 || data[end + 1] != 0) {
		size += 1 if data[end + 1] == 0 && str_is_printable(data[end]) else 6
		end += 2
	}
	output := ([^]u8)(malloc(c.size_t(size)))
	if output == nil {
		return nil
	}
	used := 0
	for i := 0; i < end; i += 2 {
		if data[i + 1] == 0 && str_is_printable(data[i]) {
			output[used] = data[i]
			used += 1
			continue
		}
		output[used], output[used + 1] = '\\', 'u'
		output[used + 2], output[used + 3] = str_hex_digits(data[i])
		output[used + 4], output[used + 5] = str_hex_digits(data[i + 1])
		used += 6
	}
	output[used] = 0
	return output
}

// Escape quotes and backslashes, and write other bytes which are not printable
// as "\u00hh". A negative length means that text ends with a NUL.
@(export)
rz_str_utf16_encode :: proc "c" (text: cstring, length: c.int) -> [^]u8 {
	if text == nil {
		return nil
	}
	input := input_bytes(([^]u8)(text), int(length))
	size := 1
	for value in input {
		switch {
		case value == '\\' || value == '"':
			size += 2
		case str_is_printable(value):
			size += 1
		case:
			size += 6
		}
	}
	output := ([^]u8)(malloc(c.size_t(size)))
	if output == nil {
		return nil
	}
	used := 0
	for value in input {
		switch {
		case value == '\\' || value == '"':
			output[used], output[used + 1] = '\\', value
			used += 2
		case str_is_printable(value):
			output[used] = value
			used += 1
		case:
			output[used], output[used + 1], output[used + 2], output[used + 3] = '\\', 'u', '0', '0'
			output[used + 4], output[used + 5] = str_hex_digits(value)
			used += 6
		}
	}
	output[used] = 0
	return output
}

// Returns the number of characters in a buffer of size bytes, which are either
// all narrow or each followed by a 0.
@(export)
rz_str_nlen_w :: proc "c" (text: cstring, size: c.int) -> c.size_t {
	if text == nil {
		return 0
	}
	input := ([^]u8)(text)
	count: c.size_t
	for i := 0; i < int(size) && input[i] != 0; {
		count += 1
		i += 1
		if i < int(size) && input[i] == 0 {
			if int(size) - i > 2 && input[i + 2] != 0 {
				break
			}
			i += 1
		}
	}
	return count
}

// Returns the number of bytes besides 0 in front of two successive zeros, which
// is the length of a wide string. It is empty if it starts with 0.
@(export)
rz_wstr_clen :: proc "c" (text: cstring) -> c.size_t {
	rest := ([^]u8)(text)
	if rest[0] == 0 {
		return 0
	}
	rest = rest[1:]
	count: c.size_t = 1
	for {
		if rest[0] != 0 {
			rest = rest[1:]
		} else if rest[1] != 0 {
			rest = rest[2:]
		} else {
			return count
		}
		count += 1
	}
}
