// SPDX-FileCopyrightText: 2010-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
MAX_REGEXP_LENGTH :: 128

@(private = "file")
has_unset_bits :: proc "contextless" (mask: []u8) -> bool {
	for value in mask {
		if value != 0xff {
			return true
		}
	}
	return false
}

// Create a keyword with a copy of the bytes and of the mask, which can be nil.
// It borrows data. Returns nil if there are no bytes.
@(export)
rz_search_keyword_new :: proc "c" (
	bytes: [^]u8,
	length: c.int,
	mask: [^]u8,
	mask_length: c.int,
	data: rawptr,
) -> ^Keyword {
	if length < 1 || mask_length < 0 {
		return nil
	}
	keyword := (^Keyword)(util.calloc(1, size_of(Keyword)))
	if keyword == nil {
		return nil
	}
	keyword.type = .Binary
	keyword.data = data
	keyword.length = u32(length)
	// Terminated by a NUL, because a regexp search uses it as a string.
	keyword.bytes = ([^]u8)(util.malloc(c.size_t(length) + 1))
	if keyword.bytes == nil {
		rz_search_keyword_free(keyword)
		return nil
	}
	copy(keyword.bytes[:length], bytes[:length])
	keyword.bytes[length] = 0
	if mask != nil && has_unset_bits(mask[:mask_length]) {
		keyword.mask = copy_bytes(mask, c.size_t(mask_length))
		if keyword.mask == nil {
			rz_search_keyword_free(keyword)
			return nil
		}
		keyword.mask_length = u32(mask_length)
	}
	return keyword
}

@(export)
rz_search_keyword_free :: proc "c" (keyword: ^Keyword) {
	if keyword == nil {
		return
	}
	util.free(keyword.mask)
	util.free(keyword.bytes)
	util.free(keyword)
}

// Returns the bytes for the hexadecimal digits, which are freed by the caller.
// length is not positive if they are invalid, and bytes is nil in this case.
@(private = "file")
decode_digits :: proc "contextless" (digits: cstring) -> (bytes: [^]u8, length: c.int, ok: bool) {
	bytes = ([^]u8)(util.malloc(c.size_t(len(digits)) + 1))
	if bytes == nil {
		return nil, 0, false
	}
	length = util.rz_hex_str2bin(([^]u8)(digits), bytes)
	if length < 1 {
		util.free(bytes)
		bytes = nil
	}
	return bytes, length, true
}

// Same as decode_digits() without digits if they are nil.
@(private = "file")
decode_mask :: proc "contextless" (digits: cstring) -> (bytes: [^]u8, length: c.int, ok: bool) {
	if digits == nil {
		return nil, 0, true
	}
	return decode_digits(digits)
}

// Create a keyword with the text. mask can be nil or has hexadecimal digits. An
// empty one is ignored, but an odd number of digits is a failure.
@(export)
rz_search_keyword_new_str :: proc "c" (text, mask: cstring, data: rawptr, is_caseless: c.int) -> ^Keyword {
	mask_bytes, mask_length, ok := decode_mask(mask)
	if !ok {
		return nil
	}
	defer util.free(mask_bytes)
	keyword := rz_search_keyword_new(([^]u8)(text), c.int(len(text)), mask_bytes, mask_length, data)
	if keyword != nil {
		keyword.is_caseless = is_caseless
		keyword.type = .String
	}
	return keyword
}

// Same as rz_search_keyword_new_str() with the text converted to UTF-16. A byte
// which is not valid UTF-8 becomes one character.
@(export)
rz_search_keyword_new_wide :: proc "c" (text, mask: cstring, data: rawptr, is_caseless: c.int) -> ^Keyword {
	mask_bytes, mask_length, ok := decode_mask(mask)
	if !ok {
		return nil
	}
	defer util.free(mask_bytes)

	input := ([^]u8)(text)[:len(text)]
	// A character takes at most twice as many bytes as in UTF-8.
	wide := ([^]u8)(util.malloc(c.size_t(len(input) + 1) * 2))
	if wide == nil {
		return nil
	}
	defer util.free(wide)
	length := 0
	for position := 0; position < len(input); {
		code_point: util.Code_Point
		rest := input[position:]
		size := int(util.rz_utf8_decode(raw_data(rest), len(rest), &code_point, true))
		if size < 1 {
			libc.fprintf(libc.stderr, "WARNING: Malformed UTF8 at pos %td\n", position)
			code_point = util.Code_Point(rest[0])
			size = 1
		} else if is_caseless != 0 && code_point <= 0xff {
			code_point = util.Code_Point(libc.tolower(c.int(code_point)))
		}
		position += size
		length += int(util.rz_utf16_encode(wide[length:], code_point, false))
	}

	keyword := rz_search_keyword_new(wide, c.int(length), mask_bytes, mask_length, data)
	if keyword != nil {
		keyword.is_caseless = is_caseless
	}
	return keyword
}

// Create a keyword with the bytes for hexadecimal digits. The mask can be nil or
// empty. Returns nil if any of them is invalid.
@(export)
rz_search_keyword_new_hex :: proc "c" (digits, mask: cstring, data: rawptr) -> ^Keyword {
	if digits == nil {
		return nil
	}
	bytes, length, _ := decode_digits(digits)
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	mask_bytes: [^]u8
	mask_length: c.int
	if mask != nil && ([^]u8)(mask)[0] != 0 {
		mask_bytes, mask_length, _ = decode_digits(mask)
		if mask_bytes == nil {
			return nil
		}
	}
	defer util.free(mask_bytes)
	return rz_search_keyword_new(bytes, length, mask_bytes, mask_length, data)
}

// Create a keyword with the bytes for hexadecimal digits, of which "." matches
// any value.
@(export)
rz_search_keyword_new_hexmask :: proc "c" (digits: cstring, data: rawptr) -> ^Keyword {
	if digits == nil {
		return nil
	}
	size := c.size_t(len(digits)) + 4
	bytes := ([^]u8)(util.malloc(size))
	defer util.free(bytes)
	mask := ([^]u8)(util.malloc(size))
	defer util.free(mask)
	if bytes == nil || mask == nil {
		return nil
	}
	length := c.int(util.rz_hex_str2bin_mask(([^]u8)(digits), bytes, mask, true))
	if length < 0 {
		length = -length - 1
	}
	return rz_search_keyword_new(bytes, length, mask, length, data)
}

@(private = "file")
is_alphabetic :: #force_inline proc "contextless" (character: u8) -> bool {
	return libc.isalpha(c.int(character)) != 0
}

// Create a keyword with the expression of "/expression/options", whose only
// option is "i" to ignore the case. Its length does not count the backslash of
// special characters. Returns nil if the text is invalid.
@(export)
rz_search_keyword_new_regexp :: proc "c" (text: cstring, data: rawptr) -> ^Keyword {
	input := ([^]u8)(text)[:len(text)]
	start := 0
	for start < len(input) && libc.isspace(c.int(input[start])) != 0 {
		start += 1
	}
	if start == len(input) || input[start] != '/' {
		return nil
	}
	input = input[start + 1:]

	end := 0
	special_count := 0
	is_escaped := false
	for ; end < len(input); end += 1 {
		character := input[end]
		if is_escaped {
			special_count += 1 if is_alphabetic(character) else 0
			is_escaped = false
		} else if character == '/' {
			break
		} else {
			is_escaped = character == '\\'
		}
	}
	if end == len(input) || end < 1 || end > MAX_REGEXP_LENGTH {
		return nil
	}
	is_caseless := false
	for option in input[end + 1:] {
		if option != 'i' {
			return nil
		}
		is_caseless = true
	}

	keyword := rz_search_keyword_new(raw_data(input), c.int(end), nil, 0, data)
	if keyword != nil {
		keyword.length -= u32(special_count)
		keyword.type = .String
		keyword.is_caseless = c.int(is_caseless)
	}
	return keyword
}
