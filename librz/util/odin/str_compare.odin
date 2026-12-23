// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	strcasecmp :: proc(a, b: cstring) -> c.int ---
	strncasecmp :: proc(a, b: cstring, length: c.size_t) -> c.int ---
}

// Checks for the C locale, as for isspace().
@(private = "file")
is_space :: #force_inline proc "contextless" (value: u8) -> bool {
	return value == ' ' || (value >= '\t' && value <= '\r')
}

str_is_printable :: #force_inline proc "contextless" (value: u8) -> bool {
	return value >= ' ' && value <= '~'
}

// nil sorts before every string.
@(private = "file")
compare_nil :: proc "contextless" (a, b: cstring) -> (result: c.int, ok: bool) {
	if a != nil && b != nil {
		return 0, false
	}
	return c.int(a != nil) - c.int(b != nil), true
}

// Compare at most length bytes, or all of them if length is negative.
@(export)
rz_str_cmp :: proc "c" (a, b: cstring, length: c.int) -> c.int {
	if rawptr(a) == rawptr(b) {
		return 0
	}
	if result, ok := compare_nil(a, b); ok {
		return result
	}
	return strcmp(a, b) if length < 0 else libc.strncmp(a, b, c.size_t(length))
}

@(export)
rz_str_casecmp :: proc "c" (a, b: cstring) -> c.int {
	if result, ok := compare_nil(a, b); ok {
		return result
	}
	return strcasecmp(a, b)
}

@(export)
rz_str_ncasecmp :: proc "c" (a, b: cstring, length: c.size_t) -> c.int {
	return strncasecmp(a, b, length)
}

// Returns true if other differs from text before the first end in text.
@(export)
rz_str_ccmp :: proc "c" (other, text: cstring, end: c.int) -> c.bool {
	if !precondition(other != nil && text != nil) {
		return false
	}
	a, b := ([^]u8)(other), ([^]u8)(text)
	for i := 0; b[i] != 0 && c.int(i8(b[i])) != end; i += 1 {
		if a[i] != b[i] {
			return true
		}
	}
	return false
}

// Copy source up to the first end. Returns the length of the copy.
@(export)
rz_str_ccpy :: proc "c" (destination: [^]u8, source: cstring, end: c.int) -> c.int {
	input := ([^]u8)(source)
	i: c.int
	for ; input[i] != 0 && c.int(i8(input[i])) != end; i += 1 {
		destination[i] = input[i]
	}
	destination[i] = 0
	return i
}

// Check if item is an item of list, which is separated by separator.
@(export)
rz_str_cmp_list :: proc "c" (list, item: cstring, separator: i8) -> c.bool {
	if list == nil || item == nil {
		return false
	}
	rest, wanted := ([^]u8)(list), ([^]u8)(item)
	end := u8(separator)
	for {
		i := 0
		for rest[i] != 0 && rest[i] != end && rest[i] == wanted[i] {
			i += 1
		}
		if wanted[i] == 0 && (rest[i] == 0 || rest[i] == end) {
			return true
		}
		for rest[i] != 0 && rest[i] != end {
			i += 1
		}
		if rest[i] == 0 {
			return false
		}
		rest = rest[i + 1:]
	}
}

@(export)
rz_str_startswith :: proc "c" (text, prefix: cstring) -> c.bool {
	if !precondition(text != nil && prefix != nil) {
		return false
	}
	return rawptr(text) == rawptr(prefix) || libc.strncmp(text, prefix, strlen(prefix)) == 0
}

@(export)
rz_str_startswith_icase :: proc "c" (text, prefix: cstring) -> c.bool {
	if !precondition(text != nil && prefix != nil) {
		return false
	}
	return rawptr(text) == rawptr(prefix) || strncasecmp(text, prefix, strlen(prefix)) == 0
}

// Returns the end of text which is as long as suffix, or nil if text is shorter.
@(private = "file")
end_like :: proc "contextless" (text, suffix: cstring) -> cstring {
	length, suffix_length := strlen(text), strlen(suffix)
	return cstring(([^]u8)(text)[length - suffix_length:]) if length >= suffix_length else nil
}

@(export)
rz_str_endswith :: proc "c" (text, suffix: cstring) -> c.bool {
	if !precondition(text != nil && suffix != nil) {
		return false
	}
	end := end_like(text, suffix)
	return end != nil && strcmp(end, suffix) == 0
}

@(export)
rz_str_endswith_icase :: proc "c" (text, suffix: cstring) -> c.bool {
	if !precondition(text != nil && suffix != nil) {
		return false
	}
	end := end_like(text, suffix)
	return end != nil && strcasecmp(end, suffix) == 0
}

// Match text against a simple pattern, in which '*' matches any number of
// characters and '?' matches one. The pattern only needs to match the beginning
// of text, unless it ends with '$'. Everything up to the first '^' is ignored,
// and nil matches everything.
@(export)
rz_str_glob :: proc "c" (text, pattern: cstring) -> c.bool {
	if pattern == nil {
		return true
	}
	glob, rest := ([^]u8)(pattern), ([^]u8)(text)
	if begin := libc.strchr(pattern, '^'); begin != nil {
		glob = begin[1:]
	}
	// The position after the last '*', and the text which is left for it.
	star, star_rest: [^]u8
	for {
		switch {
		case glob[0] == 0:
			return true
		case glob[0] == '*':
			glob = glob[1:]
			star, star_rest = glob, rest
		case rest[0] == 0:
			return glob[0] == '$' && glob[1] == 0
		case glob[0] != '$' && (glob[0] == '?' || glob[0] == rest[0]):
			glob, rest = glob[1:], rest[1:]
		case star != nil:
			star_rest = star_rest[1:]
			glob, rest = star, star_rest
		case:
			return false
		}
	}
}

@(export)
rz_str_is_ascii :: proc "c" (text: cstring) -> c.bool {
	input := ([^]u8)(text)
	for i := 0; input[i] != 0; i += 1 {
		if input[i] > 0x7f {
			return false
		}
	}
	return true
}

@(export)
rz_str_is_whitespace :: proc "c" (text: cstring) -> c.bool {
	if !precondition(text != nil) {
		return false
	}
	input := ([^]u8)(text)
	for i := 0; input[i] != 0; i += 1 {
		if !is_space(input[i]) {
			return false
		}
	}
	return true
}

// Check that the whole text decodes with rz_utf8_decode().
@(export)
rz_str_is_utf8 :: proc "c" (text: cstring) -> c.bool {
	if !precondition(text != nil) {
		return false
	}
	input := str_slice(text)
	for len(input) > 0 {
		used := rz_utf8_decode(raw_data(input), c.size_t(len(input)), nil, true)
		if used == 0 {
			return false
		}
		input = input[used:]
	}
	return true
}

// Check that text has only printable ASCII and defined multi-byte characters.
@(private = "file")
is_printable_text :: proc "contextless" (text: []u8, allow_newlines: bool) -> bool {
	input := text
	for len(input) > 0 {
		value := input[0]
		used: c.size_t = 1
		if value >= 0x80 {
			used = rz_utf8_decode(raw_data(input), c.size_t(len(input)), nil, true)
			if used == 0 {
				return false
			}
		} else if !str_is_printable(value) {
			if !allow_newlines || (value != '\r' && value != '\n' && value != '\t') {
				return false
			}
		}
		input = input[used:]
	}
	return true
}

@(export)
rz_str_is_printable :: proc "c" (text: cstring) -> c.bool {
	return is_printable_text(str_slice(text), false)
}

// Same as rz_str_is_printable(), but reads at most size bytes.
@(export)
rz_str_is_printable_limited :: proc "c" (text: cstring, size: c.size_t) -> c.bool {
	if !precondition(text != nil) {
		return false
	}
	// Not measured in advance, because the check often stops at the beginning.
	input := ([^]u8)(text)
	for i: c.size_t = 0; i < size && input[i] != 0; {
		used: c.size_t = 1
		if input[i] >= 0x80 {
			used = rz_utf8_decode(input[i:], size - i, nil, true)
			if used == 0 {
				return false
			}
		} else if !str_is_printable(input[i]) {
			return false
		}
		i += used
	}
	return true
}

@(export)
rz_str_is_printable_incl_newlines :: proc "c" (text: cstring) -> c.bool {
	return is_printable_text(str_slice(text), true)
}

// Check for decimal digits with an optional '-', which is also accepted alone.
@(export)
rz_str_isnumber :: proc "c" (text: cstring) -> c.bool {
	if text == nil {
		return false
	}
	input := ([^]u8)(text)
	if input[0] != '-' && (input[0] < '0' || input[0] > '9') {
		return false
	}
	for i := 1; input[i] != 0; i += 1 {
		if input[i] < '0' || input[i] > '9' {
			return false
		}
	}
	return true
}

@(export)
rz_str_bool :: proc "c" (value: c.int) -> cstring {
	return "true" if value != 0 else "false"
}

@(export)
rz_str_is_true :: proc "c" (text: cstring) -> c.bool {
	if text == nil {
		return false
	}
	return(
		strcasecmp("yes", text) == 0 ||
		strcasecmp("on", text) == 0 ||
		strcasecmp("true", text) == 0 ||
		strcasecmp("1", text) == 0 \
	)
}

// The empty string is false as well.
@(export)
rz_str_is_false :: proc "c" (text: cstring) -> c.bool {
	if text == nil {
		return false
	}
	return(
		strcasecmp("no", text) == 0 ||
		strcasecmp("off", text) == 0 ||
		strcasecmp("false", text) == 0 ||
		strcasecmp("0", text) == 0 ||
		([^]u8)(text)[0] == 0 \
	)
}

@(export)
rz_str_is_bool :: proc "c" (text: cstring) -> c.bool {
	return rz_str_is_true(text) || rz_str_is_false(text)
}

// Returns the DJB hash with xor, which mixes in the characters as signed values.
@(export)
rz_str_djb2_hash :: proc "c" (text: cstring) -> u64 {
	if text == nil {
		return 0
	}
	hash: u64 = 5381
	for value in str_slice(text) {
		hash = hash ~ hash << 5 ~ u64(i64(i8(value)))
	}
	return hash
}
