// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

@(private = "file")
is_digit :: proc "contextless" (character: u8) -> bool {
	return '0' <= character && character <= '9'
}

@(private = "file")
is_name_character :: proc "contextless" (character: u8, strict: bool) -> bool {
	switch character {
	case '0' ..= '9', 'A' ..= 'Z', 'a' ..= 'z', ':', '.', '_':
		return true
	case '-', '[', ']':
		return !strict
	}
	return false
}

// The parameter is signed because C callers sign-extend a char.
@(export)
rz_name_validate_char :: proc "c" (character: i8, strict: c.bool) -> c.bool {
	return is_name_character(u8(character), strict)
}

// Returns whether name consists of valid characters and does not start with a
// digit. It must not be empty.
@(export)
rz_name_check :: proc "c" (name: cstring, strict: c.bool) -> c.bool {
	if name == nil {
		return false
	}
	bytes := ([^]u8)(name)
	if bytes[0] == 0 || is_digit(bytes[0]) {
		return false
	}
	for i := 0; bytes[i] != 0; i += 1 {
		if !is_name_character(bytes[i], strict) {
			return false
		}
	}
	return true
}

// Replace the invalid characters of name by '_', as well as both characters of
// escape sequences like "\n". Whitespace and '_' are removed from both ends,
// unless there is nothing but '_'. If max_length is positive, at most one
// character more than that is kept. Returns the result of rz_name_check().
@(export)
rz_name_filter :: proc "c" (name: [^]u8, max_length: c.int, strict: c.bool) -> c.bool {
	if name == nil {
		return false
	}
	rz_str_trim(name)
	length := int(strlen(cstring(name)))
	if max_length > 0 && length > int(max_length) + 1 {
		length = int(max_length) + 1
		name[length] = 0
	}
	text := name[:length]
	for i := 0; i < len(text); i += 1 {
		if text[i] == '\\' {
			text[i] = '_'
			if i + 1 < len(text) {
				switch text[i + 1] {
				case 'a', 'b', 'f', 'n', 'r', 't', 'v':
					i += 1
					text[i] = '_'
				}
			}
		} else if !is_name_character(text[i], strict) {
			text[i] = '_'
		}
	}

	end := len(text)
	for end > 0 && text[end - 1] == '_' {
		end -= 1
	}
	if end > 0 {
		start := 0
		for text[start] == '_' {
			start += 1
		}
		if start > 0 {
			intrinsics.mem_copy(name, name[start:], end - start)
		}
		name[end - start] = 0
	}
	return rz_name_check(cstring(name), strict)
}

// Returns a copy of name with every invalid character replaced by '_', which
// the caller releases with free(). Invalid characters at the beginning and '_'
// at the end are removed. The result is empty if there is no valid character.
@(export)
rz_name_filter2 :: proc "c" (name: cstring, strict: c.bool) -> [^]u8 {
	source := ([^]u8)(name)
	for source[0] != 0 && !is_name_character(source[0], strict) {
		source = source[1:]
	}
	result := ([^]u8)(rz_str_dup(cstring(source)))
	if result == nil {
		return nil
	}
	length := 0
	for ; result[length] != 0; length += 1 {
		if !is_name_character(result[length], strict) {
			result[length] = '_'
		}
	}
	for length > 1 && result[length - 1] == '_' {
		length -= 1
		result[length] = 0
	}
	return result
}
