// SPDX-FileCopyrightText: 2015-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_decode :: proc(text: cstring, length: ^c.int) -> [^]u8 ---
}

@(private = "file")
to_lower :: #force_inline proc "contextless" (value: u8) -> u8 {
	return value | 0x20 if value >= 'A' && value <= 'Z' else value
}

@(private = "file")
equal :: #force_inline proc "contextless" (a, b: []u8, $IGNORE_CASE: bool) -> bool {
	for value, i in a {
		when IGNORE_CASE {
			if to_lower(value) != to_lower(b[i]) {
				return false
			}
		} else {
			if value != b[i] {
				return false
			}
		}
	}
	return true
}

@(private = "file")
matches :: proc "contextless" (text, pattern: []u8, at_start, at_end: bool, $IGNORE_CASE: bool) -> bool {
	if len(pattern) > len(text) {
		return false
	}
	last := len(text) - len(pattern)
	switch {
	case at_start && at_end:
		return last == 0 && equal(text, pattern, IGNORE_CASE)
	case at_start:
		return equal(text[:len(pattern)], pattern, IGNORE_CASE)
	case at_end:
		return equal(text[last:], pattern, IGNORE_CASE)
	}
	for i in 0 ..= last {
		if equal(text[i:][:len(pattern)], pattern, IGNORE_CASE) {
			return true
		}
	}
	return false
}

// Check if text contains pattern. A leading '^' matches it only at the start, a
// trailing '$' only at the end. A trailing "?i", after the '$', ignores the case.
// If the first character is '%', in front of the '^', then text is decoded from
// base64 first. A pattern which consists only of such a character is literal.
@(export)
sdb_match :: proc "c" (text, pattern: cstring) -> c.bool {
	if text == nil || pattern == nil {
		return false
	}
	glob := input_bytes(([^]u8)(pattern), -1)
	ignore_case := len(glob) > 2 && glob[len(glob) - 2] == '?' && glob[len(glob) - 1] == 'i'
	if ignore_case {
		glob = glob[:len(glob) - 2]
	}
	is_encoded := len(glob) > 1 && glob[0] == '%'
	if is_encoded {
		glob = glob[1:]
	}
	at_start := len(glob) > 1 && glob[0] == '^'
	if at_start {
		glob = glob[1:]
	}
	at_end := len(glob) > 1 && glob[len(glob) - 1] == '$'
	if at_end {
		glob = glob[:len(glob) - 1]
	}

	content: []u8
	decoded: [^]u8
	if is_encoded {
		length: c.int
		// sdb_decode() does not keep the pointer.
		decoded = sdb_decode(text, (^c.int)(rawptr(&length)))
		if decoded == nil {
			return false
		}
		content = decoded[:length]
		if !at_start && !at_end {
			// Search only in the string, not in binary data behind it.
			content = content[:min(len(content), int(strlen(cstring(decoded))))]
		}
	} else {
		content = input_bytes(([^]u8)(text), -1)
	}
	found := matches(content, glob, at_start, at_end, true) if ignore_case else matches(content, glob, at_start, at_end, false)
	free(decoded)
	return c.bool(found)
}
