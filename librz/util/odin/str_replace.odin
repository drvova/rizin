// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file")
REGEX_CASELESS :: 0x00000008

// Mirrors RzRegexMatch in rz_regex.h.
@(private = "file")
Regex_Match :: struct {
	group_index:   u32,
	start, length: c.size_t,
}

#assert(offset_of(Regex_Match, start) == size_of(rawptr))
#assert(size_of(Regex_Match) == 3 * size_of(rawptr))

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_regex_new :: proc(pattern: cstring, flags, jit_flags: u32, context_: rawptr) -> rawptr ---
	rz_regex_free :: proc(regex: rawptr) ---
	rz_regex_match_first :: proc(regex: rawptr, text: cstring, length, offset: c.size_t, flags: u32) -> ^Pointer_Vector ---
	rz_mem_mem :: proc(haystack: [^]u8, length: c.int, needle: [^]u8, needle_length: c.int) -> [^]u8 ---
}

// Replace a by b, or remove it if b is 0. Returns the number of replacements,
// which is at most 1 if global is not set.
@(export)
rz_str_replace_ch :: proc "c" (text: [^]u8, a, b: i8, global: c.bool) -> c.int {
	if text == nil || a == b {
		return 0
	}
	if !global {
		if a == 0 {
			return 0
		}
		found := libc.strchr(cstring(text), c.int(a))
		if found == nil {
			return 0
		}
		if b != 0 {
			found[0] = u8(b)
		} else {
			intrinsics.mem_copy(found, found[1:], int(strlen(cstring(found))))
		}
		return 1
	}
	count: c.int
	used := 0
	for i := 0; text[i] != 0; i += 1 {
		value := text[i]
		if value == u8(a) {
			count += 1
			value = u8(b)
			if b == 0 {
				continue
			}
		}
		text[used] = value
		used += 1
	}
	text[used] = 0
	return count
}

@(export)
rz_str_replace_char_once :: proc "c" (text: [^]u8, a, b: c.int) -> c.int {
	return rz_str_replace_ch(text, i8(a), i8(b), false)
}

@(export)
rz_str_replace_char :: proc "c" (text: [^]u8, a, b: c.int) -> c.int {
	return rz_str_replace_ch(text, i8(a), i8(b), true)
}

@(export)
rz_str_remove_char :: proc "c" (text: [^]u8, character: i8) {
	if character != 0 {
		rz_str_replace_ch(text, character, 0, true)
	}
}

@(private = "file")
Find :: proc "c" (text, key: cstring) -> cstring

// The value for replace_matches(). If keep is not negative, the matched text is
// put into the value at this offset, where it has the length of the key.
@(private = "file")
Replacement :: struct {
	value: []u8,
	keep:  int,
}

@(private = "file")
put_replacement :: #force_inline proc "contextless" (
	output: [^]u8,
	replacement: Replacement,
	match: [^]u8,
	key_length: int,
) {
	intrinsics.mem_copy(output, raw_data(replacement.value), len(replacement.value))
	if replacement.keep >= 0 {
		intrinsics.mem_copy(output[replacement.keep:], match, key_length)
	}
}

// Replace the matches of key, which is not empty. text is consumed. Returns the
// result, or nil if there is no memory.
@(private = "file")
replace_matches :: proc "contextless" (
	text: [^]u8,
	key: cstring,
	replacement: Replacement,
	find: Find,
	global: bool,
	failure_message: cstring,
) -> [^]u8 {
	match := ([^]u8)(find(cstring(text), key))
	if match == nil {
		return text
	}
	key_length := int(strlen(key))
	growth := len(replacement.value) - key_length
	if growth == 0 && replacement.keep >= 0 {
		return text
	}
	output := text
	length := int(uintptr(match) - uintptr(text)) + int(strlen(cstring(match)))
	if growth > 0 {
		count := 1
		if global {
			next := match
			for {
				next = ([^]u8)(find(cstring(next[key_length:]), key))
				if next == nil {
					break
				}
				count += 1
			}
		}
		output = ([^]u8)(malloc(c.size_t(length + count * growth + 1)))
		if output == nil {
			libc.fprintf(libc.stderr, failure_message)
			free(text)
			return nil
		}
	}
	// If the text shrinks, the output never passes the input.
	rest, end := text, text[length:]
	used := 0
	for match != nil {
		skipped := int(uintptr(match) - uintptr(rest))
		if output != text || used != int(uintptr(rest) - uintptr(text)) {
			intrinsics.mem_copy(output[used:], rest, skipped)
		}
		used += skipped
		put_replacement(output[used:], replacement, match, key_length)
		used += len(replacement.value)
		rest = match[key_length:]
		match = ([^]u8)(find(cstring(rest), key)) if global else nil
	}
	intrinsics.mem_copy(output[used:], rest, int(uintptr(end) - uintptr(rest)) + 1)
	if output != text {
		free(text)
	}
	return output
}

// Replace the first key by value, or all of them if global is not 0. The case is
// ignored if global is 'i', see rz_str_replace_icase(). text is consumed.
// Returns the result, or nil on failure.
@(export)
rz_str_replace :: proc "c" (text: [^]u8, key, value: cstring, global: c.int) -> [^]u8 {
	if global == 'i' {
		return rz_str_replace_icase(text, key, value, global, 1)
	}
	if !precondition(text != nil && key != nil && value != nil) {
		return nil
	}
	key_bytes, value_bytes := ([^]u8)(key), ([^]u8)(value)
	if key_bytes[0] == 0 {
		return text
	}
	if key_bytes[1] == 0 && (value_bytes[0] == 0 || value_bytes[1] == 0) {
		rz_str_replace_ch(text, i8(key_bytes[0]), i8(value_bytes[0]), global != 0)
		return text
	}
	return replace_matches(text, key, {str_slice(value), -1}, strstr, global != 0, "realloc fail\n")
}

// Same as rz_str_replace(), but ignores the case. If keep_case is set and the
// key is a part of value, the matched text is kept there.
@(export)
rz_str_replace_icase :: proc "c" (text: [^]u8, key, value: cstring, global, keep_case: c.int) -> [^]u8 {
	if !precondition(text != nil && key != nil && value != nil) {
		return nil
	}
	if ([^]u8)(key)[0] == 0 {
		return text
	}
	keep := -1
	if keep_case != 0 {
		if kept := rz_str_casestr(value, key); kept != nil {
			keep = int(uintptr(rawptr(kept)) - uintptr(rawptr(value)))
		}
	}
	return replace_matches(text, key, {str_slice(value), keep}, rz_str_casestr, global != 0, "alloc fail\n")
}

// Returns a copy of text in which the first match of pattern, or all of them, is
// replaced by value, or nil on failure. There is no match at the end of text.
@(export)
rz_str_replace_regex :: proc "c" (text, pattern, value: cstring, global, ignore_case: c.bool) -> [^]u8 {
	if !precondition(text != nil && pattern != nil && value != nil) {
		return nil
	}
	regex := rz_regex_new(pattern, REGEX_CASELESS if ignore_case else 0, 0, nil)
	if regex == nil {
		return nil
	}
	defer rz_regex_free(regex)

	input := ([^]u8)(text)
	length, value_length := strlen(text), strlen(value)
	output: String_Buffer
	offset: c.size_t
	for offset < length {
		matches := rz_regex_match_first(regex, text, length, offset, 0)
		if matches == nil || matches.v.len == 0 {
			rz_pvector_free(matches)
			break
		}
		match := ([^]^Regex_Match)(matches.v.a)[0]^
		rz_pvector_free(matches)

		if match.start > offset {
			rz_strbuf_append_n(&output, input[offset:], match.start - offset)
		}
		rz_strbuf_append_n(&output, ([^]u8)(value), value_length)
		offset = match.start + match.length
		if !global {
			break
		}
		if match.length == 0 {
			if offset >= length {
				break
			}
			// Continue behind the next UTF-8 character, not inside of it.
			start := offset
			offset += 1
			for offset < length && input[offset] & 0xc0 == 0x80 {
				offset += 1
			}
			rz_strbuf_append_n(&output, input[start:], offset - start)
		}
	}
	if offset < length {
		rz_strbuf_append_n(&output, input[offset:], length - offset)
	}
	return rz_strbuf_drain_nofree(&output)
}

// Replace key by value in text at the places where it is in clean, which is text
// without ANSI sequences. positions maps the length + 1 offsets of clean to text,
// see rz_str_ansi_filter(). text is consumed. Returns nil on failure.
@(export)
rz_str_replace_thunked :: proc "c" (
	text, clean: [^]u8,
	positions: [^]c.int,
	length: c.int,
	key, value: cstring,
	global: c.int,
) -> [^]u8 {
	if text == nil || key == nil || value == nil || clean == nil || positions == nil {
		return nil
	}
	key_length, value_length := c.int(strlen(key)), c.int(strlen(value))
	if key_length == value_length && strcmp(key, value) == 0 {
		return text
	}
	// Pieces of text are copied to output, because it changes its size.
	output: String_Buffer
	copied: c.int
	replaced := false
	for i: c.int = 0; i < length; {
		match := rz_mem_mem(clean[i:], length - i, ([^]u8)(key), key_length)
		if match == nil {
			break
		}
		i = c.int(uintptr(match) - uintptr(clean))
		if !rz_strbuf_append_n(&output, text[copied:], c.size_t(positions[i] - copied)) ||
		   !rz_strbuf_append_n(&output, ([^]u8)(value), c.size_t(value_length)) {
			libc.fprintf(libc.stderr, "realloc fail\n")
			rz_strbuf_fini(&output)
			free(text)
			return nil
		}
		replaced = true
		i += key_length
		copied = positions[i]
		if global == 0 {
			break
		}
	}
	if !replaced {
		return text
	}
	rz_strbuf_append(&output, cstring(text[copied:]))
	free(text)
	return rz_strbuf_drain_nofree(&output)
}

// Same as rz_str_replace() in a buffer. size bytes of it are written, without a
// NUL if the result is not shorter.
@(export)
rz_str_replace_in :: proc "c" (text: [^]u8, size: u32, key, value: cstring, global: c.int) -> [^]u8 {
	if text == nil || key == nil || value == nil {
		return nil
	}
	replaced := rz_str_replace(([^]u8)(str_dup(cstring(text))), key, value, global)
	if replaced != nil {
		libc.strncpy(text, cstring(replaced), c.size_t(size))
		free(replaced)
	}
	return text
}

// Change the case in place, but not of the x in 0x if upper is set.
@(export)
rz_str_case :: proc "c" (text: [^]u8, upper: c.bool) {
	previous: u8
	for i := 0; text[i] != 0; i += 1 {
		if !upper {
			text[i] = u8(libc.tolower(c.int(text[i])))
		} else if text[i] != 'x' || previous != '0' {
			text[i] = u8(libc.toupper(c.int(text[i])))
		}
		previous = text[i]
	}
}

@(export)
rz_str_reverse :: proc "c" (text: [^]u8) {
	input := str_slice(cstring(text))
	for i in 0 ..< len(input) / 2 {
		input[i], input[len(input) - 1 - i] = input[len(input) - 1 - i], input[i]
	}
}

// Replace the special characters of the shell by underscores.
@(export)
rz_str_sanitize :: proc "c" (text: [^]u8) {
	if text == nil {
		return
	}
	for i := 0; text[i] != 0; i += 1 {
		switch text[i] {
		case '`', '$', '{', '}', '~', '|', ';', '#', '@', '&', '<', '>':
			text[i] = '_'
		}
	}
}

// Returns a copy which only has letters, digits, '_' and ':', or nil if text is
// empty.
@(export)
rz_str_sanitize_sdb_key :: proc "c" (text: cstring) -> [^]u8 {
	if text == nil || ([^]u8)(text)[0] == 0 {
		return nil
	}
	length := strlen(text)
	key := str_new(([^]u8)(text), length)
	if key != nil {
		for &value in key[:length] {
			switch value {
			case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '_', ':':
			case:
				value = '_'
			}
		}
	}
	return key
}

// Replace all characters which are not printable by '.'.
@(export)
rz_str_filter :: proc "c" (text: [^]u8) {
	for i := 0; text[i] != 0; i += 1 {
		if !str_is_printable(text[i]) {
			text[i] = '.'
		}
	}
}

// Cut text at the first character which is not printable, or at length.
@(export)
rz_str_filter_zeroline :: proc "c" (text: [^]u8, length: c.int) {
	i := 0
	for i < int(length) && str_is_printable(text[i]) {
		i += 1
	}
	text[i] = 0
}

// Cut text at the first character which has a meaning in commands.
@(export)
rz_str_truncate_cmd :: proc "c" (text: [^]u8) {
	if text == nil {
		return
	}
	if end := libc.strpbrk(cstring(text), "!:;@~([{?"); end != nil {
		end[0] = 0
	}
}
