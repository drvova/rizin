// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file")
REGEX_EXTENDED :: 0x00000080
@(private = "file")
REGEX_ZERO_TERMINATED :: max(c.size_t)

// Mirrors RzRegexMatch in rz_regex.h.
@(private = "file")
Regex_Match :: struct {
	group_index:   u32,
	start, length: c.size_t,
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_regex_new :: proc(pattern: cstring, flags, jit_flags: u32, context_: rawptr) -> rawptr ---
	rz_regex_free :: proc(regex: rawptr) ---
	rz_regex_match_all :: proc(regex: rawptr, text: cstring, length, offset: c.size_t, flags: u32) -> ^Pointer_Vector ---
}

// Replace every separator by a NUL. Returns the number of parts.
@(export)
rz_str_split :: proc "c" (text: [^]u8, separator: i8) -> c.size_t {
	if !precondition(text != nil) {
		return 0
	}
	count: c.size_t = 1
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == u8(separator) {
			text[i] = 0
			count += 1
		}
	}
	return count
}

// Cut text at the first separator and return what follows, or nil if there is
// no separator.
@(export)
rz_str_nextword :: proc "c" (text: [^]u8, separator: i8) -> [^]u8 {
	end := libc.strchr(cstring(text), c.int(separator))
	if end == nil {
		return nil
	}
	end[0] = 0
	return end[1:]
}

@(private = "file")
remove_first :: #force_inline proc "contextless" (text: [^]u8) {
	intrinsics.mem_copy(text, text[1:], int(strlen(cstring(text))))
}

// Split text in place at spaces, which are only kept in quotes and behind a
// backslash. Returns the number of words.
@(export)
rz_str_word_set0 :: proc "c" (text: [^]u8) -> c.int {
	if text == nil || text[0] == 0 {
		return 0
	}
	// Merge spaces and remove the last one.
	used := 0
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == ' ' && (text[i + 1] == 0 || (used > 0 && text[used - 1] == ' ')) {
			continue
		}
		text[used] = text[i]
		used += 1
	}
	text[used] = 0

	count: c.int = 1
	quoted := false
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == '"' {
			if quoted {
				quoted = false
				text[i] = 0
				continue
			}
			quoted = true
			remove_first(text[i:])
		}
		if quoted || text[i] != ' ' {
			continue
		}
		if i > 0 && text[i - 1] == '\\' {
			remove_first(text[i:])
			text[i - 1] = ' '
			continue
		}
		if i > 0 && text[i - 1] == 0 {
			remove_first(text[i:])
			i -= 1
		}
		count += 1
		text[i] = 0
	}
	return count
}

// Returns the word with this index in the result of rz_str_word_set0(), which
// must have enough words.
@(export)
rz_str_word_get0 :: proc "c" (text: cstring, index: c.int) -> cstring {
	if text == nil || index < 0 {
		return ""
	}
	word := ([^]u8)(text)
	for _ in 0 ..< index {
		word = word[strlen(cstring(word)) + 1:]
	}
	return cstring(word)
}

@(private = "file")
is_separator :: proc "contextless" (value: u8) -> bool {
	switch value {
	case ' ', '\t', '\n', '\r', ',', ';', ':', '[', ']', '(', ')', '{', '}':
		return true
	}
	return false
}

@(export)
rz_str_skip_separator_chars :: proc "c" (text: cstring) -> [^]u8 {
	if !precondition(text != nil) {
		return nil
	}
	rest := ([^]u8)(text)
	for is_separator(rest[0]) {
		rest = rest[1:]
	}
	return ([^]u8)(rz_str_dup(cstring(rest)))
}

@(export)
rz_str_word_count :: proc "c" (text: cstring) -> c.int {
	count: c.int
	in_word := false
	for value in str_slice(text) {
		if is_separator(value) {
			in_word = false
		} else if !in_word {
			in_word = true
			count += 1
		}
	}
	return count
}

// What the lists of the split functions own.
@(private = "file")
Tokens :: enum {
	In_Place,
	Copied,
}

// Split text, which is modified, at separator, or not at all if that is empty.
// After limit separators, if limit is positive, the rest is one token, which is
// never trimmed.
@(private = "file")
split_text :: proc "contextless" (text: [^]u8, separator: cstring, limit: c.int, trim: bool, tokens: Tokens) -> ^List {
	list := rz_list_newf(free if tokens == .Copied else nil)
	add :: #force_inline proc "contextless" (list: ^List, token: [^]u8, tokens: Tokens) {
		rz_list_append(list, rawptr(rz_str_dup(cstring(token))) if tokens == .Copied else token)
	}
	separator_length := strlen(separator)
	rest := text
	for count: c.int = 0; rest != nil; count += 1 {
		if limit > 0 && count == limit {
			add(list, rest, tokens)
			break
		}
		token := rest
		rest = ([^]u8)(strstr(cstring(token), separator)) if separator_length > 0 else nil
		if rest != nil {
			rest[0] = 0
			rest = rest[separator_length:]
		}
		if trim {
			rz_str_trim(token)
		}
		add(list, token, tokens)
	}
	return list
}

// Same as split_text() with a regular expression, which must be valid. The list
// is empty if there is no match, and there is no empty token at the end of text.
// The rest after limit matches is dropped.
@(private = "file")
split_text_regex :: proc "contextless" (text: [^]u8, regex: rawptr, limit: c.int, trim: bool, tokens: Tokens) -> ^List {
	if !precondition(text != nil && regex != nil) {
		return nil
	}
	list := rz_list_newf(free if tokens == .Copied else nil)
	add :: proc "contextless" (list: ^List, text: [^]u8, length: int, trim: bool, tokens: Tokens) {
		token := ([^]u8)(rz_str_ndup(text, length)) if tokens == .Copied else text
		if trim {
			rz_str_trim(token)
		}
		rz_list_append(list, token)
	}
	matches := rz_regex_match_all(regex, cstring(text), REGEX_ZERO_TERMINATED, 0, 0)
	defer rz_pvector_free(matches)
	offset := 0
	if matches != nil {
		for groups, i in ([^]^Pointer_Vector)(matches.v.a)[:matches.v.len] {
			if limit > 0 && i == int(limit) {
				return list
			}
			match := ([^]^Regex_Match)(groups.v.a)[0]
			start := int(match.start)
			if tokens == .In_Place {
				memset(text[start:], 0, match.length)
			}
			add(list, text[offset:], start - offset, trim, tokens)
			offset = start + int(match.length)
		}
	}
	if list.length == 0 || (limit > 0 && list.length == u32(limit)) || text[offset] == 0 {
		return list
	}
	add(list, text[offset:], int(strlen(cstring(text[offset:]))), trim, tokens)
	return list
}

// Returns a list with the trimmed parts of text, which is modified.
@(export)
rz_str_split_list :: proc "c" (text: [^]u8, separator: cstring, limit: c.int) -> ^List {
	if !precondition(text != nil && separator != nil) {
		return nil
	}
	return split_text(text, separator, limit, true, .In_Place)
}

// Returns a list with copies of the parts of text.
@(export)
rz_str_split_duplist :: proc "c" (text, separator: cstring, trim: c.bool) -> ^List {
	if !precondition(text != nil && separator != nil) {
		return nil
	}
	return rz_str_split_duplist_n(text, separator, 0, trim)
}

@(export)
rz_str_split_duplist_n :: proc "c" (text, separator: cstring, limit: c.int, trim: c.bool) -> ^List {
	if !precondition(text != nil && separator != nil) {
		return nil
	}
	buffer := ([^]u8)(rz_str_dup(text))
	if buffer == nil {
		return nil
	}
	defer free(buffer)
	return split_text(buffer, separator, limit, bool(trim), .Copied)
}

// Returns a list with the parts of text, which is modified, or nil if pattern is
// invalid.
@(export)
rz_str_split_list_regex :: proc "c" (text: [^]u8, pattern: cstring, limit: c.int) -> ^List {
	if !precondition(text != nil && pattern != nil) {
		return nil
	}
	regex := rz_regex_new(pattern, REGEX_EXTENDED, 0, nil)
	defer rz_regex_free(regex)
	return split_text_regex(text, regex, limit, false, .In_Place)
}

@(export)
rz_str_split_duplist_n_regex :: proc "c" (text, pattern: cstring, limit: c.int, trim: c.bool) -> ^List {
	if !precondition(text != nil && pattern != nil) {
		return nil
	}
	regex := rz_regex_new(pattern, REGEX_EXTENDED, 0, nil)
	defer rz_regex_free(regex)
	return split_text_regex(([^]u8)(text), regex, limit, bool(trim), .Copied)
}

// Replace every newline by a NUL. Returns a new array with the offsets of the
// lines and their number in count, which may be nil.
@(export)
rz_str_split_lines :: proc "c" (text: [^]u8, count: ^c.size_t) -> [^]c.size_t {
	if !precondition(text != nil) {
		return nil
	}
	input := str_slice(cstring(text))
	lines: c.size_t = 1
	for value in input {
		lines += c.size_t(value == '\n')
	}
	offsets := ([^]c.size_t)(malloc(lines * size_of(c.size_t)))
	if offsets == nil {
		return nil
	}
	offsets[0] = 0
	used := 1
	for &value, i in input {
		if value == '\n' {
			value = 0
			offsets[used] = c.size_t(i) + 1
			used += 1
		}
	}
	if count != nil {
		count^ = lines
	}
	return offsets
}

@(private = "file")
is_space :: #force_inline proc "contextless" (value: u8) -> bool {
	return value == ' ' || (value >= '\t' && value <= '\r')
}

// Break text, which is modified, into lines of at most width characters, or more
// for longer words. Returns a list with the lines. Spaces at the beginning are
// kept.
@(export)
rz_str_wrap :: proc "c" (text: [^]u8, width: c.size_t) -> ^List {
	if !precondition(text != nil) {
		return nil
	}
	list := rz_list_new()
	if list == nil {
		return nil
	}
	length := int(strlen(cstring(text)))
	first := int(uintptr(rawptr(rz_str_trim_head_ro(cstring(text)))) - uintptr(text))
	if first == length {
		return list
	}
	line := 0
	// The last gap between words: its first and its last space, or -1.
	gap_start, gap_end := -1, -1
	for i in first + 1 ..= length {
		if i < length && !is_space(text[i]) {
			continue
		}
		if gap_end < 0 || i != gap_end + 1 {
			if c.size_t(i - line) > width && gap_start >= 0 {
				rz_list_append(list, text[line:])
				text[gap_start] = 0
				line = gap_end + 1
			}
			gap_start = i
		}
		gap_end = i
	}
	last := length - 1
	for last >= 0 && is_space(text[last]) {
		text[last] = 0
		last -= 1
	}
	if last >= line {
		rz_list_append(list, text[line:])
	}
	return list
}

@(private = "file")
ARGUMENTS_CAPACITY :: 16

// Split a command line at spaces like a shell, but keep backslashes. Returns a
// new nil-terminated array, see rz_str_argv_free(), and its length in count,
// which may be nil.
@(export)
rz_str_argv :: proc "c" (command: cstring, count: ^c.int) -> [^]cstring {
	if command == nil {
		return nil
	}
	input := ([^]u8)(command)
	capacity := ARGUMENTS_CAPACITY
	arguments := ([^]cstring)(malloc(c.size_t(capacity) * size_of(cstring)))
	// No argument is longer than the command line.
	argument := ([^]u8)(malloc(strlen(command) + 1))
	defer free(argument)
	if arguments == nil || argument == nil {
		free(arguments)
		return nil
	}
	used := 0
	i := 0
	for {
		for input[i] == ' ' || input[i] == '\t' || input[i] == '\n' || input[i] == '\r' {
			i += 1
		}
		if input[i] == 0 {
			break
		}
		length := 0
		quote: u8
		for ; input[i] != 0; i += 1 {
			value := input[i]
			if value == '\\' {
				argument[length] = value
				length += 1
				if input[i + 1] == 0 {
					continue
				}
				i += 1
				value = input[i]
			} else if value == quote && quote != 0 {
				quote = 0
				continue
			} else if quote == 0 && (value == '\'' || value == '"') {
				quote = value
				continue
			} else if quote == 0 && value == ' ' {
				break
			}
			argument[length] = value
			length += 1
		}
		arguments[used] = cstring(str_new(argument, c.size_t(length)))
		if arguments[used] == nil {
			rz_str_argv_free(arguments)
			return nil
		}
		used += 1
		if used == capacity {
			capacity *= 2
			larger := ([^]cstring)(realloc(arguments, c.size_t(capacity) * size_of(cstring)))
			if larger == nil {
				// Make space for the end.
				free(rawptr(arguments[used - 1]))
				arguments[used - 1] = nil
				rz_str_argv_free(arguments)
				return nil
			}
			arguments = larger
		}
	}
	arguments[used] = nil
	if count != nil {
		count^ = c.int(used)
	}
	return arguments
}

@(export)
rz_str_argv_free :: proc "c" (arguments: [^]cstring) {
	if arguments == nil {
		return
	}
	for i := 0; arguments[i] != nil; i += 1 {
		free(rawptr(arguments[i]))
	}
	free(arguments)
}
