// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file")
Compare :: proc "c" (a, b: cstring, length: c.size_t) -> c.int

// Find needle in the first length bytes of text.
@(private = "file")
find_in :: proc "contextless" (text: [^]u8, length: int, needle: []u8, ignore_case: bool) -> cstring {
	if len(needle) == 0 {
		return cstring(text)
	}
	compare: Compare = rz_str_ncasecmp if ignore_case else libc.strncmp
	first := needle[0]
	lower, upper := first, first
	if ignore_case {
		lower, upper = u8(libc.tolower(c.int(first))), u8(libc.toupper(c.int(first)))
	}
	for i in 0 ..= length - len(needle) {
		if text[i] != lower && text[i] != upper {
			continue
		}
		if compare(cstring(text[i:]), cstring(raw_data(needle)), c.size_t(len(needle))) == 0 {
			return cstring(text[i:])
		}
	}
	return nil
}

// Find needle in the first length bytes of text.
@(export)
rz_str_nstr :: proc "c" (text, needle: cstring, length: c.int) -> cstring {
	size := int(rz_str_nlen(([^]u8)(text), c.size_t(max(length, 0))))
	return find_in(([^]u8)(text), size, str_slice(needle), false)
}

@(export)
rz_str_case_nstr :: proc "c" (text, needle: cstring, length: c.int) -> cstring {
	if !precondition(text != nil && needle != nil) {
		return nil
	}
	size := int(rz_str_nlen(([^]u8)(text), c.size_t(max(length, 0))))
	return find_in(([^]u8)(text), size, str_slice(needle), true)
}

@(export)
rz_str_casestr :: proc "c" (text, needle: cstring) -> cstring {
	return find_in(([^]u8)(text), int(strlen(text)), str_slice(needle), true)
}

// Returns the last occurrence of needle, which is the end of text for an empty
// needle.
@(private = "file")
find_last :: proc "contextless" (text, needle: cstring) -> cstring {
	input, wanted := ([^]u8)(text), str_slice(needle)
	for i := int(strlen(text)) - len(wanted); i >= 0; i -= 1 {
		if memcmp(input[i:], raw_data(wanted), c.size_t(len(wanted))) == 0 {
			return cstring(input[i:])
		}
	}
	return nil
}

@(export)
rz_str_rstr :: proc "c" (text, needle: cstring) -> cstring {
	return find_last(text, needle)
}

@(export)
rz_str_last :: proc "c" (text, needle: cstring) -> cstring {
	if text == nil || needle == nil {
		return nil
	}
	if ([^]u8)(needle)[0] == 0 {
		return cstring(([^]u8)(text)[strlen(text):])
	}
	// strstr() is faster than find_last() unless there are many occurrences.
	last: cstring
	for next := strstr(text, needle); next != nil; next = strstr(cstring(([^]u8)(next)[1:]), needle) {
		last = next
	}
	return last
}

// Skip all leading characters which are equal to character.
@(export)
rz_str_ichr :: proc "c" (text: [^]u8, character: i8) -> [^]u8 {
	text := text
	for text[0] != 0 && text[0] == u8(character) {
		text = text[1:]
	}
	return text
}

// Returns the last occurrence of character, for which 0 is the terminator.
@(export)
rz_str_lchr :: proc "c" (text: cstring, character: i8) -> cstring {
	return cstring(libc.strrchr(([^]u8)(text), c.int(character))) if text != nil else nil
}

// Search backwards from position, or from the end of text if that is nil.
@(export)
rz_str_rchr :: proc "c" (text, position: cstring, character: c.int) -> cstring {
	if !precondition(text != nil) {
		return nil
	}
	if position == nil {
		return cstring(libc.strrchr(([^]u8)(text), character))
	}
	input := ([^]u8)(text)
	for i := int(uintptr(rawptr(position))) - int(uintptr(rawptr(text))); i >= 0; i -= 1 {
		if c.int(i8(input[i])) == character {
			return cstring(input[i:])
		}
	}
	return nil
}

// Find the last character in text[start:end].
@(export)
rz_sub_str_lchr :: proc "c" (text: cstring, start, end: c.int, character: i8) -> cstring {
	if !precondition(text != nil) {
		return nil
	}
	input := ([^]u8)(text)
	for i := int(end) - 1; i >= int(start); i -= 1 {
		if input[i] == u8(character) {
			return cstring(input[i:])
		}
	}
	return nil
}

// Find the first character in text[start:end], up to the terminator.
@(export)
rz_sub_str_rchr :: proc "c" (text: cstring, start, end: c.int, character: i8) -> cstring {
	if !precondition(text != nil) {
		return nil
	}
	input := ([^]u8)(text)
	for i in int(start) ..< int(end) {
		if input[i] == u8(character) {
			return cstring(input[i:])
		}
		if input[i] == 0 {
			break
		}
	}
	return nil
}

// Copy the string from start to end, which is included. Returns nil if it is
// empty or longer than text.
@(export)
rz_sub_str_ptr :: proc "c" (text, start, end: cstring) -> [^]u8 {
	if !precondition(text != nil && start != nil && end != nil) {
		return nil
	}
	length := int(uintptr(rawptr(end)) - uintptr(rawptr(start)) + 1)
	if length < 1 || c.size_t(length) > strlen(text) {
		return nil
	}
	return str_new(([^]u8)(start), c.size_t(length))
}

// Find the UTF-8 character at the beginning of character.
@(export)
rz_str_strchr :: proc "c" (text, character: cstring) -> cstring {
	if !precondition(text != nil && character != nil) {
		return nil
	}
	wanted := ([^]u8)(character)
	if wanted[0] == 0 {
		return nil
	}
	length := 1
	switch {
	case bool(rz_str_is2utf8(character)):
		length = 2
	case bool(rz_str_is3utf8(character)):
		length = 3
	case bool(rz_str_is4utf8(character)):
		length = 4
	}
	return find_in(([^]u8)(text), int(strlen(text)), wanted[:length], false)
}

// Returns the first character of text which is in set.
@(export)
rz_str_sep :: proc "c" (text, set: cstring) -> cstring {
	return cstring(libc.strpbrk(text, set))
}

@(export)
rz_str_closer_chr :: proc "c" (text, set: cstring) -> cstring {
	return cstring(libc.strpbrk(text, set))
}

// Search backwards from position for a character which is in set.
@(export)
rz_str_rsep :: proc "c" (text, position, set: cstring) -> cstring {
	input, wanted := ([^]u8)(text), str_slice(set)
	for i := int(uintptr(rawptr(position))) - int(uintptr(rawptr(text))); i >= 0; i -= 1 {
		for value in wanted {
			if input[i] == value {
				return cstring(input[i:])
			}
		}
	}
	return nil
}

@(private = "file")
Match :: enum {
	First,
	Last,
}

// Find character where every character of quotes occurred an even number of
// times before.
@(private = "file")
find_unquoted :: proc "contextless" (text: cstring, character: i8, quotes: cstring, wanted: Match) -> cstring {
	quote_list := str_slice(quotes)
	input := ([^]u8)(text)
	found: cstring
	// Bit i is set after an odd number of quote_list[i].
	inside: u32
	scan: for i := 0; input[i] != 0; i += 1 {
		for quote, index in quote_list {
			if input[i] == quote {
				inside ~= 1 << uint(index)
				continue scan
			}
		}
		if input[i] == u8(character) && inside == 0 {
			found = cstring(input[i:])
			if wanted == .First {
				break
			}
		}
	}
	return found
}

// Find the first character outside of quotes, of which there are at most 31.
@(export)
rz_str_firstbut :: proc "c" (text: cstring, character: i8, quotes: cstring) -> cstring {
	if quotes == nil {
		return cstring(libc.strchr(text, c.int(character)))
	}
	if strlen(quotes) >= 32 {
		libc.fprintf(libc.stderr, "rz_str_firstbut: but string too long\n")
		return nil
	}
	return find_unquoted(text, character, quotes, .First)
}

@(export)
rz_str_lastbut :: proc "c" (text: cstring, character: i8, quotes: cstring) -> cstring {
	if quotes == nil {
		return rz_str_lchr(text, character)
	}
	if strlen(quotes) >= 32 {
		libc.fprintf(libc.stderr, "rz_str_lastbut: but string too long\n")
		return nil
	}
	return find_unquoted(text, character, quotes, .Last)
}

// Find character in the first length bytes, or in the whole text if length is
// max(size_t). Returns text if it is empty.
@(export)
rz_str_tok :: proc "c" (text: cstring, character: i8, length: c.size_t) -> cstring {
	input := ([^]u8)(text)
	if text == nil || input[0] == 0 {
		return text
	}
	size := strlen(text) if length == max(c.size_t) else length
	return cstring(([^]u8)(libc.memchr(input, c.int(character), size)))
}

@(export)
rz_str_char_count :: proc "c" (text: cstring, character: i8) -> c.int {
	input := ([^]u8)(text)
	count: c.int
	for i := 0; input[i] != 0; i += 1 {
		count += c.int(input[i] == u8(character))
	}
	return count
}

// Returns the distance from the first b to the first a, or 0 if one is missing.
@(export)
rz_str_delta :: proc "c" (text: [^]u8, a, b: i8) -> c.int {
	position_a := libc.strchr(cstring(text), c.int(a))
	position_b := libc.strchr(cstring(text), c.int(b))
	if position_a == nil || position_b == nil {
		return 0
	}
	return c.int(int(uintptr(position_a)) - int(uintptr(position_b)))
}

// Returns a copy of the text between prefix and the next suffix.
@(export)
rz_str_between :: proc "c" (text, prefix, suffix: cstring) -> [^]u8 {
	if text == nil || prefix == nil || suffix == nil || ([^]u8)(text)[0] == 0 {
		return nil
	}
	start := ([^]u8)(strstr(text, prefix))
	if start == nil {
		return nil
	}
	start = start[strlen(prefix):]
	end := strstr(cstring(start), suffix)
	if end == nil {
		return nil
	}
	return str_new(start, c.size_t(uintptr(rawptr(end)) - uintptr(start)))
}

// Find word after the result previous of the last call, or in all of text if
// that is nil. x and y are advanced from previous to the result.
@(export)
rz_str_str_xy :: proc "c" (text, word, previous: cstring, x, y: ^c.int) -> cstring {
	if !precondition(text != nil && word != nil && x != nil && y != nil) {
		return nil
	}
	first := ([^]u8)(word)[0]
	if !precondition(first != 0 && first != '\n') {
		return nil
	}
	start := ([^]u8)(previous) if previous != nil else ([^]u8)(text)
	found := strstr(cstring(start[1:] if previous != nil else start), word)
	if found == nil {
		return nil
	}
	for value in start[:uintptr(rawptr(found)) - uintptr(start)] {
		if value == '\n' {
			y^ += 1
			x^ = 0
		} else {
			x^ += 1
		}
	}
	return found
}

// Call operation, if there is one, with every character before the first end.
// Returns their number, or -1 if text is nil.
@(export)
rz_str_do_until_token :: proc "c" (operation: proc "c" (_: [^]u8), text: [^]u8, end: i8) -> c.int {
	if text == nil {
		return -1
	}
	i: c.int
	for ; text[i] != u8(end) && text[i] != 0; i += 1 {
		if operation != nil {
			operation(text[i:])
		}
	}
	return i
}

@(export)
rz_str_contains_macro :: proc "c" (text: cstring) -> u8 {
	return u8(text != nil && libc.strpbrk(text, "~![](){}?:@") != nil)
}
