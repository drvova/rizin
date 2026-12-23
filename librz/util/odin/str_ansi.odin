// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file")
ESCAPE :: 0x1b
@(private = "file")
COLOR_RESET :: "\x1b[0m"

// Returns the size of the ANSI sequence at the beginning of text, or 1 if there
// is none.
str_ansi_length :: proc "contextless" (text: [^]u8) -> int {
	if text[0] != ESCAPE {
		return 1
	}
	i := 1
	switch text[1] {
	case '[':
		i = 2
		scan: for {
			switch text[i] {
			case 0, 'J', 'm', 'H', 'K':
				break scan
			}
			i += 1
		}
	case '#':
		for text[i] != 0 && text[i] != 'q' {
			i += 1
		}
	}
	return i + 1 if text[i] != 0 else i
}

@(private = "file")
ansi_length_of :: #force_inline proc "contextless" (text: cstring, size: c.size_t, $limited: bool) -> c.size_t {
	input := ([^]u8)(text)
	count: c.size_t
	i: c.size_t
	for {
		start := i
		for (!limited || i < size) && input[i] != 0 && input[i] != ESCAPE {
			i += 1
		}
		count += i - start
		if (limited && i >= size) || input[i] == 0 {
			break
		}
		length := str_ansi_length(input[i:])
		count += c.size_t(length == 1)
		i += c.size_t(length)
	}
	return max(count, 1)
}

// Returns the number of bytes without ANSI sequences, but at least 1. A size of
// 0 does not limit the text.
@(export)
rz_str_ansi_nlen :: proc "c" (text: cstring, size: c.size_t) -> c.size_t {
	return ansi_length_of(text, size, true) if size > 0 else ansi_length_of(text, 0, false)
}

// abi.odin declares this function for the files which use it.
@(export, link_name = "rz_str_ansi_len")
str_ansi_len :: proc "c" (text: cstring) -> c.size_t {
	return ansi_length_of(text, 0, false)
}

// Returns the last byte of the first count characters which is not part of an
// ANSI sequence.
@(export)
rz_str_ansi_chrn :: proc "c" (text: cstring, count: c.size_t) -> cstring {
	input := ([^]u8)(text)
	found := 0
	characters: c.size_t
	for i := 0; input[i] != 0 && characters != count; {
		length := str_ansi_length(input[i:])
		if length == 1 {
			characters += c.size_t(!str_is_continuation(input[i]))
			found = i
		}
		i += length
	}
	return cstring(input[found:])
}

// Remove ANSI sequences in place from the first length bytes, or from the whole
// text if length is negative. original receives a copy of text and positions the
// offset in it for every byte of the result, including its end. Both may be nil.
// Returns the new length, or -1 if there is no memory.
@(export)
rz_str_ansi_filter :: proc "c" (text: [^]u8, original: ^[^]u8, positions: ^[^]c.int, length: c.int) -> c.int {
	if length == 0 {
		return 0
	}
	size := int(length) if length > 0 else int(strlen(cstring(text)))
	copied: [^]u8
	offsets: [^]c.int
	if original != nil {
		copied = str_new(text, c.size_t(size))
		if copied == nil {
			return -1
		}
		copied[size] = text[size]
	}
	if positions != nil {
		offsets = ([^]c.int)(calloc(c.size_t(size) + 1, size_of(c.int)))
		if offsets == nil {
			free(copied)
			return -1
		}
	}
	used, i := 0, 0
	for i < size {
		if text[i] == ESCAPE {
			i += str_ansi_length(text[i:])
			continue
		}
		text[used] = text[i]
		if offsets != nil {
			offsets[used] = c.int(i)
		}
		used += 1
		i += 1
	}
	// A sequence may continue behind the end.
	i = min(i, size)
	text[used] = text[i]
	if offsets != nil {
		offsets[used] = c.int(i)
		positions^ = offsets
	}
	if original != nil {
		original^ = copied
	}
	return c.int(used)
}

// Returns the part of text in the rectangle from (x, y) to (x2, y2), which are
// not included. ANSI sequences are kept in its lines, whose ends reset the color.
@(export)
rz_str_ansi_crop :: proc "c" (text: cstring, x, y, x2, y2: u32) -> [^]u8 {
	if x2 <= x || y2 <= y || text == nil {
		return ([^]u8)(str_dup(""))
	}
	input := str_slice(text)
	size := len(input) + 1
	for value in input {
		size += len(COLOR_RESET) if value == '\n' else 0
	}
	output := ([^]u8)(malloc(c.size_t(size)))
	if output == nil {
		return nil
	}
	used := 0
	line, column: u32
	for i := 0; i < len(input); {
		value := input[i]
		if line >= y2 {
			// Remove the last newline.
			used -= 1
			break
		}
		if value == '\n' {
			if line >= y {
				used += copy_bytes(output[used:], COLOR_RESET + "\n")
			}
			i += 1
			line += 1
			column = 0
			continue
		}
		if line >= y {
			left := len(input) - i
			if str_is_continuation(value) {
				if column > x {
					output[used] = value
					used += 1
				}
				i += 1
				continue
			}
			if value >= 0x80 && rz_str_char_fullwidth(cstring(&input[i]), c.size_t(left)) {
				column += 1
				if column == x {
					// The left half is outside.
					output[used] = ' '
					used += 1
					i += 1
					continue
				}
			}
			if value == ESCAPE && left > 1 && input[i + 1] == '[' {
				end := i + 2
				for end < len(input) && input[end] != 'J' && input[end] != 'm' && input[end] != 'H' {
					end += 1
				}
				end = min(end + 1, len(input))
				used += copy_bytes(output[used:], string(input[i:end]))
				i = end
				continue
			}
			if column >= x && column < x2 {
				output[used] = value
				used += 1
			}
		}
		if column >= x2 {
			for i < len(input) && input[i] != '\n' {
				i += 1
			}
		} else {
			i += 1
		}
		column += 1
	}
	output[used] = 0
	return output
}

@(private = "file")
copy_bytes :: #force_inline proc "contextless" (output: [^]u8, text: string) -> int {
	for i in 0 ..< len(text) {
		output[i] = text[i]
	}
	return len(text)
}

// Same as rz_str_ansi_crop() without a meaning for ANSI sequences and UTF-8.
@(export)
rz_str_crop :: proc "c" (text: cstring, x, y, x2, y2: c.uint) -> [^]u8 {
	if x2 < 1 || y2 < 1 || text == nil {
		return ([^]u8)(str_dup(""))
	}
	input := str_slice(text)
	output := ([^]u8)(malloc(c.size_t(len(input)) + 1))
	if output == nil {
		return nil
	}
	used := 0
	line, column: c.uint
	for value in input {
		if line >= y2 {
			// Remove the last newline, if there is one.
			used = max(used - 1, 0)
			break
		}
		if line >= y && (value == '\n' || (column >= x && column < x2)) {
			output[used] = value
			used += 1
		}
		if value == '\n' {
			line += 1
			column = 0
		} else {
			column += 1
		}
	}
	output[used] = 0
	return output
}

// Returns the length of the longest line, without ANSI sequences, and in height
// the number of newlines. The text behind the last newline is not measured.
@(export)
rz_str_bounds :: proc "c" (text: cstring, height: ^c.int) -> c.int {
	if text == nil {
		return 0
	}
	input := ([^]u8)(text)
	width, lines: c.int
	line := 0
	for i := 0; input[i] != 0; i += 1 {
		if input[i] != '\n' {
			continue
		}
		lines += 1
		if i > line {
			width = max(width, c.int(rz_str_ansi_nlen(cstring(input[line:]), c.size_t(i - line))))
		}
		line = i + 1
	}
	if height != nil {
		height^ = lines
	}
	return width
}

// Find needle in one of the parts between the ANSI sequences.
@(export)
rz_strstr_ansi :: proc "c" (text, needle: cstring, ignore_case: c.bool) -> cstring {
	if !precondition(text != nil && needle != nil) {
		return nil
	}
	rest := ([^]u8)(text)
	for {
		sequence := libc.strchr(cstring(rest), ESCAPE)
		if sequence == nil {
			break
		}
		size := c.int(uintptr(sequence) - uintptr(rest))
		find := rz_str_case_nstr if ignore_case else rz_str_nstr
		if found := find(cstring(rest), needle, size); found != nil {
			return found
		}
		rest = sequence[str_ansi_length(sequence):]
	}
	return rz_str_casestr(cstring(rest), needle) if ignore_case else strstr(cstring(rest), needle)
}

// Returns the offset behind the color codes at i.
@(private = "file")
skip_color_codes :: #force_inline proc "contextless" (text: []u8, i: int) -> int {
	i := i
	for i < len(text) && text[i] == ESCAPE {
		for i < len(text) && text[i] != 'm' {
			i += 1
		}
		i = min(i + 1, len(text))
	}
	return i
}

// Check if text starts with word, or with its beginning if it ends there, where
// the color codes of both are ignored. word is not empty.
@(private = "file")
starts_with_word :: proc "contextless" (text, word: []u8) -> bool {
	i, j := 0, 0
	for _ in 0 ..< len(word) {
		if i >= len(text) || j >= len(word) {
			return i >= len(text) && j >= len(word)
		}
		i, j = skip_color_codes(text, i), skip_color_codes(word, j)
		a := text[i] if i < len(text) else 0
		b := word[j] if j < len(word) else 0
		if a != b {
			return false
		}
		if a == 0 {
			// Both end with color codes.
			return true
		}
		i += 1
		j += 1
	}
	return true
}

// Returns the size of the beginning of text with count characters besides the
// color codes.
@(private = "file")
size_with_color_codes :: proc "contextless" (text: []u8, count: int) -> int {
	i := 0
	for _ in 0 ..< count {
		if i >= len(text) {
			break
		}
		i = min(skip_color_codes(text, i) + 1, len(text))
	}
	return i
}

// Returns a copy of text with every occurrence of word between color and reset.
// Color codes in text and word are ignored by the search. Returns nil if text is
// empty.
@(export)
rz_str_highlight :: proc "c" (text: [^]u8, word, color, reset: cstring) -> [^]u8 {
	if text == nil || text[0] == 0 {
		return nil
	}
	if color == nil {
		return ([^]u8)(str_dup(cstring(text)))
	}
	if word == nil || ([^]u8)(word)[0] == 0 {
		return ([^]u8)(str_newf("%s%s%s", color, cstring(text), reset))
	}
	wanted := str_slice(word)
	output: String_Buffer
	rest := str_slice(cstring(text))
	for len(rest) > 0 {
		start := 0
		for {
			start = skip_color_codes(rest, start)
			if start >= len(rest) || rest[start] == wanted[0] {
				break
			}
			start += 1
		}
		if start >= len(rest) {
			break
		}
		rz_strbuf_append_n(&output, raw_data(rest), c.size_t(start))
		rest = rest[start:]
		size := 1
		if starts_with_word(rest, wanted) {
			size = size_with_color_codes(rest, len(wanted))
			rz_strbuf_append(&output, color)
			rz_strbuf_append_n(&output, raw_data(rest), c.size_t(size))
			rz_strbuf_append(&output, reset)
		} else {
			rz_strbuf_append_n(&output, raw_data(rest), 1)
		}
		rest = rest[size:]
	}
	rz_strbuf_append_n(&output, raw_data(rest), c.size_t(len(rest)))
	return rz_strbuf_drain_nofree(&output)
}

// Scale text to at most h lines of w characters by dropping or repeating
// characters. Lines are only dropped.
@(export)
rz_str_scale :: proc "c" (text: cstring, w, h: c.int) -> [^]u8 {
	width := max(w, 0)
	buffer := ([^]u8)(str_dup(text))
	defer free(buffer)
	lines := rz_str_split_list(buffer, "\n", 0)
	defer rz_list_free(lines)
	line := rz_str_pad(' ', int(width))
	defer free(line)

	scaled: String_Buffer
	step := c.int(f32(lines.length) / f32(h)) if h > 0 else 0
	for i in 0 ..< h {
		if i > 0 && step == 0 {
			break
		}
		source := ([^]u8)(rz_list_get_n(lines, u32(i * step)))
		scale := f32(strlen(cstring(source))) / f32(width)
		for j in 0 ..< width {
			line[j] = source[c.int(f32(j) * scale)]
		}
		if scaled.length != 0 {
			rz_strbuf_append(&scaled, "\n")
		}
		rz_strbuf_append(&scaled, cstring(line))
	}
	return rz_strbuf_drain_nofree(&scaled)
}
