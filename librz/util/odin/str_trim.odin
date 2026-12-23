// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_split_list :: proc(text: [^]u8, separator: cstring, count: c.int) -> ^List ---
	rz_str_ansi_filter :: proc(text: [^]u8, original: ^[^]u8, positions: ^[^]c.int, length: c.int) -> c.int ---
}

@(private = "file")
ESCAPE :: 0x1b

// Format of the OSC sequence for a color: "\x1b]4;NN;rgb:RR/GG/BB", ended by
// "\x1b\\".
@(private = "file")
OSC_RGB_OFFSET :: 7
@(private = "file")
OSC_RGB_LENGTH :: 19

@(private = "file")
is_blank :: proc "contextless" (character: u8) -> bool {
	return character == ' ' || character == '\t'
}

@(private = "file")
is_whitespace :: proc "contextless" (character: u8) -> bool {
	return is_blank(character) || character == '\n' || character == '\r'
}

// Move the string which starts at from to the beginning of text.
@(private = "file")
remove_head :: proc "contextless" (text, from: [^]u8) {
	if from != text {
		intrinsics.mem_copy(text, from, int(strlen(cstring(from))) + 1)
	}
}

// Resolve ".", ".." and repeated slashes in path, in place and without looking
// at the file system. A trailing slash is removed. ".." in the root directory is
// ignored, while a relative path keeps those which leave its start, and also a
// "." at its start. A relative path which leads back to its start becomes ".".
@(export)
rz_str_trim_path :: proc "c" (path: [^]u8) {
	if path == nil || path[0] == 0 {
		return
	}
	text := path[:strlen(cstring(path))]
	is_absolute := text[0] == '/'
	root := int(is_absolute)
	// The result is never longer than the part which has been read.
	used := root
	for next := 0; next < len(text); {
		start := next
		for next < len(text) && text[next] != '/' {
			next += 1
		}
		component := text[start:next]
		next += 1
		if len(component) == 0 || (string(component) == "." && (is_absolute || start > 0)) {
			continue
		}
		if string(component) == ".." {
			last := used
			for last > root && text[last - 1] != '/' {
				last -= 1
			}
			removed := string(text[last:used])
			is_parent := removed == ".."
			if removed != "" && !is_parent {
				used = max(last - 1, root)
			}
			leaves_start := removed == "" || is_parent || removed == "."
			if is_absolute || !leaves_start {
				continue
			}
		}
		if used > root {
			text[used] = '/'
			used += 1
		}
		used += copy(text[used:], component)
	}
	if used == 0 {
		text[0] = '.'
		used = 1
	}
	path[used] = 0
}

// Consume text and return a new string without ANSI sequences, empty lines and
// whitespace at both ends of a line. Every line ends with a newline.
@(export)
rz_str_trim_lines :: proc "c" (text: [^]u8) -> [^]u8 {
	lines := rz_str_split_list(text, "\n", 0)
	buffer := rz_strbuf_new("")
	if lines != nil {
		for node := lines.head; node != nil; node = node.next {
			line := ([^]u8)(node.val)
			rz_str_ansi_filter(line, nil, nil, -1)
			rz_str_trim(line)
			if line[0] != 0 {
				rz_strbuf_append(buffer, cstring(line))
				rz_strbuf_append(buffer, "\n")
			}
		}
	}
	rz_list_free(lines)
	free(text)
	return rz_strbuf_drain(buffer)
}

@(export)
rz_str_trim_dup :: proc "c" (text: cstring) -> [^]u8 {
	copied := ([^]u8)(rz_str_dup(text))
	rz_str_trim(copied)
	return copied
}

// Returns a pointer to the first character which is not whitespace.
@(export)
rz_str_trim_head_ro :: proc "c" (text: cstring) -> cstring {
	if !precondition(text != nil) {
		return nil
	}
	bytes := ([^]u8)(text)
	for is_whitespace(bytes[0]) {
		bytes = bytes[1:]
	}
	return cstring(bytes)
}

// Returns a pointer to the first space or tab, or to the NUL.
@(export)
rz_str_trim_head_wp :: proc "c" (text: cstring) -> cstring {
	if !precondition(text != nil) {
		return nil
	}
	bytes := ([^]u8)(text)
	for bytes[0] != 0 && !is_blank(bytes[0]) {
		bytes = bytes[1:]
	}
	return cstring(bytes)
}

@(export)
rz_str_trim_head :: proc "c" (text: [^]u8) {
	if precondition(text != nil) {
		remove_head(text, ([^]u8)(rz_str_trim_head_ro(cstring(text))))
	}
}

// Overwrite whitespace at the end with NULs. Returns text.
@(export)
rz_str_trim_tail :: proc "c" (text: [^]u8) -> [^]u8 {
	if !precondition(text != nil) {
		return nil
	}
	#reverse for &character in text[:strlen(cstring(text))] {
		if !is_whitespace(character) {
			break
		}
		character = 0
	}
	return text
}

@(export)
rz_str_trim_head_char :: proc "c" (text: [^]u8, unwanted: i8) {
	if !precondition(text != nil) {
		return
	}
	start := text
	for start[0] != 0 && start[0] == u8(unwanted) {
		start = start[1:]
	}
	remove_head(text, start)
}

@(export)
rz_str_trim_tail_char :: proc "c" (text: [^]u8, unwanted: i8) {
	if !precondition(text != nil) {
		return
	}
	#reverse for &character in text[:strlen(cstring(text))] {
		if character != u8(unwanted) {
			break
		}
		character = 0
	}
}

@(export)
rz_str_trim_char :: proc "c" (text: [^]u8, unwanted: i8) {
	rz_str_trim_head_char(text, unwanted)
	rz_str_trim_tail_char(text, unwanted)
}

@(export)
rz_str_trim :: proc "c" (text: [^]u8) {
	if precondition(text != nil) {
		rz_str_trim_head(text)
		rz_str_trim_tail(text)
	}
}

// Trim the end in place and return a pointer to the first character which is not
// whitespace. It cannot be released with free().
@(export)
rz_str_trim_nc :: proc "c" (text: [^]u8) -> [^]u8 {
	start := ([^]u8)(rz_str_trim_head_ro(cstring(text)))
	rz_str_trim_tail(start)
	return start
}

@(private = "file")
is_utf8_continuation :: proc "contextless" (character: u8) -> bool {
	return character & 0xc0 == 0x80
}

// Truncate text to at most count visible characters, in place. ANSI sequences
// and UTF-8 encoded characters are not split. A negative length means that text
// is NUL-terminated, otherwise text[length] has to be writable. Returns the new
// length.
@(export)
rz_str_ansi_trim :: proc "c" (text: [^]u8, length, count: c.int) -> c.int {
	if !precondition(text != nil) {
		return 0
	}
	input := input_bytes(text, int(length))
	if int(count) >= len(input) {
		text[len(input)] = 0
		return c.int(len(input))
	}
	kept := 0
	visible: c.int
	for kept < len(input) && input[kept] != 0 && visible < count {
		if input[kept] != ESCAPE {
			if !is_utf8_continuation(input[kept]) {
				visible += 1
			}
			kept += 1
			for kept < len(input) && is_utf8_continuation(input[kept]) {
				kept += 1
			}
			continue
		}
		// The byte after the input decides as well if the input ends here.
		switch text[kept + 1] {
		case '\\':
			kept += 2
		case ']':
			sequence := input[kept:]
			if len(sequence) >= OSC_RGB_LENGTH && string(sequence[OSC_RGB_OFFSET:][:4]) == "rgb:" {
				kept += OSC_RGB_LENGTH
			} else {
				kept += 1
			}
		case '[':
			kept += 1
			for kept < len(input) && input[kept] != 0 {
				final := input[kept]
				if final == 'J' || final == 'm' || final == 'H' || final == 'K' {
					break
				}
				kept += 1
			}
			kept += 1
		case:
			kept += 1
		}
		// A sequence without its last character ends with the input.
		kept = min(kept, len(input))
	}
	text[kept] = 0
	return c.int(kept)
}
