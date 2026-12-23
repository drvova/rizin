// SPDX-FileCopyrightText: 2012-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file")
MAX_INDENT :: 128

// The order of the palette is part of the interface of rz_print_json_indent().
@(private = "file")
Color :: enum {
	False,
	True,
	Key,
	Value,
	Reset,
}

@(private = "file")
Palette :: [Color]cstring

@(private = "file", rodata)
default_palette := Palette {
	.False = "\x1b[31m",
	.True  = "\x1b[32m",
	.Key   = "\x1b[33m",
	.Value = "\x1b[34m",
	.Reset = "\x1b[0m",
}

// Text which grows with malloc(). A failed allocation frees it, and everything
// that is written later is ignored.
@(private = "file")
Output :: struct {
	bytes:    [^]u8,
	length:   int,
	capacity: int,
}

// Returns room for size more bytes, or nil after a failed allocation.
@(private = "file")
extend :: #force_inline proc "contextless" (output: ^Output, size: int) -> [^]u8 {
	if size > output.capacity - output.length && !grow(output, size) {
		return nil
	}
	room := output.bytes[output.length:]
	output.length += size
	return room
}

@(private = "file")
grow :: #force_no_inline proc "contextless" (output: ^Output, size: int) -> bool {
	if output.bytes == nil {
		return false
	}
	capacity := output.capacity + output.capacity / 2 + size
	bytes := ([^]u8)(realloc(output.bytes, c.size_t(capacity)))
	if bytes == nil {
		free(output.bytes)
		output^ = {}
		return false
	}
	output.bytes = bytes
	output.capacity = capacity
	return true
}

@(private = "file")
put_byte :: #force_inline proc "contextless" (output: ^Output, value: u8) {
	if room := extend(output, 1); room != nil {
		room[0] = value
	}
}

@(private = "file")
put :: proc "contextless" (output: ^Output, text: string) {
	if room := extend(output, len(text)); room != nil {
		intrinsics.mem_copy_non_overlapping(room, raw_data(text), len(text))
	}
}

@(private = "file")
put_tabs :: proc "contextless" (output: ^Output, tab: string, count: int) {
	for _ in 0 ..< count {
		put(output, tab)
	}
}

// Create an output which has room for text and its NUL without growing.
@(private = "file")
make_output :: proc "contextless" (text: string) -> (output: Output) {
	output.capacity = len(text) + 1
	output.bytes = ([^]u8)(malloc(c.size_t(output.capacity)))
	if output.bytes == nil {
		output.capacity = 0
	}
	return
}

// Returns the finished text, which the caller releases with free().
@(private = "file")
finish :: proc "contextless" (output: ^Output) -> [^]u8 {
	put_byte(output, 0)
	return output.bytes
}

@(private = "file")
is_space :: #force_inline proc "contextless" (character: u8) -> bool {
	return character == ' ' || character == '\t' || character == '\n' || character == '\r'
}

// Returns the number of bytes of the character at the start of text, which is 2
// for an escaped quote or backslash.
@(private = "file")
character_size :: #force_inline proc "contextless" (text: string) -> int {
	return 2 if text[0] == '\\' && len(text) > 1 && (text[1] == '"' || text[1] == '\\') else 1
}

// Returns the length of a string without its opening quote. It ends at the
// closing quote, or at the end of text if there is none.
@(private = "file")
string_length :: proc "contextless" (text: string) -> int {
	i := 0
	for i < len(text) && text[i] != '"' {
		i += character_size(text[i:])
	}
	return i
}

@(private = "file")
next_level :: proc "contextless" (indent: int) -> int {
	if indent > MAX_INDENT {
		libc.fprintf(libc.stderr, "JSON indentation is too deep\n")
		return 0
	}
	return indent + 1
}

// Format JSON for people, without quotes and closing brackets. Everything outside
// of the first container is kept as it is. The caller releases the result with
// free().
@(export)
rz_print_json_human :: proc "c" (source: cstring) -> [^]u8 {
	if source == nil {
		return nil
	}
	TAB :: "  "
	text := string(source)
	output := make_output(text)
	indent := 0
	for i := 0; i < len(text); i += 1 {
		character := text[i]
		if indent <= 0 && character != '{' && character != '[' {
			put_byte(&output, character)
			continue
		}
		switch character {
		case '"':
			content := text[i + 1:]
			content = content[:string_length(content)]
			put(&output, content)
			i += len(content) + 1
		case ' ', '\t', '\n', '\r':
		case ':':
			put(&output, ": ")
		case ',':
			put_byte(&output, '\n')
			put_tabs(&output, TAB, indent - 1)
		case '{', '[':
			if indent > 0 {
				put_byte(&output, '\n')
			}
			indent = next_level(indent)
			put_tabs(&output, TAB, indent - 1)
		case '}', ']':
			indent -= 1
			put_tabs(&output, TAB, indent - 1)
		case:
			put_byte(&output, character)
		}
	}
	return finish(&output)
}

// Write a string whose opening quote is already written.
@(private = "file")
put_string :: proc "contextless" (output: ^Output, content: string, is_closed: bool, color, reset: string) {
	if color == "" {
		put(output, content)
	} else {
		for i := 0; i < len(content); {
			size := character_size(content[i:])
			put(output, color)
			put(output, content[i:][:size])
			i += size
		}
	}
	if is_closed {
		put(output, reset)
		put_byte(output, '"')
	}
}

// Format JSON with tab as indentation. Text outside of a container is dropped
// except for whitespace. If color is set, palette contains the escape sequences for
// false, true, keys, values and the reset, of which each may be nil. A nil palette
// stands for the default one. The caller releases the result with free().
@(export)
rz_print_json_indent :: proc "c" (source: cstring, color: c.bool, tab: cstring, palette: ^Palette) -> [^]u8 {
	if !precondition(tab != nil) || source == nil {
		return nil
	}
	colors: [Color]string
	if color {
		selected := palette^ if palette != nil else default_palette
		for sequence, i in selected {
			colors[i] = string(sequence)
		}
	}
	text := string(source)
	tab := string(tab)
	output := make_output(text)
	indent := 0
	is_value := false
	for i := 0; i < len(text); i += 1 {
		character := text[i]
		if indent <= 0 && character != '{' && character != '[' {
			if is_space(character) {
				put_byte(&output, character)
			}
			continue
		}
		switch character {
		case '"':
			put_byte(&output, '"')
			content := text[i + 1:]
			content = content[:string_length(content)]
			i += len(content) + 1
			put_string(&output, content, i < len(text), colors[.Value if is_value else .Key], colors[.Reset])
		case ':':
			put(&output, ": ")
			for i + 1 < len(text) && is_space(text[i + 1]) {
				i += 1
			}
			if rest := text[i + 1:]; has_prefix(rest, "true") {
				put(&output, colors[.True])
			} else if has_prefix(rest, "false") {
				put(&output, colors[.False])
			}
			is_value = true
		case ',':
			put(&output, colors[.Reset])
			put(&output, ",\n")
			is_value = false
			put_tabs(&output, tab, indent)
		case '{', '[':
			is_value = false
			put_byte(&output, character)
			put_byte(&output, '\n')
			indent = next_level(indent)
			put_tabs(&output, tab, indent)
		case '}', ']':
			put(&output, colors[.Reset])
			is_value = false
			put_byte(&output, '\n')
			indent -= 1
			put_tabs(&output, tab, indent)
			put_byte(&output, character)
		case '!' ..= '~':
			put_byte(&output, character)
		}
	}
	return finish(&output)
}

@(private = "file")
has_prefix :: #force_inline proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}
