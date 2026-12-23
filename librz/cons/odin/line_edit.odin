// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import util "rz:util/odin"

Word_Break :: enum {
	// Words are separated by punctuation and spaces.
	Minor,
	// Words are separated by spaces only.
	Major,
}

@(private = "file")
Ascii_Set :: bit_set[0 ..< 128;u128]

// The NUL behind the text ends a word as well.
@(private = "file", rodata)
minor_breaks := Ascii_Set {
	0, '\t', '\n', ' ', '~', '`', '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '-', '_', '=', '+', '[', ']', '{', '}', '\\', '|', ';', ':', '"', '\'', '<', '>', ',', '.', '/',
}

is_word_break :: #force_inline proc "contextless" (byte: u8, mode: Word_Break) -> bool {
	if mode == .Major {
		return byte == ' '
	}
	return byte < 128 && int(byte) in minor_breaks
}

// Size in bytes of the character at the cursor, which must not be at the end.
@(private = "file")
next_char_size :: proc "contextless" (line: ^Line) -> int {
	return max(int(util.rz_str_utf8_charsize(cstring(line_bytes(line)[line.buffer.index:]))), 1)
}

// Size in bytes of the character before the cursor, which must not be at the
// start.
@(private = "file")
previous_char_size :: proc "contextless" (line: ^Line) -> int {
	index := line.buffer.index
	return max(int(util.rz_str_utf8_charsize_prev(cstring(line_bytes(line)[index:]), index)), 1)
}

line_cursor_right :: proc "contextless" (line: ^Line) {
	if line.buffer.index < line.buffer.length {
		line.buffer.index += c.int(next_char_size(line))
	}
}

line_cursor_left :: proc "contextless" (line: ^Line) {
	if line.buffer.index > 0 {
		line.buffer.index -= c.int(previous_char_size(line))
	}
}

// Move the cursor to the last character.
line_cursor_last :: proc "contextless" (line: ^Line) {
	line.buffer.index = c.int(line_char_start(line, max(int(line.buffer.length) - 1, 0)))
}

// Replace the character at the cursor with text, unless the cursor is at the end.
line_replace_char :: proc "contextless" (line: ^Line, text: string) {
	index := int(line.buffer.index)
	if index < int(line.buffer.length) {
		line_replace_text(line, index, index + next_char_size(line), text)
	}
}

line_delete_next_char :: proc "contextless" (line: ^Line) {
	line_replace_char(line, "")
}

line_delete_previous_char :: proc "contextless" (line: ^Line) {
	index := int(line.buffer.index)
	if index > 0 {
		start := index - previous_char_size(line)
		line_replace_text(line, start, index, "")
		line.buffer.index = c.int(start)
	}
}

line_delete_before_cursor :: proc "contextless" (line: ^Line) {
	line_replace_text(line, 0, int(line.buffer.index), "")
	line.buffer.index = 0
}

line_delete_after_cursor :: proc "contextless" (line: ^Line) {
	line_replace_text(line, int(line.buffer.index), int(line.buffer.length), "")
}

// Move the bytes from start to end to the kill ring, and the cursor to start.
line_kill_text :: proc "contextless" (line: ^Line, start, end: int) {
	if start >= end {
		return
	}
	util.free(rawptr(line.clipboard))
	line.clipboard = util.rz_str_ndup(line_bytes(line)[start:], end - start)
	rz_line_clipboard_push(line, line.clipboard)
	line_replace_text(line, start, end, "")
	line.buffer.index = c.int(start)
}

// See https://www.gnu.org/software/bash/manual/html_node/Commands-For-Killing.html
line_kill_word_before :: proc "contextless" (line: ^Line, mode: Word_Break) {
	data := line_bytes(line)
	start := int(line.buffer.index)
	for start > 0 && is_word_break(data[start - 1], mode) {
		start -= 1
	}
	for start > 0 && !is_word_break(data[start - 1], mode) {
		start -= 1
	}
	line_kill_text(line, start, int(line.buffer.index))
}

line_kill_word_after :: proc "contextless" (line: ^Line, mode: Word_Break) {
	text := line_text(line)
	end := int(line.buffer.index)
	for end < len(text) && is_word_break(text[end], mode) {
		end += 1
	}
	for end < len(text) && !is_word_break(text[end], mode) {
		end += 1
	}
	line_kill_text(line, int(line.buffer.index), end)
}

// Kill the word around the cursor. Between words, kill the next one.
line_kill_inner_word :: proc "contextless" (line: ^Line, mode: Word_Break) {
	line_kill_word_after(line, mode)
	index := line.buffer.index
	if index > 0 && !is_word_break(line.buffer.data[index - 1], mode) {
		line_kill_word_before(line, mode)
	}
}

// Insert the clipboard at the cursor. Returns false if there is none, or if it
// does not fit.
line_paste :: proc "contextless" (line: ^Line) -> bool {
	if line.clipboard == nil {
		return false
	}
	text := string(line.clipboard)
	index := int(line.buffer.index)
	if !line_replace_text(line, index, index, text) {
		return false
	}
	line.buffer.index = c.int(index + len(text))
	return true
}

// Replace the text which was pasted before the cursor with the previous one of
// the kill ring.
line_rotate_kill_ring :: proc "contextless" (line: ^Line) {
	pasted := cstring(util.rz_list_get_n(line.kill_ring, u32(line.kill_ring_ptr)))
	if pasted == nil {
		return
	}
	index := int(line.buffer.index)
	start := index - len(pasted)
	if start < 0 || string(line_text(line)[start:index]) != string(pasted) {
		return
	}
	previous := line.kill_ring_ptr - 1
	if previous < 0 {
		previous = c.int(line.kill_ring.length) - 1
	}
	text := cstring(util.rz_list_get_n(line.kill_ring, u32(previous)))
	if text == nil || !line_replace_text(line, start, index, string(text)) {
		return
	}
	line.buffer.index = c.int(start + len(text))
	line.kill_ring_ptr = previous
	util.free(rawptr(line.clipboard))
	line.clipboard = util.rz_str_dup(text)
}
