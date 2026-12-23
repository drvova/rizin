// SPDX-FileCopyrightText: 2007-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	fputs :: proc(text: cstring, stream: ^libc.FILE) -> c.int ---
}

COMPLETION_LIMIT :: 4096

// The bytes behind length are not part of the text, but there is always a NUL.
line_bytes :: #force_inline proc "contextless" (line: ^Line) -> [^]u8 {
	return raw_data(&line.buffer.data)
}

// The text of the buffer. The cursor and all offsets are indices into it.
line_text :: #force_inline proc "contextless" (line: ^Line) -> []u8 {
	return line.buffer.data[:line.buffer.length]
}

// Set the whole buffer, a longer text is truncated. The cursor moves to the end.
line_set_text :: proc "contextless" (line: ^Line, text: cstring) {
	util.rz_str_ncpy(line_bytes(line), text, LINE_BUFFER_SIZE)
	line.buffer.length = c.int(util.strlen(cstring(line_bytes(line))))
	line.buffer.index = line.buffer.length
}

line_clear_text :: proc "contextless" (line: ^Line) {
	line.buffer.data[0] = 0
	line.buffer.length = 0
	line.buffer.index = 0
}

// Replace the bytes from start to end (excluded) of the buffer, and record this
// for undo. The cursor does not move. Returns false and leaves the buffer
// unchanged if the result would not fit.
line_replace_text :: proc "contextless" (line: ^Line, start, end: int, text: string) -> bool {
	buffer := &line.buffer
	length := int(buffer.length)
	if !util.precondition(start >= 0 && start <= end && end <= length) {
		return false
	}
	rest := length - (end - start)
	if len(text) >= LINE_BUFFER_SIZE - rest {
		return false
	}
	data := line_bytes(line)
	line_undo_add(line, start, string(data[start:end]), text)
	intrinsics.mem_copy(data[start + len(text):], data[end:], length - end)
	intrinsics.mem_copy_non_overlapping(data[start:], raw_data(text), len(text))
	buffer.length = c.int(rest + len(text))
	data[buffer.length] = 0
	return true
}

is_utf8_continuation :: #force_inline proc "contextless" (byte: u8) -> bool {
	return byte & 0xc0 == 0x80
}

// Index of the first byte of the character which contains the byte at index.
line_char_start :: proc "contextless" (line: ^Line, index: int) -> int {
	start := index
	for start > 0 && is_utf8_continuation(line.buffer.data[start]) {
		start -= 1
	}
	return start
}

@(private = "file")
undo_free :: proc "contextless" (line: ^Line) {
	util.rz_vector_free(line.undo_vec)
	line.undo_vec = nil
	line.undo_cursor = 0
	line.undo_continue = false
}

@(export)
rz_line_new :: proc "c" (cons: ^Cons) -> ^Line {
	line := (^Line)(util.calloc(1, size_of(Line)))
	if line == nil {
		return nil
	}
	line.prompt = util.rz_str_dup("> ")
	line.kill_ring = util.rz_list_newf(util.free)
	line.kill_ring_ptr = -1
	line.cons = cons
	line.vtmode = .Complete
	if !rz_line_dietline_init(line) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "error: rz_line_dietline_init\n")
	}
	rz_line_completion_init(&line.completion, COMPLETION_LIMIT)
	line.ns_completion = {}
	return line
}

@(export)
rz_line_free :: proc "c" (line: ^Line) {
	if line == nil {
		return
	}
	util.free(rawptr(line.prompt))
	util.rz_list_free(line.kill_ring)
	rz_line_hist_free(line)
	undo_free(line)
	util.free(rawptr(line.clipboard))
	util.free(line.sel_widget)
	rz_line_completion_fini(&line.completion)
	util.free(line)
}

// Initialize the history, completion and undo.
@(export)
rz_line_dietline_init :: proc "c" (line: ^Line) -> c.bool {
	if !util.precondition(line != nil) {
		return false
	}
	line.completion = {}
	if !line_history_init(line) || !line_undo_reset(line) {
		return false
	}
	line.echo = 1
	return true
}

@(export)
rz_line_clipboard_push :: proc "c" (line: ^Line, text: cstring) {
	if !util.precondition(line != nil && text != nil) {
		return
	}
	line.kill_ring_ptr += 1
	util.rz_list_insert(line.kill_ring, u32(line.kill_ring_ptr), rawptr(util.rz_str_dup(text)))
}

@(export)
rz_line_set_prompt :: proc "c" (line: ^Line, prompt: cstring) {
	if !util.precondition(line != nil && prompt != nil) {
		return
	}
	util.free(rawptr(line.prompt))
	line.prompt = util.rz_str_dup(prompt)
	line.cb_fkey = line.cons.cb_fkey
}

// The result belongs to the caller.
@(export)
rz_line_get_prompt :: proc "c" (line: ^Line) -> cstring {
	if !util.precondition(line != nil) {
		return nil
	}
	return util.rz_str_dup(line.prompt)
}

print_error_text :: #force_inline proc "contextless" (text: cstring) {
	fputs(text, libc.stderr)
}
