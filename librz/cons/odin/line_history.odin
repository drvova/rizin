// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_cons_printf :: proc(cons: ^Cons, format: cstring, #c_vararg args: ..any) -> c.int ---
	fputs :: proc(text: cstring, stream: ^libc.FILE) -> c.int ---
}

// Pointers which are allocated behind the entries of the history.
@(private = "file")
SPARE_ENTRIES :: 1024

line_history_init :: proc "contextless" (line: ^Line) -> bool {
	line.history = {}
	line.history.data = ([^]cstring)(util.calloc(SPARE_ENTRIES, size_of(cstring)))
	if line.history.data == nil {
		return false
	}
	line.history.size = LINE_HISTORY_SIZE
	return true
}

@(private = "file")
ensure_history :: #force_inline proc "contextless" (line: ^Line) -> bool {
	return line.history.data != nil || line_history_init(line)
}

@(export)
rz_line_set_hist_callback :: proc "c" (line: ^Line, up, down: Line_History_Callback) -> c.int {
	if !util.precondition(line != nil) {
		return -1
	}
	line.cb_history_up = up
	line.cb_history_down = down
	line.offset_hist_index = 0
	line.file_hist_index = 0
	line.sdbshell_hist_iter = line.sdbshell_hist.head if line.sdbshell_hist != nil else nil
	return 1
}

// Whether entry starts with match, but is longer.
@(private = "file")
entry_matches :: proc "contextless" (entry, match: cstring) -> bool {
	return bool(util.rz_str_startswith(entry, match)) && util.strcmp(entry, match) != 0
}

// Before the first step of a search, take the text as the start of the entries
// to look for.
@(private = "file")
setup_match :: proc "contextless" (line: ^Line) {
	history := &line.history
	if history.do_setup_match {
		util.free(rawptr(history.match))
		history.match = util.rz_str_dup(cstring(line_bytes(line))) if line.buffer.data[0] != 0 else nil
	}
	history.do_setup_match = false
}

@(export)
rz_line_hist_cmd_up :: proc "c" (line: ^Line) -> c.int {
	if !util.precondition(line != nil) {
		return -1
	}
	if line.hist_up != nil {
		return line.hist_up(line.user)
	}
	history := &line.history
	if !ensure_history(line) || history.index <= 0 {
		return 0
	}
	setup_match(line)
	index := history.index - 1
	if history.match != nil {
		for index >= 0 && !entry_matches(history.data[index], history.match) {
			index -= 1
		}
		if index < 0 {
			return 0
		}
	}
	history.index = index
	line_set_text(line, history.data[index])
	return 1
}

@(export)
rz_line_hist_cmd_down :: proc "c" (line: ^Line) -> c.int {
	if !util.precondition(line != nil) {
		return -1
	}
	if line.hist_down != nil {
		return line.hist_down(line.user)
	}
	ensure_history(line)
	history := &line.history
	setup_match(line)
	index := history.index + 1
	if history.match != nil {
		for index < history.top && !entry_matches(history.data[index], history.match) {
			index += 1
		}
	}
	if index >= history.top {
		history.index = history.top
		if history.match != nil {
			line_set_text(line, history.match)
		} else {
			line_clear_text(line)
		}
		return 0
	}
	history.index = index
	if history.data[index] != nil {
		line_set_text(line, history.data[index])
	}
	return 1
}

// Returns false for an empty text and for a repetition of the last entry.
@(export)
rz_line_hist_add :: proc "c" (line: ^Line, text: cstring) -> c.bool {
	if !util.precondition(line != nil && text != nil) {
		return false
	}
	if ([^]u8)(text)[0] == 0 || !ensure_history(line) {
		return false
	}
	history := &line.history
	if history.top > 0 {
		last := history.data[history.top - 1]
		if last != nil && util.strcmp(text, last) == 0 {
			history.index = history.top
			return false
		}
	}
	if history.top == history.size {
		util.free(rawptr(history.data[0]))
		intrinsics.mem_copy(history.data, history.data[1:], int(history.size - 1) * size_of(cstring))
		history.top -= 1
	}
	history.data[history.top] = util.rz_str_dup(text)
	history.top += 1
	history.index = history.top
	return true
}

line_history_up :: proc "contextless" (line: ^Line) -> c.int {
	if line.cb_history_up == nil {
		rz_line_set_hist_callback(line, rz_line_hist_cmd_up, rz_line_hist_cmd_down)
	}
	return line.cb_history_up(line)
}

line_history_down :: proc "contextless" (line: ^Line) -> c.int {
	if line.cb_history_down == nil {
		rz_line_set_hist_callback(line, rz_line_hist_cmd_up, rz_line_hist_cmd_down)
	}
	return line.cb_history_down(line)
}

// The entries until the first gap.
@(private = "file")
entries :: proc "contextless" (line: ^Line) -> []cstring {
	if !ensure_history(line) {
		return nil
	}
	all := line.history.data[:line.history.size]
	for entry, i in all {
		if entry == nil {
			return all[:i]
		}
	}
	return all
}

// The entry with the number n, which starts with 1.
@(export)
rz_line_hist_get :: proc "c" (line: ^Line, n: c.int) -> cstring {
	if !util.precondition(line != nil) {
		return nil
	}
	found := entries(line)
	return found[n - 1] if n >= 1 && int(n) <= len(found) else nil
}

// Print the history. Returns the number of entries.
@(export)
rz_line_hist_list :: proc "c" (line: ^Line) -> c.int {
	if !util.precondition(line != nil) {
		return -1
	}
	found := entries(line)
	for entry, i in found {
		rz_cons_printf(line.cons, "%5d  %s\n", c.int(i + 1), entry)
	}
	return c.int(len(found))
}

@(export)
rz_line_hist_free :: proc "c" (line: ^Line) {
	if line == nil {
		return
	}
	history := &line.history
	if history.data != nil {
		for entry in history.data[:history.size] {
			util.free(rawptr(entry))
		}
	}
	util.free(history.data)
	util.free(rawptr(history.match))
	history.data = nil
	history.match = nil
	history.index = 0
	util.rz_list_free(line.sdbshell_hist)
	line.sdbshell_hist = nil
	line.sdbshell_hist_iter = nil
}

// Add the lines of a file to the history. Longer lines than the buffer are split.
@(export)
rz_line_hist_load :: proc "c" (line: ^Line, path: cstring) -> c.bool {
	if !util.precondition(line != nil && path != nil) {
		return false
	}
	file := util.rz_sys_fopen(path, "r")
	if file == nil {
		return false
	}
	buffer: [LINE_BUFFER_SIZE]u8 = ---
	for libc.fgets(raw_data(&buffer), len(buffer), file) != nil {
		util.rz_str_trim_tail(raw_data(&buffer))
		rz_line_hist_add(line, cstring(raw_data(&buffer)))
	}
	libc.fclose(file)
	return true
}

// Write the history to a file, whose directory is created if necessary.
@(export)
rz_line_hist_save :: proc "c" (line: ^Line, path: cstring) -> c.bool {
	if !util.precondition(line != nil) {
		return false
	}
	if path == nil || ([^]u8)(path)[0] == 0 {
		return false
	}
	name := util.rz_str_lastbut(path, '/', nil)
	length := int(uintptr(rawptr(name)) - uintptr(rawptr(path))) if name != nil else 0
	if length > 0 {
		directory := util.rz_str_ndup(([^]u8)(path), length)
		created := directory != nil && bool(util.rz_sys_mkdirp(directory))
		util.free(rawptr(directory))
		if !created {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not save history into %s\n", path)
			return false
		}
	}
	file := util.rz_sys_fopen(path, "w")
	if file == nil {
		return false
	}
	defer libc.fclose(file)
	if line.history.data == nil {
		return false
	}
	for entry in line.history.data[:line.history.top] {
		fputs(entry, file)
		fputs("\n", file)
	}
	return true
}

// Exists only for the ABI: the C function was never written, and it is not
// declared in rz_cons.h.
@(export)
rz_line_hist_chop :: proc "c" (line: ^Line, file: cstring, limit: c.int) -> c.int {
	return 0 if util.precondition(line != nil) else -1
}
