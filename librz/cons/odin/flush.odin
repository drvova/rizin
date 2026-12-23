// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Filters the output and writes it to the terminal.
package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cons_grepbuf :: proc(cons: ^Cons) ---
	rz_cons_html_filter :: proc(cons: ^Cons, text: cstring, length: ^c.int) -> cstring ---
}

// Mirrors CONS_MAX_USER: ask before more bytes are printed.
@(private = "file")
MAX_UNCONFIRMED_SIZE :: 102400

// write() is not called with more bytes.
@(private = "file")
CHUNK_SIZE :: 64 * 1024

@(private = "file", rodata)
spaces := [1024]u8 {
	0 ..< 1024 = ' ',
}

// Counterpart of rz_xwrite(): only a failure is reported, not a partial write.
write_checked :: proc "contextless" (file: c.int, bytes: []u8, location := #caller_location) {
	if posix.write(posix.FD(file), raw_data(bytes), len(bytes)) != -1 {
		return
	}
	error := posix.strerror(posix.errno())
	util.rz_log(
		"write_checked",
		#file,
		u32(location.line),
		.Warn,
		nil,
		"write() at %.*s:%d failed: %s\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		error,
	)
}

@(private = "file")
write_output :: proc "contextless" (cons: ^Cons, bytes: []u8) {
	if len(bytes) == 0 {
		return
	}
	if cons.fdout < 1 {
		cons.fdout = 1
	}
	rest := bytes
	for len(rest) > CHUNK_SIZE {
		write_checked(cons.fdout, rest[:CHUNK_SIZE])
		rest = rest[CHUNK_SIZE:]
	}
	write_checked(cons.fdout, rest)
}

// Tells whether this flush replaces the output which rz_cons_last() repeats.
// This is decided before filtering: an empty result of a filter replaces it, a
// flush without output does not.
@(private = "file")
replaces_last_output :: proc "contextless" (cons: ^Cons) -> bool {
	state := cons.current
	return state.lastEnabled && state.buffer_len > 0 && !cons.filter && state.grep.less == 0 && !cons.is_html
}

// Keep a copy of the filtered output for rz_cons_last(). An empty or too long
// output, or a failed allocation, leaves nothing to repeat.
@(private = "file")
save_last_output :: proc "contextless" (state: ^Context) {
	util.free(state.lastOutput)
	state.lastOutput = nil
	state.lastLength = 0
	if state.buffer_len == 0 || state.buffer_len > c.size_t(max(c.int)) {
		return
	}
	// Not rz_str_ndup(): the output can contain NUL bytes.
	state.lastOutput = util.rz_str_newlen(cstring(state.buffer), c.int(state.buffer_len))
	if state.lastOutput != nil {
		state.lastLength = c.int(state.buffer_len)
	}
}

// Apply the filter (~) and convert the output to HTML, if enabled.
@(export)
rz_cons_filter :: proc "c" (cons: ^Cons) {
	state := cons.current
	grep := &state.grep
	if cons.filter || grep.nstrings > 0 || grep.tokens_used != 0 || grep.less != 0 || grep.json != 0 {
		rz_cons_grepbuf(cons)
		cons.filter = false
	}
	if cons.is_html {
		length: c.int
		text := util.rz_str_ndup(state.buffer, int(state.buffer_len))
		html := rz_cons_html_filter(cons, text, &length)
		util.free(state.buffer)
		state.buffer = ([^]u8)(html)
		state.buffer_len = c.size_t(length)
		state.buffer_sz = c.size_t(length)
		reset_position(state)
		util.free(rawptr(text))
	}
	if cons.was_html {
		cons.is_html = true
		cons.was_html = false
	}
}

// Show the output in the pager if it has more lines than the terminal, or ask
// whether to print a long one. Returns false if the output was dropped.
@(private = "file")
page_or_confirm :: proc "contextless" (cons: ^Cons) -> bool {
	state := cons.current
	if state.pageable &&
	   state.buffer != nil &&
	   len(cons.pager) > 0 &&
	   state.buffer_len > 0 &&
	   util.rz_str_char_count(cstring(state.buffer), '\n') >= cons.rows {
		state.buffer[state.buffer_len - 1] = 0
		if cons.pager != ".." {
			util.rz_sys_cmd_str_full(cons.pager, cstring(state.buffer), nil, nil, nil)
			rz_cons_reset(cons)
			return true
		}
		text := util.rz_str_ndup(state.buffer, int(state.buffer_len))
		state.pageable = false
		rz_cons_less_str(cons, text, nil)
		rz_cons_reset(cons)
		util.free(rawptr(text))
		return false
	}
	if state.buffer_len > MAX_UNCONFIRMED_SIZE {
		lines := util.rz_str_char_count(cstring(state.buffer), '\n')
		if lines > 0 && !rz_cons_yesno(cons, 'n', "Do you want to print %d lines? (y/N)", lines) {
			rz_cons_reset(cons)
			return false
		}
		rz_cons_set_raw(cons, true)
	}
	return true
}

// Append the output to cons.teefile.
@(private = "file")
tee_output :: proc "contextless" (cons: ^Cons) {
	file := util.rz_sys_fopen(cons.teefile, "a+")
	if file == nil {
		libc.fprintf(libc.stderr, "Cannot write on '%s'\n", cons.teefile)
		return
	}
	state := cons.current
	if state.buffer_len != libc.fwrite(state.buffer, 1, state.buffer_len, file) {
		libc.fprintf(libc.stderr, "rz_cons_flush: fwrite: error (%s)\n", cons.teefile)
	}
	libc.fclose(file)
}

// Write the lines with a pause after each page.
@(private = "file")
write_slowly :: proc "contextless" (cons: ^Cons) {
	state := cons.current
	page_size := max(1, cons.pagesize)
	rest := state.buffer[:state.buffer_len]
	state.buffer[state.buffer_len] = 0
	util.rz_interrupt_break_push(cons.intr, nil, nil)
	for i: c.int = 0; ; i += 1 {
		newline := libc.strchr(cstring(raw_data(rest)), '\n')
		if newline == nil || util.rz_interrupt_is_breaked(cons.intr) {
			break
		}
		size := intrinsics.ptr_sub(newline, raw_data(rest)) + 1
		write_output(cons, rest[:size])
		if i % page_size == 0 {
			util.rz_sys_usleep(cons.linesleep * 1000)
		}
		// Unlike rest[size:], this is a valid pointer at the end.
		rest = raw_data(rest)[size:][:len(rest) - size]
	}
	write_output(cons, rest)
	util.rz_interrupt_break_pop(cons.intr)
}

// Print the filtered output and keep it for rz_cons_last(). Nothing happens
// between rz_cons_push() and rz_cons_pop().
@(export)
rz_cons_flush :: proc "c" (cons: ^Cons) {
	if cons.current.noflush {
		return
	}
	if cons.null != 0 {
		rz_cons_reset(cons)
		return
	}
	save_last := replaces_last_output(cons)
	rz_cons_filter(cons)
	if save_last {
		save_last_output(cons.current)
	}
	if rz_cons_is_interactive(cons) && cons.fdout == 1 && !page_or_confirm(cons) {
		return
	}
	if len(cons.teefile) > 0 {
		tee_output(cons)
	}
	rz_cons_highlight(cons, cons.highlight)

	state := cons.current
	if rz_cons_is_interactive(cons) && cons.linesleep > 0 && cons.linesleep < 1000 && state.buffer != nil {
		write_slowly(cons)
	} else {
		write_output(cons, state.buffer[:state.buffer_len])
	}
	rz_cons_reset(cons)
	if cons.newline {
		libc.fprintf(libc.stderr, "\n")
		cons.newline = false
	}
}

// Print the output on the whole terminal, see rz_cons_visual_write().
@(export)
rz_cons_visual_flush :: proc "c" (cons: ^Cons) {
	if cons.current.noflush {
		return
	}
	rz_cons_highlight(cons, cons.highlight)
	if cons.null == 0 {
		empty: [1]u8
		buffer := cons.current.buffer
		rz_cons_visual_write(cons, buffer if buffer != nil else raw_data(empty[:]))
	}
	rz_cons_reset(cons)
}

// Returns the number of columns of a line, whose size is given with its newline.
@(private = "file")
line_columns :: proc "contextless" (line: cstring, size: c.int) -> c.int {
	difference := size - c.int(util.rz_str_utf8_cols(line))
	if difference > 0 {
		difference -= 1
	}
	return c.int(util.rz_str_ansi_len(line)) - difference
}

// Print complete lines, cropped to the size of the terminal (or wrapped, if
// cons.break_lines is set), and clear the rest of it. buffer is only modified
// while the function runs.
@(export)
rz_cons_visual_write :: proc "c" (cons: ^Cons, buffer: [^]u8) {
	if cons.null != 0 || !util.precondition(buffer != nil && cons.columns > 0) {
		return
	}
	lines := cons.rows
	break_lines := cons.break_lines
	columns := u32(cons.columns)
	line := buffer
	for {
		newline := libc.strchr(cstring(line), '\n')
		if newline == nil {
			break
		}
		size := c.int(intrinsics.ptr_sub(newline, line)) + 1
		newline[0] = 0
		// A carriage return goes back to the first column, so only what follows
		// the last one takes columns: the clear sequences (every redraw starts
		// with CLEAR_SCREEN) end with one.
		visible := line
		if carriage_return := libc.strrchr(line, '\r'); carriage_return != nil {
			visible = carriage_return[1:]
		}
		used := u32(line_columns(cstring(visible), size - c.int(intrinsics.ptr_sub(visible, line))))
		newline[0] = '\n'

		// The newline before the line is written instead of the one after it.
		is_first := line == buffer
		start := line if is_first else intrinsics.ptr_offset(line, -1)
		length := size - 1 if is_first else size

		needed: c.int = 1
		if break_lines {
			needed = c.int(used / columns + (0 if used % columns == 0 else 1))
		}
		is_cropped := lines > 0 && lines < needed if break_lines else used > columns
		if is_cropped {
			if lines > 0 {
				room := columns * u32(lines) if break_lines else columns
				end := ([^]u8)(util.rz_str_ansi_chrn(cstring(visible), c.size_t(room + 1)))[1:]
				cropped := c.int(intrinsics.ptr_sub(end, line))
				length = cropped - 1 if is_first else cropped
				write_text(cons, start, length)
				if cropped != size {
					write_output(cons, transmute([]u8)string(CLEAR_FROM_CURSOR_TO_END))
					write_output(cons, transmute([]u8)string(ANSI_RESET))
				}
			}
		} else {
			if lines > 0 {
				write_text(cons, start, length)
				if last := used % columns; cons.blankline != 0 && last != 0 {
					write_output(cons, spaces[:min(columns - last, len(spaces) - 1)])
				}
			}
			// The screen is redrawn from its first line.
			if util.rz_mem_mem(line, size, raw_data(string("\x1b[0;0H")), 6) != nil {
				lines = cons.rows
				write_text(cons, start, length)
			}
		}
		lines -= needed
		line = newline[1:]
	}
	for ; lines > 0; lines -= 1 {
		write_output(cons, spaces[:min(columns, len(spaces))])
	}
}

// A negative length stands for the text up to its NUL.
@(private = "file")
write_text :: #force_inline proc "contextless" (cons: ^Cons, text: [^]u8, length: c.int) {
	write_output(cons, text[:length] if length >= 0 else text[:len(cstring(text))])
}
