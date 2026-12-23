// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The output, which is collected in a buffer until it is flushed.
package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

// The buffer grows by at least this size.
@(private = "file")
SPARE_SIZE :: 4096 * 8

// The length of the output is used as int.
@(private = "file")
MAX_SIZE :: c.size_t(max(c.int) - SPARE_SIZE)

// Forget the position which rz_cons_get_cursor() calculated.
reset_position :: #force_inline proc "contextless" (state: ^Context) {
	state.row = 0
	state.col = 0
	state.rowcol_calc_start = 0
}

reset_grep :: proc "contextless" (grep: ^Grep) {
	util.free(rawptr(grep.str))
	util.free(rawptr(grep.json_path))
	util.rz_list_free(grep.sorted_lines)
	util.rz_list_free(grep.unsorted_lines)
	grep^ = {
		line          = -1,
		sort          = -1,
		sorted_column = -1,
	}
}

@(private = "file")
grow :: #force_no_inline proc "contextless" (state: ^Context, count: c.size_t) -> bool {
	if state.buffer == nil {
		state.buffer = ([^]u8)(util.calloc(1, count + SPARE_SIZE))
		if state.buffer == nil {
			return false
		}
		state.buffer_sz = count + SPARE_SIZE
		return true
	}
	if state.buffer_sz > MAX_SIZE - count {
		return false
	}
	buffer := ([^]u8)(util.realloc(state.buffer, state.buffer_sz + count + SPARE_SIZE))
	if buffer == nil {
		return false
	}
	state.buffer = buffer
	state.buffer_sz += count + SPARE_SIZE
	return true
}

// Make room for count bytes after the output. If it returns false, the output
// must not be extended.
@(private = "file")
reserve_output :: #force_inline proc "contextless" (state: ^Context, count: c.size_t) -> bool {
	if count == 0 || count > MAX_SIZE {
		return false
	}
	if state.buffer != nil && count + state.buffer_len <= state.buffer_sz {
		return true
	}
	return grow(state, count)
}

// Add the bytes which the caller wrote after the output.
@(private = "file")
extend_output :: #force_inline proc "contextless" (state: ^Context, count: c.size_t) {
	state.buffer_len += count
	state.buffer[state.buffer_len] = 0
}

@(private = "file")
truncate_output :: proc "contextless" (state: ^Context, length: c.size_t) {
	state.buffer_len = length
	if state.buffer != nil {
		state.buffer[length] = 0
	}
	if c.size_t(state.rowcol_calc_start) > length {
		reset_position(state)
	}
}

// Append bytes to the output. All other functions which do so call this one,
// except rz_cons_printf() and rz_cons_memset(). Returns length, or a different
// number on failure.
@(export)
rz_cons_memcat :: proc "c" (cons: ^Cons, data: [^]u8, length: c.int) -> c.int {
	if length < 0 {
		return -1
	}
	count := c.size_t(length)
	if cons.echo != 0 {
		written := c.int(posix.write(posix.STDERR_FILENO, data, count))
		if written != length {
			return written
		}
	}
	if data != nil && count > 0 && cons.null == 0 && reserve_output(cons.current, count + 1) {
		state := cons.current
		libc.memcpy(state.buffer[state.buffer_len:], data, count)
		extend_output(state, count)
	}
	// The flush frees data if it is the last output.
	has_break_word :=
		cons.break_word != nil &&
		data != nil &&
		count > 0 &&
		util.rz_mem_mem(data, length, ([^]u8)(cons.break_word), cons.break_word_len) != nil
	if cons.flush {
		rz_cons_flush(cons)
	}
	if has_break_word && cons.intr != nil {
		cons.intr.is_breaked = true
	}
	return length
}

@(export)
rz_cons_memset :: proc "c" (cons: ^Cons, character: i8, count: c.int) {
	if cons.null == 0 && count > 0 && reserve_output(cons.current, c.size_t(count) + 1) {
		state := cons.current
		util.memset(state.buffer[state.buffer_len:], c.int(character), c.size_t(count))
		extend_output(state, c.size_t(count))
	}
}

@(export)
rz_cons_strcat :: proc "c" (cons: ^Cons, text: cstring) {
	if text == nil || cons.null != 0 {
		return
	}
	length := c.int(util.strlen(text))
	if length > 0 {
		rz_cons_memcat(cons, ([^]u8)(text), length)
	}
}

@(export)
rz_cons_newline :: proc "c" (cons: ^Cons) {
	if cons.null == 0 {
		rz_cons_memcat(cons, raw_data(string("\n")), 1)
	}
}

@(export)
rz_cons_println :: proc "c" (cons: ^Cons, text: cstring) {
	rz_cons_strcat(cons, text)
	rz_cons_newline(cons)
}

@(export)
rz_cons_printf_list :: proc "c" (cons: ^Cons, format: cstring, arguments: util.Va_List_Argument) {
	if cons.null != 0 || format == nil {
		return
	}
	if libc.strchr(format, '%') == nil {
		rz_cons_strcat(cons, format)
		return
	}
	state := cons.current
	if !reserve_output(state, SPARE_SIZE + util.strlen(format) * 20) {
		return
	}
	arguments := arguments
	again: c.va_list
	intrinsics.c_va_copy(&again, util.va_list_pointer(&arguments))
	defer intrinsics.c_va_end(&again)
	size := state.buffer_sz - state.buffer_len
	written := util.vsnprintf(state.buffer[state.buffer_len:], size, format, arguments)
	if written >= 0 && c.size_t(written) >= size {
		if reserve_output(state, c.size_t(written) + 1) {
			size = state.buffer_sz - state.buffer_len
			written = util.vsnprintf(
				state.buffer[state.buffer_len:],
				size,
				format,
				util.va_list_argument(&again),
			)
		} else {
			written = -1
		}
	}
	// What follows the output is undefined after a failure.
	extend_output(state, c.size_t(max(written, 0)))
}

@(export)
rz_cons_printf :: proc "c" (cons: ^Cons, format: cstring, #c_vararg args: ..any) -> c.int {
	if format == nil || ([^]u8)(format)[0] == 0 {
		return -1
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	rz_cons_printf_list(cons, format, util.va_list_argument(&arguments))
	return 0
}

// Append text, every line which ends with a newline after indentation spaces.
// What follows the last newline is not indented. If marker is not 0, it follows
// the spaces, with one more space.
@(export)
rz_cons_strcat_justify :: proc "c" (cons: ^Cons, text: cstring, indentation: c.int, marker: i8) {
	line := text
	for {
		end := libc.strchr(line, '\n')
		if end == nil {
			break
		}
		rz_cons_memset(cons, ' ', indentation)
		if marker != 0 {
			rz_cons_memset(cons, marker, 1)
			rz_cons_memset(cons, ' ', 1)
		}
		rz_cons_memcat(cons, ([^]u8)(line), c.int(intrinsics.ptr_sub(end, ([^]u8)(line))))
		rz_cons_newline(cons)
		line = cstring(end[1:])
	}
	if ([^]u8)(line)[0] != 0 {
		rz_cons_memcat(cons, ([^]u8)(line), c.int(util.strlen(line)))
	}
}

// Print text into a rectangle of the terminal and restore the cursor. Lines are
// cropped to width columns, and at most height lines are printed. A negative x
// or y is relative to the right or lower border.
@(export)
rz_cons_strcat_at :: proc "c" (cons: ^Cons, text: cstring, x: c.int, y: i8, width, height: c.int) {
	column, row := x, c.int(y)
	if column < 0 || row < 0 {
		rows: c.int
		columns := rz_cons_get_size(cons, &rows)
		if column < 0 {
			column += columns
		}
		if row < 0 {
			row += rows
		}
	}
	cropped := util.rz_str_ansi_crop(text, 0, 0, u32(max(width, 0)), u32(max(height, 0)))
	if cropped == nil {
		return
	}
	defer util.free(cropped)
	rz_cons_strcat(cons, CURSOR_SAVE)
	line := cropped
	for {
		end := libc.strchr(cstring(line), '\n')
		if end == nil {
			break
		}
		rz_cons_gotoxy(cons, column, row)
		rz_cons_memcat(cons, line, c.int(intrinsics.ptr_sub(end, line)))
		line = end[1:]
		row += 1
	}
	if line[0] != 0 {
		rz_cons_gotoxy(cons, column, row)
		rz_cons_memcat(cons, line, c.int(len(cstring(line))))
	}
	rz_cons_strcat(cons, ANSI_RESET)
	rz_cons_strcat(cons, CURSOR_RESTORE)
}

// Indent the output.
@(export)
rz_cons_column :: proc "c" (cons: ^Cons, indentation: c.int) {
	state := cons.current
	source := state.buffer if state.buffer != nil else raw_data(string("\x00"))
	copy := util.rz_str_ndup(source, int(state.buffer_len))
	if copy == nil {
		return
	}
	rz_cons_reset(cons)
	rz_cons_strcat_justify(cons, copy, indentation, 0)
	rz_cons_gotoxy(cons, 0, 0)
	util.free(rawptr(copy))
}

// Drop the output and the filter.
@(export)
rz_cons_reset :: proc "c" (cons: ^Cons) {
	state := cons.current
	if state.buffer != nil {
		state.buffer[0] = 0
	}
	state.buffer_len = 0
	cons.lines = 0
	reset_grep(&state.grep)
	state.pageable = true
	reset_position(state)
}

// Returns nil if there is no output.
@(export)
rz_cons_get_buffer :: proc "c" (cons: ^Cons) -> [^]u8 {
	return cons.current.buffer if cons.current.buffer_len > 0 else nil
}

@(export)
rz_cons_get_buffer_dup :: proc "c" (cons: ^Cons) -> cstring {
	return util.rz_str_dup(cstring(rz_cons_get_buffer(cons)))
}

@(export)
rz_cons_get_buffer_len :: proc "c" (cons: ^Cons) -> c.int {
	return c.int(cons.current.buffer_len)
}

// Remove the last bytes of the output. Returns false if there were less, then
// the output is empty.
@(export)
rz_cons_drop :: proc "c" (cons: ^Cons, count: c.int) -> c.bool {
	length := cons.current.buffer_len
	// A negative count is larger than any length.
	fits := c.size_t(count) <= length
	truncate_output(cons.current, length - c.size_t(count) if fits else 0)
	return fits
}

// Remove whitespace and newlines at the end of the output.
@(export)
rz_cons_chop :: proc "c" (cons: ^Cons) {
	length := cons.current.buffer_len
	loop: for length > 0 {
		switch cons.current.buffer[length - 1] {
		case '\n', ' ', '\t':
			length -= 1
		case:
			break loop
		}
	}
	truncate_output(cons.current, length)
}

// Returns the start of the last line of the output, which is empty after a
// newline. If length is not nil, it is set to the number of bytes.
@(export)
rz_cons_lastline :: proc "c" (cons: ^Cons, length: ^c.int) -> [^]u8 {
	state := cons.current
	start := state.buffer_len
	for start > 0 && state.buffer[start - 1] != '\n' {
		start -= 1
	}
	if length != nil {
		length^ = c.int(state.buffer_len - start)
	}
	return state.buffer[start:]
}

// Like rz_cons_lastline(), but length is the number of characters without
// escape sequences.
@(export)
rz_cons_lastline_utf8_ansi_len :: proc "c" (cons: ^Cons, length: ^c.int) -> [^]u8 {
	size: c.int
	line := rz_cons_lastline(cons, &size)
	if length == nil {
		return line
	}
	characters: c.int
	for i: c.int = 0; i < size; i += 1 {
		if line[i] == '\x1b' && i + 1 < size && line[i + 1] == '[' {
			for i < size && line[i] != 'J' && line[i] != 'm' && line[i] != 'H' {
				i += 1
			}
		} else if line[i] & 0xc0 != 0x80 {
			characters += 1
		}
	}
	length^ = characters
	return line
}

// Returns the number of columns of the last line.
@(export)
rz_cons_get_column :: proc "c" (cons: ^Cons) -> c.int {
	state := cons.current
	if state.buffer == nil {
		return c.int(util.rz_str_ansi_len(""))
	}
	line := libc.strrchr(state.buffer, '\n')
	if line == nil {
		line = state.buffer
	}
	state.buffer[state.buffer_len] = 0
	return c.int(util.rz_str_ansi_len(cstring(line)))
}

// Estimate the position of the cursor after the output, relative to the one
// before. Returns the column.
@(export)
rz_cons_get_cursor :: proc "c" (cons: ^Cons, rows: ^c.int) -> c.int {
	if !util.precondition(cons != nil && rows != nil) {
		return 0
	}
	state := cons.current
	if c.size_t(state.rowcol_calc_start) > state.buffer_len {
		util.warn_if_reached()
		reset_position(state)
	}
	if state.buffer == nil {
		rows^ = 0
		return 0
	}
	column, row := state.col, state.row
	rest := state.buffer[state.rowcol_calc_start:]
	for {
		newline := libc.strchr(cstring(rest), '\n')
		if newline == nil {
			break
		}
		rest = newline[1:]
		row += 1
		column = 0
	}
	for {
		escape := libc.strchr(cstring(rest), '\x1b')
		if escape == nil {
			break
		}
		column += c.int(intrinsics.ptr_sub(escape, rest))
		rest = skip_escape_sequence(escape[1:])
	}
	column += c.int(util.strlen(cstring(rest)))
	rows^ = row
	state.row = row
	state.col = column
	state.rowcol_calc_start = c.int(state.buffer_len)
	return column
}

// Returns the end of the sequence, whose text starts after the escape character.
@(private = "file")
skip_escape_sequence :: proc "contextless" (sequence: [^]u8) -> [^]u8 {
	// ESC ] 10 ; rgb:XXXX/YYYY/ZZZZ, as rz_str_ansi_len() skips it
	COLOR_OFFSET :: 2 + 5
	COLOR_LENGTH :: 18
	switch sequence[0] {
	case '\\':
		return sequence[1:]
	case ']':
		if util.rz_str_nlen(sequence, COLOR_OFFSET) == COLOR_OFFSET &&
		   libc.strncmp(cstring(sequence[COLOR_OFFSET:]), "rgb:", 4) == 0 {
			return sequence[util.rz_str_nlen(sequence, COLOR_LENGTH):]
		}
	case '[':
		end := sequence[1:]
		for end[0] != 0 && end[0] != 'J' && end[0] != 'm' && end[0] != 'H' {
			end = end[1:]
		}
		return end[1:] if end[0] != 0 else end
	}
	return sequence
}

// Collect messages, one per line, which a call without a message prints.
@(export)
rz_cons_echo :: proc "c" (cons: ^Cons, message: cstring) {
	if message != nil {
		if cons.echobuf != nil {
			util.rz_strbuf_append(cons.echobuf, "\n")
			util.rz_strbuf_append(cons.echobuf, message)
		} else {
			cons.echobuf = util.rz_strbuf_new(message)
		}
	} else if cons.echobuf != nil {
		messages := util.rz_strbuf_drain(cons.echobuf)
		rz_cons_strcat(cons, cstring(messages))
		rz_cons_newline(cons)
		cons.echobuf = nil
		util.free(messages)
	}
}

// Append the output of the last flush again.
@(export)
rz_cons_last :: proc "c" (cons: ^Cons) {
	if cons.current.lastEnabled {
		rz_cons_memcat(cons, cons.current.lastOutput, cons.current.lastLength)
	}
}
