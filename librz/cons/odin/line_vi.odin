// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_cons_readchar :: proc(cons: ^Cons) -> c.int ---
	rz_cons_arrow_to_hjkl :: proc(cons: ^Cons, key: c.int) -> c.int ---
}

Vi_Result :: enum {
	// Continue in insert mode.
	Done,
	// The input was cancelled with ^C.
	Abort,
	// There is no more input.
	End_Of_Input,
}

// Whether the byte is punctuation, which is a word on its own.
@(private = "file")
is_punctuation :: #force_inline proc "contextless" (byte: u8) -> bool {
	return is_word_break(byte, .Minor) && !is_word_break(byte, .Major)
}

@(private = "file")
is_word_start :: #force_inline proc "contextless" (data: [^]u8, i: int, mode: Word_Break) -> bool {
	return !is_word_break(data[i], mode) && is_word_break(data[i - 1], mode)
}

// Also true for the last byte of the text, because the NUL ends a word.
@(private = "file")
is_word_end :: #force_inline proc "contextless" (data: [^]u8, i: int, mode: Word_Break) -> bool {
	return !is_word_break(data[i], mode) && is_word_break(data[i + 1], mode)
}

@(private = "file")
to_previous_word :: proc "contextless" (line: ^Line, mode: Word_Break) {
	data := line_bytes(line)
	for i := int(line.buffer.index) - 2; i > 0; i -= 1 {
		if is_word_start(data, i, mode) || (mode == .Minor && is_punctuation(data[i])) {
			line.buffer.index = c.int(i)
			return
		}
	}
	line.buffer.index = 0
}

@(private = "file")
to_next_word :: proc "contextless" (line: ^Line, mode: Word_Break) {
	data := line_bytes(line)
	for i in int(line.buffer.index) + 1 ..< int(line.buffer.length) {
		if is_word_start(data, i, mode) || (mode == .Minor && is_punctuation(data[i])) {
			line.buffer.index = c.int(i)
			return
		}
	}
	line_cursor_last(line)
}

@(private = "file")
to_word_end :: proc "contextless" (line: ^Line, mode: Word_Break) {
	line_cursor_right(line)
	data := line_bytes(line)
	for i in int(line.buffer.index) ..< int(line.buffer.length) {
		if is_word_end(data, i, mode) || (mode == .Minor && is_punctuation(data[i])) {
			line.buffer.index = c.int(line_char_start(line, i))
			return
		}
	}
	line_cursor_last(line)
}

// The cursor moves to the last character which is left.
@(private = "file")
delete_until_end :: proc "contextless" (line: ^Line) {
	line_delete_after_cursor(line)
	line_cursor_left(line)
}

// Color the prompt for the current mode.
@(private = "file")
update_prompt_color :: proc "contextless" (line: ^Line) {
	cons := line.cons
	begin, end: cstring = "", ""
	if cons.current.color_mode != 0 {
		palette := &cons.current.pal
		begin = palette.invalid if line.prompt_mode && line.vi_mode == CONTROL_MODE else palette.prompt
		end = palette.reset
	}
	prompt := ([^]u8)(util.rz_str_dup(line.prompt))
	// Remove the old color.
	util.rz_str_ansi_filter(prompt, nil, nil, -1)
	util.free(rawptr(line.prompt))
	line.prompt = util.rz_str_newf("%s%s%s", begin, cstring(prompt), end)
	util.free(prompt)
}

// Read a count like in 3b, which is 1 if it is not given, and the key behind it.
@(private = "file")
read_command :: proc "contextless" (line: ^Line) -> (key, count: c.int) {
	key = rz_cons_readchar(line.cons)
	for (key >= '1' && key <= '9') || (key == '0' && count > 0) {
		// No command changes anything if it is repeated more often.
		count = min(count * 10 + (key - '0'), LINE_BUFFER_SIZE)
		key = rz_cons_readchar(line.cons)
	}
	return key, max(count, 1)
}

// The commands d and c.
@(private = "file")
delete_command :: proc "contextless" (line: ^Line, count: c.int) {
	motion := rz_cons_readchar(line.cons)
	object := rz_cons_readchar(line.cons) if motion == 'i' else 0
	for _ in 0 ..< count {
		switch motion {
		case 'i':
			switch object {
			case 'w':
				line_kill_inner_word(line, .Minor)
			case 'W':
				line_kill_inner_word(line, .Major)
			}
			if line.hud != nil {
				line.hud.vi = 0
			}
		case 'W':
			line_kill_word_after(line, .Major)
		case 'w':
			line_kill_word_after(line, .Minor)
		case 'B':
			line_kill_word_before(line, .Major)
		case 'b':
			line_kill_word_before(line, .Minor)
		case 'h':
			line_delete_previous_char(line)
		case 'l':
			line_delete_next_char(line)
		case '$':
			delete_until_end(line)
		case '^', '0':
			line_delete_before_cursor(line)
		}
		if line.echo != 0 {
			line_print_prompt(line)
		}
	}
}

// Run the command of key. Returns false if there is no more input.
@(private = "file")
run_command :: proc "contextless" (line: ^Line, key, count: c.int, setup_match: c.bool) -> bool {
	switch key {
	case 'D':
		delete_until_end(line)
	case 'r':
		character: [4]u8 = ---
		length := line_read_character(line, character[:])
		if length < 1 {
			return false
		}
		if character[0] != 0 {
			line_replace_char(line, string(character[:length]))
		}
	case 'x':
		for _ in 0 ..< count {
			line_delete_next_char(line)
		}
	case 'c':
		line.vi_mode = INSERT_MODE
		delete_command(line, count)
	case 'd':
		delete_command(line, count)
	case 'I':
		line.vi_mode = INSERT_MODE
		line.buffer.index = 0
	case '^', '0':
		line.buffer.index = 0
	case 'A':
		line.vi_mode = INSERT_MODE
		line.buffer.index = line.buffer.length
	case '$':
		line.buffer.index = line.buffer.length
	case 'p':
		for _ in 0 ..< count {
			line_paste(line)
		}
	case 'a':
		line.vi_mode = INSERT_MODE
		line_cursor_right(line)
	case 'i':
		line.vi_mode = INSERT_MODE
	case 'h':
		for _ in 0 ..< count {
			line_cursor_left(line)
		}
	case 'l':
		for _ in 0 ..< count {
			line_cursor_right(line)
		}
	case 'E', 'e':
		for _ in 0 ..< count {
			to_word_end(line, .Major if key == 'E' else .Minor)
		}
	case 'B', 'b':
		for _ in 0 ..< count {
			to_previous_word(line, .Major if key == 'B' else .Minor)
		}
	case 'W', 'w':
		for _ in 0 ..< count {
			to_next_word(line, .Major if key == 'W' else .Minor)
		}
	case:
		switch libc.tolower(rz_cons_arrow_to_hjkl(line.cons, key)) {
		case 'k':
			line.history.do_setup_match = setup_match
			line_history_up(line)
		case 'j':
			line.history.do_setup_match = setup_match
			line_history_down(line)
		case 'l':
			line_cursor_right(line)
		case 'h':
			line_cursor_left(line)
		}
	}
	return true
}

// Run commands until one of them starts the insert mode. For the HUD, run only
// one.
line_vi_mode :: proc "contextless" (line: ^Line) -> Vi_Result {
	line.vi_mode = CONTROL_MODE
	update_prompt_color(line)
	for {
		if line.echo != 0 {
			line_print_prompt(line)
		}
		if line.vi_mode != CONTROL_MODE {
			update_prompt_color(line)
			return .Done
		}
		setup_match := line.history.do_setup_match
		line.history.do_setup_match = true
		key, count := read_command(line)
		switch key {
		case -1:
			return .End_Of_Input
		case CTRL_C:
			line_cancel(line)
			return .Abort
		}
		if !run_command(line, key, count, setup_match) {
			return .End_Of_Input
		}
		if line.hud != nil {
			if line.vi_mode == INSERT_MODE {
				line.hud.vi = 0
			}
			return .Done
		}
	}
}
