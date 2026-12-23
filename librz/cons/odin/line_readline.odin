// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_cons_readchar :: proc(cons: ^Cons) -> c.int ---
	rz_cons_readchar_timeout :: proc(cons: ^Cons, milliseconds: u32) -> c.int ---
	rz_cons_controlz :: proc(cons: ^Cons, key: c.int) -> c.int ---
	rz_cons_get_size :: proc(cons: ^Cons, rows: ^c.int) -> c.int ---
	rz_cons_set_raw :: proc(cons: ^Cons, raw: c.bool) ---
	rz_cons_enable_mouse :: proc(cons: ^Cons, enable: c.bool) -> c.bool ---
	rz_cons_clear_line :: proc(cons: ^Cons, stream: ^libc.FILE) ---
	rz_cons_flush :: proc(cons: ^Cons) ---
}

@(private = "file")
CTRL_A :: 1
@(private = "file")
CTRL_B :: 2
CTRL_C :: 3
@(private = "file")
CTRL_D :: 4
@(private = "file")
CTRL_E :: 5
@(private = "file")
CTRL_F :: 6
@(private = "file")
CTRL_G :: 7
@(private = "file")
BACKSPACE :: 8
@(private = "file")
CTRL_K :: 11
@(private = "file")
CTRL_L :: 12
@(private = "file")
CTRL_N :: 14
@(private = "file")
CTRL_O :: 15
@(private = "file")
CTRL_P :: 16
@(private = "file")
CTRL_R :: 18
@(private = "file")
CTRL_S :: 19
@(private = "file")
CTRL_T :: 20
@(private = "file")
CTRL_U :: 21
@(private = "file")
CTRL_W :: 23
@(private = "file")
CTRL_X :: 24
@(private = "file")
CTRL_Y :: 25
@(private = "file")
CTRL_CLOSING_BRACKET :: 29
@(private = "file")
CTRL_UNDERSCORE :: 31
@(private = "file")
DELETE :: 127

// How long to wait for the next byte of a sequence, in milliseconds.
@(private = "file")
SEQUENCE_TIMEOUT :: 50

// What to do after a key.
@(private = "file")
Action :: enum {
	// Update the screen and read the next key.
	Next,
	// Read the next key at once.
	Skip,
	// The line is complete.
	Accept,
	// There is no line.
	Fail,
}

@(private = "file")
Session :: struct {
	line:              ^Line,
	// The entry of the history the search has reached.
	found:             cstring,
	search_is_reverse: bool,
	// The first byte of the previous key, or the second one of a sequence.
	previous_key:      u8,
	// The previous key pasted text, which ^] can replace.
	can_rotate:        bool,
	// Whether the next search takes the current text as start of the entry.
	setup_match:       c.bool,
	case_options:      Emacs_Modify_Options,
}

// Read a UTF-8 character. Returns its size, or -1 for an invalid one and if
// there is no more input.
line_read_character :: proc "contextless" (line: ^Line, output: []u8) -> int {
	key := rz_cons_readchar(line.cons)
	if key == -1 {
		return -1
	}
	first := u8(rz_cons_controlz(line.cons, c.int(u8(key))))
	size: int
	switch {
	case first < 0x80:
		size = 1
	case first & 0xe0 == 0xc0:
		size = 2
	case first & 0xf0 == 0xe0:
		size = 3
	case first & 0xf8 == 0xf0:
		size = 4
	case:
		return -1
	}
	if size > len(output) {
		return -1
	}
	output[0] = first
	for i in 1 ..< size {
		next := rz_cons_readchar(line.cons)
		if next == -1 || !is_utf8_continuation(u8(next)) {
			return -1
		}
		output[i] = u8(next)
	}
	return size
}

// ^C clears the text and closes the HUD.
line_cancel :: proc "contextless" (line: ^Line) {
	close_hud(line)
	if line.echo != 0 {
		print_error_text("^C\n")
	}
	line_clear_text(line)
}

@(private = "file")
close_hud :: proc "contextless" (line: ^Line) {
	if line.hud != nil {
		line.hud.activate = 0
		line.hud.current_entry_n = -1
	}
}

// Select the next entry of the HUD if there is one.
@(private = "file")
hud_down :: proc "contextless" (hud: ^Line_Hud) -> bool {
	if hud.top_entry_n + 1 >= hud.current_entry_n {
		return false
	}
	hud.top_entry_n += 1
	return true
}

// The entry of the history which the search has reached, or an empty string if
// none matches.
@(private = "file")
search_history :: proc "contextless" (line: ^Line, is_reverse: bool) -> cstring {
	found: cstring = ""
	if line.history.data == nil {
		return found
	}
	count: c.int
	#reverse for entry in line.history.data[:line.history.size] {
		if entry == nil || util.strstr(entry, cstring(line_bytes(line))) == nil {
			continue
		}
		found = entry
		count += 1
		if count > line.gcomp_idx {
			return found
		}
	}
	// Stay at the oldest match.
	if is_reverse && line.gcomp_idx > 0 {
		line.gcomp_idx -= 1
	}
	return found
}

// Returns false if there is no search to end.
@(private = "file")
accept_search :: proc "contextless" (session: ^Session) -> bool {
	line := session.line
	if line.gcomp == 0 {
		return false
	}
	line_set_text(line, session.found)
	line.gcomp = 0
	return true
}

@(private = "file")
search_newer :: proc "contextless" (line: ^Line) {
	if line.gcomp_idx > 0 {
		line.gcomp_idx -= 1
	}
}

// Go to the older or newer entry of the history. Returns the result of the
// callback, which is -1 to end the input.
@(private = "file")
move_in_history :: proc "contextless" (session: ^Session, is_up: bool) -> c.int {
	line := session.line
	line_undo_reset(line)
	line.history.do_setup_match = session.setup_match
	return line_history_up(line) if is_up else line_history_down(line)
}

@(private = "file")
can_undo :: proc "contextless" (line: ^Line) -> bool {
	return line.gcomp == 0 && line.hud == nil && line.sel_widget == nil
}

@(private = "file")
edit_in_editor :: proc "contextless" (line: ^Line) {
	edited := line.cb_editor(line.user, cstring(line_bytes(line)))
	if edited != nil && line_replace_text(line, 0, int(line.buffer.length), string(edited)) {
		line.buffer.index = line.buffer.length
	}
	util.free(rawptr(edited))
}

@(private = "file")
insert_character :: proc "contextless" (line: ^Line, text: string) {
	if line.gcomp != 0 {
		line.gcomp += 1
	}
	index := int(line.buffer.index)
	length := int(line.buffer.length)
	if length + len(text) >= LINE_BUFFER_SIZE {
		return
	}
	if index < length {
		line_replace_text(line, index, index, text)
	} else {
		data := line_bytes(line)
		intrinsics.mem_copy_non_overlapping(data[length:], raw_data(text), len(text))
		length += len(text)
		data[length] = 0
		line.buffer.length = c.int(length)
		line_undo_add_typed(line, text)
	}
	line.buffer.index += c.int(len(text))
}

@(private = "file")
handle_tab :: proc "contextless" (line: ^Line) {
	if line.sel_widget != nil {
		line.sel_widget.complete_common = true
		line_selection_move(line, 1, false)
	}
	if line.hud != nil {
		if !hud_down(line.hud) {
			line.hud.top_entry_n = 0
		}
		return
	}
	rz_line_autocomplete(line)
	rz_cons_flush(line.cons)
}

@(private = "file")
handle_enter :: proc "contextless" (session: ^Session) -> Action {
	line := session.line
	if line.hud != nil {
		line.hud.activate = 0
		return .Next
	}
	if line.sel_widget != nil {
		line_selection_accept(line)
		return .Next
	}
	if line.gcomp != 0 && line.buffer.length > 0 {
		line_set_text(line, session.found)
	}
	line.gcomp_idx = 0
	line.gcomp = 0
	return .Accept
}

@(private = "file")
handle_character :: proc "contextless" (session: ^Session, character: []u8) -> Action {
	line := session.line
	switch character[0] {
	case 0:
	case CTRL_A:
		accept_search(session)
		line.buffer.index = 0
	case CTRL_B:
		line_cursor_left(line)
	case CTRL_E:
		if accept_search(session) {
			break
		}
		if session.previous_key == CTRL_X && line.cb_editor != nil {
			edit_in_editor(line)
		} else {
			line.buffer.index = line.buffer.length
		}
	case CTRL_C:
		line_cancel(line)
		line.gcomp = 0
		return .Accept
	case CTRL_D:
		if line.buffer.data[0] == 0 {
			if line.echo != 0 {
				line_print_prompt(line)
				libc.printf("\n")
			}
			return .Fail
		}
		line_delete_next_char(line)
	case CTRL_G:
		line.gcomp = 0
		line_clear_text(line)
		return .Accept
	case CTRL_K:
		line_delete_after_cursor(line)
	case CTRL_F:
		line_cursor_right(line)
	case CTRL_L:
		if line.echo != 0 {
			print_error_text("\x1b[2J\x1b[0;0H")
		}
		libc.fflush(libc.stdout)
	case CTRL_R:
		if line.hud != nil {
			break
		}
		if line.gcomp != 0 {
			line.gcomp_idx += 1
		}
		session.search_is_reverse = true
		line.gcomp = 1
	case CTRL_S:
		if line.gcomp != 0 {
			search_newer(line)
			session.search_is_reverse = false
		} else {
			line_cursor_left(line)
		}
	case CTRL_U:
		line_kill_text(line, 0, int(line.buffer.length))
	case CTRL_W:
		line_kill_word_before(line, .Major)
	case CTRL_X:
		line_delete_before_cursor(line)
	case CTRL_Y:
		line.yank_flag = c.bool(line_paste(line))
	case CTRL_CLOSING_BRACKET:
		if session.can_rotate {
			line_rotate_kill_ring(line)
		}
		line.yank_flag = c.bool(session.can_rotate)
	case CTRL_T:
		line_kill_word_after(line, .Minor)
	case CTRL_O:
		line_kill_word_before(line, .Minor)
	case CTRL_N:
		switch {
		case line.hud != nil:
			hud_down(line.hud)
		case line.sel_widget != nil:
			line_selection_move(line, 1, false)
		case line.gcomp != 0:
			search_newer(line)
		case:
			move_in_history(session, false)
		}
	case CTRL_P:
		switch {
		case line.hud != nil:
			if line.hud.top_entry_n >= 0 {
				line.hud.top_entry_n -= 1
			}
		case line.sel_widget != nil:
			line_selection_move(line, 1, true)
		case line.gcomp != 0:
			line.gcomp_idx += 1
		case:
			move_in_history(session, true)
		}
	case CTRL_UNDERSCORE:
		if can_undo(line) {
			line_undo(line)
		}
	case KEY_ESC:
		return handle_escape(session)
	case BACKSPACE, DELETE:
		if line.buffer.index == 0 {
			close_hud(line)
		}
		line_delete_previous_char(line)
	case '\t':
		handle_tab(line)
	case '\n', '\r':
		return handle_enter(session)
	case:
		insert_character(line, string(character))
	}
	return .Next
}

// The escape key itself.
@(private = "file")
handle_escape_key :: proc "contextless" (session: ^Session) -> Action {
	line := session.line
	line_selection_erase(line)
	if !line.enable_vi_mode {
		line.gcomp = 0
		line_clear_text(line)
		return .Accept
	}
	if line.hud != nil {
		line.hud.vi = 1
	}
	accept_search(session)
	switch line_vi_mode(line) {
	case .Done:
		return .Next
	case .Abort:
		return .Accept
	case .End_Of_Input:
		return .Fail
	}
	return .Next
}

@(private = "file")
change_case :: proc "contextless" (session: ^Session, operation: Emacs_Modify_Operation) {
	session.case_options.op = operation
	line_change_case(session.line, session.case_options)
	session.case_options = EMACS_DEFAULT_OPTIONS
}

@(private = "file")
to_word_start_before :: proc "contextless" (line: ^Line) {
	text := line_bytes(line)
	for i := int(line.buffer.index) - 2; i >= 0; i -= 1 {
		if is_word_break(text[i], .Minor) && !is_word_break(text[i + 1], .Minor) {
			line.buffer.index = c.int(i + 1)
			return
		}
	}
	line.buffer.index = 0
}

@(private = "file")
to_word_start_after :: proc "contextless" (line: ^Line) {
	text := line_text(line)
	for i in int(line.buffer.index) + 1 ..< len(text) {
		if !is_word_break(text[i], .Minor) && is_word_break(text[i - 1], .Minor) {
			line.buffer.index = c.int(i)
			return
		}
	}
	line.buffer.index = line.buffer.length
}

// The keys after an escape, which the terminal sends for alt and for keys
// without a character.
@(private = "file")
handle_escape :: proc "contextless" (session: ^Session) -> Action {
	line := session.line
	options := &session.case_options
	key := rz_cons_readchar_timeout(line.cons, SEQUENCE_TIMEOUT)
	session.previous_key = u8(key)
	switch key {
	case -1:
		return handle_escape_key(session)
	case DELETE:
		line_kill_word_before(line, .Minor)
	case CTRL_A:
		line.buffer.index = 0
	case CTRL_E:
		line.buffer.index = line.buffer.length
	case 'B', 'b':
		to_word_start_before(line)
	case 'D', 'd':
		line_kill_word_after(line, .Minor)
	case 'F', 'f':
		to_word_start_after(line)
	case 'C', 'c':
		change_case(session, .Capitalize)
	case 'L', 'l':
		change_case(session, .To_Lower)
	case 'U', 'u':
		change_case(session, .To_Upper)
	case '-':
		options.move_cursor = !options.move_cursor
		if options.word_count_provided {
			// The count must be given behind the minus.
			options^ = EMACS_DEFAULT_OPTIONS
		}
	case '0' ..= '9':
		digit := c.size_t(key - '0')
		if options.word_count <= (c.size_t(max(u32)) - digit) / 10 {
			options.word_count = options.word_count * 10 + digit
		} else {
			options.word_count = c.size_t(max(u32))
		}
		options.word_count_provided = true
	case '?', '_':
		if can_undo(line) {
			line_redo(line)
		}
	case:
		next := rz_cons_readchar_timeout(line.cons, SEQUENCE_TIMEOUT)
		if next == -1 {
			if line.echo != 0 {
				line_print_prompt(line)
			}
			return .Skip
		}
		if key == 'O' {
			switch next {
			case 0, 'A', 'B', 'C', 'D', 'F', 'H':
				session.previous_key = '['
				return handle_sequence(session, next)
			}
		} else if key == '[' {
			return handle_sequence(session, next)
		}
	}
	return .Next
}

// The keys which are sent as escape, bracket and further bytes.
@(private = "file")
handle_sequence :: proc "contextless" (session: ^Session, key: c.int) -> Action {
	line := session.line
	cons := line.cons
	hud := line.hud
	switch key {
	case '3': // delete
		line_delete_next_char(line)
		if rz_cons_readchar(cons) == -1 {
			return .Fail
		}
	case '5', '6': // page up and page down
		rz_cons_readchar(cons)
		is_up := key == '5'
		if hud != nil {
			rows: c.int
			rz_cons_get_size(cons, (^c.int)(rawptr(&rows)))
			if is_up {
				hud.top_entry_n = max(hud.top_entry_n - (rows - 1), 0)
			} else {
				hud.top_entry_n += rows - 1
				if hud.top_entry_n >= hud.current_entry_n {
					hud.top_entry_n = hud.current_entry_n - 1
				}
			}
		}
		if line.sel_widget != nil {
			line_selection_move(line, min(line.sel_widget.h, SELECTION_MAX_HEIGHT), is_up)
		}
	case '9': // mouse
		button := rz_cons_readchar(cons)
		cons.mouse_event = .Default
		if hud != nil {
			if button == '6' && hud.top_entry_n > 0 {
				hud.top_entry_n -= 1
			} else if button == '7' {
				hud_down(hud)
			}
		}
		for {
			next := rz_cons_readchar(cons)
			if next == 'M' || next == -1 {
				break
			}
		}
	case 'A': // up
		switch {
		case hud != nil:
			if hud.top_entry_n > 0 {
				hud.top_entry_n -= 1
			}
		case line.sel_widget != nil:
			line_selection_move(line, 1, true)
		case line.gcomp != 0:
			line.gcomp_idx += 1
		case:
			if move_in_history(session, true) == -1 {
				return .Fail
			}
		}
	case 'B': // down
		switch {
		case hud != nil:
			hud_down(hud)
		case line.sel_widget != nil:
			line_selection_move(line, 1, false)
		case line.gcomp != 0:
			search_newer(line)
		case:
			if move_in_history(session, false) == -1 {
				return .Fail
			}
		}
	case 'C': // right
		line_cursor_right(line)
	case 'D': // left
		line_cursor_left(line)
	case '1': // arrows with control, function keys
		handle_modified_key(line)
	case '7', 'H': // home
		if key == '7' {
			rz_cons_readchar(cons)
		}
		if line.sel_widget != nil {
			line_selection_move(line, line.sel_widget.options_len - 1, true)
		} else {
			line.buffer.index = 0
		}
	case '4', '8', 'F': // end
		if key != 'F' {
			rz_cons_readchar(cons)
		}
		if line.sel_widget != nil {
			line_selection_move(line, line.sel_widget.options_len - 1, false)
		} else {
			line.buffer.index = line.buffer.length
		}
	}
	return .Next
}

@(private = "file")
handle_modified_key :: proc "contextless" (line: ^Line) {
	cons := line.cons
	if rz_cons_readchar(cons) == '~' {
		// This is home in screen and tmux.
		line.buffer.index = 0
		return
	}
	rz_cons_readchar(cons)
	key := rz_cons_readchar(cons)
	data := line_bytes(line)
	length := int(line.buffer.length)
	index := int(line.buffer.index)
	switch key {
	case 'A':
		index = 0
	case 'B':
		index = length
	case 'C':
		for index < length && data[index] != ' ' {
			index += 1
		}
		if index < length {
			index += 1
		}
	case 'D':
		for index > 0 && data[index] != ' ' {
			index -= 1
		}
		if index > 0 {
			index = line_char_start(line, index - 1)
		}
	case:
		if line.cb_fkey != nil {
			line.cb_fkey(line.user, key - '0')
		}
		rz_cons_set_raw(cons, true)
		return
	}
	line.buffer.index = c.int(index)
	rz_cons_set_raw(cons, true)
}

// Restore the state from before the input.
@(private = "file")
session_end :: proc "contextless" (line: ^Line) {
	line_undo_reset(line)
	util.rz_interrupt_break_pop(line.cons.intr)
	rz_cons_set_raw(line.cons, false)
	util.free(line.sel_widget)
	line.sel_widget = nil
}

// Read a line without editing.
@(private = "file")
read_plain_line :: proc "contextless" (line: ^Line) -> cstring {
	data := line_bytes(line)
	if libc.fgets(data, LINE_BUFFER_SIZE, libc.stdin) == nil {
		return nil
	}
	return cstring(data)
}

@(export)
rz_line_readline :: proc "c" (line: ^Line) -> cstring {
	if !util.precondition(line != nil) {
		return nil
	}
	return rz_line_readline_cb(line, nil, nil)
}

// Read a line with the line editor. The callback gets the text before each key
// is read, and clears it by returning 0. The result is valid until the next
// call. It is nil if there is no more input, and for ^D without any text.
@(export)
rz_line_readline_cb :: proc "c" (line: ^Line, callback: Line_Read_Callback, user: rawptr) -> cstring {
	if !util.precondition(line != nil) {
		return nil
	}
	hud := line.hud
	if hud == nil || hud.activate == 0 {
		line_clear_text(line)
		line.gcomp = 0
		line.gcomp_idx = 0
		line_undo_reset(line)
		if hud != nil {
			hud.activate = 1
		}
	}
	cons := line.cons
	mouse := cons.mouse
	if line.contents != nil {
		line_set_text(line, line.contents)
	}
	if line.disable != 0 {
		return read_plain_line(line)
	}

	rz_cons_set_raw(cons, true)
	if line.echo != 0 {
		line_print_prompt(line)
	}
	util.rz_interrupt_break_push(cons.intr, nil, nil)
	if hud != nil && hud.vi != 0 {
		if line_vi_mode(line) == .End_Of_Input {
			session_end(line)
			return nil
		}
	} else if !edit_line(line, callback, user) {
		session_end(line)
		return nil
	}
	session_end(line)
	rz_cons_enable_mouse(cons, mouse != 0)
	if line.echo != 0 {
		libc.printf("\r%s%s\n", line.prompt, cstring(line_bytes(line)))
		libc.fflush(libc.stdout)
	}
	if util.rz_str_startswith(cstring(line_bytes(line)), "!history") {
		rz_line_hist_list(line)
		return ""
	}
	return cstring(line_bytes(line))
}

// Handle keys until the line is complete, or only one for the HUD. Returns
// false if there is no line.
@(private = "file")
edit_line :: proc "contextless" (line: ^Line, callback: Line_Read_Callback, user: rawptr) -> bool {
	session := Session {
		line              = line,
		found             = "",
		search_is_reverse = true,
		case_options      = EMACS_DEFAULT_OPTIONS,
	}
	widget_length: c.int = -1
	for {
		line.yank_flag = false
		if util.rz_interrupt_is_breaked(line.cons.intr) {
			return true
		}
		line.buffer.data[line.buffer.length] = 0
		if callback != nil && callback(user, cstring(line_bytes(line))) == 0 {
			line_clear_text(line)
			line_undo_reset(line)
		}
		character: [4]u8 = ---
		size := line_read_character(line, character[:])
		if size < 1 {
			return false
		}
		session.setup_match = line.history.do_setup_match
		line.history.do_setup_match = true
		if line.echo != 0 {
			rz_cons_clear_line(line.cons, libc.stdout)
		}
		is_escape := character[0] == KEY_ESC
		switch handle_character(&session, character[:size]) {
		case .Next:
		case .Skip:
			continue
		case .Accept:
			return true
		case .Fail:
			return false
		}
		if !is_escape {
			session.previous_key = character[0]
		}
		if line.sel_widget != nil && line.buffer.length != widget_length {
			widget_length = line.buffer.length
			rz_line_autocomplete(line)
			rz_cons_flush(line.cons)
		}
		if line.gcomp != 0 {
			session.found = search_history(line, session.search_is_reverse)
		}
		if line.echo != 0 {
			if line.gcomp != 0 {
				line_print_search(line, session.search_is_reverse, session.found)
				libc.fflush(libc.stdout)
			} else {
				line_print_prompt(line)
			}
		}
		session.can_rotate = bool(line.yank_flag)
		if line.hud != nil {
			return true
		}
	}
}
