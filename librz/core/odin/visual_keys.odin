// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The keys of the visual mode. A table maps every key to the procedure which handles it, which is in
// the file of its topic.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"

@(private)
KEY_ALT_Q :: 0xc5
@(private = "file")
KEY_ESCAPE :: 0x1b
// Page up and page down
@(private = "file")
KEY_CONTROL_B :: 2
@(private = "file")
KEY_CONTROL_F :: 6

@(private)
Key_Outcome :: enum {
	// Forget the number which was typed before, and read the block at the new offset
	Refresh,
	Keep_State,
	Leave,
}

@(private)
Key_Press :: struct {
	core:        ^Core,
	visual:      ^Visual,
	key:         c.int,
	// The keys which follow
	next_keys:   cstring,
	// The offset and the width of the hexdump when the key was pressed
	offset:      u64,
	columns:     c.int,
	// How often an event of the mouse wheel moves, or 1 for a key
	wheel_speed: c.int,
	// Set by the handler if it is not Refresh
	outcome:     Key_Outcome,
}

@(private = "file")
Key_Handler :: proc "contextless" (press: ^Key_Press)

@(private = "file", rodata)
KEY_HANDLERS := [128]Key_Handler {
	// Movement
	'\r'       = press_follow_branch,
	'h'        = press_left_or_right,
	'l'        = press_left_or_right,
	'H'        = press_left_or_right,
	'L'        = press_left_or_right,
	'j'        = press_down,
	'k'        = press_up,
	'J'        = press_page_down,
	'K'        = press_page_up,
	'g'        = press_go_to_address,
	'G'        = press_go_to_map_end,
	'0'        = press_go_to_function,
	'^'        = press_go_to_function_or_map,
	'.'        = press_go_to_pc,
	'n'        = press_go_to_next,
	'N'        = press_go_to_previous,
	'u'        = press_undo_seek,
	'U'        = press_redo_seek,
	'x'        = press_references_to,
	'X'        = press_references_from,
	// Cursor, and the size of the block without it
	'c'        = press_toggle_cursor,
	'@'        = press_move_cursor_to,
	'%'        = press_pair_or_block_mode,
	'w'        = press_next_word,
	'W'        = press_previous_word,
	'/'        = press_search,
	'y'        = press_copy,
	'Y'        = press_paste,
	'>'        = press_dump_or_next_block,
	'<'        = press_load_or_previous_block,
	// Modes
	'p'        = press_next_mode,
	'P'        = press_previous_mode,
	'o'        = press_next_format,
	'O'        = press_next_part,
	'\t'       = press_next_part,
	'\\'       = press_split_view,
	'"'        = press_columns,
	'['        = press_width,
	']'        = press_width,
	'C'        = press_color,
	'R'        = press_theme,
	'r'        = press_hints,
	'&'        = press_code_bits,
	')'        = press_emulation,
	'#'        = press_decompiler,
	'='        = press_edit_top_command,
	'|'        = press_edit_column_command,
	'D'        = press_compare_ranges,
	// Flags, marks and comments
	'f'        = press_flag,
	'm'        = press_set_mark,
	'M'        = press_remove_mark,
	'\''       = press_go_to_mark,
	';'        = press_comment,
	','        = press_comment_file,
	// Debugger
	'$'        = press_set_pc,
	'*'        = press_set_pc_or_enlarge_block,
	'B'        = press_breakpoint,
	's'        = press_step_in,
	'S'        = press_step_over,
	// Changes
	'a'        = press_assemble,
	'A'        = press_visual_assembler,
	'i'        = press_insert,
	'I'        = press_insert,
	'+'        = press_add_or_subtract,
	'-'        = press_add_or_subtract,
	'd'        = press_define,
	// Other views
	':'        = press_run_command,
	'?'        = press_help,
	'_'        = press_hud,
	'b'        = press_browse,
	'e'        = press_config,
	'E'        = press_colors,
	'v'        = press_analysis,
	'V'        = press_graph,
	' '        = press_graph,
	'!'        = press_panels,
	't'        = press_tab,
	'T'        = press_close_tab,
	'q'        = press_leave,
	'Q'        = press_leave,
	KEY_ESCAPE = press_leave,
}

@(private = "file")
press_leave :: proc "contextless" (press: ^Key_Press) {
	enable_visual_cursor(press.core, false)
	press.outcome = .Leave
}

@(private = "file")
add_digit :: proc "contextless" (state: ^Visual_Util, digit: u8) {
	if int(state.number_length) >= len(state.number) - 1 {
		state.number_length = 0
	}
	state.number[state.number_length] = digit
	state.number_length += 1
	state.number[state.number_length] = 0
}

// Returns the number which was typed before the key, or 1, and forgets it.
@(private)
take_typed_number :: proc "contextless" (state: ^Visual_Util) -> c.int {
	if state.number_length == 0 {
		return 1
	}
	state.number_length = 0
	number := libc.atoi(cstring(&state.number[0]))
	return number if number != 0 else 1
}

// Follows the jump with that number if the disassembly shows such numbers. Otherwise the digit is
// part of the number of repetitions of the next key.
@(private = "file")
handle_digit :: proc "contextless" (press: ^Key_Press) {
	if is_disassembly_mode(press.visual.print_mode) && shows_jump_hints(press.core) {
		rz_core_visual_jump(press.core, u8(press.key))
	} else {
		add_digit(&press.visual.util, u8(press.key))
	}
}

// Clicks on the title are keys, and those on the line below select tabs. Returns false if there is
// nothing left to do.
@(private = "file")
translate_click :: proc "contextless" (core: ^Core) -> (key: c.int, is_key: bool) {
	x, y: c.int
	if !cons.rz_cons_get_click(core.cons, &x, &y) {
		return 0, false
	}
	switch y {
	case 1:
		switch {
		case x < 15:
			return '_', true
		case x < 20:
			return 'p', true
		case x < 24:
			return '\t', true
		}
	case 2:
		switch {
		case x < 2:
			close_visual_tab(core)
		case x < 5:
			open_visual_tab(core)
		case:
			select_next_visual_tab(core)
		}
		return 0, false
	}
	return 0, true
}

// Handles the first one of the keys. Returns false if the visual mode ends.
@(private)
handle_visual_key :: proc "contextless" (core: ^Core, keys: cstring) -> bool {
	input := ([^]u8)(keys)
	press := Key_Press {
		core        = core,
		visual      = visual_of(core),
		next_keys   = cstring(input[1:]),
		offset      = core.offset,
		columns     = core.print.cols,
		wheel_speed = 1,
	}
	key := c.int(input[0])
	if key == KEY_ALT_Q {
		cons.rz_cons_readchar(core.cons)
		key = 'q'
	}
	key = handle_function_key(core, cons.rz_cons_arrow_to_hjkl(core.cons, key))
	if key < 2 {
		is_key: bool
		if key, is_key = translate_click(core); !is_key {
			return true
		}
	}
	if core.cons.mouse_event != .None {
		press.wheel_speed = c.int(config.rz_config_get_i(core.config, "scr.wheel.speed"))
	}
	switch {
	case key == 'l' && input[0] == KEY_CONTROL_F:
		key = 'J'
	case key == 'h' && input[0] == KEY_CONTROL_B:
		key = 'K'
	}
	press.key = key

	is_digit := key >= '1' && key <= '9' || key == '0' && bool(core.print.cur_enabled)
	if is_digit {
		handle_digit(&press)
	} else {
		if key >= 0 && int(key) < len(KEY_HANDLERS) && KEY_HANDLERS[key] != nil {
			KEY_HANDLERS[key](&press)
		}
		switch press.outcome {
		case .Refresh:
		case .Keep_State:
			return true
		case .Leave:
			return false
		}
		press.visual.util.number_length = 0
	}
	rz_core_block_read(core)
	return true
}
