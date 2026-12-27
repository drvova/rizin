// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Changes the bytes which the visual mode shows.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
KEY_BACKSPACE :: 127

// core.print.col: the column of the hexdump in which the cursor is
@(private = "file")
TEXT_COLUMN :: 2

@(private = "file")
can_write :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	if config.rz_config_get_b(core.config, "io.cache") {
		return true
	}
	file_map := io.rz_io_map_get(core.io, addr)
	return file_map != nil && file_map.perm & io.PERM_W != 0
}

@(private = "file")
report_read_only :: proc "contextless" (core: ^Core) {
	cons.rz_cons_strcat(
		core.cons,
		"\nFile has been opened in read-only mode. Use -w flag, oo+ or e io.cache=true\n",
	)
	cons.rz_cons_any_key(core.cons, nil)
}

@(private = "file")
move_left :: proc "contextless" (p: ^util.Print) {
	p.cur = max(0, p.cur - 1)
}

// Handles the arrows, which are the same as hjkl except that those are text in the text column.
@(private = "file")
move_by_letter :: proc "contextless" (core: ^Core, letter: u8) -> bool {
	switch letter {
	case 'h':
		move_left(core.print)
	case 'l':
		core.print.cur += 1
	case 'j':
		move_cursor_down(core, false)
	case 'k':
		move_cursor_up(core, false)
	case:
		return false
	}
	return true
}

@(private = "file")
insert_character :: proc "contextless" (core: ^Core, character: u8) {
	if !util.str_is_printable(character) {
		return
	}
	text := [2]u8{character, 0}
	if rz_core_write_at(core, core.offset + u64(core.print.cur), &text[0], 1) {
		core.print.cur += 1
	}
}

// The first digit is only stored, the second one writes the byte.
@(private = "file")
insert_digit :: proc "contextless" (core: ^Core, digit: u8) {
	visual := visual_of(core)
	if visual.insert_nibble == -1 {
		visual.insert_nibble = c.int(digit)
		return
	}
	pair := [3]u8{u8(visual.insert_nibble), digit, 0}
	visual.insert_nibble = -1
	addr := core.offset + u64(core.print.cur)
	if rz_core_write_hexpair(core, addr, cstring(&pair[0])) > 0 {
		core.print.cur += 1
	} else {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot write at address %llx.\n", addr)
	}
}

@(private = "file")
handle_hex_key :: proc "contextless" (core: ^Core, key: u8) {
	switch key {
	case '0' ..= '9', 'a' ..= 'f':
		insert_digit(core, key)
	case 'r':
		rz_core_file_resize_delta(core, -1)
	case 'R':
		rz_core_file_resize_delta(core, 1)
	case 'Q', 'q':
		visual_of(core).insert_mode = false
	case '?':
		cons.rz_cons_less_str(
			core.cons,
			"\nVisual Insert Mode:\n\n" +
			" tab          - toggle between ascii and hex columns\n" +
			" q (or alt-q) - quit insert mode\n" +
			"\nHex column:\n" +
			" r            - remove byte in cursor\n" +
			" R            - insert byte in cursor\n" +
			" [0-9a-f]     - insert hexpairs in hex column\n" +
			" hjkl         - move around\n" +
			"\nAscii column:\n" +
			" arrows       - move around\n" +
			" alt-q        - quit insert mode\n",
			"?",
		)
	case:
		move_by_letter(core, key)
	}
}

// Waits for a key and handles it. Returns false if the insert mode is not enabled.
@(private)
handle_insert_mode :: proc "contextless" (core: ^Core) -> bool {
	visual := visual_of(core)
	if !visual.insert_mode {
		return false
	}
	input := cons.rz_cons_readchar(core.cons)
	if input == -1 {
		visual.insert_mode = false
		return true
	}
	key := u8(input)
	if key == KEY_ALT_Q {
		cons.rz_cons_readchar(core.cons)
		visual.insert_mode = false
		return true
	}
	letter := u8(cons.rz_cons_arrow_to_hjkl(core.cons, c.int(i8(key))))
	switch {
	case key == KEY_BACKSPACE:
		move_left(core.print)
	case key == '\t':
		core.print.col = TEXT_COLUMN if core.print.col == 1 else 1
	case letter != key && move_by_letter(core, letter):
	case core.print.col == TEXT_COLUMN:
		insert_character(core, key)
	case:
		handle_hex_key(core, letter)
	}
	return true
}

// Asks for text behind the start of a command. Returns the command, or nil if the user cancels it.
@(private = "file")
ask_command :: proc "contextless" (core: ^Core, prompt, start: cstring, buffer: []u8) -> cstring {
	cons.rz_line_set_prompt(core.cons.line, prompt)
	util.rz_str_ncpy(raw_data(buffer), start, c.size_t(len(buffer)))
	answer := buffer[len(start):]
	if cons.rz_cons_fgets(core.cons, raw_data(answer), c.int(len(answer)), 0, nil) < 0 {
		return nil
	}
	return cstring(raw_data(buffer))
}

// Writes the hexpairs repeatedly to the rest of the block.
@(private = "file")
fill_block :: proc "contextless" (core: ^Core) {
	buffer: [4096]u8
	command := ask_command(core, "insert hexpair block: ", "wb ", buffer[:])
	if command == nil {
		return
	}
	cursor := core.print.cur
	if u32(cursor) >= core.blocksize {
		cursor -= 1
	}
	sized: [4096]u8
	util.snprintf(&sized[0], len(sized), "%s @ $$0!%i", command, c.int(core.blocksize - u32(cursor)))
	rz_core_cmd(core, cstring(&sized[0]), 0)
}

// Writes text or hexpairs to addr, or hexpairs repeatedly to the whole selection.
@(private = "file")
write_input :: proc "contextless" (core: ^Core, addr: u64) {
	p := core.print
	previous_offset := core.offset
	buffer: [4096]u8
	command: cstring
	if p.col == TEXT_COLUMN {
		// Leave room for the closing quote
		command = ask_command(core, "insert string: ", "w \"", buffer[:len(buffer) - 1])
		if command != nil {
			length := len(command)
			buffer[length] = '"'
			buffer[length + 1] = 0
		}
	} else if p.ocur != -1 {
		_, count := visual_selection(p)
		rz_core_block_size(core, u32(count))
		command = ask_command(core, "insert hex: ", "wb ", buffer[:])
	} else {
		command = ask_command(core, "insert hex: ", "wx ", buffer[:])
	}
	if p.cur_enabled {
		rz_core_seek(core, addr, false)
	}
	if command != nil {
		rz_core_cmd(core, command, 1)
	}
	if p.cur_enabled {
		rz_core_seek(core, addr, true)
	}
	cons.rz_cons_set_raw(core.cons, true)
	rz_core_visual_showcursor(core, 0)
	rz_core_seek(core, previous_offset, true)
}

@(private)
press_insert :: proc "contextless" (press: ^Key_Press) {
	core, visual := press.core, press.visual
	p := core.print
	first, _ := visual_selection(p)
	addr := core.offset + u64(first)
	#partial switch content_mode(visual) {
	case .Hexdump:
		if util.strstr(visual_commands_single[.Hexdump], "pxb") != nil {
			rz_core_visual_define(core, "1", 0)
			press.outcome = .Keep_State
			return
		}
		if p.ocur == -1 {
			visual.insert_mode = true
			p.cur_enabled = true
			press.outcome = .Keep_State
			return
		}
	case .Debug:
		if core.seltab == DEBUG_VIEW_REGISTERS {
			press.outcome = .Keep_State
			return
		}
		if core.seltab == DEBUG_VIEW_STACK {
			addr = debug.rz_debug_reg_get(core.dbg, "SP") + u64(first)
		}
	}
	if !can_write(core, addr) {
		report_read_only(core)
		press.outcome = .Keep_State
		return
	}
	rz_core_visual_showcursor(core, 1)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_set_raw(core.cons, false)
	if press.key == 'I' {
		fill_block(core)
	} else {
		write_input(core, addr)
	}
}

// Assembles code and writes it to the cursor.
@(private)
press_assemble :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	p := core.print
	addr := core.offset
	if content_mode(press.visual) == .Debug && core.seltab == DEBUG_VIEW_STACK {
		addr = debug.rz_debug_reg_get(core.dbg, "SP")
	}
	if !can_write(core, addr) {
		report_read_only(core)
		press.outcome = .Keep_State
		return
	}
	cons.rz_cons_strcat(core.cons, "Enter assembler opcodes separated with ';':\n")
	rz_core_visual_showcursor(core, 1)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_set_raw(core.cons, false)
	cons.rz_cons_enable_mouse(core.cons, false)
	buffer: [4096]u8
	command := ask_command(core, ":> ", "wa ", buffer[:])
	if uses_mouse_wheel(core) {
		cons.rz_cons_enable_mouse(core.cons, true)
	}
	if command != nil {
		if p.cur_enabled {
			rz_core_seek(core, core.offset + u64(p.cur), false)
		}
		rz_core_cmd(core, command, 1)
		if p.cur_enabled {
			rz_core_seek(core, core.offset - u64(p.cur), true)
		}
	}
	rz_core_visual_showcursor(core, 0)
	cons.rz_cons_set_raw(core.cons, true)
}

// Starts the visual assembler at the cursor.
@(private)
press_visual_assembler :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	p := core.print
	addr := visual_address(core)
	was_enabled, cursor, other_cursor := p.cur_enabled, p.cur, p.ocur
	p.cur_enabled = false
	cons.rz_cons_enable_mouse(core.cons, false)
	rz_core_visual_asm(core, addr)
	p.cur_enabled, p.cur, p.ocur = was_enabled, cursor, other_cursor
	if uses_mouse_wheel(core) {
		cons.rz_cons_enable_mouse(core.cons, true)
	}
}

// Changes the size of the stack in the debugger with a cursor, the selected bytes in the other
// modes, or a fixed block size without a cursor.
@(private)
press_add_or_subtract :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	is_adding := press.key == '+'
	switch {
	case !core.print.cur_enabled:
		if !press.visual.auto_block_size {
			rz_core_block_size(core, core.blocksize + 1 if is_adding else core.blocksize - 1)
		}
	case press.visual.print_mode == .Debug:
		if core.seltab == DEBUG_VIEW_STACK {
			columns := config.rz_config_get_i(core.config, "hex.cols")
			size := config.rz_config_get_i(core.config, "stack.size")
			config.rz_config_set_i(core.config, "stack.size", size + columns if is_adding else size - columns)
		}
	case:
		first, count := visual_selection(core.print)
		rz_core_cmdf(
			core,
			"%s 01 @ $$+%i @!%i",
			cstring("woa" if is_adding else "wos"),
			first,
			count,
		)
	}
}
