// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The cursor: the offset of a byte in core.print.cur, or a line of a list.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

@(private)
set_panel_cursor :: proc "contextless" (core: ^Core, is_enabled: bool) {
	panel := current_panel(panels_tab(core))
	print := core.print
	print.cur_enabled = is_enabled
	if panel_has_line_cursor(panel) {
		return
	}
	if is_enabled {
		print.cur = panel.cursor
	} else {
		panel.cursor = print.cur
	}
	print.col = c.int(is_enabled)
}

@(private = "file")
toggle_cursor :: proc "contextless" (core: ^Core) {
	set_panel_cursor(core, !core.print.cur_enabled)
}

// Turns the cursor on or off, if the current panel can have one.
@(private)
toggle_panel_cursor :: proc "contextless" (core: ^Core) {
	panel := current_panel(panels_tab(core))
	has_address := panel_has_address_cursor(panel)
	if !has_address && !panel_has_line_cursor(panel) {
		show_panels_status(core, "Cursor is not available for the current panel.")
		return
	}
	if !has_address || !panel.model.is_cached {
		toggle_cursor(core)
		return
	}
	if !confirm_in_panels(core, 'y', "You need to turn off cache to use cursor. Turn off now?(Y/n)") {
		show_panels_status(core, "You can always toggle cache by '&' key")
		return
	}
	panel.model.is_cached = false
	set_panel_output(panel, nil)
	show_panels_status(core, "Cache is off and cursor is on")
	toggle_cursor(core)
	reset_panel_scrolling(panel)
}

@(private)
cursor_address :: proc "contextless" (core: ^Core) -> u64 {
	return core.offset + u64(core.print.cur)
}

// Moves the cursor over instructions of the current address.
@(private)
move_cursor_forward :: proc "contextless" (core: ^Core, count: int) {
	for _ in 0 ..< count {
		op := rz_core_analysis_op(core, cursor_address(core), arch.OP_MASK_BASIC)
		if op == nil {
			core.print.cur += 4
			continue
		}
		core.print.cur += op.size
		arch.rz_analysis_op_free(op)
	}
}

@(private)
move_cursor_backward :: proc "contextless" (core: ^Core, count: int) {
	for _ in 0 ..< count {
		address := cursor_address(core)
		previous: u64
		if rz_core_prevop_addr(core, address, 1, &previous) {
			core.print.cur -= c.int(address - previous)
		} else {
			core.print.cur -= 4
		}
	}
}

// The first hexadecimal number in the line of the cursor or behind it.
@(private = "file")
number_at_cursor :: proc "contextless" (core: ^Core, panel: ^Panel) -> (number: u64, found: bool) {
	if panel.cursor < 0 {
		return
	}
	text := string(panel.model.output)
	for _ in 0 ..< panel.cursor {
		end := find_byte(text, '\n')
		if end < 0 {
			return
		}
		text = text[end + 1:]
	}
	digits := util.strstr(cstring(raw_data(text)), "0x") if text != "" else nil
	if digits == nil {
		return
	}
	is_hex_digit :: proc "contextless" (character: u8) -> bool {
		switch character {
		case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
			return true
		}
		return false
	}
	// Colors can follow the digits
	length := 2
	for is_hex_digit(([^]u8)(digits)[length]) {
		length += 1
	}
	expression := util.rz_str_ndup(([^]u8)(digits), length)
	defer util.free(rawptr(expression))
	number = evaluate(core, expression)
	return number, number != max(u64)
}

@(private = "file")
delete_breakpoint_at_cursor :: proc "contextless" (core: ^Core, panel: ^Panel) {
	breakpoints := core.dbg.bp
	if panel.cursor < 0 || u32(panel.cursor) >= breakpoints.bps.length {
		return
	}
	item := (^debug.Breakpoint_Item)(util.rz_list_get_n(breakpoints.bps, u32(panel.cursor)))
	debug.rz_bp_del(breakpoints, item.addr)
	set_panel_output(panel, nil)
}

// Writing needs io.cache. Returns whether it is on.
@(private = "file")
enable_io_cache :: proc "contextless" (core: ^Core) -> bool {
	if config.rz_config_get_b(core.config, "io.cache") {
		return true
	}
	if confirm_in_panels(core, 'y', "Insert is not available because io.cache is off. Turn on now?(Y/n)") {
		config.rz_config_set_b(core.config, "io.cache", true)
		show_panels_status(core, "io.cache is on and insert is available now.")
		return true
	}
	show_panels_status(core, "You can always turn on io.cache in Menu->Edit->io.cache")
	return false
}

@(private = "file")
insert_at_cursor :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if !enable_io_cache(core) {
		return
	}
	is_disassembly := panel_shows(panel, PANEL_DISASSEMBLY)
	is_stack := panel_shows(panel, PANEL_STACK)
	if !is_stack && !is_disassembly && !panel_shows(panel, PANEL_HEXDUMP) {
		return
	}
	buffer: [128]u8
	bytes := read_panels_line(core, "insert hex: ", buffer[:])
	address := panel.model.address
	if is_disassembly {
		address = cursor_address(core)
	} else if !is_stack {
		address += u64(core.print.cur)
	}
	rz_core_write_hexpair(core, address, bytes)
}

// Changes the width of the hexdumps or the column of the comments.
@(private)
change_panel_columns :: proc "contextless" (core: ^Core, panel: ^Panel, is_wider: bool) {
	COMMENT_STEP :: 2
	if panel_shows(panel, PANEL_HEXDUMP) {
		columns := config.rz_config_get_i(core.config, "hex.cols")
		config.rz_config_set_i(core.config, "hex.cols", columns + 1 if is_wider else columns - 1)
	} else {
		column := c.int(config.rz_config_get_i(core.config, "asm.cmt.col"))
		if is_wider {
			config.rz_config_set_i(core.config, "asm.cmt.col", u64(column + COMMENT_STEP))
		} else if column > COMMENT_STEP {
			config.rz_config_set_i(core.config, "asm.cmt.col", u64(column - COMMENT_STEP))
		}
	}
}

// Returns false for the keys which work as without the cursor.
@(private)
handle_cursor_key :: proc "contextless" (core: ^Core, key: c.int) -> bool {
	panel := current_panel(panels_tab(core))
	switch key {
	case ':', ';', 'd', 'h', 'j', 'k', 'J', 'K', 'l', 'm', 'Z', '"', '\t', KEY_END_OF_INPUT:
		return false
	case 'g':
		panel.cursor = 0
		reset_panel_scrolling(panel)
	case '[', ']':
		change_panel_columns(core, panel, key == ']')
	case 'Q', 'q', 'c':
		toggle_cursor(core)
	case 'w':
		toggle_window_mode(core)
		set_panel_cursor(core, false)
	case 'i':
		insert_at_cursor(core, panel)
	case '*':
		if panel_shows(panel, PANEL_DISASSEMBLY) {
			rz_core_reg_set_by_role_or_name(core, "PC", cursor_address(core))
			panel.model.address = cursor_address(core)
		}
	case '-':
		if !panel_shows(panel, PANEL_BREAKPOINTS) {
			return false
		}
		delete_breakpoint_at_cursor(core, panel)
	case 'x':
		if address, found := number_at_cursor(core, panel); found {
			core.offset = address
		}
		show_panel_references(core, panel)
	case '\r':
		if address, found := number_at_cursor(core, panel); found {
			core.offset = address
			show_in_disassembly(core)
		}
	case 'b':
		if config.rz_config_get_b(core.config, "cfg.debug") && panel_shows(panel, PANEL_DISASSEMBLY) {
			rz_core_debug_breakpoint_toggle(core, cursor_address(core))
		}
	case 'H':
		panel.cursor = panel.scroll_y
	}
	return true
}
