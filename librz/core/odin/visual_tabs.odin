// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The tabs of the visual mode, each with its own position and print mode.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The width which the line with the tabs is filled up to
@(private = "file")
TAB_LINE_WIDTH :: 79

@(private = "file")
select_format :: #force_inline proc "contextless" (formats: []cstring, index: c.int) -> cstring {
	return formats[int(abs(index)) % len(formats)]
}

@(private = "file")
restore_tab :: proc "contextless" (core: ^Core, tab: ^Visual_Tab) {
	rz_core_seek(core, tab.offset, true)
	visual := visual_of(core)
	visual.print_mode = tab.print_mode
	core.print.cur_enabled = tab.cursor_enabled
	core.print.cur = tab.cursor
	core.print.ocur = tab.other_cursor
	visual.disassembly_mode = tab.disassembly_mode
	visual.hexdump_mode = tab.hexdump_mode
	visual.print_format = tab.print_format
	visual.format_3 = tab.format_3
	visual.format_4 = tab.format_4
	visual.format_5 = tab.format_5
	rz_core_visual_applyDisMode(core, visual.disassembly_mode)
	rz_core_visual_applyHexMode(core, visual.hexdump_mode)
	config.rz_config_set_i(core.config, "asm.offset", u64(tab.asm_offset))
	config.rz_config_set_i(core.config, "asm.instr", u64(tab.asm_instr))
	config.rz_config_set_i(core.config, "asm.bytes", u64(tab.asm_bytes))
	config.rz_config_set_i(core.config, "asm.indent", u64(tab.asm_indent))
	config.rz_config_set_i(core.config, "asm.cmt.col", u64(tab.asm_cmt_col))
	config.rz_config_set_i(core.config, "hex.cols", u64(tab.columns))
	config.rz_config_set_i(core.config, "scr.dumpcols", u64(tab.dump_columns))
	visual_commands_single[.Hexdump] = select_format(VISUAL_HEXDUMP_FORMATS[:], visual.hexdump_mode)
	visual_commands_single[.Debug] = select_format(VISUAL_DEBUG_FORMATS[:], visual.format_3)
	visual_commands_single[.Overview] = select_format(VISUAL_OVERVIEW_FORMATS[:], visual.format_4)
	visual_commands_single[.Strings] = select_format(VISUAL_STRING_FORMATS[:], visual.format_5)
}

@(private = "file")
save_tab :: proc "contextless" (core: ^Core, tab: ^Visual_Tab) {
	visual := visual_of(core)
	tab.offset = core.offset
	tab.print_mode = visual.print_mode
	tab.asm_offset = c.int(config.rz_config_get_i(core.config, "asm.offset"))
	tab.asm_instr = c.int(config.rz_config_get_i(core.config, "asm.instr"))
	tab.asm_indent = c.int(config.rz_config_get_i(core.config, "asm.indent"))
	tab.asm_bytes = c.int(config.rz_config_get_i(core.config, "asm.bytes"))
	tab.asm_cmt_col = c.int(config.rz_config_get_i(core.config, "asm.cmt.col"))
	tab.cursor_enabled = core.print.cur_enabled
	tab.cursor = core.print.cur
	tab.other_cursor = core.print.ocur
	tab.columns = c.int(config.rz_config_get_i(core.config, "hex.cols"))
	tab.dump_columns = c.int(config.rz_config_get_i(core.config, "scr.dumpcols"))
	tab.disassembly_mode = visual.disassembly_mode
	tab.hexdump_mode = visual.hexdump_mode
	tab.print_format = visual.print_format
	tab.format_3 = visual.format_3
	tab.format_4 = visual.format_4
	tab.format_5 = visual.format_5
}

@(private = "file")
current_tab :: proc "contextless" (visual: ^Visual) -> ^Visual_Tab {
	return (^Visual_Tab)(util.rz_list_get_n(visual.tabs, u32(visual.tab)))
}

@(private = "file")
select_tab :: proc "contextless" (core: ^Core, index: c.int) {
	visual := visual_of(core)
	visual.tab = index
	if tab := current_tab(visual); tab != nil {
		restore_tab(core, tab)
	}
}

@(private)
visual_tab_count :: proc "contextless" (core: ^Core) -> c.int {
	tabs := visual_of(core).tabs
	return c.int(tabs.length) if tabs != nil else 0
}

// The command of a tab whose name starts with ':', or nil.
@(private)
visual_tab_command :: proc "contextless" (core: ^Core) -> cstring {
	visual := visual_of(core)
	if visual.tabs == nil {
		return nil
	}
	tab := current_tab(visual)
	return cstring(&tab.name[1]) if tab != nil && tab.name[0] == ':' else nil
}

// Appends a line with all tabs. Its colors are those of the palette and end with color.
@(private)
append_visual_tab_line :: proc "contextless" (core: ^Core, title: ^util.String_Buffer, color: cstring) {
	visual := visual_of(core)
	if visual_tab_count(core) == 0 || c.int(config.rz_config_get_i(core.config, "hex.cols")) < 4 {
		return
	}
	uses_color := c.int(config.rz_config_get_i(core.config, "scr.color")) > 0
	line: util.String_Buffer
	util.rz_strbuf_init(&line)
	defer util.rz_strbuf_fini(&line)
	if uses_color {
		util.rz_strbuf_appendf(&line, "%s-+__", color)
	} else {
		util.rz_strbuf_append(&line, "___")
	}
	number: c.int
	node := visual.tabs.head
	for tab in next_list_value(&node, ^Visual_Tab) {
		is_current := number == visual.tab
		number += 1
		name := cstring(&tab.name[0])
		has_name := tab.name[0] != 0
		switch {
		case uses_color && is_current:
			util.rz_strbuf_appendf(
				&line,
				cons.ANSI_WHITE + "_/ %s \\_%s",
				name if has_name else cstring("t="),
				color,
			)
		case uses_color:
			util.rz_strbuf_appendf(&line, "_%s(%d)_", name, number)
		case is_current:
			util.rz_strbuf_appendf(&line, "_/ %d:%s \\_", number, name if has_name else cstring("'="))
		case:
			util.rz_strbuf_appendf(&line, "_(t%d%s%s)__", number, cstring(":" if has_name else ""), name)
		}
	}
	width := util.rz_str_ansi_len(cstring(util.rz_strbuf_get(&line)))
	for _ in width ..< TAB_LINE_WIDTH {
		util.rz_strbuf_append(&line, "_")
	}
	util.rz_strbuf_append(&line, "\n" + cons.ANSI_RESET)
	util.rz_strbuf_append(title, cstring(util.rz_strbuf_get(&line)))
}

// Stores the state of the visual mode in the current tab.
@(private)
update_visual_tab :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	if visual.tabs == nil {
		return
	}
	if tab := current_tab(visual); tab != nil {
		save_tab(core, tab)
	}
}

@(private = "file")
append_tab :: proc "contextless" (core: ^Core) -> ^Visual_Tab {
	tab := new_zeroed(Visual_Tab)
	if tab != nil {
		save_tab(core, tab)
		util.rz_list_append(visual_of(core).tabs, tab)
	}
	return tab
}

// Adds a tab with the current state and selects it. The first call adds one for the old state as well.
@(private)
open_visual_tab :: proc "contextless" (core: ^Core) -> ^Visual_Tab {
	visual := visual_of(core)
	if visual.tabs == nil {
		visual.tabs = util.rz_list_newf(util.free)
		if visual.tabs == nil {
			return nil
		}
		visual.tab = 0
		if tab := append_tab(core); tab != nil {
			restore_tab(core, tab)
		}
	}
	visual.tab += 1
	tab := append_tab(core)
	if tab != nil {
		restore_tab(core, tab)
	}
	return tab
}

@(private)
select_visual_tab :: proc "contextless" (core: ^Core, index: c.int) {
	if index >= 0 && index < visual_tab_count(core) {
		select_tab(core, index)
	}
}

@(private)
select_next_visual_tab :: proc "contextless" (core: ^Core) {
	if count := visual_tab_count(core); count > 0 {
		next := visual_of(core).tab + 1
		select_tab(core, next if next < count else 0)
	}
}

@(private)
select_previous_visual_tab :: proc "contextless" (core: ^Core) {
	if count := visual_tab_count(core); count > 0 {
		current := visual_of(core).tab
		select_tab(core, count - 1 if current < 1 else current - 1)
	}
}

@(private)
ask_visual_tab_name :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	if visual.tabs == nil {
		return
	}
	name: [32]u8
	ask_in_visual_mode(core, "tab name: ", name[:])
	if tab := current_tab(visual); tab != nil {
		tab.name = name
	}
}

@(private)
close_visual_tab :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	if visual.tabs == nil {
		return
	}
	tab := current_tab(visual)
	if tab == nil {
		return
	}
	util.rz_list_delete_val(visual.tabs, tab)
	if visual.tabs.length > 0 {
		select_tab(core, max(visual.tab - 1, 0))
	} else {
		util.rz_list_free(visual.tabs)
		visual.tabs = nil
	}
}
