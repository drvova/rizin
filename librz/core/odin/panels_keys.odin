// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The keys of the default mode, most of which the other modes also have.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

// rz_cons_readchar() returns it when the input ends.
@(private)
KEY_END_OF_INPUT :: -1

// Whether there is a function with basic blocks at the current address. Otherwise it says why not.
@(private = "file")
has_graph :: proc "contextless" (core: ^Core) -> bool {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function == nil {
		cons.rz_cons_message(core.cons, "Not in a function. Type 'df' to define it here")
		return false
	}
	if function.bbs.v.len < 1 {
		cons.rz_cons_message(core.cons, "No basic blocks in this function. You may want to use 'afb+'.")
		return false
	}
	return true
}

@(private = "file")
renew_canvas :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) {
	cons.rz_cons_canvas_free(tab.canvas)
	tab.canvas = create_panels_canvas(core)
}

@(private = "file")
show_visual_graph :: proc "contextless" (core: ^Core) {
	if !has_graph(core) {
		return
	}
	tab := panels_tab(core)
	cons.rz_cons_canvas_free(tab.canvas)
	tab.canvas = nil
	color := config.rz_config_get_i(core.config, "scr.color")
	rz_core_visual_graph(core, nil, nil, 1)
	config.rz_config_set_i(core.config, "scr.color", color)
	// The panels can have been started again from the graph
	renew_canvas(core, tab)
}

@(private)
show_panel_references :: proc "contextless" (core: ^Core, panel: ^Panel) {
	switch show_panels_status(core, "xrefs:x refs:X ") {
	case 'x':
		rz_core_visual_xrefs(core, true, false)
	case 'X':
		rz_core_visual_xrefs(core, false, false)
	}
	if panel_shows(panel, PANEL_DISASSEMBLY) {
		panel.model.address = core.offset
	} else {
		set_disassembly_address(core, core.offset)
	}
}

// Asks what to do with a mark, which is a key for an address.
@(private = "file")
handle_mark_command :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if !panel_shows(panel, PANEL_DISASSEMBLY) {
		return
	}
	switch show_panels_status(core, "Visual Mark  s:set -:remove ':use: ") {
	case 's':
		question := util.rz_str_newf(cons.CLEAR_LINE + "Set shortcut key for 0x%llx: ", core.offset)
		defer util.free(rawptr(question))
		rz_core_visual_mark(core, u8(show_panels_status(core, question)))
	case '-':
		cons.rz_cons_gotoxy(core.cons, 0, 0)
		if rz_core_visual_mark_dump(core) {
			cons.rz_cons_printf(core.cons, cons.CLEAR_LINE + "Remove a shortcut key from the list\n")
			cons.rz_cons_flush(core.cons)
			rz_core_visual_mark_del(core, u8(cons.rz_cons_readchar(core.cons)))
		}
	case '\'':
		cons.rz_cons_gotoxy(core.cons, 0, 0)
		if rz_core_visual_mark_dump(core) {
			cons.rz_cons_flush(core.cons)
			rz_core_visual_mark_seek(core, u8(cons.rz_cons_readchar(core.cons)))
			panel.model.address = core.offset
		}
	}
}

// The command which adds, edits (!) or deletes (-) a comment. It is released with free().
@(private = "file")
comment_command :: proc "contextless" (text: cstring) -> cstring {
	if text == "-" {
		return util.rz_str_dup("CC-")
	}
	first := ([^]u8)(text)[0]
	if first == '-' || first == '!' {
		return util.rz_str_newf("CC%c\"%s\"", c.int(first), text)
	}
	escaped := cstring(util.rz_str_replace(([^]u8)(util.rz_str_dup(text)), "\"", "\\\"", 1))
	defer util.free(rawptr(escaped))
	return util.rz_str_newf("CC \"%s\"", escaped)
}

@(private = "file")
change_comment :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if !panel_shows(panel, PANEL_DISASSEMBLY) {
		return
	}
	buffer: [4096]u8
	cons.rz_line_set_prompt(core.cons.line, "[Comment]> ")
	if cons.rz_cons_fgets(core.cons, &buffer[0], len(buffer), 0, nil) > 0 {
		offset := core.offset
		if core.print.cur_enabled {
			rz_core_seek_and_save(core, cursor_address(core), false)
		}
		command := comment_command(cstring(&buffer[0]))
		rz_core_cmd(core, command, 1)
		util.free(rawptr(command))
		if core.print.cur_enabled {
			rz_core_seek(core, offset, true)
		}
	}
	command := string(panel.model.command)
	for other in visible_panels(panels_tab(core)) {
		if panel_shows(other, command) {
			set_panel_output(other, nil)
		}
	}
}

// Runs a command. The console panel shows an alias, which collects the output.
@(private = "file")
run_console_command :: proc "contextless" (core: ^Core) {
	prompt := util.rz_str_newf("[0x%08llx] ", core.offset)
	defer util.free(rawptr(prompt))
	buffer: [128]u8
	command := read_panels_line(core, prompt, buffer[:])
	if util.str_is_empty(command) {
		return
	}
	if command == "clear" {
		cons.rz_cons_clear00(core.cons)
		return
	}
	output := rz_core_cmd_str(core, command)
	defer util.free(rawptr(output))
	if output == nil {
		return
	}
	old_text := rz_cmd_alias_get(core.rcmd, PANEL_CONSOLE, 1)
	text := util.rz_str_newf("%s%s %s\n%s\n", old_text if old_text != nil else "$", prompt, command, output)
	defer util.free(rawptr(text))
	rz_cmd_alias_set(core.rcmd, PANEL_CONSOLE, text, 1)
}

@(private = "file")
handle_console_key :: proc "contextless" (core: ^Core, panel: ^Panel, key: c.int) -> bool {
	if !panel_shows(panel, PANEL_CONSOLE) {
		return false
	}
	cons.rz_cons_switchbuf(core.cons, false)
	switch key {
	case 'i':
		run_console_command(core)
	case 'l':
		rz_cmd_alias_set(core.rcmd, PANEL_CONSOLE, "", 1)
	case:
		return false
	}
	return true
}

@(private = "file")
seek_to_program_counter :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if !panel_shows(panel, PANEL_DISASSEMBLY) {
		return
	}
	address := debug.rz_debug_reg_get(core.dbg, "PC")
	if address == 0 || address == max(u64) {
		address = util.rz_num_get(core.num, "entry0")
	}
	if address != 0 && address != max(u64) {
		rz_core_seek(core, address, true)
	}
	panel.model.address = core.offset
}

@(private = "file")
seek_to_next_match :: proc "contextless" (core: ^Core, panel: ^Panel, is_backward: bool) {
	if !panel_shows(panel, PANEL_DISASSEMBLY) {
		return
	}
	type := config.rz_config_get(core.config, "scr.nkey")
	if is_backward {
		rz_core_seek_prev(core, type, true)
	} else {
		rz_core_seek_next(core, type, true)
	}
	panel.model.address = core.offset
}

@(private = "file")
undo_or_redo_seek :: proc "contextless" (core: ^Core, panel: ^Panel, is_undo: bool) {
	if !panel_shows(panel, PANEL_DISASSEMBLY) {
		return
	}
	if is_undo {
		rz_core_visual_seek_animation_undo(core)
	} else {
		rz_core_visual_seek_animation_redo(core)
	}
	panel.model.address = core.offset
}

@(private = "file")
show_hud :: proc "contextless" (core: ^Core, panel: ^Panel) {
	rz_core_visual_hudstuff(core)
	if panel_shows(panel, PANEL_DISASSEMBLY) {
		panel.model.address = core.offset
	} else {
		update_first_disassembly(core)
	}
}

// Moves the contents by one panel.
@(private = "file")
rotate_panel_contents :: proc "contextless" (core: ^Core, is_backward: bool) {
	panels := visible_panels(panels_tab(core))
	last := len(panels) - 1
	if is_backward {
		model := panels[last].model
		for i := last; i > 0; i -= 1 {
			panels[i].model = panels[i - 1].model
		}
		panels[0].model = model
	} else {
		model := panels[0].model
		for i in 0 ..< last {
			panels[i].model = panels[i + 1].model
		}
		panels[last].model = model
	}
}

@(private = "file")
move_content_to_first_panel :: proc "contextless" (tab: ^Panels_Tab) {
	if tab.current > 0 {
		first, panel := tab.panels[0], current_panel(tab)
		first.model, panel.model = panel.model, first.model
		select_panel(tab, 0)
	}
}

@(private = "file")
rotate_colors :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) {
	color := c.int(config.rz_config_get_i(core.config, "scr.color")) + 1
	if color > 2 {
		color = 0
	}
	config.rz_config_set_i(core.config, "scr.color", u64(color))
	tab.canvas.color = color
	clear_panel_outputs(tab, keeps_console = true)
}

@(private = "file")
show_next_theme :: proc "contextless" (core: ^Core) {
	if config.rz_config_get_b(core.config, "scr.randpal") {
		cons.rz_cons_pal_random(core.cons)
	} else {
		rz_core_theme_nextpal(core, .Next)
	}
	clear_panels(core)
	draw_panels(core)
}

// Changes from the normal disassembly to pseudo code, ESIL and back.
@(private = "file")
rotate_disassembly_syntax :: proc "contextless" (core: ^Core) {
	is_pseudo := config.rz_config_get_b(core.config, "asm.pseudo")
	if is_pseudo || !config.rz_config_get_b(core.config, "asm.esil") {
		config.rz_config_toggle(core.config, "asm.pseudo")
	}
	if is_pseudo || config.rz_config_get_b(core.config, "asm.esil") {
		config.rz_config_toggle(core.config, "asm.esil")
	}
}

@(private = "file")
seek_to_highlight :: proc "contextless" (core: ^Core, panel: ^Panel) {
	if core.cons.highlight != nil {
		panel.model.address = evaluate(core, core.cons.highlight)
	}
}

@(private = "file")
step_panel :: proc "contextless" (core: ^Core, panel: ^Panel, is_over: bool) {
	if is_over {
		rz_core_debug_single_step_over(core)
	} else {
		rz_core_debug_single_step_in(core)
	}
	follow_current_address(core, panel)
}

// Runs the command of the key, or what it does without one.
@(private = "file")
handle_function_key :: proc "contextless" (core: ^Core, panel: ^Panel, key: c.int) {
	names := [?]cstring {
		"key.f1", "key.f2", "key.f3", "key.f4", "key.f5", "key.f6",
		"key.f7", "key.f8", "key.f9", "key.f10", "key.f11", "key.f12",
	}
	if command := config.rz_config_get(core.config, names[key - cons.KEY_F1]); !util.str_is_empty(command) {
		rz_core_cmd0(core, command)
		return
	}
	switch key {
	case cons.KEY_F2:
		if panel_shows(panel, PANEL_DISASSEMBLY) {
			rz_core_debug_breakpoint_toggle(core, core.offset)
		}
	case cons.KEY_F7:
		step_panel(core, panel, false)
	case cons.KEY_F8:
		step_panel(core, panel, true)
	case cons.KEY_F9:
		if panel_shows(panel, PANEL_DISASSEMBLY) {
			rz_core_debug_continue(core)
			panel.model.address = core.offset
		}
	}
}

// Moves the cursor if it is an offset, and scrolls otherwise.
@(private = "file")
handle_direction_key :: proc "contextless" (core: ^Core, panel: ^Panel, key: c.int) {
	PAGE_INSTRUCTIONS :: 4
	PAGE_BYTES :: 5
	if core.print.cur_enabled && !panel_has_line_cursor(panel) {
		switch key {
		case 'h':
			core.print.cur -= 1
		case 'j':
			move_cursor_forward(core, 1)
		case 'k':
			move_cursor_backward(core, 1)
		case 'l':
			core.print.cur += 1
		case 'H':
			core.print.cur -= PAGE_BYTES
		case 'J':
			move_cursor_forward(core, PAGE_INSTRUCTIONS)
		case 'K':
			move_cursor_backward(core, PAGE_INSTRUCTIONS)
		case 'L':
			core.print.cur += PAGE_BYTES
		}
		return
	}
	cons.rz_cons_switchbuf(core.cons, false)
	direction: Panel_Direction
	count: c.int = 1
	switch key {
	case 'h', 'H':
		direction = .Left
	case 'j', 'J':
		direction = .Down
	case 'k', 'K':
		direction = .Up
	case 'l', 'L':
		direction = .Right
	}
	switch key {
	case 'H', 'L':
		count = panel.position.w / 3
	case 'J', 'K':
		count = panel.position.h / 2 - 6
	}
	for _ in 0 ..< count {
		scroll_panel(core, panel, direction)
	}
}

// Seeks, steps and commands of the visual mode. Returns whether the key is one of them.
@(private = "file")
handle_visual_key :: proc "contextless" (core: ^Core, panel: ^Panel, key: c.int) -> bool {
	switch key {
	case 'u', 'U':
		undo_or_redo_seek(core, panel, key == 'u')
	case '.':
		seek_to_program_counter(core, panel)
	case 'n', 'N':
		seek_to_next_match(core, panel, key == 'N')
	case 'g':
		rz_core_visual_showcursor(core, 1)
		rz_core_visual_offset(core)
		rz_core_visual_showcursor(core, 0)
		panel.model.address = core.offset
	case 'G':
		seek_to_highlight(core, panel)
	case 's', 'S':
		step_panel(core, panel, key == 'S')
	case '$':
		address := cursor_address(core) if core.print.cur_enabled else core.offset
		rz_core_reg_set_by_role_or_name(core, "PC", address)
	case ' ', 'V':
		show_visual_graph(core)
	case ':':
		rz_core_visual_prompt_input(core)
		panel.model.address = core.offset
	case ';':
		change_comment(core, panel)
	case '/':
		rz_core_prompt_highlight(core)
	case '_':
		show_hud(core, panel)
	case '\\':
		rz_core_visual_hud(core)
	case 'A':
		has_cursor := core.print.cur_enabled
		rz_core_visual_asm(core, core.offset)
		core.print.cur_enabled = has_cursor
	case 'b':
		rz_core_visual_browse(core, nil)
	case 'd':
		rz_core_visual_define(core, "", 0)
	case 'M':
		handle_mark_command(core, panel)
	case 'r':
		rz_core_visual_toggle_hints(core)
	case 'x':
		show_panel_references(core, panel)
	case cons.KEY_F1 ..= cons.KEY_F12:
		handle_function_key(core, panel, key)
	case:
		return false
	}
	return true
}

// Changes what the current panel shows. Returns whether the key does that.
@(private = "file")
handle_content_key :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, panel: ^Panel, key: c.int) -> bool {
	switch key {
	case 'h', 'j', 'k', 'l', 'H', 'J', 'K', 'L':
		handle_direction_key(core, panel, key)
	case 'a':
		tab.updates_itself = confirm_in_panels(core, 'y', "Auto update On? (Y/n)")
	case 'c':
		toggle_panel_cursor(core)
	case 'C':
		rotate_colors(core, tab)
	case 'D':
		replace_panel_command(core, PANEL_DISASSEMBLY_TITLE, PANEL_DISASSEMBLY)
	case 'e':
		ask_for_panel_command(core)
	case 'f':
		add_panel_filter(core, panel)
	case 'F':
		remove_panel_filters(panel)
	case 'i', 'I':
		rotate_panel_command(core, panel, key == 'I')
	case 'O':
		rotate_disassembly_syntax(core)
	case 'R':
		show_next_theme(core)
	case '[', ']':
		change_panel_columns(core, panel, key == ']')
	case ')':
		toggle_emulation(core)
	case '&':
		toggle_panel_cache(panel)
	case '*':
		if has_graph(core) {
			renew_canvas(core, tab)
		}
	case:
		return false
	}
	return true
}

// Changes the arrangement of the panels, the mode or the tab.
@(private = "file")
handle_layout_key :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, panel: ^Panel, key: c.int) {
	root := visual_of(core).panels_root
	switch key {
	case 'p', 'P':
		rotate_panel_contents(core, key == 'P')
	case 'z':
		move_content_to_first_panel(tab)
	case 'W':
		move_panel_to_side(core)
	case 'X':
		delete_panel(tab, tab.current)
	case '|':
		split_panel(core, panel, .X, panel.model.title, panel.model.command)
	case '-':
		split_panel(core, panel, .Y, panel.model.title, panel.model.command)
	case '\t', 'Z':
		select_panel_in_order(core, key == 'Z')
	case '?':
		toggle_panels_help(core)
	case 'm':
		set_panels_mode(core, .Menu)
		close_all_menus(tab)
	case 'w':
		toggle_window_mode(core)
	case '\r':
		toggle_zoom_mode(core)
	case '"':
		cons.rz_cons_switchbuf(core.cons, false)
		show_panel_list(core, panel)
		panel.model.is_cached = false
	case 't':
		handle_tab_command(core)
	case 'T':
		if root.tabs.v.len > 1 {
			root.state = .Delete
		}
	case 'Q':
		root.state = .Quit
	case '!':
		root.from_visual = true
		root.state = .Delete
	case 'q', KEY_END_OF_INPUT:
		root.state = .Delete
	}
}

// Changes the state of the root when the tab ends.
@(private)
handle_panels_key :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, key: c.int) {
	panel := current_panel(tab)
	if tab.mode == .Menu {
		handle_menu_key(core, key)
		return
	}
	if core.print.cur_enabled && handle_cursor_key(core, key) ||
	   tab.mode == .Zoom && handle_zoom_key(core, key) ||
	   tab.mode == .Window && handle_window_key(core, key) {
		return
	}
	if '0' < key && key <= '9' && panel_shows(panel, PANEL_DISASSEMBLY) {
		rz_core_visual_jump(core, u8(key))
		panel.model.address = core.offset
		return
	}
	if handle_console_key(core, panel, key) || handle_visual_key(core, panel, key) {
		return
	}
	if !handle_content_key(core, tab, panel, key) {
		handle_layout_key(core, tab, panel, key)
	}
}
