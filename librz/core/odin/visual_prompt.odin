// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The prompts of the visual mode: for commands, for an address and for the value of an option.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

// Asks for a line, which is empty if the user cancels the prompt.
@(private)
ask_in_visual_mode :: proc "contextless" (core: ^Core, prompt: cstring, answer: []u8) {
	answer[0] = 0
	cons.rz_line_set_prompt(core.cons.line, prompt)
	rz_core_visual_showcursor(core, 1)
	cons.rz_cons_fgets(core.cons, raw_data(answer), c.int(len(answer)), 0, nil)
	rz_core_visual_showcursor(core, 0)
}

@(private = "file")
Saved_View :: struct {
	offset:     u64,
	block_size: u32,
	cursor:     c.int,
	// The first selected byte, where the commands run
	selected:   u64,
}

// Makes the selection the current block.
@(private = "file")
seek_to_selection :: proc "contextless" (core: ^Core) -> Saved_View {
	p := core.print
	view := Saved_View {
		offset     = core.offset,
		block_size = core.blocksize,
	}
	if !p.cur_enabled {
		return view
	}
	view.cursor = p.cur
	first, count := visual_selection(p)
	view.selected = core.offset + u64(first)
	if p.ocur != -1 {
		rz_core_block_size(core, u32(count))
	}
	rz_core_seek(core, view.selected, true)
	p.cur = 0
	return view
}

// Goes back to the saved view, unless a command has changed the offset.
@(private = "file")
restore_view :: proc "contextless" (core: ^Core, view: Saved_View) {
	p := core.print
	cursor := view.cursor
	if core.offset != view.selected {
		is_visible :=
			bool(p.cur_enabled) &&
			p.screen_bounds > 1 &&
			core.offset >= view.offset &&
			core.offset < p.screen_bounds
		if !is_visible {
			reset_visual_cursor(p)
			return
		}
		cursor = c.int(core.offset - view.offset)
		p.ocur = -1
	}
	if p.cur_enabled {
		rz_core_seek(core, view.offset, true)
		rz_core_block_size(core, view.block_size)
		p.cur = cursor
	}
}

// Asks for commands and runs them until the line is empty.
@(export)
rz_core_visual_prompt_input :: proc "c" (core: ^Core) {
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	was_mouse_enabled := suspend_mouse(core)
	cons.rz_cons_gotoxy(core.cons, 0, rows)
	cons.rz_cons_reset_colors(core.cons)
	cons.rz_cons_show_cursor(core.cons, 1)
	core.vmode = false

	view := seek_to_selection(core)
	for rz_core_visual_prompt(core) != 0 {}
	restore_view(core, view)

	cons.rz_cons_show_cursor(core.cons, 0)
	core.vmode = true
	resume_mouse(core, was_mouse_enabled)
	cons.rz_cons_show_cursor(core.cons, 1)
}

// Asks for a command and runs it. Returns 0 if there was none.
@(export)
rz_core_visual_prompt :: proc "c" (core: ^Core) -> c.int {
	line := core.cons.line
	if content_mode(visual_of(core)) != .Debug {
		core.seltab = 0
	}
	cons.rz_line_set_prompt(line, cons.ANSI_RESET + ":> ")
	rz_core_visual_showcursor(core, 1)
	buffer: [1024]u8
	cons.rz_cons_fgets(core.cons, &buffer[0], len(buffer), 0, nil)
	command := cstring(&buffer[0])
	switch command {
	case "q":
		return 0
	case "":
		cons.rz_cons_clear00(core.cons)
		rz_core_visual_showcursor(core, 0)
		return 0
	}
	cons.rz_line_hist_add(line, command)
	rz_core_cmd(core, command, 0)
	cons.rz_cons_echo(core.cons, nil)
	cons.rz_cons_flush(core.cons)
	if config.rz_config_get_b(core.config, "cfg.debug") {
		rz_core_reg_update_flags(core)
	}
	return 1
}

@(private = "file")
show_seek_in_line :: proc "contextless" (line: ^cons.Line, step: c.int) -> c.int {
	core := (^Core)(line.user)
	item := rz_core_seek_peek(core, line.offset_hist_index + step)
	if item == nil {
		return 0
	}
	defer rz_core_seek_item_free(item)
	line.offset_hist_index += step
	text := rz_core_addr_get_flag_offset(core.flags, item.offset)
	if text == nil {
		text = cstring(util.rz_str_newf("0x%llx", item.offset))
	}
	if text == nil {
		return 0
	}
	defer util.free(rawptr(text))
	buffer := &line.buffer
	util.rz_str_ncpy(&buffer.data[0], text, len(buffer.data))
	buffer.length = c.int(len(cstring(&buffer.data[0])))
	buffer.index = buffer.length
	return 1
}

// Shows the previous offset of the seek history in the prompt.
@(export)
rz_line_hist_offset_up :: proc "c" (line: ^cons.Line) -> c.int {
	return show_seek_in_line(line, -1)
}

// Shows the next offset of the seek history in the prompt.
@(export)
rz_line_hist_offset_down :: proc "c" (line: ^cons.Line) -> c.int {
	return show_seek_in_line(line, 1)
}

// Asks for an address and seeks to it: g and G are the start and the end of the map, and an
// address behind a '.' replaces the last digits of the current one.
@(export)
rz_core_visual_offset :: proc "c" (core: ^Core) {
	line := core.cons.line
	line.prompt_type = .Offset
	cons.rz_line_set_hist_callback(line, rz_line_hist_offset_up, rz_line_hist_offset_down)
	defer {
		cons.rz_line_set_hist_callback(line, cons.rz_line_hist_cmd_up, cons.rz_line_hist_cmd_down)
		line.prompt_type = .Default
	}
	cons.rz_line_set_prompt(line, "[offset]> ")
	buffer: [255]u8
	if cons.rz_cons_fgets(core.cons, &buffer[0], len(buffer), 0, nil) <= 0 {
		return
	}
	text := cstring(&buffer[0])
	switch {
	case text == "g":
		seek_to_map_start(core)
	case text == "G":
		seek_to_map_end(core)
	case buffer[0] == '.':
		rz_core_seek_base(core, cstring(&buffer[1]), true)
	case:
		rz_core_seek_and_save(core, evaluate(core, text), true)
	}
	reset_visual_cursor(core.print)
}

// Returns the line which the user makes out of the value, or nil. The next prompt overwrites it.
@(private = "file")
edit_option :: proc "contextless" (core: ^Core, prompt, name: cstring) -> cstring {
	line := core.cons.line
	rz_core_visual_showcursor(core, 1)
	defer rz_core_visual_showcursor(core, 0)
	cons.rz_line_set_prompt(line, prompt)
	line.contents = cstring(util.rz_str_dup(config.rz_config_get(core.config, name)))
	defer {
		util.free(rawptr(line.contents))
		line.contents = nil
	}
	return cons.rz_line_readline(line)
}

@(private)
press_edit_top_command :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if command := edit_option(core, "cmd.vprompt> ", "cmd.vprompt"); command != nil {
		config.rz_config_set(core.config, "cmd.vprompt", command)
	}
}

@(private)
press_edit_column_command :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	command := edit_option(core, "cmd.cprompt> ", "cmd.cprompt")
	if command != nil && command == "|" {
		core.print.cur_enabled = true
		core.print.cur = 0
		command = "p=e $r-2"
	}
	config.rz_config_set(core.config, "cmd.cprompt", text_or_empty(command))
}

@(private)
press_compare_ranges :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	addr: [64]u8
	ask_in_visual_mode(core, "diff from: ", addr[:])
	config.rz_config_set(core.config, "diff.from", cstring(&addr[0]))
	ask_in_visual_mode(core, "diff to: ", addr[:])
	config.rz_config_set(core.config, "diff.to", cstring(&addr[0]))
}

@(private)
press_run_command :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_prompt_input(press.core)
}

@(private)
press_flag :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	was_mouse_enabled := suspend_mouse(core)
	cons.rz_line_set_prompt(core.cons.line, "flag name: ")
	rz_core_visual_showcursor(core, 1)
	name: [256]u8
	if cons.rz_cons_fgets(core.cons, &name[0], len(name), 0, nil) >= 0 {
		util.rz_str_trim(&name[0])
		edit_flag(core, name[:])
	}
	resume_mouse(core, was_mouse_enabled)
	rz_core_visual_showcursor(core, 0)
}

// Sets a flag at the selection. "-" removes the one at the cursor, "-name" another one, ".name"
// sets a label of the function and ".-name" removes it.
@(private = "file")
edit_flag :: proc "contextless" (core: ^Core, name: []u8) {
	first, count := visual_selection(core.print)
	addr := core.offset + u64(first)
	switch {
	case name[0] == 0:
	case name[0] == '-' && name[1] == 0:
		flag.rz_flag_unset_off(core.flags, core.offset + u64(core.print.cur))
	case name[0] == '-':
		flag.rz_flag_unset_name(core.flags, cstring(&name[1]))
	case name[0] == '.':
		edit_label(core, addr, name[1:])
	case:
		flag.rz_flag_set(core.flags, cstring(&name[0]), addr, u32(count))
	}
}

@(private = "file")
edit_label :: proc "contextless" (core: ^Core, addr: u64, name: []u8) {
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find function at 0x%08llx\n", addr)
		return
	}
	if name[0] == '-' {
		arch.rz_analysis_function_delete_label(function, cstring(&name[1]))
	} else {
		arch.rz_analysis_function_set_label(function, cstring(&name[0]), addr)
	}
}
