// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// Messages and questions in the first line of the panels.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
STATUS_FORMAT :: cons.CLEAR_LINE + "%s[Status] %s" + cons.ANSI_RESET

// Shows the message until a key is pressed, which is returned.
@(private)
show_panels_status :: proc "contextless" (core: ^Core, message: cstring) -> c.int {
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	cons.rz_cons_printf(core.cons, STATUS_FORMAT, core.cons.current.pal.graph_box2, message)
	cons.rz_cons_flush(core.cons)
	return cons.rz_cons_readchar(core.cons)
}

// The default is 'y' or 'n'.
@(private)
confirm_in_panels :: proc "contextless" (core: ^Core, default: c.int, question: cstring) -> bool {
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	cons.rz_cons_flush(core.cons)
	return bool(cons.rz_cons_yesno(core.cons, default, STATUS_FORMAT, core.cons.current.pal.graph_box2, question))
}

// The answer is released with free().
@(private)
ask_in_panels :: proc "contextless" (core: ^Core, question: cstring) -> cstring {
	prompt := util.rz_str_newf(STATUS_FORMAT, core.cons.current.pal.graph_box2, question)
	defer util.free(rawptr(prompt))
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	cons.rz_cons_flush(core.cons)
	return cons.rz_cons_input(core.cons, prompt)
}

// Asks for another command of the current panel.
@(private)
ask_for_panel_command :: proc "contextless" (core: ^Core) {
	command := ask_in_panels(core, "New command: ")
	defer util.free(rawptr(command))
	if !util.str_is_empty(command) {
		replace_panel_command(core, command, command)
	}
}

// Reads a line with the prompt into the buffer, which is empty if the input was cancelled.
@(private)
read_panels_line :: proc "contextless" (core: ^Core, prompt: cstring, buffer: []u8) -> cstring {
	cons.rz_line_set_prompt(core.cons.line, prompt)
	buffer[0] = 0
	cons.rz_cons_fgets(core.cons, raw_data(buffer), c.int(len(buffer)), 0, nil)
	return cstring(raw_data(buffer))
}

@(private)
Panels_History :: enum {
	Commands,
	Offsets,
	Files,
}

// Selects what the arrow keys show in the prompt.
@(private)
set_panels_history :: proc "contextless" (core: ^Core, history: Panels_History) {
	line := core.cons.line
	switch history {
	case .Commands:
		line.prompt_type = .Default
		cons.rz_line_set_hist_callback(line, cons.rz_line_hist_cmd_up, cons.rz_line_hist_cmd_down)
	case .Offsets:
		line.prompt_type = .Offset
		cons.rz_line_set_hist_callback(line, rz_line_hist_offset_up, rz_line_hist_offset_down)
	case .Files:
		line.prompt_type = .File
		cons.rz_line_set_hist_callback(line, show_older_file, show_newer_file)
	}
}

@(private = "file")
show_file_of_history :: proc "contextless" (line: ^cons.Line, files: ^util.List) {
	descriptor := (^io.Descriptor)(util.rz_list_get_n(files, files.length - u32(line.file_hist_index)))
	if descriptor != nil {
		buffer := &line.buffer
		util.rz_str_ncpy(&buffer.data[0], descriptor.name, len(buffer.data))
		buffer.length = c.int(util.strlen(cstring(&buffer.data[0])))
		buffer.index = buffer.length
	}
}

@(private = "file")
show_older_file :: proc "c" (line: ^cons.Line) -> c.int {
	files := util.rz_id_storage_list((^Core)(line.user).io.files)
	defer util.rz_list_free(files)
	if line.file_hist_index < 0 || line.file_hist_index >= c.int(files.length) {
		return 0
	}
	line.file_hist_index += 1
	show_file_of_history(line, files)
	return 1
}

@(private = "file")
show_newer_file :: proc "c" (line: ^cons.Line) -> c.int {
	files := util.rz_id_storage_list((^Core)(line.user).io.files)
	defer util.rz_list_free(files)
	if line.file_hist_index <= 0 || line.file_hist_index > c.int(files.length) {
		return 0
	}
	line.file_hist_index -= 1
	if line.file_hist_index == 0 {
		line.buffer.data[0] = 0
		line.buffer.index = 0
		line.buffer.length = 0
		return 0
	}
	show_file_of_history(line, files)
	return 1
}
