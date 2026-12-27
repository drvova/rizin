// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The actions of the menus.
package rz_core

import "core:c/libc"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// Has a build specific value
	rz_version_str :: proc(path: ^util.Path, program: cstring) -> cstring ---
}

// Inserts the panel with the name of the selected item.
@(private)
insert_selected_panel :: proc "contextless" (core: ^Core) {
	if !has_room_for_panel(core) {
		return
	}
	title := selected_menu_item(core).name
	command := panel_command(title)
	if command == nil {
		return
	}
	insert_side_panel(core, title, command)
	select_panel(panels_tab(core), 0)
	set_panels_mode(core, .Default)
}

// An item whose panel shows the output of a command with an argument.
@(private = "file")
Panel_Question :: struct {
	title:    cstring,
	question: cstring,
	format:   cstring,
}

@(private = "file", rodata)
PANEL_QUESTIONS := [?]Panel_Question {
	{"Open", "open file: ", "o %s"},
	{"Copy", "How many bytes? ", "y %s"},
	{"Write String", "insert string: ", "w %s"},
	{"Write Hex", "insert hexpairs: ", "wx %s"},
	{"Fill", "Fill with: ", "wb %s"},
	{"String (Whole Bin)", "search strings in the whole binary: ", "izzq~%s"},
	{"String (Data Sections)", "search string in data sections: ", "izq~%s"},
	{"ROP", "rop grep: ", "/R %s"},
	{"COP", "cop grep: ", "/C %s"},
	{"JOP", "jop grep: ", "/J %s"},
	{"Code", "search code: ", "/a %s"},
	{"Hexpairs", "search hexpairs: ", "/x %s"},
}

@(private)
insert_panel_with_answer :: proc "contextless" (core: ^Core) {
	if !has_room_for_panel(core) {
		return
	}
	title := selected_menu_item(core).name
	panel := insert_side_panel(core, title, "")
	for entry in PANEL_QUESTIONS {
		if entry.title != title {
			continue
		}
		answer := ask_in_panels(core, entry.question)
		defer util.free(rawptr(answer))
		output: cstring
		if answer != nil {
			util.free(rawptr(panel.model.command))
			panel.model.command = util.rz_str_newf(entry.format, answer)
			output = rz_core_cmd_str(core, panel.model.command)
		}
		set_panel_output(panel, output)
		break
	}
	select_panel(panels_tab(core), 0)
	set_panels_mode(core, .Default)
}

@(private)
open_file_in_panel :: proc "contextless" (core: ^Core) {
	set_panels_history(core, .Files)
	insert_panel_with_answer(core)
	set_panels_history(core, .Commands)
}

@(private = "file")
current_file :: proc "contextless" (core: ^Core) -> ^io.Descriptor {
	if core.io.descriptor == nil {
		show_panels_status(core, "No file is open.")
	}
	return core.io.descriptor
}

@(private)
reopen_writable :: proc "contextless" (core: ^Core) {
	if file := current_file(core); file != nil {
		rz_core_io_file_reopen(core, file.fd, file.perm | io.PERM_RW)
	}
}

@(private)
reopen_in_debugger :: proc "contextless" (core: ^Core) {
	if file := current_file(core); file != nil {
		rz_core_io_file_open(core, file.fd)
	}
}

@(private)
close_files :: proc "contextless" (core: ^Core) {
	rz_core_file_close_fd(core, -1)
	io.rz_io_close_all(core.io)
	binary.rz_bin_file_delete_all(core.bin)
	if core.files != nil {
		util.rz_list_purge(core.files)
	}
}

@(private)
quit_panels :: proc "contextless" (core: ^Core) {
	visual_of(core).panels_root.state = .Quit
}

@(private)
load_selected_layout :: proc "contextless" (core: ^Core) {
	if !rz_load_panels_layout(core, selected_menu_item(core).name) {
		create_default_panels(core)
	}
	select_panel(panels_tab(core), 0)
	set_panels_mode(core, .Default)
}

@(private)
load_default_layout :: proc "contextless" (core: ^Core) {
	create_default_panels(core)
	set_panels_mode(core, .Default)
}

@(private)
save_layout :: proc "contextless" (core: ^Core) {
	rz_save_panels_layout(core, nil)
	set_panels_mode(core, .Default)
	close_all_menus(panels_tab(core))
}

@(private)
delete_saved_layouts :: proc "contextless" (core: ^Core) {
	if confirm_in_panels(core, 'n', "Clear all the saved layouts?(y/n): ") && delete_panels_layout_files() {
		renew_saved_layouts(core)
	}
}

@(private)
paste_bytes :: proc "contextless" (core: ^Core) {
	rz_core_yank_paste(core, core.offset, 0)
}

@(private)
write_value :: proc "contextless" (core: ^Core) {
	answer := ask_in_panels(core, "insert number: ")
	if answer == nil {
		return
	}
	defer util.free(rawptr(answer))
	value := evaluate(core, answer)
	if core.num.nc.errors != 0 {
		report_error("Could not convert argument to number\n")
		return
	}
	rz_core_write_value_at(core, core.offset, value, 0)
}

@(private)
assemble :: proc "contextless" (core: ^Core) {
	rz_core_visual_asm(core, core.offset)
}

@(private = "file")
set_io_cache :: proc "contextless" (core: ^Core, is_enabled: bool, message: cstring) {
	config.rz_config_set_b(core.config, "io.cache", is_enabled)
	show_panels_status(core, message)
	set_panels_mode(core, .Default)
}

@(private)
enable_io_cache_option :: proc "contextless" (core: ^Core) {
	set_io_cache(core, true, "io.cache is on")
}

@(private)
disable_io_cache_option :: proc "contextless" (core: ^Core) {
	set_io_cache(core, false, "io.cache is off")
}

@(private)
load_selected_theme :: proc "contextless" (core: ^Core) {
	// The name of the current theme has a color
	name := util.rz_str_dup(selected_menu_item(core).name)
	defer util.free(rawptr(name))
	util.rz_str_ansi_filter(([^]u8)(name), nil, nil, -1)
	rz_core_theme_load(core, name)
	renew_menu_items(core, innermost_menu(panels_tab(core)))
}

// The item is the name of an option and its value. The result is released with free().
@(private = "file")
selected_option :: proc "contextless" (core: ^Core) -> cstring {
	name := util.rz_str_dup(selected_menu_item(core).name)
	util.rz_str_split(([^]u8)(name), ':')
	return name
}

@(private)
toggle_option :: proc "contextless" (core: ^Core) {
	name := selected_option(core)
	defer util.free(rawptr(name))
	config.rz_config_toggle(core.config, name)
	renew_menu_items(core, innermost_menu(panels_tab(core)))
}

@(private)
change_option :: proc "contextless" (core: ^Core) {
	name := selected_option(core)
	defer util.free(rawptr(name))
	value := ask_in_panels(core, "New value: ")
	defer util.free(rawptr(value))
	config.rz_config_set(core.config, name, value)
	renew_menu_items(core, innermost_menu(panels_tab(core)))
}

// Evaluates expressions until the answer is empty.
@(private)
calculate :: proc "contextless" (core: ^Core) {
	for {
		expression := ask_in_panels(core, "> ")
		defer util.free(rawptr(expression))
		if util.str_is_empty(expression) {
			return
		}
		rz_core_cmd_calculate_expr(core, expression, nil)
		cons.rz_cons_flush(core.cons)
	}
}

@(private)
run_prompt :: proc "contextless" (core: ^Core) {
	core.vmode = false
	rz_core_visual_prompt_input(core)
	core.vmode = true
}

@(private)
run_system_shell :: proc "contextless" (core: ^Core) {
	cons.rz_cons_set_raw(core.cons, false)
	cons.rz_cons_flush(core.cons)
	libc.system("$SHELL")
}

@(private)
continue_execution :: proc "contextless" (core: ^Core) {
	rz_core_debug_continue(core)
	cons.rz_cons_flush(core.cons)
}

@(private)
step_in :: proc "contextless" (core: ^Core) {
	rz_core_debug_single_step_in(core)
	show_in_disassembly(core)
}

@(private)
step_over :: proc "contextless" (core: ^Core) {
	rz_core_debug_single_step_over(core)
	show_in_disassembly(core)
}

@(private)
reload_file :: proc "contextless" (core: ^Core) {
	rz_core_file_reopen_debug(core, "")
	show_in_disassembly(core)
}

@(private)
toggle_breakpoint :: proc "contextless" (core: ^Core) {
	buffer: [128]u8
	set_panels_history(core, .Offsets)
	address := read_panels_line(core, "addr: ", buffer[:])
	set_panels_history(core, .Commands)
	rz_core_debug_breakpoint_toggle(core, evaluate(core, address))
}

@(private)
add_watchpoint :: proc "contextless" (core: ^Core) {
	address_buffer, permission_buffer: [128]u8
	address := read_panels_line(core, "addr: ", address_buffer[:])
	permissions := read_panels_line(core, "<r/w/rw>: ", permission_buffer[:])
	uses_hardware := config.rz_config_get_b(core.config, "dbg.hwbp")
	rz_core_debug_bp_add(core, evaluate(core, address), permissions, nil, uses_hardware, true)
}

@(private)
init_emulation :: proc "contextless" (core: ^Core) {
	rz_core_analysis_esil_init_mem(core, nil, max(u64), max(u32))
	rz_core_analysis_esil_init_regs(core)
}

@(private)
emulate_to_address :: proc "contextless" (core: ^Core) {
	target := ask_in_panels(core, "target addr: ")
	defer util.free(rawptr(target))
	rz_core_esil_step(core, evaluate(core, target), nil, nil, false)
}

@(private)
emulate_range :: proc "contextless" (core: ^Core) {
	start_text := ask_in_panels(core, "start addr: ")
	defer util.free(rawptr(start_text))
	question := util.rz_str_newf("start addr: %s end addr: ", text_or_empty(start_text))
	defer util.free(rawptr(question))
	end_text := ask_in_panels(core, question)
	defer util.free(rawptr(end_text))
	start, end := evaluate(core, start_text), evaluate(core, end_text)
	if start >= end {
		return
	}
	offset := core.offset
	core.offset = start
	init_emulation(core)
	rz_core_esil_step(core, end, nil, nil, false)
	core.offset = offset
}

@(private)
analyze_function :: proc "contextless" (core: ^Core) {
	rz_core_analysis_function_add(core, nil, core.offset, false)
}

@(private)
analyze_symbols :: proc "contextless" (core: ^Core) {
	rz_core_analysis_all(core)
}

// The analysis can use another debugger, the name is the one to return to.
@(private)
analyze_program :: proc "contextless" (core: ^Core) {
	debugger := util.rz_str_dup(core.dbg.cur.name if core.dbg.cur != nil else "esil")
	defer util.free(rawptr(debugger))
	rz_core_analysis_all(core)
	rz_core_analysis_everything(core, false, debugger)
}

@(private)
analyze_calls :: proc "contextless" (core: ^Core) {
	rz_core_analysis_calls(core, false)
}

@(private)
analyze_references :: proc "contextless" (core: ^Core) {
	rz_core_analysis_refs(core, 0)
}

@(private)
show_version :: proc "contextless" (core: ^Core) {
	version := rz_version_str(core.sys_path, nil)
	defer util.free(rawptr(version))
	cons.rz_cons_message(core.cons, version)
}

@(private)
show_fortune :: proc "contextless" (core: ^Core) {
	fortune := rz_core_fortune_get_random(core)
	defer util.free(rawptr(fortune))
	cons.rz_cons_message(core.cons, fortune)
}
