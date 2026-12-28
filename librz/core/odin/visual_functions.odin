// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The browser of the visual mode for functions and their variables.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", rodata)
help_actions := [?]cstring {
	" functions:", "", "Add, Modify, Delete, Xrefs Calls Vars",
	" variables:", "", "Add, Modify, Delete",
}

@(private = "file", rodata)
help_keys := [?]cstring {
	"j,k", "", "select next/prev item or scroll if tab pressed",
	"J,K", "", "scroll next/prev page \"\"",
	"f,F", "", "set/reset filter keyword",
	"h,q", "", "go back, quit",
	"p,P", "", "switch next/prev print mode",
	"v", "", "view selected function arguments and variables",
	"x,X", "", "see xrefs/refs to/from the selected function",
	"tab", "", "toggle disasm column selection (to scroll in code)",
	"!", "", "run 'afls' to sort all functions by address",
	".", "", "seek to current function address",
	":", "", "run rizin commands",
	"_", "", "hud mode. same as: s $(afl~...)",
	"enter", "", "enter function view (variables), xrefs",
}

@(private = "file", rodata)
sort_commands := [?]cstring{"aflsa", "aflss", "aflsb", "aflsn"}

// How many lines the preview scrolls with J and K
@(private = "file")
PREVIEW_PAGE :: 40

// Of the function in which the address is. It is nil if the index is not valid.
@(private = "file")
variable_at :: proc "contextless" (core: ^Core, addr: u64, index: c.int) -> ^arch.Analysis_Var {
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL)
	if function == nil || index < 0 || int(index) >= int(function.vars.v.len) {
		return nil
	}
	return pointers_of(&function.vars, ^arch.Analysis_Var)[index]
}

@(private = "file")
set_variable_type :: proc "contextless" (core: ^Core, addr: u64) {
	text: [218]u8
	begin_menu_prompt(core)
	defer end_menu_prompt(core)
	// The last line of the input counts although the result is negative
	read_menu_line(core, "New type: ", text[:])
	if text[0] == 0 {
		return
	}
	variable := variable_at(core, addr, visual_of(core).view.variable_option)
	if variable == nil {
		return
	}
	database := arch.rz_analysis_get_type_db(core.analysis)
	type := types.rz_type_parse_string_single(database.parser, cstring(raw_data(&text)), nil)
	if type != nil {
		arch.rz_analysis_var_set_type(variable, type, true)
	}
}

@(private = "file")
rename_selected :: proc "contextless" (core: ^Core, addr: u64) {
	view := visual_of(core).view
	is_variable := view.level == c.int(Function_Browser_Level.Variables)
	if is_variable {
		begin_menu_prompt(core)
	}
	defer end_menu_prompt(core)
	text: [218]u8
	read_menu_line(core, "New name: ", text[:])
	if text[0] == 0 {
		return
	}
	name := cstring(raw_data(&text))
	if !is_variable {
		rz_core_analysis_function_rename(core, addr, name)
	} else if variable := variable_at(core, addr, view.variable_option); variable != nil {
		arch.rz_analysis_var_rename(variable, name, true)
	}
}

@(private = "file")
add_variable :: proc "contextless" (core: ^Core) {
	libc.fprintf(libc.stderr, "Select variable source ('r'egister or 's'tack): ")
	source := cons.rz_cons_readchar(core.cons)
	prompts: [3]cstring = {"", "Variable Name: ", "Type of Variable (int32_t): "}
	switch source {
	case 'r':
		prompts[0] = "Source Register Name: "
	case 's':
		prompts[0] = "Stack Relative Delta: "
	case:
		return
	}
	answers: [len(prompts)][128]u8
	for prompt, i in prompts {
		begin_menu_prompt(core)
		read_menu_line(core, prompt, answers[i][:])
	}
	command := util.rz_str_newf(
		"afv%c %s %s %s",
		source,
		cstring(raw_data(&answers[0])),
		cstring(raw_data(&answers[1])),
		cstring(raw_data(&answers[2])),
	)
	util.rz_str_trim(([^]u8)(command))
	rz_core_cmd0(core, command)
	util.free(rawptr(command))
}

@(private = "file")
delete_function :: proc "contextless" (core: ^Core, addr: u64) {
	rz_core_analysis_undefine(core, addr)
	arch.rz_analysis_fcn_del_locs(core.analysis, addr)
	arch.rz_analysis_fcn_del(core.analysis, addr)
}

// Selects the function at the current offset if the list has it.
@(private = "file")
select_function_at_offset :: proc "contextless" (core: ^Core) {
	view := visual_of(core).view
	node := first_function_node(core)
	index: c.int
	for function in next_filtered_function(&node, view.inputing) {
		if function.addr == core.offset {
			view.option = index
		}
		index += 1
	}
}

// Keeps the selection in the list: functions can disappear at any time.
@(private = "file")
limit_function_selection :: proc "contextless" (core: ^Core) {
	view := visual_of(core).view
	node := first_function_node(core)
	count: c.int
	for _ in next_filtered_function(&node, view.inputing) {
		count += 1
	}
	view.option = clamp(view.option, 0, max(count - 1, 0))
}

@(private = "file")
edit_function_filter :: proc "contextless" (core: ^Core) {
	view := visual_of(core).view
	key := cons.rz_cons_readchar(core.cons)
	length := len(view.inputing)
	switch key {
	case -1, KEY_CTRL_D, '\r':
		view.is_inputing = false
		if length == 0 {
			reset_function_filter(view)
		}
	case KEY_BACKSPACE, '\b':
		if length > 0 {
			([^]u8)(view.inputing)[length - 1] = 0
		}
	case ' ' ..= '~':
		view.inputing = cstring(util.rz_str_appendch(([^]u8)(view.inputing), i8(key)))
	}
}

@(private = "file")
reset_function_filter :: proc "contextless" (view: ^Visual_View) {
	util.free(rawptr(view.inputing))
	view.inputing = nil
}

@(private = "file")
show_function_browser_help :: proc "contextless" (core: ^Core) {
	// The lists end with nil
	actions: [len(help_actions) + 1]cstring
	keys: [len(help_keys) + 1]cstring
	copy(actions[:], help_actions[:])
	copy(keys[:], help_keys[:])
	help := util.rz_strbuf_new("|Usage: vv\n")
	defer util.rz_strbuf_free(help)
	rz_core_visual_append_help(core, help, "Actions supported", raw_data(&actions))
	rz_core_visual_append_help(core, help, "Keys", raw_data(&keys))
	show_menu_help(core, cstring(util.rz_strbuf_get(help)))
}

// Shows the references to or from the selected function. The seek only changes if one of them is
// followed.
@(private = "file")
show_function_references :: proc "contextless" (core: ^Core, addr: u64, is_incoming: bool) {
	offset := core.offset
	rz_core_seek(core, addr, true)
	if rz_core_visual_xrefs(core, c.bool(is_incoming), true) == 0 && core.offset == addr {
		rz_core_seek(core, offset, true)
	}
}

// Runs commands with the selected function as current offset.
@(private = "file")
run_commands_at :: proc "contextless" (core: ^Core, addr: u64) {
	cons.rz_cons_show_cursor(core.cons, 1)
	offset := core.offset
	rz_core_seek(core, addr, false)
	for rz_core_visual_prompt(core) != 0 {}
	rz_core_seek(core, offset, false)
	cons.rz_cons_show_cursor(core.cons, 0)
}

@(private = "file")
scroll_preview :: proc "contextless" (view: ^Visual_View, key: c.int) {
	switch key {
	case 'j':
		view.delta += 1
	case 'k':
		view.delta = view.delta - 1 if view.delta > 0 else view.delta
	case 'J':
		view.delta += PREVIEW_PAGE
	case 'K':
		view.delta = max(view.delta - PREVIEW_PAGE, 0)
	}
}

@(private = "file")
move_function_selection :: proc "contextless" (core: ^Core, key: c.int) {
	view := visual_of(core).view
	if view.select_panel {
		scroll_preview(view, key)
		return
	}
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	page := max(rows - 5, 1)
	option := &view.option
	if view.level == c.int(Function_Browser_Level.Variables) {
		option = &view.variable_option
	}
	switch key {
	case 'j':
		view.delta = 0
		option^ += 1
	case 'k':
		view.delta = 0
		option^ = max(option^ - 1, 0)
	case 'J':
		view.option += page
	case 'K':
		view.option -= page
	}
}

@(private = "file")
handle_function_list_key :: proc "contextless" (core: ^Core, key: c.int, addr: u64) {
	view := visual_of(core).view
	switch key {
	case '=':
		view.hide_legend = !view.hide_legend
	case 'f':
		view.is_inputing = true
		if view.inputing == nil {
			view.inputing = util.rz_str_dup("")
		}
		view.option = 0
	case 'F':
		reset_function_filter(view)
	case 'a':
		delete_function(core, core.offset)
		rz_core_analysis_function_add(core, nil, core.offset, false)
	case '-':
		delete_function(core, addr)
	}
}

@(private = "file")
handle_variable_list_key :: proc "contextless" (core: ^Core, key: c.int, addr: u64) {
	switch key {
	case 'a':
		add_variable(core)
	case 't':
		set_variable_type(core, addr)
	}
}

// Handles the keys which do the same in all lists. The address is the one of the selected function. Returns whether
// the browser goes on.
@(private = "file")
handle_function_browser_key :: proc "contextless" (core: ^Core, key: c.int, addr: u64) -> bool {
	visual := visual_of(core)
	view := visual.view
	switch key {
	case '[', 'l':
		core.cons.show_vals = true
	case ']', 'h':
		core.cons.show_vals = false
	case '?':
		show_function_browser_help(core)
	case '\t':
		view.select_panel = !view.select_panel
		if !view.select_panel {
			view.delta = 0
		}
	case ':':
		run_commands_at(core, addr)
	case '/':
		rz_core_prompt_highlight(core)
	case 'r':
		rename_selected(core, addr)
	case '.':
		view.delta = 0
	case 'R':
		rz_core_theme_nextpal(core, .Next)
	case 'p':
		view.print_mode += 1
		view.delta = 0
	case 'P':
		view.print_mode = len(FUNCTION_PREVIEWS) - 1 if view.print_mode == 0 else view.print_mode - 1
		view.delta = 0
	case 'd':
		rz_core_visual_define(core, "", 0)
	case 'x':
		show_function_references(core, addr, true)
	case 'X':
		show_function_references(core, addr, false)
	case 's':
		rz_core_analysis_function_signature_editor(core, addr)
	case 'c':
		view.level = c.int(Function_Browser_Level.Calls)
	case 'v':
		view.level = c.int(Function_Browser_Level.Variables)
		view.variable_option = 0
	case 'b':
		view.level = c.int(Function_Browser_Level.Functions)
	case '_':
		rz_core_cmd0(core, "s $(afl~...)")
		select_function_at_offset(core)
	case '!':
		rz_core_cmd0(core, sort_commands[u32(visual.util.sort_mode) % len(sort_commands)])
		visual.util.sort_mode += 1
	case 'j', 'k', 'J', 'K':
		move_function_selection(core, key)
	case 'g':
		rz_core_visual_showcursor(core, 1)
		rz_core_visual_offset(core)
		select_function_at_offset(core)
		rz_core_visual_showcursor(core, 0)
	case 'G', ' ', '\r', '\n':
		rz_core_seek(core, addr, false)
		return false
	case 'Q', 'q':
		return leave_function_level(view)
	}
	return true
}

// Goes back to the list before. Returns false if there is none.
@(private = "file")
leave_function_level :: proc "contextless" (view: ^Visual_View) -> bool {
	if view.level == c.int(Function_Browser_Level.Functions) {
		return false
	}
	view.level -= 1
	return true
}

@(private = "file")
redraw_function_browser :: proc "c" (user: rawptr) {
	draw_function_browser((^Core)(user))
}

@(private = "file")
redraw_after_resize :: proc "c" (user: rawptr) {
	rz_core_task_enqueue_oneshot(&(^Core)(user).tasks, redraw_function_browser, user)
}

@(private = "file")
run_function_browser :: proc "contextless" (core: ^Core, input: cstring) {
	view := visual_of(core).view
	keys := string(input)
	for {
		limit_function_selection(core)
		addr := draw_function_browser(core)
		if view.level == c.int(Function_Browser_Level.Functions) && view.is_inputing {
			edit_function_filter(core)
			continue
		}
		key := next_menu_key(core, &keys)
		if is_end_of_input(key) {
			if !leave_function_level(view) {
				return
			}
			continue
		}
		key = cons.rz_cons_arrow_to_hjkl(core.cons, key)
		switch key {
		case ':', '/', 'a', 'r', 't', 'd', '-', 'x', 'X', 's', '_':
			// They can change the bytes, the analysis or the configuration.
			forget_function_preview(view)
		}
		#partial switch Function_Browser_Level(view.level) {
		case .Functions:
			handle_function_list_key(core, key, addr)
		case .Variables:
			handle_variable_list_key(core, key, addr)
		}
		if !handle_function_browser_key(core, key, addr) {
			return
		}
	}
}

// The keys come from the input before the user can type some.
rz_core_visual_analysis :: proc "contextless" (core: ^Core, input: cstring) {
	view := visual_of(core).view
	event_resize, event_data := core.cons.event_resize, core.cons.event_data
	// No event may run with the data of another one
	core.cons.event_resize = nil
	core.cons.event_data = core
	core.cons.event_resize = redraw_after_resize
	view.level = c.int(Function_Browser_Level.Functions)
	select_function_at_offset(core)

	shows_bytes := config.rz_config_get_i(core.config, "asm.bytes")
	config.rz_config_set_i(core.config, "asm.bytes", 0)
	run_function_browser(core, input)
	config.rz_config_set_i(core.config, "asm.bytes", shows_bytes)

	util.free(rawptr(view.output))
	view.output = nil
	view.level = c.int(Function_Browser_Level.Functions)
	core.cons.event_resize = nil
	core.cons.event_data = event_data
	core.cons.event_resize = event_resize
}
