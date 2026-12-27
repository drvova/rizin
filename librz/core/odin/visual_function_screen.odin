// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What the browser of the visual mode for functions shows: the list of functions, the variables of one or its
// description on the left side, and a preview of the function on the right side.
package rz_core

import "base:runtime"
import "core:c"
import "core:strings"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The value of the level in a Visual_View
@(private)
Function_Browser_Level :: enum c.int {
	Functions,
	Variables,
	Calls,
}

// The previews whose output depends on how far the user scrolled, and the ones with a graph
@(private = "file")
PREVIEW_DISASSEMBLY :: 1
@(private = "file")
PREVIEW_GRAPHS :: bit_set[0 ..< 6]{2, 3}

// The columns of the left side are this many less than the ones of the terminal, up to a maximum
@(private = "file")
PREVIEW_COLUMNS :: 50
@(private = "file")
MAX_LIST_COLUMNS :: 60

// How many entries are shown before the selected one
@(private = "file")
ENTRIES_BEFORE :: 5

@(private = "file", rodata)
function_keys := [?][2]cstring {
	{"(a)", "analyze "},
	{"(-)", "delete "},
	{"(x)", "xrefs to "},
	{"(X)", "xrefs from\n"},
	{"(r)", "rename "},
	{"(c)", "calls "},
	{"(d)", "define "},
	{"(:)", "shell "},
	{"(v)", "vars\n"},
	{"(j/k)", "next/prev "},
	{"(tab)", "column "},
	{"(_)", "hud "},
	{"(?)", "help\n"},
	{"(f/F)", "set/reset filter "},
	{"(s)", "function signature "},
	{"(q)", "quit\n"},
	{"(=)", "show/hide legend "},
	{"(h/l)", "short/full function name\n\n"},
}

@(private = "file", rodata)
variable_keys := [?][2]cstring {
	{"(a)", "add "},
	{"(x)", "xrefs "},
	{"(r)", "rename\n"},
	{"(t)", "type "},
	{"(g)", "go "},
	{"(-)", "delete\n"},
	{"(q)", "quit "},
	{"(s)", "signature\n\n"},
}

// Whether the name has all words of the filter, which can be nil.
@(private)
is_function_in_filter :: proc "contextless" (function: ^arch.Analysis_Function, filter: cstring) -> bool {
	context = runtime.default_context()
	rest := string(filter)
	for word in strings.split_iterator(&rest, " ") {
		if !strings.contains(string(function.name), word) {
			return false
		}
	}
	return true
}

// Returns the next function of the list which the filter allows.
@(private)
next_filtered_function :: proc "contextless" (
	node: ^^util.List_Node,
	filter: cstring,
) -> (
	function: ^arch.Analysis_Function,
	ok: bool,
) {
	for {
		function = next_list_value(node, ^arch.Analysis_Function) or_return
		if is_function_in_filter(function, filter) {
			return function, true
		}
	}
}

@(private)
first_function_node :: proc "contextless" (core: ^Core) -> ^util.List_Node {
	functions := arch.rz_analysis_function_list(core.analysis)
	return functions.head if functions != nil else nil
}

// The address of the selected function, or the current offset if there is none.
@(private = "file")
selected_function_address :: proc "contextless" (core: ^Core) -> u64 {
	view := visual_of(core).view
	node := first_function_node(core)
	index: c.int
	for function in next_filtered_function(&node, view.inputing) {
		if index == view.option {
			return function.addr
		}
		index += 1
	}
	return core.offset
}

@(private = "file")
print_function_line :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	is_selected: bool,
	columns, rows: c.int,
) {
	marker := c.int('>' if core.offset == function.addr else ' ')
	selection := c.int('*' if is_selected else ' ')
	size := arch.rz_analysis_function_realsize(function)
	line: cstring
	if config.rz_config_get_i(core.config, "scr.color") != 0 {
		palette := &core.cons.current.pal
		line = util.rz_str_newf(
			"%c%c %s0x%08llx" + MENU_COLOR_RESET + " %4lld %s%s" + MENU_COLOR_RESET,
			marker,
			selection,
			palette.offset,
			function.addr,
			size,
			palette.fname,
			function.name,
		)
	} else {
		line = util.rz_str_newf("%c%c 0x%08llx %4lld %s", marker, selection, function.addr, size, function.name)
	}
	if line == nil {
		return
	}
	defer util.free(rawptr(line))
	if !core.cons.show_vals {
		length := c.int(util.rz_str_ansi_len(line))
		short_line := util.rz_str_ansi_crop(
			line,
			0,
			0,
			u32(columns - 2 if length > columns else columns),
			u32(rows),
		)
		defer util.free(short_line)
		if c.int(util.rz_str_ansi_len(cstring(short_line))) < length {
			cons.rz_cons_printf(core.cons, "%s.." + MENU_COLOR_RESET + "\n", short_line)
			return
		}
	}
	cons.rz_cons_println(core.cons, line)
}

@(private = "file")
print_function_list :: proc "contextless" (core: ^Core, columns: c.int) {
	view := visual_of(core).view
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	// The title and the last line, the filter and the keys
	rows -= 2
	if view.inputing != nil {
		rows -= 2
	}
	if !view.hide_legend {
		rows -= 7
	}
	first := max(view.option - ENTRIES_BEFORE, 0)
	node := first_function_node(core)
	index: c.int
	for function in next_filtered_function(&node, view.inputing) {
		if index >= first {
			if index >= first + rows {
				print_text(core, "...\n")
				break
			}
			print_function_line(core, function, index == view.option, columns, rows)
		}
		index += 1
	}
}

@(private = "file")
print_variable_list :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function) {
	view := visual_of(core).view
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	// The lines which are not variables
	rows -= 8
	cons.rz_cons_newline(core.cons)

	variables := pointers_of(&function.vars, ^arch.Analysis_Var)
	view.variable_option = min(view.variable_option, c.int(len(variables)) - 1)
	first := max(view.variable_option - ENTRIES_BEFORE, 0)
	for index in first ..< c.int(len(variables)) {
		if index > first + rows {
			print_text(core, "...\n")
			break
		}
		variable := variables[index]
		type := types.rz_type_as_string(arch.rz_analysis_get_type_db(core.analysis), variable.type)
		cons.rz_cons_printf(
			core.cons,
			"%s%s %s %s @ ",
			cstring("* " if index == view.variable_option else "  "),
			cstring("arg" if arch.rz_analysis_var_is_arg(variable) else "var"),
			type,
			variable.name,
		)
		util.free(rawptr(type))
		storage := arch.rz_analysis_var_storage_to_string(core.analysis, variable, &variable.storage)
		cons.rz_cons_println(core.cons, storage)
		util.free(rawptr(storage))
	}
}

// Forgets the preview if the theme changed.
@(private = "file")
update_preview_theme :: proc "contextless" (core: ^Core) {
	view := visual_of(core).view
	theme := rz_core_theme_get(core)
	if view.theme != nil && theme != nil && view.theme == theme {
		return
	}
	forget_function_preview(view)
	util.free(rawptr(view.theme))
	view.theme = util.rz_str_dup(theme) if theme != nil else nil
}

// The next preview runs its command again.
@(private)
forget_function_preview :: proc "contextless" (view: ^Visual_View) {
	view.output_mode = -1
}

// Lets the preview begin at the node of the graph for the address: it can be far away from the origin.
@(private = "file")
scroll_to_entry_node :: proc "contextless" (core: ^Core, addr: u64, columns: c.int) {
	view := visual_of(core).view
	title: [32]u8
	util.snprintf(raw_data(&title), len(title), "0x%llx", addr)
	node := menu_graph_node(core.graph, cstring(raw_data(&title)))
	if node == nil {
		return
	}
	margin := max((columns - node.w) / 2, 0)
	view.output_x = max(node.x + core.graph.can.sx - margin, 0)
	view.output_y = max(node.y + core.graph.can.sy, 0)
}

// Runs the command of the preview if the last output is not the one for the address and the terminal. The columns are
// the ones of the preview.
@(private = "file")
update_preview :: proc "contextless" (core: ^Core, addr: u64, preview_columns: c.int) {
	view := visual_of(core).view
	update_preview_theme(core)
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	if view.output != nil &&
	   view.output_mode == view.print_mode &&
	   view.output_addr == addr &&
	   view.output_cols == columns &&
	   view.output_rows == rows {
		return
	}
	if view.print_mode < 0 || view.print_mode >= len(FUNCTION_PREVIEWS) {
		view.print_mode = 0
	}
	command := util.rz_str_newf("%s @ 0x%llx", FUNCTION_PREVIEWS[view.print_mode], addr)
	if command == nil {
		return
	}
	defer util.free(rawptr(command))
	util.free(rawptr(view.output))
	view.output = rz_core_cmd_str(core, command)
	view.output_mode = view.print_mode
	view.output_addr = addr
	view.output_cols = columns
	view.output_rows = rows
	view.output_x = 0
	view.output_y = 0
	if int(view.print_mode) in PREVIEW_GRAPHS {
		scroll_to_entry_node(core, addr, preview_columns)
	}
	view.column_lines = 0
	output := transmute([]u8)string(view.output)
	for character, i in output {
		if character == '\n' || i == len(output) - 1 {
			view.column_lines += 1
		}
	}
}

// Prints the part of the preview to which the user scrolled. The list has the columns on its left.
@(private = "file")
print_preview :: proc "contextless" (core: ^Core, list_columns: c.int) {
	view := visual_of(core).view
	is_listing := view.level <= c.int(Function_Browser_Level.Variables)
	addr := selected_function_address(core) if is_listing else core.offset
	if view.print_mode == PREVIEW_DISASSEMBLY {
		addr += u64(view.delta * 16)
	}
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows) - list_columns
	update_preview(core, addr, columns)
	if view.output == nil {
		return
	}
	x, y: c.int
	if view.print_mode != PREVIEW_DISASSEMBLY {
		x, y = view.output_x, view.output_y + c.int(view.delta)
	}
	// Two newlines are around the text
	text := util.rz_str_ansi_crop(view.output, u32(x), u32(y), u32(x + columns), u32(y + rows - 2))
	cons.rz_cons_printf(core.cons, "\n%s\n", text)
	util.free(text)
}

@(private = "file")
print_key_line :: proc "contextless" (core: ^Core, keys: [][2]cstring) {
	palette := &core.cons.current.pal
	has_color := core.cons.current.color_mode != 0
	for key in keys {
		cons.rz_cons_printf(
			core.cons,
			"%s%s %s%s%s",
			palette.args if has_color else "",
			key[0],
			palette.help if has_color else "",
			key[1],
			palette.reset if has_color else "",
		)
	}
}

@(private = "file")
print_functions_side :: proc "contextless" (core: ^Core, columns: c.int) {
	view := visual_of(core).view
	has_color := config.rz_config_get_i(core.config, "scr.color") != 0
	if has_color {
		cons.rz_cons_strcat(core.cons, core.cons.current.pal.prompt)
	}
	cons.rz_cons_printf(
		core.cons,
		"-- functions -----------------[ %s ]-->>" if view.select_panel else "-[ functions ]----------------- %s ---",
		FUNCTION_PREVIEWS[view.print_mode],
	)
	cons.rz_cons_strcat(core.cons, "\n" + MENU_COLOR_RESET if has_color else "\n")
	if !view.hide_legend {
		print_key_line(core, function_keys[:])
	}
	if view.inputing != nil {
		cons.rz_cons_printf(
			core.cons,
			"input keywords: %s\n\n" if view.is_inputing else "keywords: %s\n\n",
			view.inputing,
		)
	}
	print_function_list(core, columns)
}

@(private = "file")
print_variables_side :: proc "contextless" (core: ^Core, addr: u64) {
	has_color := config.rz_config_get_i(core.config, "scr.color") != 0
	if has_color {
		cons.rz_cons_strcat(core.cons, core.cons.current.pal.prompt)
	}
	cons.rz_cons_printf(core.cons, "-[ variables ]----- 0x%08llx\n", core.offset)
	if has_color {
		cons.rz_cons_strcat(core.cons, MENU_COLOR_RESET)
	}
	print_key_line(core, variable_keys[:])
	if function := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL); function != nil {
		print_variable_list(core, function)
	}
}

@(private = "file")
print_calls_side :: proc "contextless" (core: ^Core, columns: c.int) {
	has_color := config.rz_config_get_i(core.config, "scr.color") != 0
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	print_text(core, "Press 'q' to quit call refs\n")
	if has_color {
		cons.rz_cons_strcat(core.cons, core.cons.current.pal.prompt)
	}
	cons.rz_cons_printf(core.cons, "-[ calls ]----------------------- 0x%08llx (TODO)\n", core.offset)
	if has_color {
		cons.rz_cons_strcat(core.cons, "\n" + MENU_COLOR_RESET)
	}
	command: [32]u8
	util.snprintf(raw_data(&command), len(command), "afi @ 0x%08llx", core.offset)
	output := rz_core_cmd_str(core, cstring(raw_data(&command)))
	if output == nil {
		return
	}
	defer util.free(rawptr(output))
	if core.cons.show_vals {
		cons.rz_cons_printf(core.cons, "\n%s\n", output)
		return
	}
	text := util.rz_str_ansi_crop(output, 0, 0, u32(columns), u32(rows - 2))
	cons.rz_cons_printf(core.cons, "\n%s\n", text)
	util.free(text)
}

// Prints in the last corner how much of the preview is above the end of the screen.
@(private = "file")
print_preview_percentage :: proc "contextless" (core: ^Core) {
	view := visual_of(core).view
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	ratio := f32(1)
	if view.column_lines != 0 {
		shown := i64(view.output_y) + view.delta + i64(rows) - 2
		ratio = min(f32(shown) / f32(view.column_lines), 1)
	}
	text := util.rz_str_newf("%.1f%%", f64(ratio * 100))
	cons.rz_cons_gotoxy(core.cons, columns - c.int(len(text)) - 1, rows)
	print_text(core, text)
	util.free(rawptr(text))
}

// Returns the address of the function which the keys change.
@(private)
draw_function_browser :: proc "contextless" (core: ^Core) -> u64 {
	level := Function_Browser_Level(visual_of(core).view.level)
	columns := min(cons.rz_cons_get_size(core.cons, nil) - PREVIEW_COLUMNS, MAX_LIST_COLUMNS)
	cons.rz_cons_clear00(core.cons)
	print_preview(core, columns)
	if columns > 30 {
		cons.rz_cons_column(core.cons, columns)
	}
	addr := core.offset
	switch level {
	case .Functions:
		print_functions_side(core, columns)
		addr = selected_function_address(core)
	case .Variables:
		addr = selected_function_address(core)
		print_variables_side(core, addr)
	case .Calls:
		print_calls_side(core, columns)
	}
	print_preview_percentage(core)
	cons.rz_cons_show_cursor(core.cons, 0)
	cons.rz_cons_flush(core.cons)
	return addr
}
