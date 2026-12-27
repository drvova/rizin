// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode for the configuration. It has a list of the spaces, which are the parts of the names
// before the first dot, and one of the variables of the selected space.
package rz_core

import "base:runtime"
import "core:c"
import "core:strings"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
HELP ::
	"\nVe: Visual Eval help:\n\n" +
	" q     - quit menu\n" +
	" j/k   - down/up keys\n" +
	" h/b   - go back\n" +
	" $     - same as %$ - show values of vars\n" +
	" e/' ' - edit/toggle current variable\n" +
	" E     - edit variable with 'cfg.editor' (vi?)\n" +
	" +/-   - increase/decrease numeric value (* and /, too)\n" +
	" :     - enter command\n"

@(private = "file")
PAGE :: 4

@(private = "file")
Config_Menu :: struct {
	core:           ^Core,
	shows_space:    bool,
	selected:       int,
	// The selected index in the list of spaces while the one of variables is shown
	selected_space: int,
	// How many entries are shown before and after the selected one
	distance:       int,
	// A copy of the first variable of the space, because commands can replace the configuration
	space_variable: cstring,
	// Belong to the configuration, only valid until the next command
	variable:       cstring,
	description:    cstring,
	// State of drawing a list
	count:          int,
	found_selected: bool,
	previous_space: string,
}

@(private = "file")
space_of_variable :: proc "contextless" (name: cstring) -> string {
	context = runtime.default_context()
	text := string(name)
	end := strings.index_byte(text, '.')
	return text if end < 0 else text[:end]
}

@(private = "file")
print_space :: proc "c" (entry: ^config.Entry, user: rawptr) -> c.bool {
	menu := (^Config_Menu)(user)
	name := config.rz_config_entry_get_name(entry)
	space := space_of_variable(name)
	if menu.count > 0 && space == menu.previous_space {
		return true
	}
	menu.previous_space = space
	is_selected := menu.count == menu.selected
	if is_selected {
		util.free(rawptr(menu.space_variable))
		menu.space_variable = util.rz_str_dup(name)
		menu.found_selected = true
	}
	if is_menu_entry_shown(menu.count, menu.selected, menu.distance) {
		cons.rz_cons_printf(
			menu.core.cons,
			" %c  %.*s\n",
			c.int('>' if is_selected else ' '),
			c.int(len(space)),
			raw_data(space),
		)
	}
	menu.count += 1
	return true
}

@(private = "file")
print_variable :: proc "c" (entry: ^config.Entry, user: rawptr) -> c.bool {
	menu := (^Config_Menu)(user)
	name := config.rz_config_entry_get_name(entry)
	if space_of_variable(name) != space_of_variable(menu.space_variable) {
		return true
	}
	is_selected := menu.count == menu.selected
	if is_selected {
		menu.variable = name
		menu.description = config.rz_config_entry_get_desc(entry)
		menu.found_selected = true
	}
	if is_menu_entry_shown(menu.count, menu.selected, menu.distance) {
		value := config.rz_config_get_as_string(menu.core.config, name)
		cons.rz_cons_printf(menu.core.cons, " %c  %s = %s\n", c.int('>' if is_selected else ' '), name, value)
		util.free(rawptr(value))
	}
	menu.count += 1
	return true
}

// Prints the values which the variable can have, on several lines if they are too long.
@(private = "file")
print_options :: proc "contextless" (core: ^Core, name: cstring) {
	options := config.rz_config_get_options(core.config, name)
	if util.rz_set_s_size(options) < 1 {
		return
	}
	iterator: util.Iterator
	if !util.rz_set_s_as_iter(options, &iterator) {
		return
	}
	defer util.rz_iterator_fini(&iterator)
	columns := cons.rz_cons_get_size(core.cons, nil)
	separator: cstring = " Options: "
	length := 0
	for {
		option := (^cstring)(util.rz_iterator_next(&iterator))
		if option == nil {
			break
		}
		cons.rz_cons_printf(core.cons, "%s%s", separator, option^)
		length += len(separator) + len(option^)
		separator = ", "
		if length + 5 >= int(columns) {
			cons.rz_cons_newline(core.cons)
			length = 0
		}
	}
	cons.rz_cons_newline(core.cons)
}

// Prints the list and selects its last entry if it is shorter than the selected index.
@(private = "file")
print_list :: proc "contextless" (menu: ^Config_Menu) {
	core := menu.core
	for {
		cons.rz_cons_clear00(core.cons)
		if menu.shows_space {
			cons.rz_cons_printf(core.cons, "[EvalSpace < Variables: %s]\n\n", menu.space_variable)
		} else {
			print_text(core, "[EvalSpace]\n\n")
		}
		menu.count = 0
		menu.found_selected = false
		menu.variable = nil
		config.rz_config_iterate_over(core.config, print_variable if menu.shows_space else print_space, menu)
		if menu.found_selected || menu.count == 0 {
			return
		}
		menu.selected = menu.count - 1
		cons.rz_cons_reset(core.cons)
	}
}

@(private = "file")
draw_config_menu :: proc "contextless" (menu: ^Config_Menu) {
	core := menu.core
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	menu.distance = int(rows / 4)
	print_list(menu)
	if !menu.shows_space {
		cons.rz_cons_printf(core.cons, "\n Sel: %s \n\n", menu.space_variable)
	} else if menu.variable != nil {
		cons.rz_cons_printf(core.cons, "\n Selected: %s (%s)\n", menu.variable, menu.description)
		print_options(core, menu.variable)
		cons.rz_cons_newline(core.cons)
	}
	if util.rz_str_startswith(menu.space_variable, "asm.") {
		rz_core_cmd(core, "pd $r", 0)
	}
	cons.rz_cons_visual_flush(core.cons)
}

@(private = "file")
add_to_variable :: proc "contextless" (menu: ^Config_Menu, difference: int) {
	settings := menu.core.config
	if !menu.shows_space ||
	   config.Type(config.rz_config_get_flags(settings, menu.variable) & config.TYPE_MASK) != .Integer {
		return
	}
	value := config.rz_config_get_i(settings, menu.variable)
	config.rz_config_set_i(settings, menu.variable, value + u64(difference))
}

@(private = "file")
edit_variable :: proc "contextless" (core: ^Core, name: cstring, uses_editor: bool) {
	flags := config.rz_config_get_flags(core.config, name)
	if flags == 0 {
		return
	}
	if config.Type(flags & config.TYPE_MASK) == .Boolean {
		config.rz_config_toggle_bool(core.config, name)
		return
	}
	value := config.rz_config_get_as_string(core.config, name)
	defer util.free(rawptr(value))
	if uses_editor {
		text := rz_core_editor(core, nil, value)
		defer util.free(rawptr(text))
		if text != nil {
			config.rz_config_set_any(core.config, name, text)
		}
		return
	}
	cons.rz_cons_printf(core.cons, "New value (old=%s): \n", value)
	cons.rz_cons_show_cursor(core.cons, 1)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_set_raw(core.cons, false)
	text: [1024]u8
	length := read_menu_line(core, ":> ", text[:])
	end_menu_prompt(core)
	if length >= 0 {
		config.rz_config_set_any(core.config, name, cstring(raw_data(&text)))
	}
}

@(private = "file")
run_config_command :: proc "contextless" (core: ^Core) {
	begin_menu_prompt(core)
	command := cons.rz_cons_prompt(core.cons, ":> ", nil)
	if command != nil {
		rz_core_cmd(core, command, 1)
		util.free(rawptr(command))
	}
	end_menu_prompt(core)
	cons.rz_cons_any_key(core.cons, nil)
	cons.rz_cons_clear00(core.cons)
}

rz_core_visual_config :: proc "contextless" (core: ^Core) {
	menu := Config_Menu {
		core = core,
	}
	defer util.free(rawptr(menu.space_variable))
	for {
		draw_config_menu(&menu)
		key := read_menu_key(core) or_break
		switch key {
		case 'h', 'b':
			menu.shows_space = false
			menu.selected = menu.selected_space
		case 'Q', 'q':
			if !menu.shows_space {
				return
			}
			menu.shows_space = false
			menu.selected = menu.selected_space
		case '_':
			rz_core_visual_config_hud(core)
		case '$':
			rz_list_rizin_vars_handler(core, 0, nil)
			cons.rz_cons_any_key(core.cons, nil)
		case '*', '+':
			add_to_variable(&menu, 1)
		case '/', '-':
			add_to_variable(&menu, -1)
		case 'l', 'E', 'e', ' ', '\r', '\n':
			if menu.shows_space {
				edit_variable(core, menu.variable, key == 'E')
			} else {
				menu.shows_space = true
				menu.selected_space = menu.selected
				menu.selected = 0
			}
		case '?':
			show_menu_help(core, HELP)
		case ':':
			run_config_command(core)
		case:
			move_menu_selection(&menu.selected, key, PAGE)
		}
	}
}
