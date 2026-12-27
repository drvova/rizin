// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode for the classes of the binary, with lists of the classes and of the methods and fields of one.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
HELP ::
	"\nVF: Visual Classes help:\n\n" +
	" q     - quit menu\n" +
	" j/k   - down/up keys\n" +
	" h/b   - go back\n" +
	" g/G   - go first/last item\n" +
	" i     - specify index\n" +
	" /     - grep mode\n" +
	" C     - toggle colors\n" +
	" f     - show class fields\n" +
	" m     - show class methods\n" +
	" l/' ' - accept current selection\n" +
	" p     - preview method disasm with less\n" +
	" :     - enter command\n"

// How many entries are shown before the selected one
@(private = "file")
ENTRIES_BEFORE :: 11

@(private = "file")
Class_List :: enum {
	Classes,
	Fields,
	Methods,
}

@(private = "file")
Class_Menu :: struct {
	core:           ^Core,
	// Of ^binary.Bin_Class
	classes:        ^util.Pointer_Vector,
	list:           Class_List,
	selected:       int,
	// The selected index in the list of classes while another one is shown
	selected_class: int,
	// The selected entries of the lists, nil if there is none at the index
	class:          ^binary.Bin_Class,
	field:          ^binary.Bin_Class_Field,
	method:         ^binary.Bin_Symbol,
	is_filtering:   bool,
	// The text which the names of the shown entries contain, nil to show all
	filter:         [^]u8,
}

@(private = "file")
is_class_entry_hidden :: proc "contextless" (menu: ^Class_Menu, index: int, name: cstring) -> bool {
	if menu.filter != nil {
		return util.rz_str_casestr(name, cstring(menu.filter)) == nil
	}
	return index < menu.selected - ENTRIES_BEFORE
}

@(private = "file")
print_class_entry :: proc "contextless" (menu: ^Class_Menu, index: int, addr: u64, flags, name: cstring) {
	console := menu.core.cons
	is_selected := index == menu.selected
	if config.rz_config_get_i(menu.core.config, "scr.color") == 0 {
		marker: cstring = ">>" if is_selected else "- "
		cons.rz_cons_printf(console, "%s %02d 0x%08llx %s %s\n", marker, c.int(index), addr, flags, name)
	} else if is_selected {
		cons.rz_cons_printf(
			console,
			MENU_COLOR_GREEN + ">>" + MENU_COLOR_RESET + " %02d " + MENU_COLOR_BLUE + "0x%08llx" +
			MENU_COLOR_YELLOW + " %s %s\n" + MENU_COLOR_RESET,
			c.int(index),
			addr,
			flags,
			name,
		)
	} else {
		cons.rz_cons_printf(
			console,
			"-  %02d %s0x%08llx" + MENU_COLOR_RESET + " %s %s\n",
			c.int(index),
			console.current.pal.offset,
			addr,
			flags,
			name,
		)
	}
}

@(private = "file")
print_classes :: proc "contextless" (menu: ^Class_Menu) {
	print_text(menu.core, "[hjkl_/Cfm]> classes:\n\n")
	menu.class = nil
	for class, i in pointers_of(menu.classes, ^binary.Bin_Class) {
		if is_class_entry_hidden(menu, i, class.name) {
			continue
		}
		print_class_entry(menu, i, class.addr, "", class.name)
		if i == menu.selected {
			menu.class = class
		}
	}
	if menu.class == nil {
		menu.selected = int(menu.classes.v.len) - 1
	}
}

@(private = "file")
print_class_fields :: proc "contextless" (menu: ^Class_Menu) {
	class := menu.class
	cons.rz_cons_printf(menu.core.cons, "[hjkl_/cFm]> fields of %s:\n\n", class.name)
	menu.field = nil
	node := class.fields.head if class.fields != nil else nil
	count := 0
	for field in next_list_value(&node, ^binary.Bin_Class_Field) {
		if !is_class_entry_hidden(menu, count, field.name) {
			print_class_entry(menu, count, field.vaddr, "", without_class_name(field.name, class.name))
			if count == menu.selected {
				menu.field = field
			}
		}
		count += 1
	}
	if menu.field == nil {
		menu.selected = count - 1
	}
}

@(private = "file")
without_class_name :: proc "contextless" (name, class_name: cstring) -> cstring {
	return cstring(([^]u8)(name)[len(class_name):]) if util.rz_str_startswith(name, class_name) else name
}

@(private = "file")
print_class_methods :: proc "contextless" (menu: ^Class_Menu) {
	class := menu.class
	cons.rz_cons_printf(menu.core.cons, "[hjkl_/cfM]> methods of %s\n\n", class.name)
	has_color := config.rz_config_get_i(menu.core.config, "scr.color") != 0
	menu.method = nil
	node := class.methods.head if class.methods != nil else nil
	count := 0
	for method in next_list_value(&node, ^binary.Bin_Symbol) {
		name := method.dname if method.dname != nil else method.name
		if !is_class_entry_hidden(menu, count, name) {
			flags := rz_core_bin_method_flags_str(method.method_flags, .Standard)
			print_class_entry(
				menu,
				count,
				method.vaddr,
				flags,
				without_class_name(name, class.name) if has_color else name,
			)
			util.free(rawptr(flags))
			if count == menu.selected {
				menu.method = method
			}
		}
		count += 1
	}
	if menu.method == nil {
		menu.selected = count - 1
	}
}

@(private = "file")
draw_class_menu :: proc "contextless" (menu: ^Class_Menu) {
	core := menu.core
	cons.rz_cons_clear00(core.cons)
	if menu.is_filtering {
		cons.rz_cons_printf(core.cons, "Grep: %s\n", text_or_empty(cstring(menu.filter)))
	}
	switch {
	case menu.list == .Classes:
		print_classes(menu)
	case menu.class == nil:
		menu.field = nil
		menu.method = nil
		libc.fprintf(libc.stderr, "No class selected.\n")
	case menu.list == .Fields:
		print_class_fields(menu)
	case:
		print_class_methods(menu)
	}
	cons.rz_cons_get_size(core.cons, nil)
	cons.rz_cons_visual_flush(core.cons)
}

@(private = "file")
stop_filtering :: proc "contextless" (menu: ^Class_Menu) {
	util.free(menu.filter)
	menu.filter = nil
	menu.is_filtering = false
}

@(private = "file")
edit_filter :: proc "contextless" (menu: ^Class_Menu, key: c.int) {
	switch key {
	case KEY_BACKSPACE:
		if menu.filter == nil {
			return
		}
		length := len(cstring(menu.filter))
		if length == 0 {
			stop_filtering(menu)
		} else {
			menu.filter[length - 1] = 0
		}
	case ' ', '\r', '\n':
		stop_filtering(menu)
	case:
		menu.filter = util.rz_str_appendch(menu.filter, i8(key))
	}
}

@(private = "file")
last_index :: proc "contextless" (menu: ^Class_Menu) -> int {
	if menu.list == .Classes {
		return int(menu.classes.v.len) - 1
	}
	if menu.class == nil {
		return 0
	}
	return list_length(menu.class.fields if menu.list == .Fields else menu.class.methods) - 1
}

@(private = "file")
ask_for_index :: proc "contextless" (menu: ^Class_Menu) {
	text := cons.rz_cons_prompt(menu.core.cons, "Index:", nil)
	if text != nil {
		menu.selected = int(libc.atoi(text))
		util.free(rawptr(text))
	}
}

@(private = "file")
show_method :: proc "contextless" (menu: ^Class_Menu) {
	if menu.list != .Methods || menu.method == nil {
		return
	}
	rz_core_seek(menu.core, menu.method.vaddr, true)
	rz_core_analysis_function_add(menu.core, nil, menu.core.offset, false)
	rz_core_cmd0(menu.core, "pdf~..")
}

// Opens the methods of a class or goes to the address of the entry. Returns whether the menu ends.
@(private = "file")
enter_class_entry :: proc "contextless" (menu: ^Class_Menu) -> bool {
	switch menu.list {
	case .Classes:
		if menu.class != nil {
			menu.selected_class = menu.selected
			menu.selected = 0
			menu.list = .Methods
		}
	case .Fields:
		if menu.field != nil {
			rz_core_seek(menu.core, menu.field.vaddr, true)
			return true
		}
	case .Methods:
		if menu.method != nil {
			rz_core_seek(menu.core, menu.method.vaddr, true)
			return true
		}
	}
	return false
}

@(private = "file")
find_classes :: proc "contextless" (core: ^Core) -> ^util.Pointer_Vector {
	classes := binary.rz_bin_object_get_classes(binary.rz_bin_cur_object(core.bin))
	if classes == nil || classes.v.len == 0 {
		cons.rz_cons_message(core.cons, "No Classes")
		return nil
	}
	return classes
}

// The command can close or load the binary again. Returns whether there still are classes.
@(private = "file")
run_class_command :: proc "contextless" (menu: ^Class_Menu) -> bool {
	run_menu_command(menu.core, .Logged)
	menu.classes = find_classes(menu.core)
	if menu.classes == nil {
		return false
	}
	if menu.class != nil && util.rz_pvector_contains(menu.classes, menu.class) == nil {
		menu.class = nil
		menu.list = .Classes
		menu.selected = 0
	}
	return true
}

@(private = "file")
Class_Menu_Result :: enum c.int {
	// The input ended or there are no classes
	Aborted  = 0,
	Finished = 1,
	Running,
}

@(private = "file")
handle_class_key :: proc "contextless" (menu: ^Class_Menu, key: c.int) -> Class_Menu_Result {
	switch key {
	case 'C':
		config.rz_config_toggle(menu.core.config, "scr.color")
	case '_':
		if rz_core_visual_hudclasses(menu.core) {
			return .Finished
		}
	case 'g':
		menu.selected = 0
	case 'G':
		menu.selected = last_index(menu)
	case 'i':
		ask_for_index(menu)
	case 'p':
		show_method(menu)
	case 'm':
		menu.list = .Methods
	case 'f':
		menu.list = .Fields
	case 'h', KEY_BACKSPACE, 'b', 'Q', 'c', 'q':
		if menu.list == .Classes {
			return .Finished
		}
		menu.list = .Classes
		menu.selected = menu.selected_class
	case '/':
		menu.is_filtering = true
	case 'l', ' ', '\r', '\n':
		if enter_class_entry(menu) {
			return .Finished
		}
	case '?':
		show_menu_help(menu.core, HELP)
	case ':':
		if !run_class_command(menu) {
			return .Aborted
		}
	case:
		move_menu_selection(&menu.selected, key, 10)
	}
	return .Running
}

@(export)
rz_core_visual_classes :: proc "c" (core: ^Core) -> c.int {
	menu := Class_Menu {
		core    = core,
		classes = find_classes(core),
	}
	if menu.classes == nil {
		return c.int(Class_Menu_Result.Aborted)
	}
	defer util.free(menu.filter)
	result := Class_Menu_Result.Running
	for result == .Running {
		draw_class_menu(&menu)
		key := cons.rz_cons_readchar(core.cons)
		if is_end_of_input(key) {
			result = .Aborted
		} else if menu.is_filtering {
			edit_filter(&menu, key)
		} else {
			result = handle_class_key(&menu, cons.rz_cons_arrow_to_hjkl(core.cons, key))
		}
	}
	return c.int(result)
}
