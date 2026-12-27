// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode for the classes which the analysis found.
package rz_core

import "core:c"
import arch "rz:arch/odin"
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
	" l/' ' - accept current selection\n" +
	" :     - enter command\n"

// How many entries are shown before the selected one
@(private = "file")
ENTRIES_BEFORE :: 11

@(private = "file")
print_class_details :: proc "contextless" (core: ^Core, name: cstring) {
	bases := arch.rz_analysis_class_base_get_all(core.analysis, name)
	tables := arch.rz_analysis_class_vtable_get_all(core.analysis, name)
	methods := arch.rz_analysis_class_method_get_all(core.analysis, name)
	defer {
		util.rz_vector_free(bases)
		util.rz_vector_free(tables)
		util.rz_vector_free(methods)
	}
	print_text(core, name)
	for base, i in vector_elements(bases, arch.Analysis_Base_Class) {
		print_text(core, ": " if i == 0 else ", ")
		print_text(core, base.class_name)
	}
	print_text(core, "\n")
	for table in vector_elements(tables, arch.Class_Vtable) {
		cons.rz_cons_printf(
			core.cons,
			"  %2s vtable 0x%llx @ +0x%llx size:+0x%llx\n",
			table.id,
			table.addr,
			table.offset,
			table.size,
		)
	}
	print_text(core, "\n")
	for method in vector_elements(methods, arch.Analysis_Method) {
		cons.rz_cons_printf(core.cons, "  %s @ 0x%llx", method.name, method.addr)
		if method.vtable_offset >= 0 {
			cons.rz_cons_printf(core.cons, " (vtable + 0x%llx)", u64(method.vtable_offset))
		}
		print_text(core, "\n")
	}
}

@(private = "file")
class_name_at :: proc "contextless" (classes: ^util.Pointer_Vector, index: int) -> cstring {
	return cstring(pointers_of(classes, ^util.SdbKv)[index].key)
}

@(private = "file")
print_analysis_classes :: proc "contextless" (core: ^Core, classes: ^util.Pointer_Vector, selected: int) {
	has_color := config.rz_config_get_i(core.config, "scr.color") != 0
	for i in max(selected - ENTRIES_BEFORE, 0) ..< int(classes.v.len) {
		name := class_name_at(classes, i)
		is_selected := i == selected
		if !has_color {
			cons.rz_cons_printf(core.cons, "%s %02d %s\n", cstring(">>" if is_selected else "- "), c.int(i), name)
			continue
		}
		cons.rz_cons_printf(
			core.cons,
			"%s" + MENU_COLOR_RESET + " %02d %s%s\n" + MENU_COLOR_RESET,
			cstring(MENU_COLOR_GREEN + ">>" if is_selected else "- "),
			c.int(i),
			cstring(MENU_COLOR_YELLOW if is_selected else ""),
			name,
		)
	}
}

@(private = "file")
draw_analysis_class_menu :: proc "contextless" (
	core: ^Core,
	classes: ^util.Pointer_Vector,
	selected: int,
	detailed_class: cstring,
) {
	cons.rz_cons_clear00(core.cons)
	print_text(core, "[hjkl_/Cfm]> analysis classes:\n\n")
	if detailed_class != nil {
		print_class_details(core, detailed_class)
	} else {
		print_analysis_classes(core, classes, selected)
	}
	cons.rz_cons_get_size(core.cons, nil)
	cons.rz_cons_visual_flush(core.cons)
}

@(export)
rz_core_visual_analysis_classes :: proc "c" (core: ^Core) -> c.int {
	classes := arch.rz_analysis_class_get_all(core.analysis, true)
	defer util.rz_pvector_free(classes)
	if classes == nil || classes.v.len == 0 {
		cons.rz_cons_message(core.cons, "No Classes")
		return 1
	}
	count := int(classes.v.len)
	selected := 0
	// The class whose details are shown, and its index
	detailed_class: cstring
	detailed_index := 0
	for {
		draw_analysis_class_menu(core, classes, selected, detailed_class)
		key := read_menu_key(core) or_break
		switch key {
		case 'C':
			config.rz_config_toggle(core.config, "scr.color")
		case 'J':
			selected = min(selected + 10, count - 1)
		case 'j':
			selected = (selected + 1) % count
		case 'k':
			selected = (selected + count - 1) % count
		case 'K':
			selected = max(selected - 10, 0)
		case 'g':
			selected = 0
		case 'G':
			selected = count - 1
		case 'h', KEY_BACKSPACE, 'b', 'Q', 'c', 'q':
			if detailed_class == nil {
				return 1
			}
			detailed_class = nil
			selected = detailed_index
		case 'l', ' ', '\r', '\n':
			if detailed_class == nil {
				detailed_class = class_name_at(classes, selected)
				detailed_index = selected
			}
		case '?':
			show_menu_help(core, HELP)
		case ':':
			run_menu_command(core, .Logged)
		}
	}
	return 1
}
