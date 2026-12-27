// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode for flags. It has a list of the flag spaces and one of the flags of the selected space.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
HELP ::
	"\nVF: Visual Flags help:\n\n" +
	" q     - quit menu\n" +
	" j/k   - line down/up keys\n" +
	" J/K   - page down/up keys\n" +
	" h/b   - go back\n" +
	" C     - toggle colors\n" +
	" l/' ' - accept current selection\n" +
	" a/d/e - add/delete/edit flag\n" +
	" +/-   - increase/decrease block size\n" +
	" o     - sort flags by offset\n" +
	" r/R   - rename flag / Rename function\n" +
	" n     - sort flags by name\n" +
	" p/P   - rotate print format\n" +
	" _     - hud for flags and comments\n" +
	" :     - enter command\n"

// How many entries are shown before and after the selected one
@(private = "file")
DISTANCE :: 7

@(private = "file")
Flag_Preview :: enum {
	Hexdump,
	Disassembly,
	Text,
	Flags_At_Address,
}

@(private = "file")
Flag_Order :: enum {
	Unsorted,
	Name,
	Offset,
}

@(private = "file")
Flag_Menu :: struct {
	core:           ^Core,
	shows_flags:    bool,
	selected:       int,
	// The selected index in the list of spaces while the one of flags is shown
	selected_space: int,
	// The name of the selected space, or ALL_SPACES
	space:          cstring,
	// The name of the selected flag, nil in the list of spaces and in an empty one
	flag:           cstring,
	// It can be out of range after changes in the list of spaces
	preview:        int,
	order:          Flag_Order,
}

@(private = "file")
compare_flag_names :: proc "c" (a, b, _: rawptr) -> c.int {
	return util.strcmp((^flag.Flag_Item)(a).name, (^flag.Flag_Item)(b).name)
}

@(private = "file")
compare_flag_offsets :: proc "c" (a, b, _: rawptr) -> c.int {
	first, second := (^flag.Flag_Item)(a).offset, (^flag.Flag_Item)(b).offset
	return c.int(first > second) - c.int(first < second)
}

@(private = "file")
print_flag :: proc "contextless" (core: ^Core, item: ^flag.Flag_Item, index: int, is_selected: bool) {
	is_inverted := is_selected && config.rz_config_get_i(core.config, "scr.color") != 0
	if is_inverted {
		print_text(core, MENU_COLOR_INVERT)
	}
	cons.rz_cons_printf(
		core.cons,
		" %c  %03d 0x%08llx %4lld %s\n",
		c.int('>' if is_selected else ' '),
		c.int(index),
		item.offset,
		item.size,
		item.name,
	)
	if is_inverted {
		print_text(core, MENU_COLOR_RESET)
	}
}

// Selects the last entry if the list is shorter than the selected index.
@(private = "file")
limit_selection :: proc "contextless" (menu: ^Flag_Menu, count: int) {
	if count > 0 {
		menu.selected = min(menu.selected, count - 1)
	}
}

@(private = "file")
print_flags :: proc "contextless" (menu: ^Flag_Menu) {
	core := menu.core
	flags := flag.rz_flag_all_list(core.flags, true)
	defer util.rz_list_free(flags)
	switch menu.order {
	case .Name:
		util.rz_list_sort(flags, compare_flag_names, nil)
	case .Offset:
		util.rz_list_sort(flags, compare_flag_offsets, nil)
	case .Unsorted:
	}
	limit_selection(menu, list_length(flags))
	node := flags.head if flags != nil else nil
	index := 0
	for item in next_list_value(&node, ^flag.Flag_Item) {
		is_selected := index == menu.selected
		if is_selected {
			menu.flag = item.name
		}
		if is_menu_entry_shown(index, menu.selected, DISTANCE) {
			print_flag(core, item, index, is_selected)
		}
		index += 1
	}
}

@(private = "file")
print_preview :: proc "contextless" (menu: ^Flag_Menu) {
	core := menu.core
	if menu.flag == nil {
		print_text(core, "(no flags)\n")
		return
	}
	cons.rz_cons_printf(core.cons, "\n Selected: %s\n\n", menu.flag)
	if menu.preview >= len(Flag_Preview) {
		menu.preview = 0
	}
	// The terminal cuts what does not fit
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	switch Flag_Preview(menu.preview) {
	case .Hexdump:
		visual_of(core).print_mode = .Hexdump
		rz_core_cmdf(core, "px %d @ %s @!64", rows * 16, menu.flag)
	case .Disassembly:
		visual_of(core).print_mode = .Disassembly
		rz_core_cmdf(core, "pd %d @ %s @!64", rows, menu.flag)
	case .Text:
		visual_of(core).print_mode = MENU_TEXT_PREVIEW
		rz_core_cmdf(core, "ps @ %s @!64", menu.flag)
	case .Flags_At_Address:
		rz_core_cmd0(core, "fl=")
	}
}

@(private = "file")
print_space_entry :: proc "contextless" (menu: ^Flag_Menu, index: int, name: cstring, is_current: bool) {
	is_selected := index == menu.selected
	if is_selected {
		menu.space = name
	}
	// The entry for all spaces is always shown
	if name == util.ALL_SPACES || is_menu_entry_shown(index, menu.selected, DISTANCE) {
		cons.rz_cons_printf(
			menu.core.cons,
			" %c %c %s\n",
			c.int('>' if is_selected else ' '),
			c.int('*' if is_current else ' '),
			name,
		)
	}
}

@(private = "file")
print_spaces :: proc "contextless" (menu: ^Flag_Menu) {
	spaces := &menu.core.flags.spaces
	print_text(menu.core, "Flag spaces:\n\n")
	count := 1
	iterator := util.rz_rbtree_first(spaces.spaces)
	for iterator.length > 0 {
		util.rz_rbtree_iter_next(&iterator)
		count += 1
	}
	limit_selection(menu, count)
	index := 0
	iterator = util.rz_rbtree_first(spaces.spaces)
	for iterator.length > 0 {
		space := container_of(iterator.path[iterator.length - 1], util.Space, "rb")
		util.rz_rbtree_iter_next(&iterator)
		print_space_entry(menu, index, space.name, space == spaces.current)
		index += 1
	}
	print_space_entry(menu, index, util.ALL_SPACES, spaces.current == nil)
}

@(private = "file")
draw_flag_menu :: proc "contextless" (menu: ^Flag_Menu) {
	core := menu.core
	cons.rz_cons_clear00(core.cons)
	menu.flag = nil
	if menu.shows_flags {
		cons.rz_cons_printf(
			core.cons,
			"Flags in flagspace '%s'. Press '?' for help.\n\n",
			util.selected_name(&core.flags.spaces),
		)
		print_flags(menu)
		print_preview(menu)
	} else {
		print_spaces(menu)
	}
	cons.rz_cons_visual_flush(core.cons)
}

@(private = "file")
add_entry :: proc "contextless" (menu: ^Flag_Menu) {
	core := menu.core
	text: [1024]u8
	cons.rz_cons_show_cursor(core.cons, 1)
	if read_menu_line(core, "add flag: " if menu.shows_flags else "add flagspace: ", text[:]) <= 0 {
		return
	}
	if menu.shows_flags {
		rz_core_cmdf(core, "f %s", cstring(raw_data(&text)))
	} else {
		util.rz_spaces_set(&core.flags.spaces, cstring(raw_data(&text)))
	}
	end_menu_prompt(core)
}

@(private = "file")
rename_flag :: proc "contextless" (menu: ^Flag_Menu) {
	if menu.flag == nil {
		return
	}
	text: [1024]u8
	begin_menu_prompt(menu.core)
	libc.fprintf(libc.stderr, "Rename flag '%s' as:\n", menu.flag)
	if read_menu_line(menu.core, ":> ", text[:]) > 0 {
		rz_core_cmdf(menu.core, "fr %s %s", menu.flag, cstring(raw_data(&text)))
	}
	end_menu_prompt(menu.core)
}

// Creates a function with the name at the selected flag, or renames the one which is there.
@(private = "file")
name_function :: proc "contextless" (menu: ^Flag_Menu) {
	if menu.flag == nil {
		return
	}
	text: [1024]u8
	begin_menu_prompt(menu.core)
	libc.fprintf(libc.stderr, "Rename function '%s' as:\n", menu.flag)
	if read_menu_line(menu.core, ":> ", text[:]) > 0 {
		addr := evaluate(menu.core, menu.flag)
		rz_core_analysis_function_add(menu.core, cstring(raw_data(&text)), addr, true)
	}
	end_menu_prompt(menu.core)
}

// Moves the selected flag, whose size becomes 1, or changes the block size in the list of spaces.
@(private = "file")
shift_flag_or_resize :: proc "contextless" (menu: ^Flag_Menu, distance: int) {
	core := menu.core
	if !menu.shows_flags {
		rz_core_block_size(core, core.blocksize + u32(distance))
		return
	}
	item := flag.rz_flag_get(core.flags, menu.flag) if menu.flag != nil else nil
	if item != nil {
		flag.rz_flag_set_if_free(core.flags, menu.flag, item.offset + u64(distance), 1)
	}
}

// Returns whether the menu ends.
@(private = "file")
leave_flag_list :: proc "contextless" (menu: ^Flag_Menu) -> bool {
	if !menu.shows_flags {
		return true
	}
	menu.shows_flags = false
	menu.selected = menu.selected_space
	spaces := &menu.core.flags.spaces
	util.rz_spaces_set(spaces, nil)
	return spaces.spaces == nil
}

// Goes to the flag or opens the space. Returns whether the menu ends.
@(private = "file")
enter_selected :: proc "contextless" (menu: ^Flag_Menu) -> bool {
	core := menu.core
	if !menu.shows_flags {
		util.rz_spaces_set(&core.flags.spaces, menu.space)
		menu.shows_flags = true
		menu.selected_space = menu.selected
		menu.selected = 0
		return false
	}
	if menu.flag == nil {
		return false
	}
	rz_core_seek_and_save(core, evaluate(core, menu.flag), true)
	return true
}

// Returns whether the menu ends.
@(private = "file")
handle_flag_key :: proc "contextless" (menu: ^Flag_Menu, key: c.int) -> bool {
	core := menu.core
	switch key {
	case 'C':
		config.rz_config_toggle(core.config, "scr.color")
	case '_':
		return bool(rz_core_visual_hudstuff(core))
	case 'o':
		menu.order = .Offset
	case 'n':
		menu.order = .Name
	case 'h', 'b', 'Q', 'q':
		return leave_flag_list(menu)
	case 'a':
		add_entry(menu)
	case 'd':
		if menu.flag != nil {
			flag.rz_flag_unset_name(core.flags, menu.flag)
		}
	case 'e':
		libc.fprintf(libc.stderr, "TODO\n")
		util.rz_sys_sleep(1)
	case '*':
		rz_core_block_size(core, core.blocksize + 16)
	case '/':
		rz_core_block_size(core, core.blocksize - 16)
	case '+':
		shift_flag_or_resize(menu, 1)
	case '-':
		shift_flag_or_resize(menu, -1)
	case 'r':
		rename_flag(menu)
	case 'R':
		name_function(menu)
	case 'P':
		menu.preview = menu.preview - 1 if menu.preview > 0 else len(Flag_Preview) - 1
	case 'p':
		menu.preview += 1
	case 'l', ' ', '\r', '\n':
		return enter_selected(menu)
	case '?':
		show_menu_help(core, HELP)
	case ':':
		run_menu_command(core, .Unlogged)
	case:
		move_menu_selection(&menu.selected, key, 10)
	}
	return false
}

// Returns false if the input ends.
@(export)
rz_core_visual_trackflags :: proc "c" (core: ^Core) -> c.int {
	menu := Flag_Menu {
		core        = core,
		shows_flags = core.flags.spaces.spaces == nil,
	}
	for {
		draw_flag_menu(&menu)
		key := read_menu_key(core) or_break
		if handle_flag_key(&menu, key) {
			return 1
		}
	}
	return 0
}
