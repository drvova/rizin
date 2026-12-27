// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists which the user filters while typing, to select a command, an address or an option.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

// Mirrors RZ_HUD in rz_userconf.h.
@(private = "file")
HUD_DIRECTORY :: #config(RZ_HUD, "share/rizin/hud")

// Shows the first of these files which exists: hud.path, the one of the user, the one of rizin.
@(private = "file")
show_command_file :: proc "contextless" (core: ^Core) -> cstring {
	custom_path := config.rz_config_get(core.config, "hud.path")
	if !util.str_is_empty(custom_path) && util.rz_file_exists(custom_path) {
		if line := cons.rz_cons_hud_file(core.cons, custom_path); line != nil {
			return line
		}
	}
	home_path := util.rz_path_home_prefix(HUD_DIRECTORY)
	defer util.free(home_path)
	if home_path != nil {
		if line := cons.rz_cons_hud_file(core.cons, cstring(home_path)); line != nil {
			return line
		}
	}
	system_directory := util.rz_path_system(core.sys_path, HUD_DIRECTORY)
	defer util.free(system_directory)
	system_path := util.rz_file_path_join(cstring(system_directory), "main")
	defer util.free(system_path)
	if !util.rz_file_exists(cstring(system_path)) {
		return nil
	}
	return cons.rz_cons_hud_file(core.cons, cstring(system_path))
}

// Runs the command behind the ';' of the line which the user selects.
@(export)
rz_core_visual_hud :: proc "c" (core: ^Core) -> c.bool {
	core.cons.current.color_mode = c.int(is_colored(core))
	rz_core_visual_showcursor(core, 1)
	line := show_command_file(core)
	if line == nil {
		cons.rz_cons_message(core.cons, "Cannot find hud file")
		return false
	}
	defer util.free(rawptr(line))
	cons.rz_cons_clear(core.cons)
	cons.rz_cons_println(core.cons, line)
	cons.rz_cons_flush(core.cons)
	if command := libc.strchr(line, ';'); command != nil {
		rz_core_cmd0(core, cstring(command[1:]))
	}
	rz_core_visual_showcursor(core, 0)
	cons.rz_cons_flush(core.cons)
	return true
}

// Seeks to the address at the start of the line which the user selects.
@(private = "file")
seek_to_selection :: proc "contextless" (core: ^Core, lines: ^util.List) -> bool {
	line := cons.rz_cons_hud(core.cons, lines, nil)
	if line == nil {
		return false
	}
	defer util.free(rawptr(line))
	if separator := libc.strchr(line, ' '); separator != nil {
		separator[0] = 0
	}
	rz_core_seek(core, util.rz_num_get(nil, line), true)
	return true
}

@(private = "file")
add_class_member :: proc "contextless" (lines: ^util.List, addr: u64, class, member: cstring) {
	util.rz_list_append(lines, rawptr(util.rz_str_newf("0x%08llx  %s %s", addr, class, member)))
}

// Seeks to a field or method of a class.
@(export)
rz_core_visual_hudclasses :: proc "c" (core: ^Core) -> c.bool {
	classes := binary.rz_bin_object_get_classes(binary.rz_bin_cur_object(core.bin))
	if classes == nil {
		return false
	}
	lines := util.rz_list_newf(util.free)
	if lines == nil {
		return false
	}
	defer util.rz_list_free(lines)
	for class in pointers_of(classes, ^binary.Bin_Class) {
		node := class.fields.head if class.fields != nil else nil
		for field in next_list_value(&node, ^binary.Bin_Class_Field) {
			add_class_member(lines, field.vaddr, class.name, field.name)
		}
		node = class.methods.head if class.methods != nil else nil
		for method in next_list_value(&node, ^binary.Bin_Symbol) {
			add_class_member(lines, method.vaddr, class.name, method.dname if method.dname != nil else method.name)
		}
	}
	return c.bool(seek_to_selection(core, lines))
}

@(private = "file")
add_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	if line := util.rz_str_newf("0x%08llx  %s", item.offset, item.name); line != nil {
		util.rz_list_append((^util.List)(user), rawptr(line))
	}
	return true
}

// Seeks to a flag or comment.
@(export)
rz_core_visual_hudstuff :: proc "c" (core: ^Core) -> c.bool {
	lines := util.rz_list_newf(util.free)
	if lines == nil {
		return false
	}
	defer util.rz_list_free(lines)
	flag.rz_flag_foreach(core.flags, add_flag, lines)
	iterator := util.rz_rbtree_first(arch.rz_analysis_get_meta(core.analysis).root)
	for iterator.length > 0 {
		element := (^util.Interval_Node)(iterator.path[iterator.length - 1])
		item := (^arch.Analysis_Meta_Item)(element.data)
		if item.type == .Comment {
			if line := util.rz_str_newf("0x%08llx %s", element.start, item.str); line != nil {
				util.rz_list_push(lines, rawptr(line))
			}
		}
		util.rz_rbtree_iter_next(&iterator)
	}
	return c.bool(seek_to_selection(core, lines))
}

@(private = "file")
add_option :: proc "c" (entry: ^config.Entry, user: rawptr) -> c.bool {
	value := config.rz_config_entry_get_as_string(entry)
	defer util.free(rawptr(value))
	line := util.rz_str_newf("%s %s", config.rz_config_entry_get_name(entry), value)
	if line == nil || util.rz_list_append((^util.List)(user), rawptr(line)) == nil {
		util.free(rawptr(line))
	}
	return true
}

// Asks for a new value of the option which the user selects.
@(export)
rz_core_visual_config_hud :: proc "c" (core: ^Core) -> c.bool {
	lines := util.rz_list_newf(util.free)
	if lines == nil {
		return false
	}
	defer util.rz_list_free(lines)
	config.rz_config_iterate_over(core.config, add_option, lines)

	name := cons.rz_cons_hud(core.cons, lines, nil)
	if name == nil {
		return true
	}
	defer util.free(rawptr(name))
	if separator := libc.strchr(name, ' '); separator != nil {
		separator[0] = 0
	}
	old_value := config.rz_config_get(core.config, name)
	cons.rz_cons_show_cursor(core.cons, 1)
	cons.rz_cons_set_raw(core.cons, false)
	libc.fprintf(libc.stderr, "Set new value for %s (old=%s)\n", name, old_value)
	cons.rz_line_set_prompt(core.cons.line, ":> ")
	value: [512]u8
	if cons.rz_cons_fgets(core.cons, &value[0], len(value), 0, nil) < 0 {
		value[0] = 0
	}
	config.rz_config_set(core.config, name, cstring(&value[0]))
	cons.rz_cons_set_raw(core.cons, true)
	cons.rz_cons_show_cursor(core.cons, 0)
	return true
}
