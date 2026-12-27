// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the bytes at the seek as described by a format, and manages the named formats.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cprint.c. The result is released with free().
	rz_core_print_format_write :: proc(core: ^Core, format, value: cstring, addr: u64) -> [^]u8 ---
}

// The directory of the files with formats. Mirrors RZ_SDB_FORMAT.
@(private = "file")
FORMAT_DIRECTORY :: arch.RZ_SDB + "/format"

// The state can be nil for commands without output modes.
@(private)
print_formatted :: proc "contextless" (
	core: ^Core,
	format: cstring,
	flags: Format_Flags,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(format != nil) {
		return .Error
	}
	flags := flags
	mode := state.mode if state != nil else .Standard
	#partial switch mode {
	case .Json:
		flags = {.Json}
	case .Quiet:
		flags += {.Quiet, .Must_See}
	}
	// The text is complete JSON itself
	has_array := state != nil && mode != .Json
	if has_array {
		rz_cmd_state_output_array_start(state)
	}
	text := rz_core_print_format(core, format, transmute(c.int)flags, core.offset)
	if has_array && text != nil {
		rz_cmd_state_output_array_end(state)
	}
	return print_owned_text(core, text)
}

@(export)
rz_cmd_print_format_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_formatted(core, argv[1], {.Must_See}, state)
}

@(export)
rz_cmd_print_format_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_formatted(core, argv[1], {.Struct}, nil)
}

@(export)
rz_cmd_print_format_dot_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_formatted(core, argv[1], {.Dot}, nil)
}

@(export)
rz_cmd_print_format_value_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_formatted(core, argv[1], {.Value, .Must_See}, nil)
}

@(export)
rz_cmd_print_format_write_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !util.precondition(argv[1] != nil) {
		return .Error
	}
	return print_owned_text(core, rz_core_print_format_write(core, argv[1], argv[2], core.offset))
}

@(private = "file")
type_database :: proc "contextless" (core: ^Core) -> ^types.Type_DB {
	return arch.rz_analysis_get_type_db(core.analysis)
}

// The definition of a named format. Reports if there is none.
@(private = "file")
named_format :: proc "contextless" (core: ^Core, name: cstring) -> (format: cstring, ok: bool) {
	format = types.rz_type_db_format_get(type_database(core), name)
	if util.str_is_empty(format) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Format with \"%s\" name not found\n", name)
		return
	}
	return format, true
}

@(export)
rz_cmd_print_format_delete_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	types.rz_type_db_format_delete(type_database(core), argv[1])
	return .Ok
}

@(export)
rz_cmd_print_format_delete_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	types.rz_type_db_format_purge(type_database(core))
	return .Ok
}

@(export)
rz_cmd_print_format_apply_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc < 2 {
		return .Wrong_Args
	}
	addr := number_argument(core, argc, argv, 2, core.offset)
	format := named_format(core, argv[1]) or_else nil
	if format == nil {
		return .Error
	}
	previous := core.offset
	rz_core_seek(core, addr, true)
	defer rz_core_seek(core, previous, true)
	return print_formatted(core, format, {.Must_See}, nil)
}

// Prints a named format or a member of one. The name is checked, else it would be parsed as a format.
@(export)
rz_cmd_print_format_named_dot_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc < 2 {
		return print_formatted(core, "", {.Must_See}, state)
	}
	path := argv[1]
	length := 0
	for character := ([^]u8)(path); character[length] != 0 && character[length] != '.'; {
		length += 1
	}
	name := util.rz_str_ndup(([^]u8)(path), length)
	if name == nil {
		return .Error
	}
	defer util.free(rawptr(name))
	if util.str_is_empty(types.rz_type_db_format_get(type_database(core), name)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"pf.: no registered format named '%s'. " +
			"Run `pfn` to list known formats, or `pfo` to load a " +
			"format definition file (e.g. `pfo elf64` then " +
			"`pf. elf_header`).\n",
			name,
		)
		return .Error
	}
	return print_formatted(core, path, {.Must_See}, state)
}

@(private = "file")
add_format :: proc "contextless" (pj: ^util.Pj, name, format: cstring) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", name)
	util.pj_ks(pj, "format", format)
	util.pj_end(pj)
}

@(private = "file")
compare_formats :: proc "c" (a, b, user: rawptr) -> c.int {
	return libc.strcmp((^types.Type_Format)(a).name, (^types.Type_Format)(b).name)
}

@(private = "file")
list_formats :: proc "contextless" (core: ^Core, state: ^Command_Output) {
	formats := types.rz_type_db_format_all(type_database(core))
	defer util.rz_list_free(formats)
	util.rz_list_sort(formats, compare_formats, nil)
	rz_cmd_state_output_array_start(state)
	node := formats.head if formats != nil else nil
	for format in next_list_value(&node, ^types.Type_Format) {
		if state.mode == .Json {
			add_format(state.d.pj, format.name, format.body)
		} else {
			cons.rz_cons_printf(core.cons, "%s \"%s\"\n", format.name, format.body)
		}
	}
	rz_cmd_state_output_array_end(state)
}

// Lists the named formats, or shows or defines one.
@(export)
rz_cmd_print_format_named_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc < 2 {
		list_formats(core, state)
		return .Ok
	}
	if argc > 2 {
		types.rz_type_db_format_set(type_database(core), argv[1], argv[2])
		if state.mode == .Json {
			add_format(state.d.pj, argv[1], argv[2])
		}
		return .Ok
	}
	format, is_known := named_format(core, argv[1])
	if !is_known {
		return .Error
	}
	if state.mode == .Json {
		add_format(state.d.pj, argv[1], format)
	} else {
		print_line(core, format)
	}
	return .Ok
}

@(export)
rz_cmd_print_format_size_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	database := type_database(core)
	format := types.rz_type_db_format_get(database, argv[1])
	if format == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Format \"%s\" could not be found\n", argv[1])
		return .Error
	}
	size := types.rz_type_format_struct_size(database, format, transmute(c.int)Format_Flags{.Must_See}, 0)
	cons.rz_cons_printf(core.cons, "%d\n", size)
	return .Ok
}

// Prints the names of the files in a directory which are not in the set and adds them to it.
@(private = "file")
list_format_files :: proc "contextless" (core: ^Core, directory: cstring, seen: ^util.HtSU) {
	if directory == nil {
		return
	}
	names := util.rz_sys_dir(directory)
	defer util.rz_list_free(names)
	node := names.head if names != nil else nil
	for name in next_list_value(&node, cstring) {
		if util.str_is_empty(name) || has_prefix(name, ".") {
			continue
		}
		if util.ht_su_insert(seen, name, 1) {
			print_line(core, name)
		}
	}
}

@(private = "file")
parse_header :: proc "contextless" (core: ^Core, path: cstring) {
	message: cstring
	directory := config.rz_config_get(core.config, "dir.types")
	if types.rz_type_parse_file(type_database(core), path, directory, &message) == 0 {
		rz_core_cmd0(core, ".ts*")
		return
	}
	defer util.free(rawptr(message))
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: Parse error: %s\n", message)
}

// Lists the files with formats, or loads one: of the user, of the system or with a path.
@(export)
rz_cmd_print_format_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	home := util.rz_path_home_prefix(FORMAT_DIRECTORY)
	defer util.free(home)
	system := util.rz_path_system(core.sys_path, FORMAT_DIRECTORY)
	defer util.free(system)
	if argc < 2 {
		// A file can be in both directories
		seen := util.ht_su_new(.Duplicate)
		defer util.ht_su_free(seen)
		list_format_files(core, cstring(home), seen)
		list_format_files(core, cstring(system), seen)
		return .Ok
	}
	home_file := util.rz_file_path_join(cstring(home), argv[1]) if home != nil else nil
	defer util.free(home_file)
	system_file := util.rz_file_path_join(cstring(system), argv[1])
	defer util.free(system_file)
	if util.rz_str_endswith(argv[1], ".h") {
		parse_header(core, cstring(system_file))
		return .Ok
	}
	if home_file != nil && rz_core_cmd_file(core, cstring(home_file)) != 0 {
		return .Ok
	}
	if rz_core_cmd_file(core, cstring(system_file)) == 0 && rz_core_cmd_file(core, argv[1]) == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: pfo: cannot open format file at '%s'\n",
			system_file,
		)
	}
	return .Ok
}
