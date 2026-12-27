// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the information of the database of a binary: flags with their sizes,
// types and formats. Plugins store it as "name.offset", "name.size",
// "name.cparse" and "name.format".
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Returns the key up to the suffix, which is owned by the caller, or nil if it
// is not in the key.
@(private = "file")
name_before :: proc "contextless" (key, suffix: cstring) -> cstring {
	position := util.strstr(key, suffix)
	if position == nil {
		return nil
	}
	return util.rz_str_ndup(([^]u8)(key), int(uintptr(rawptr(position)) - uintptr(rawptr(key))))
}

@(private = "file")
define_type :: proc "contextless" (parser: ^types.Type_Parser, definition: cstring) {
	code := util.rz_str_newf("%s;", definition)
	defer util.free(rawptr(code))
	message: cstring
	is_wrong := types.rz_type_parse_string_stateless(parser, code, &message) != 0
	defer util.free(rawptr(message))
	if is_wrong && message != nil {
		util.rz_str_trim_tail(([^]u8)(message))
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: %s\n", message)
	}
}

@(private = "file")
set_size :: proc "contextless" (core: ^Core, name, size: cstring) {
	item := flag.rz_flag_get(core.flags, name)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find flag named '%s'\n", name)
		return
	}
	item.size = util.rz_num_math_ut64(core.num, size)
}

@(export)
rz_core_bin_set_export_info :: proc "c" (core: ^Core) {
	file := binary.rz_bin_cur(core.bin)
	database := util.sdb_ns(file.sdb, "info", 0) if file != nil else nil
	if database == nil {
		return
	}
	util.rz_spaces_push(&core.flags.spaces, "format")
	defer util.rz_spaces_pop(&core.flags.spaces)
	items := util.sdb_get_items(database, false)
	defer util.rz_pvector_free(items)
	type_db := arch.rz_analysis_get_type_db(core.analysis)
	for item in binary.elements(items, util.SdbKv) {
		key, value := cstring(item.key), cstring(item.value)
		if name := name_before(key, ".offset"); name != nil {
			defer util.free(rawptr(name))
			flag.rz_flag_set(core.flags, name, util.rz_num_math_ut64(core.num, value), 0)
		} else if util.strstr(key, ".cparse") != nil {
			define_type(type_db.parser, value)
		}
		if name := name_before(key, ".format"); name != nil {
			defer util.free(rawptr(name))
			types.rz_type_db_format_set(type_db, name, value)
		}
	}
	// The flags have to exist before.
	for item in binary.elements(items, util.SdbKv) {
		if name := name_before(cstring(item.key), ".size"); name != nil {
			defer util.free(rawptr(name))
			set_size(core, name, cstring(item.value))
		}
	}
}

// Applies the information of another file, which is closed again.
@(export)
rz_core_bin_load_structs :: proc "c" (core: ^Core, path: cstring) -> c.bool {
	if !util.precondition(core != nil && path != nil && core.io != nil) {
		return false
	}
	if util.strstr(path, "\"") != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: invalid char found in filename\n")
		return false
	}
	options: binary.Bin_Options
	file := binary.rz_bin_open(core.bin, path, &options)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot open bin '%s'\n", path)
		return false
	}
	rz_core_bin_set_export_info(core)
	binary.rz_bin_file_delete(core.bin, file)
	return true
}
