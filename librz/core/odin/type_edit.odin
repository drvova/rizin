// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2009-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Definition and renaming of types.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import types "rz:type/odin"
import util "rz:util/odin"

rz_types_define :: proc "c" (core: ^Core, definition: cstring) -> c.bool {
	if util.str_is_empty(definition) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot define empty type\n")
		return false
	}
	// The user does not have to type the semicolon which C needs
	code := util.rz_str_newf("%s;", definition)
	if code == nil {
		return false
	}
	message: cstring
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	result := types.rz_type_parse_string_stateless(typedb.parser, code, &message)
	if result != 0 && message != nil {
		util.rz_str_trim_tail(([^]u8)(message))
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: %s\n", message)
		util.free(rawptr(message))
	}
	util.free(rawptr(code))
	return result == 0
}

// Loads the types of a file, or of the editor if the path is "-". Returns false only if the file
// does not exist.
rz_types_open_file :: proc "c" (core: ^Core, path: cstring) -> c.bool {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	message: cstring
	if path == "-" {
		code := rz_core_editor(core, "*.h", "")
		if code == nil {
			return true
		}
		if types.rz_type_parse_string_stateless(typedb.parser, code, &message) != 0 && message != nil {
			util.rz_str_trim_tail(([^]u8)(message))
			util.rz_log(#procedure, #file, #line, .Error, nil, "%s\n", message)
			util.free(rawptr(message))
		}
		util.free(rawptr(code))
		return true
	}
	if !util.rz_file_exists(path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "File \"%s\" does not exist\n", path)
		return false
	}
	directory := config.rz_config_get(core.config, "dir.types")
	if types.rz_type_parse_file_stateless(typedb.parser, path, directory, &message) != 0 && message != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
		util.free(rawptr(message))
	}
	return true
}

rz_types_open_editor :: proc "c" (core: ^Core, name: cstring) -> c.bool {
	if !util.precondition(name != nil) {
		return false
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	type := types.rz_type_db_get_compound_type(typedb, name)
	if type == nil {
		return false
	}
	code := rz_core_base_type_as_c(core, type, true)
	if code == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot generate C representation of type \"%s\"\n",
			name,
		)
		return false
	}
	ok: c.bool
	edited := rz_core_editor(core, nil, code)
	if edited != nil {
		ok = types.rz_type_db_edit_base_type(typedb, type.name, edited)
		util.free(rawptr(edited))
	}
	util.free(rawptr(code))
	return ok
}

// Renames the type in the database and in the analysis, which uses it for global variables,
// signatures and local variables. Fails if there is no such type or if the new name is used.
@(export)
rz_core_types_rename :: proc "c" (core: ^Core, from, to: cstring) -> c.bool {
	if !util.precondition(core != nil && core.analysis != nil && from != nil && to != nil) {
		return false
	}
	// Both names can belong to the types which the renaming changes and frees
	old_name, new_name := util.rz_str_dup(from), util.rz_str_dup(to)
	defer {
		util.free(rawptr(old_name))
		util.free(rawptr(new_name))
	}
	if old_name == nil || new_name == nil {
		return false
	}
	if !types.rz_type_db_rename_base_type(arch.rz_analysis_get_type_db(core.analysis), old_name, new_name) {
		return false
	}
	globals := arch.rz_analysis_var_global_get_all(core.analysis)
	for node := globals.head if globals != nil else nil; node != nil; node = node.next {
		types.rz_type_rename_references((^arch.Analysis_Var_Global)(node.val).type, old_name, new_name)
	}
	util.rz_list_free(globals)
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head if functions != nil else nil; node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		types.rz_type_rename_references(function.ret_type, old_name, new_name)
		variables := ([^]^arch.Analysis_Var)(function.vars.v.a)[:function.vars.v.len]
		for variable in variables {
			if variable != nil {
				types.rz_type_rename_references(variable.type, old_name, new_name)
			}
		}
	}
	return true
}
