// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands avg: global variables.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors RZ_PRINT_MUSTSEE.
@(private = "file")
FORMAT_PRINT :: 1

// Logs an error if there is no such variable.
@(private)
global_variable :: proc "contextless" (core: ^Core, name: cstring) -> ^arch.Analysis_Var_Global {
	global := arch.rz_analysis_var_global_get_byname(core.analysis, name)
	if global == nil {
		log_failure("Global variable '%s' does not exist!\n", name)
	}
	return global
}

@(export)
rz_analysis_print_global_variable_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return status_of(rz_analysis_var_global_list_show(core.analysis, state, argv[1], core.cons))
}

@(export)
rz_analysis_global_variable_add_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	type := parse_type_argument(core, argv[2], #procedure + " : Error parsing type: \"%s\" message:\n%s\n")
	if type == nil {
		return .Error
	}
	global := arch.rz_analysis_var_global_new(argv[1], core.offset)
	if global == nil {
		types.rz_type_free(type)
		return .Error
	}
	arch.rz_analysis_var_global_set_type(global, type)
	if !arch.rz_analysis_var_global_add(core.analysis, global) {
		arch.rz_analysis_var_global_free(global)
		return .Error
	}
	return .Ok
}

@(export)
rz_analysis_global_variable_delete_byaddr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(arch.rz_analysis_var_global_delete_byaddr_in(core.analysis, evaluate(core, argv[1])))
}

@(export)
rz_analysis_global_variable_delete_byname_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(arch.rz_analysis_var_global_delete_byname(core.analysis, argv[1]))
}

@(export)
rz_analysis_global_variable_rename_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(arch.rz_analysis_var_global_rename(core.analysis, argv[1], argv[2]))
}

// Prints the value.
@(export)
rz_analysis_global_variable_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	global := global_variable(core, argv[1])
	if global == nil {
		return .Error
	}
	format := types.rz_type_as_format_pair(arch.rz_analysis_get_type_db(core.analysis), global.type)
	defer util.free(rawptr(format))
	if util.str_is_empty(format) {
		return .Error
	}
	print_owned(core.cons, cstring(rz_core_print_format(core, format, FORMAT_PRINT, global.addr)))
	return .Ok
}

@(export)
rz_analysis_global_variable_retype_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	global := global_variable(core, argv[1])
	if global == nil {
		return .Error
	}
	type := parse_type_argument(core, argv[2], #procedure + " : Error parsing type: \"%s\" message:\n%s\n")
	if type == nil {
		return .Error
	}
	arch.rz_analysis_var_global_set_type(global, type)
	return .Ok
}
