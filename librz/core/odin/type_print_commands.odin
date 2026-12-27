// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2009-2020 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands tp, which show the bytes in memory or of a value as a type.
package rz_core

import "core:c"
import analysis "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors RZ_PRINT_MUSTSEE and RZ_PRINT_JSON.
@(private = "file")
PRINT_TEXT :: 1 << 0
@(private = "file")
PRINT_JSON :: 1 << 3

// Returns the format of pf for the type. The caller owns the result, which is nil if there
// is no such type.
@(private = "file")
type_format :: proc "contextless" (
	core: ^Core,
	type: cstring,
	message: cstring = "Cannot find type %s\n",
) -> cstring {
	format := types.rz_type_format(core_types(core), type)
	if util.str_is_empty(format) {
		util.rz_log(#procedure, #file, #line, .Error, nil, message, type)
		util.free(rawptr(format))
		return nil
	}
	return format
}

// The variable of the function at the current offset.
@(private = "file")
find_variable :: proc "contextless" (core: ^Core, name: cstring) -> ^analysis.Analysis_Var {
	function := analysis.rz_analysis_get_fcn_in(core.analysis, core.offset, -1)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at the current offset\n")
		return nil
	}
	variable := analysis.rz_analysis_function_get_var_byname(function, name)
	if variable == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find variable \"%s\" in the current function\n",
			name,
		)
	}
	return variable
}

// The second argument is an address or the name of a variable.
@(export)
rz_type_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	addr := data_number(core, argv[2]) if argc > 2 else core.offset
	is_variable := argc > 2 && addr == 0 && core.num.nc.errors != 0
	format: cstring
	if is_variable {
		format = type_format(core, argv[1], "Cannot find type \"%s\"\n")
	} else {
		format = type_format(core, argv[1])
	}
	if format == nil {
		return .Error
	}
	defer util.free(rawptr(format))
	if is_variable {
		variable := find_variable(core, argv[2])
		if variable == nil {
			return .Error
		}
		addr = rz_core_analysis_var_addr(core, variable)
	}
	if mode == .Json {
		text := rz_core_print_format(core, format, PRINT_JSON, addr)
		// it has no line break at the end
		cons.rz_cons_println(core.cons, text_or_empty(cstring(text)))
		util.free(text)
		return .Ok
	}
	text := rz_core_print_format(core, format, PRINT_TEXT, addr)
	cons.rz_cons_strcat(core.cons, cstring(text))
	util.free(text)
	return .Ok
}

@(export)
rz_type_print_value_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	value := data_number(core, argv[2]) if argc > 2 else core.offset
	format := type_format(core, argv[1])
	if format == nil {
		return .Error
	}
	defer util.free(rawptr(format))
	suffix: cstring = "j" if mode == .Json else ""
	rz_core_cmdf(core, "pf%s %s @v:0x%08llx\n", suffix, format, value)
	return .Ok
}

@(export)
rz_type_print_hexstring_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	format := type_format(core, argv[1])
	if format == nil {
		return .Error
	}
	defer util.free(rawptr(format))
	suffix: cstring = "j" if mode == .Json else ""
	rz_core_cmdf(core, "pf%s %s @x:%s", suffix, format, argv[2])
	return .Ok
}
