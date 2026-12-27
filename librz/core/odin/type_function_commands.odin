// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2009-2020 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands tf, tn and tcc for functions and calling conventions.
package rz_core

import "core:c"
import "core:c/libc"
import analysis "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(export)
rz_type_list_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if argc < 2 {
		rz_core_types_function_print_all(core, mode)
		return .Ok
	}
	pj := util.pj_new() if mode == .Json else nil
	defer util.pj_free(pj)
	rz_core_types_function_print(core.cons, core_types(core), argv[1], mode, pj)
	if mode == .Json {
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
	}
	return .Ok
}

@(export)
rz_type_function_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	types.rz_type_func_delete(core_types(core), argv[1])
	return .Ok
}

@(export)
rz_type_function_del_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	types.rz_type_func_delete_all(core_types(core))
	return .Ok
}

// Shows or sets the calling convention of a function.
@(export)
rz_type_function_cc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	typedb := core_types(core)
	if argc > 2 {
		if !types.rz_type_func_cc_set(typedb, argv[1], argv[2]) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Cannot set function \"%s\" calling convention \"%s\"\n",
				argv[1],
				argv[2],
			)
			return .Error
		}
		return .Ok
	}
	convention := types.rz_type_func_cc(typedb, argv[1])
	if convention == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find function \"%s\" in types database\n",
			argv[1],
		)
		return .Error
	}
	cons.rz_cons_println(core.cons, convention)
	return .Ok
}

// Lists the functions which do not return, or adds the one with an address or a name.
@(export)
rz_type_list_noreturn_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if argc < 2 {
		rz_core_types_function_noreturn_print(core, mode)
		return .Ok
	}
	if addr := data_number(core, argv[1]); addr != 0 {
		analysis.rz_analysis_noreturn_add(core.analysis, argv[1], addr)
	} else {
		types.rz_type_func_noreturn_add(core_types(core), argv[1])
	}
	return .Ok
}

@(export)
rz_type_noreturn_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	for argument in argv[1:argc] {
		types.rz_type_func_noreturn_drop(core_types(core), argument)
		analysis.rz_analysis_noreturn_drop(core.analysis, argument)
	}
	return .Ok
}

@(export)
rz_type_noreturn_del_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	names := types.rz_type_noreturn_function_names(core_types(core))
	if names == nil {
		return .Ok
	}
	defer util.rz_list_free(names)
	for node := names.head; node != nil; node = node.next {
		types.rz_type_func_noreturn_drop(core_types(core), cstring(node.val))
	}
	return .Ok
}

@(private = "file")
print_convention :: proc "contextless" (core: ^Core, argument: cstring, mode: Output_Mode) {
	name := util.rz_str_trim_head_ro(argument)
	signature := analysis.rz_analysis_cc_get(core.analysis, name)
	if signature == nil {
		return
	}
	defer util.free(rawptr(signature))
	if mode != .Json {
		rz_core_types_print_c(core.cons, signature)
		cons.rz_cons_newline(core.cons)
		return
	}
	pj := util.pj_new()
	defer util.pj_free(pj)
	rz_core_analysis_cc_print(core, name, pj)
	cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
}

// Lists the calling conventions, shows the one with a name or defines one with a signature.
@(export)
rz_type_cc_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	switch {
	case argc < 2:
		rz_core_types_calling_conventions_print(core, mode)
	case libc.strchr(argv[1], '(') == nil:
		print_convention(core, argv[1], mode)
	case !analysis.rz_analysis_cc_set(core.analysis, argv[1]):
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid syntax in cc signature.\n")
		return .Error
	}
	return .Ok
}

@(export)
rz_type_cc_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	analysis.rz_analysis_cc_del(core.analysis, data_argument(argc, argv, 1))
	return .Ok
}

@(export)
rz_type_cc_del_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.sdb_reset(analysis.rz_analysis_get_sdb_cc(core.analysis))
	return .Ok
}
