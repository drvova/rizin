// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2009-2020 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands tx for the types which functions use.
package rz_core

import "core:c"
import "core:c/libc"
import analysis "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Prints the functions which use the type.
@(private = "file")
print_functions_with_type :: proc "contextless" (
	core: ^Core,
	name: cstring,
	state: ^Command_Output,
) -> Command_Status {
	error: cstring
	type := types.rz_type_parse_string_single(core_types(core).parser, name, &error)
	defer types.rz_type_free(type)
	defer util.free(rawptr(error))
	if type == nil || error != nil {
		if util.str_is_empty(error) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot parse type \"%s\"\n", name)
		} else {
			util.rz_log(#procedure, #file, #line, .Error, nil, "%s", error)
		}
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	functions := analysis.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		function := (^analysis.Analysis_Function)(node.val)
		used := analysis.rz_analysis_types_from_fcn(core.analysis, function)
		if used == nil {
			return .Error
		}
		if contains_type(used, type) {
			if state.mode == .Json {
				util.pj_o(state.d.pj)
				util.pj_ks(state.d.pj, "name", function.name)
				util.pj_kn(state.d.pj, "addr", function.addr)
				util.pj_end(state.d.pj)
			} else {
				cons.rz_cons_printf(core.cons, "%s\n", function.name)
			}
		}
		util.rz_list_free(used)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(private = "file")
contains_type :: proc "contextless" (list: ^util.List, type: ^types.Type) -> bool {
	for node := list.head; node != nil; node = node.next {
		if types.rz_types_equal((^types.Type)(node.val), type) {
			return true
		}
	}
	return false
}

// Prints one function with its types, unless it has none.
@(private = "file")
print_types_of_function :: proc "contextless" (
	core: ^Core,
	function: ^analysis.Analysis_Function,
	state: ^Command_Output,
) -> bool {
	used := analysis.rz_analysis_types_from_fcn(core.analysis, function)
	if used == nil {
		return false
	}
	defer util.rz_list_free(used)
	if used.length == 0 {
		return true
	}
	if state.mode == .Json {
		util.pj_o(state.d.pj)
		util.pj_ks(state.d.pj, "name", function.name)
		util.pj_kn(state.d.pj, "addr", function.addr)
		util.pj_ka(state.d.pj, "types")
	} else {
		cons.rz_cons_printf(core.cons, "%s: ", function.name)
	}
	for node := used.head; node != nil; node = node.next {
		text := types.rz_type_as_string(core_types(core), (^types.Type)(node.val))
		if text == nil {
			return false
		}
		if state.mode == .Json {
			util.pj_s(state.d.pj, text)
		} else {
			rz_core_types_print_c(core.cons, text)
			cons.rz_cons_strcat(core.cons, "," if node.next != nil else "\n")
		}
		util.free(rawptr(text))
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
		util.pj_end(state.d.pj)
	}
	return true
}

@(export)
rz_type_xrefs_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc > 1 {
		return print_functions_with_type(core, argv[1], state)
	}
	rz_cmd_state_output_array_start(state)
	functions := analysis.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		if !print_types_of_function(core, (^analysis.Analysis_Function)(node.val), state) {
			return .Error
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_type_xrefs_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	addr := data_number(core, argv[1]) if argc > 1 else core.offset
	function := analysis.rz_analysis_get_function_at(core.analysis, addr)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at 0x%08llx\n", addr)
		return .Error
	}
	used := analysis.rz_analysis_types_from_fcn(core.analysis, function)
	if used == nil {
		return .Error
	}
	defer util.rz_list_free(used)
	rz_cmd_state_output_array_start(state)
	for node := used.head; node != nil; node = node.next {
		text := types.rz_type_as_string(core_types(core), (^types.Type)(node.val))
		if text == nil {
			return .Error
		}
		if state.mode == .Json {
			util.pj_s(state.d.pj, text)
		} else {
			rz_core_types_print_c(core.cons, text)
			cons.rz_cons_newline(core.cons)
		}
		util.free(rawptr(text))
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// Prints commands for a graph with edges from the types to the functions.
@(export)
rz_type_xrefs_graph_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	functions := analysis.rz_analysis_function_list(core.analysis)
	for function_node := functions.head; function_node != nil; function_node = function_node.next {
		function := (^analysis.Analysis_Function)(function_node.val)
		used := analysis.rz_analysis_types_from_fcn(core.analysis, function)
		if used == nil {
			continue
		}
		if used.length > 0 {
			cons.rz_cons_printf(core.cons, "agn %s\n", function.name)
		}
		for node := used.head; node != nil; node = node.next {
			type := types.rz_type_as_string(core_types(core), (^types.Type)(node.val))
			util.rz_str_replace_ch(([^]u8)(type), ' ', '_', true)
			cons.rz_cons_printf(core.cons, "agn %s\n", type)
			cons.rz_cons_printf(core.cons, "age %s %s\n", type, function.name)
			util.free(rawptr(type))
		}
		util.rz_list_free(used)
	}
	return .Ok
}

@(private = "file")
compare_names :: proc "c" (a, b: rawptr, user: rawptr) -> c.int {
	return libc.strcmp(cstring(a), cstring(b))
}

@(private = "file")
append_type_names :: proc "contextless" (names, used: ^util.List) -> bool {
	for node := used.head; node != nil; node = node.next {
		identifier := types.rz_type_identifier((^types.Type)(node.val))
		if identifier == nil {
			continue
		}
		name := rawptr(util.rz_str_dup(identifier))
		if name == nil || util.rz_list_push(names, name) == nil {
			util.free(name)
			return false
		}
	}
	return true
}

// Prints the names of all used types.
@(export)
rz_type_xrefs_list_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	names := util.rz_list_newf(util.free)
	if names == nil {
		return .Error
	}
	defer util.rz_list_free(names)
	functions := analysis.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		used := analysis.rz_analysis_types_from_fcn(core.analysis, (^analysis.Analysis_Function)(node.val))
		if used == nil {
			return .Error
		}
		defer util.rz_list_free(used)
		if !append_type_names(names, used) {
			return .Error
		}
	}
	util.rz_list_sort(names, compare_names, nil)
	util.rz_list_sorted_uniq(names, compare_names, nil)
	rz_cmd_state_output_array_start(state)
	for node := names.head; node != nil; node = node.next {
		if state.mode == .Json {
			util.pj_s(state.d.pj, cstring(node.val))
		} else {
			cons.rz_cons_printf(core.cons, "%s\n", cstring(node.val))
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}
