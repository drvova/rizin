// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands afl: lists of functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
compare_functions :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_addresses((^arch.Analysis_Function)(a).addr, (^arch.Analysis_Function)(b).addr)
}

// Returns a list which borrows the functions, sorted by address, or nil.
@(private = "file")
sorted_functions :: proc "contextless" (analysis: ^arch.Analysis) -> ^util.List {
	list := arch.rz_analysis_function_list(analysis)
	sorted := util.rz_list_clone(list) if list != nil else nil
	if sorted != nil {
		util.rz_list_sort(sorted, compare_functions, nil)
	}
	return sorted
}

// The result is nonzero if the destinations differ.
@(private = "file")
compare_destinations :: proc "c" (a, b, user: rawptr) -> c.int {
	return c.int((^arch.Xref)(a).to != (^arch.Xref)(b).to)
}

// The calls of a function. The entries of the first list own the references.
@(private = "file")
Calls :: struct {
	all, unique: ^util.List,
}

@(private = "file")
find_calls :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function) -> Calls {
	all := rz_core_analysis_fcn_get_calls(core, function)
	return {all, util.rz_list_uniq(all, compare_destinations, nil)}
}

@(private = "file")
free_calls :: proc "contextless" (calls: Calls) {
	util.rz_list_free(calls.unique)
	util.rz_list_free(calls.all)
}

@(private = "file")
free_length :: proc "contextless" (list: ^util.List) -> c.int {
	length := c.int(list_length(list))
	util.rz_list_free(list)
	return length
}

@(private = "file")
Column :: struct {
	type: util.Table_Column_Type,
	name: cstring,
}

@(private = "file")
add_columns :: proc "contextless" (table: ^util.Table, is_verbose: bool) {
	columns := [?]Column {
		{.Number, "addr"},
		{.String, "name"},
		{.Number, "size"},
		{.Number, "xrefsTo"},
		{.Number, "xrefsFrom"},
		{.Number, "calls"},
		{.Number, "nbbs"},
		{.Number, "edges"},
		{.Number, "cc"},
		{.Number, "cost"},
		{.Bool, "noreturn"},
		// Only if verbose
		{.Number, "min bound"},
		{.Number, "range"},
		{.Number, "max bound"},
		{.Number, "locals"},
		{.Number, "args"},
		{.Number, "frame"},
		{.Number, "loops"},
	}
	COMMON_COLUMNS :: 11
	for column in columns[:len(columns) if is_verbose else COMMON_COLUMNS] {
		util.rz_table_add_column(table, column.type, column.name)
	}
}

@(private)
add_functions_to_table :: proc "contextless" (
	core: ^Core,
	list: ^util.List,
	table: ^util.Table,
	is_verbose: bool,
) {
	add_columns(table, is_verbose)
	for node := first_node(list); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		calls := find_calls(core, function)
		// Decoding for the cost can switch the bits, on which the registers of arguments depend.
		local_count := c.int(arch.rz_analysis_var_local_count(function))
		argument_count := c.int(arch.rz_analysis_arg_count(function))
		// The format without the columns of the verbose table ends after the 11th value.
		util.rz_table_add_rowf(
			table,
			"XsndddddddbXnXdddd" if is_verbose else "Xsndddddddb",
			function.addr,
			function.name,
			arch.rz_analysis_function_realsize(function),
			free_length(arch.rz_analysis_function_get_xrefs_to(function)),
			free_length(arch.rz_analysis_function_get_xrefs_from(function)),
			c.int(list_length(calls.unique)),
			c.int(len(vector_pointers(function.bbs))),
			arch.rz_analysis_function_count_edges(function, nil),
			arch.rz_analysis_function_complexity(function),
			arch.rz_analysis_function_cost(function),
			c.int(function.is_noreturn),
			arch.rz_analysis_function_min_addr(function),
			arch.rz_analysis_function_linear_size(function),
			arch.rz_analysis_function_max_addr(function),
			local_count,
			argument_count,
			function.maxstack,
			arch.rz_analysis_function_loops(function),
		)
		free_calls(calls)
	}
}

@(private = "file")
print_functions :: proc "contextless" (console: ^cons.Cons, list: ^util.List) {
	for node := first_node(list); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		covered := arch.rz_analysis_function_realsize(function)
		size := arch.rz_analysis_function_linear_size(function)
		cons.rz_cons_printf(
			console,
			"0x%08llx %4zu ",
			function.addr,
			len(vector_pointers(function.bbs)),
		)
		if covered == size {
			cons.rz_cons_printf(console, "%-12llu", size)
		} else {
			cons.rz_cons_printf(console, "%-4llu -> %-4llu", size, covered)
		}
		cons.rz_cons_printf(console, " %s\n", function.name)
	}
}

@(private = "file")
print_names :: proc "contextless" (console: ^cons.Cons, list: ^util.List) {
	for node := first_node(list); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		cons.rz_cons_printf(console, "0x%08llx %s\n", function.addr, function.name)
	}
}

@(export)
rz_analysis_function_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := sorted_functions(core.analysis)
	if list == nil {
		return .Error
	}
	defer util.rz_list_free(list)
	#partial switch state.mode {
	case .Standard:
		print_functions(core.cons, list)
	case .Long:
		rz_cmd_state_output_fini(state)
		if !rz_cmd_state_output_init(state, .Table, core) {
			return .Error
		}
		add_functions_to_table(core, list, state.d.t, true)
	case .Quiet:
		print_names(core.cons, list)
	case .Json:
		put_functions(core, list, state)
	case .Table:
		add_functions_to_table(core, list, state.d.t, false)
	case:
		util.warn_if_reached()
		return .Wrong_Args
	}
	return .Ok
}

@(export)
rz_analysis_function_list_in_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := arch.rz_analysis_get_functions_in(core.analysis, core.offset)
	if state.mode == .Json {
		put_functions(core, list, state)
	} else {
		print_names(core.cons, list)
	}
	util.rz_list_free(list)
	return .Ok
}

@(export)
rz_analysis_function_count_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%zu\n", arch.rz_analysis_function_list_size(core.analysis))
	return .Ok
}

@(export)
rz_analysis_function_size_sum_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	total := u64(0)
	list := arch.rz_analysis_function_list(core.analysis)
	for node := first_node(list); node != nil; node = node.next {
		total += arch.rz_analysis_function_realsize((^arch.Analysis_Function)(node.val))
	}
	cons.rz_cons_printf(core.cons, "%llu\n", total)
	return .Ok
}

@(private = "file")
print_calls :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	calls: ^util.List,
	state: ^Command_Output,
) {
	is_json := state.mode == .Json
	pj := state.d.pj
	if is_json {
		util.pj_o(pj)
		util.pj_ks(pj, "name", function.name)
		util.pj_kn(pj, "addr", function.addr)
		util.pj_ka(pj, "calls")
	} else {
		cons.rz_cons_printf(core.cons, "%s%s", function.name, cstring(" -> " if state.mode == .Quiet else ":\n"))
	}
	for node := first_node(calls); node != nil; node = node.next {
		xref := xref_of(node)
		item := flag.rz_flag_get_i(core.flags, xref.to)
		name := util.rz_str_dup(item.name) if item != nil else util.rz_str_newf("0x%08llx", xref.to)
		if is_json {
			util.pj_o(pj)
			util.pj_ks(pj, "name", name)
			util.pj_kn(pj, "addr", xref.from)
			util.pj_end(pj)
		} else {
			cons.rz_cons_printf(core.cons, "%s " if state.mode == .Quiet else "    %s\n", name)
		}
		util.free(rawptr(name))
	}
	if is_json {
		util.pj_end(pj)
		util.pj_end(pj)
	} else {
		cons.rz_cons_newline(core.cons)
	}
}

// Prints the functions which call others, with one call for each destination.
@(export)
rz_analysis_function_list_calls_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := sorted_functions(core.analysis)
	if list == nil {
		return .Error
	}
	defer util.rz_list_free(list)
	if state.mode == .Json {
		util.pj_a(state.d.pj)
	}
	for node := first_node(list); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		calls := find_calls(core, function)
		if !list_is_empty(calls.unique) {
			print_calls(core, function, calls.unique, state)
		}
		free_calls(calls)
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return .Ok
}

@(private = "file")
free_info :: proc "c" (info: rawptr) {
	debug.rz_debug_listinfo_free((^debug.Debug_List_Info)(info))
}

// Draws where the functions are.
@(export)
rz_analysis_function_list_ascii_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	functions := sorted_functions(core.analysis)
	if functions == nil {
		return .Error
	}
	defer util.rz_list_free(functions)
	infos := util.rz_list_newf(free_info)
	defer util.rz_list_free(infos)
	for node := first_node(functions); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		extent := util.Address_Interval {
			arch.rz_analysis_function_min_addr(function),
			arch.rz_analysis_function_linear_size(function),
		}
		bits := util.rz_str_newf("%d", function.bits)
		util.rz_list_append(infos, debug.rz_debug_listinfo_new(function.name, extent, extent, -1, bits))
		util.free(rawptr(bits))
	}
	table := rz_core_table(core)
	width := cons.rz_cons_get_size(core.cons, nil)
	is_colored := config.rz_config_get_i(core.config, "scr.color") != 0
	rz_core_debug_listinfo_to_table(table, infos, core.offset, u64(core.blocksize), width, is_colored)
	text := util.rz_table_tostring(table)
	cons.rz_cons_printf(core.cons, "\n%s\n", text)
	util.free(text)
	util.rz_table_free(table)
	return .Ok
}
