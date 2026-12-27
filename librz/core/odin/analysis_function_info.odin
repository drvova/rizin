// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The command afi: the properties of functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

@(private = "file")
Xref_Types :: bit_set[arch.Xref_Type;u128]

@(private = "file")
CODE_TYPES :: Xref_Types{.Code, .Call}

@(private = "file")
count_xrefs :: proc "contextless" (list: ^util.List, types: Xref_Types) -> c.int {
	count := c.int(0)
	for node := first_node(list); node != nil; node = node.next {
		if xref_of(node).type in types {
			count += 1
		}
	}
	return count
}

@(private = "file")
put_xrefs_of_types :: proc "contextless" (
	pj: ^util.Pj,
	key: cstring,
	list: ^util.List,
	types: Xref_Types,
) {
	util.pj_ka(pj, key)
	for node := first_node(list); node != nil; node = node.next {
		if xref := xref_of(node); xref.type in types {
			put_xref(pj, xref)
		}
	}
	util.pj_end(pj)
}

@(private = "file")
has_variables :: proc "contextless" (function: ^arch.Analysis_Function) -> bool {
	return function.type == arch.FCN_TYPE_FCN || function.type == arch.FCN_TYPE_SYM
}

@(private = "file")
put_function :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function, state: ^Command_Output) {
	pj := state.d.pj
	util.pj_o(pj)
	util.pj_kn(pj, "offset", function.addr)
	if function.name != nil {
		util.pj_ks(pj, "name", function.name)
	}
	util.pj_kn(pj, "size", arch.rz_analysis_function_linear_size(function))
	util.pj_kb(pj, "is-pure", arch.rz_analysis_function_purity(function))
	util.pj_kn(pj, "realsz", arch.rz_analysis_function_realsize(function))
	util.pj_kb(pj, "noreturn", function.is_noreturn)
	util.pj_ki(pj, "stackframe", function.maxstack)
	if function.cc != nil {
		util.pj_ks(pj, "calltype", function.cc)
	}
	util.pj_ki(pj, "cost", c.int(arch.rz_analysis_function_cost(function)))
	util.pj_ki(pj, "cc", c.int(arch.rz_analysis_function_complexity(function)))
	util.pj_ki(pj, "loops", c.int(arch.rz_analysis_function_loops(function)))
	util.pj_ki(pj, "bits", function.bits)
	util.pj_ks(pj, "type", arch.rz_analysis_fcntype_tostring(function.type))
	util.pj_ki(pj, "nbbs", c.int(len(vector_pointers(function.bbs))))
	exits: c.int
	util.pj_ki(pj, "edges", c.int(arch.rz_analysis_function_count_edges(function, &exits)))
	util.pj_ki(pj, "ebbs", exits)
	if signature := rz_core_analysis_function_signature(core, .Standard, function.name); signature != nil {
		util.rz_str_trim(([^]u8)(signature))
		util.pj_ks(pj, "signature", signature)
		util.free(rawptr(signature))
	}
	util.pj_kn(pj, "minbound", arch.rz_analysis_function_min_addr(function))
	util.pj_kn(pj, "maxbound", arch.rz_analysis_function_max_addr(function))

	from := arch.rz_analysis_function_get_xrefs_from(function)
	defer util.rz_list_free(from)
	if !list_is_empty(from) {
		put_xrefs_of_types(pj, "callrefs", from, CODE_TYPES)
		put_xrefs_of_types(pj, "datarefs", from, {.Data, .String})
	}
	to := arch.rz_analysis_function_get_xrefs_to(function)
	defer util.rz_list_free(to)
	if !list_is_empty(to) {
		put_xrefs_of_types(pj, "codexrefs", to, CODE_TYPES)
		put_xrefs_of_types(pj, "dataxrefs", to, {.Data})
	}
	util.pj_ki(pj, "indegree", count_xrefs(to, CODE_TYPES))
	util.pj_ki(pj, "outdegree", count_xrefs(from, {.Call}))

	if has_variables(function) {
		util.pj_kn(pj, "nlocals", u64(arch.rz_analysis_var_local_count(function)))
		util.pj_kn(pj, "nargs", u64(arch.rz_analysis_arg_count(function)))
		util.pj_k(pj, "stackvars")
		print_variables_in(core, function, .Stack, state)
		util.pj_k(pj, "regvars")
		print_variables_in(core, function, .Reg, state)
	}
	util.pj_end(pj)
}

@(private)
put_functions :: proc "contextless" (core: ^Core, list: ^util.List, state: ^Command_Output) {
	util.pj_a(state.d.pj)
	for node := first_node(list); node != nil; node = node.next {
		put_function(core, (^arch.Analysis_Function)(node.val), state)
	}
	util.pj_end(state.d.pj)
}

@(private = "file")
print_number :: proc "contextless" (console: ^cons.Cons, name: cstring, value: i64) {
	palette := &console.current.pal
	cons.rz_cons_printf(console, "%s%s: %s%lld\n", palette.offset, name, palette.num, value)
}

@(private = "file")
print_text :: proc "contextless" (console: ^cons.Cons, name, color, value: cstring) {
	cons.rz_cons_printf(console, "%s%s: %s%s\n", console.current.pal.offset, name, color, value)
}

// Prints a line with the other end of the references. Those of code have a letter.
@(private = "file")
print_addresses :: proc "contextless" (
	console: ^cons.Cons,
	name: cstring,
	list: ^util.List,
	are_sources: bool,
	types: Xref_Types,
) {
	palette := &console.current.pal
	cons.rz_cons_printf(console, "%s%s:", palette.offset, name)
	for node := first_node(list); node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type not_in types {
			continue
		}
		cons.rz_cons_printf(console, " %s0x%08llx", palette.num, xref.from if are_sources else xref.to)
		if xref.type != .Data {
			cons.rz_cons_printf(console, " %s%c", palette.call, c.int('C' if xref.type == .Call else 'J'))
		}
	}
	cons.rz_cons_newline(console)
}

@(private = "file")
print_trace :: proc "contextless" (
	console: ^cons.Cons,
	trace: ^debug.Debug_Trace,
	function: ^arch.Analysis_Function,
) {
	for node := first_node(trace.traces); node != nil; node = node.next {
		point := (^debug.Debug_Tracepoint)(node.val)
		if point.tag != 0 && trace.tag & point.tag == 0 {
			continue
		}
		if arch.rz_analysis_function_contains(function, point.addr) {
			cons.rz_cons_printf(console, "traced: %d\n", point.times)
			return
		}
	}
}

@(private = "file")
print_function :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	state: ^Command_Output,
) {
	console := core.cons
	palette := &console.current.pal
	cons.rz_cons_printf(console, "%soffset: %s0x%08llx\n", palette.offset, palette.num, function.addr)
	print_text(console, "name", palette.fname, function.name)
	size := arch.rz_analysis_function_linear_size(function)
	cons.rz_cons_printf(console, "%ssize: %s%llu\n", palette.offset, palette.num, size)
	is_pure := c.int(arch.rz_analysis_function_purity(function))
	print_text(console, "is-pure", palette.push, util.rz_str_bool(is_pure))
	print_number(console, "realsz", i64(arch.rz_analysis_function_realsize(function)))
	print_number(console, "stackframe", i64(function.maxstack))
	if function.cc != nil {
		print_text(console, "call-convention", palette.call, function.cc)
	}
	print_number(console, "cyclomatic-cost", i64(i32(arch.rz_analysis_function_cost(function))))
	complexity := arch.rz_analysis_function_complexity(function)
	print_number(console, "cyclomatic-complexity", i64(i32(complexity)))
	print_number(console, "loops", i64(arch.rz_analysis_function_loops(function)))
	print_number(console, "bits", i64(function.bits))
	print_text(console, "type", palette.offset, arch.rz_analysis_fcntype_tostring(function.type))
	print_number(console, "num-bbs", i64(len(vector_pointers(function.bbs))))
	exits: c.int
	print_number(console, "edges", i64(arch.rz_analysis_function_count_edges(function, &exits)))
	print_number(console, "end-bbs", i64(exits))

	from := arch.rz_analysis_function_get_xrefs_from(function)
	defer util.rz_list_free(from)
	to := arch.rz_analysis_function_get_xrefs_to(function)
	defer util.rz_list_free(to)
	print_addresses(console, "call-refs", from, false, CODE_TYPES)
	print_addresses(console, "data-refs", from, false, {.Data})
	print_addresses(console, "code-xrefs", to, true, CODE_TYPES)
	print_text(console, "noreturn", palette.offset, util.rz_str_bool(c.int(function.is_noreturn)))
	print_number(console, "in-degree", i64(count_xrefs(to, CODE_TYPES)))
	print_number(console, "out-degree", i64(count_xrefs(from, {.Call})))
	print_addresses(console, "data-xrefs", to, true, {.Data})

	if has_variables(function) {
		print_number(console, "locals", i64(arch.rz_analysis_var_local_count(function)))
		print_number(console, "args", i64(arch.rz_analysis_arg_count(function)))
		for kind in ([?]arch.Analysis_Var_Storage_Type{.Reg, .Stack, .Composite, .Eval_Pending}) {
			print_variables_in(core, function, kind, state)
		}
	}
	if core.dbg.trace.enabled != 0 {
		print_trace(console, core.dbg.trace, function)
	}
}

// Shows all functions which contain the current address.
@(export)
rz_analysis_function_info_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := arch.rz_analysis_get_functions_in(core.analysis, core.offset)
	defer util.rz_list_free(list)
	#partial switch state.mode {
	case .Standard:
		for node := first_node(list); node != nil; node = node.next {
			print_function(core, (^arch.Analysis_Function)(node.val), state)
			if node.next != nil {
				cons.rz_cons_strcat(core.cons, "#\n")
			}
		}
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
