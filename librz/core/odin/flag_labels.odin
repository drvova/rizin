// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of `f.`: the labels inside of functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The function at the seek, or nil after an error was logged
@(private = "file")
function_at_seek :: proc "contextless" (core: ^Core) -> ^arch.Analysis_Function {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find function at 0x%llx offset\n",
			core.offset,
		)
	}
	return function
}

@(export)
rz_flag_local_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := function_at_seek(core)
	if function == nil {
		return .Error
	}
	arch.rz_analysis_function_set_label(function, argv[1], core.offset)
	return .Ok
}

@(export)
rz_flag_local_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := function_at_seek(core)
	if function == nil {
		return .Error
	}
	arch.rz_analysis_function_delete_label(function, argv[1])
	return .Ok
}

@(private = "file")
Label_Printer :: struct {
	function: ^arch.Analysis_Function,
	state:    ^Command_Output,
	console:  ^cons.Cons,
}

@(private = "file")
print_label :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	printer := (^Label_Printer)(user)
	name := cstring(value)
	#partial switch printer.state.mode {
	case .Json:
		pj := printer.state.d.pj
		util.pj_o(pj)
		util.pj_kn(pj, name, addr)
		util.pj_end(pj)
	case .Quiet:
		cons.rz_cons_printf(printer.console, "%s\n", name)
	case .Standard:
		cons.rz_cons_printf(
			printer.console,
			"0x%08llx %s   [%s + %lld]\n",
			addr,
			name,
			printer.function.name,
			i64(addr - printer.function.addr),
		)
	case:
		util.warn_if_reached()
	}
	return true
}

@(private = "file")
print_labels :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function, state: ^Command_Output) {
	printer := Label_Printer{function, state, core.cons}
	util.ht_up_foreach(function.labels, print_label, &printer)
}

@(export)
rz_flag_local_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := function_at_seek(core)
	if function == nil {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	print_labels(core, function, state)
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_flag_local_list_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	pj := state.d.pj if state.mode == .Json else nil
	if pj != nil {
		util.pj_o(pj)
	}
	for node := arch.rz_analysis_function_list(core.analysis).head; node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		if util.ht_up_size(function.labels) == 0 {
			continue
		}
		if pj != nil {
			util.pj_ka(pj, function.name)
		}
		print_labels(core, function, state)
		if pj != nil {
			util.pj_end(pj)
		}
	}
	if pj != nil {
		util.pj_end(pj)
	}
	return .Ok
}
