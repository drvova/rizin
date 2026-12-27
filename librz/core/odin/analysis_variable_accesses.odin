// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands afvR, afvW, afvx and afv=: where variables are read and written.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Variable_Choice :: enum {
	All,
	Arguments,
	Locals,
}

// The console is used without a JSON document.
@(private = "file")
print_accesses :: proc "contextless" (
	console: ^cons.Cons,
	variable: ^arch.Analysis_Var,
	access: u8,
	pj: ^util.Pj,
) {
	function := variable.fcn
	if pj != nil {
		util.pj_o(pj)
		util.pj_ks(pj, "name", variable.name)
		util.pj_ka(pj, "addrs")
	} else {
		cons.rz_cons_printf(console, "%10s", variable.name)
	}
	separator: cstring = "  "
	for item in vector_elements(&variable.accesses, arch.Analysis_Var_Access) {
		if item.type & access == 0 {
			continue
		}
		addr := function.addr + u64(item.offset)
		if pj != nil {
			util.pj_n(pj, addr)
		} else {
			cons.rz_cons_printf(console, "%s0x%llx", separator, addr)
			separator = ","
		}
	}
	if pj != nil {
		util.pj_end(pj)
		util.pj_end(pj)
	} else {
		cons.rz_cons_newline(console)
	}
}

@(private = "file")
is_chosen :: proc "contextless" (variable: ^arch.Analysis_Var, choice: Variable_Choice) -> bool {
	return choice == .All || bool(arch.rz_analysis_var_is_arg(variable)) == (choice == .Arguments)
}

// Prints the accesses to the named variable, or to all if there is no name.
@(private = "file")
print_chosen_accesses :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	access: u8,
	name: cstring,
	choice: Variable_Choice,
	pj: ^util.Pj,
) {
	if !util.str_is_empty(name) {
		variable := arch.rz_analysis_function_get_var_byname(function, name)
		if variable != nil && is_chosen(variable, choice) {
			print_accesses(core.cons, variable, access, pj)
		}
		return
	}
	for item in vector_pointers(&function.vars) {
		variable := (^arch.Analysis_Var)(item)
		if is_chosen(variable, choice) {
			print_accesses(core.cons, variable, access, pj)
		}
	}
}

// Prints the accesses to the arguments first and then those to the local variables.
@(private = "file")
print_all_accesses :: proc "contextless" (
	core: ^Core,
	name: cstring,
	mode: Output_Mode,
	choices: []Variable_Choice,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	kinds := [?]struct {
		access:     u8,
		key, title: cstring,
	}{{arch.VAR_ACCESS_TYPE_READ, "reads", "afvR\n"}, {arch.VAR_ACCESS_TYPE_WRITE, "writes", "afvW\n"}}
	pj := util.pj_new() if mode == .Json else nil
	if pj != nil {
		util.pj_o(pj)
	}
	for kind in kinds {
		if pj != nil {
			util.pj_ka(pj, kind.key)
		} else {
			cons.rz_cons_strcat(core.cons, kind.title)
		}
		for choice in choices {
			print_chosen_accesses(core, function, kind.access, name, choice, pj)
		}
		if pj != nil {
			util.pj_end(pj)
		}
	}
	if pj != nil {
		util.pj_end(pj)
		print_json_document(core.cons, pj)
	}
	return .Ok
}

@(export)
rz_analysis_function_vars_xrefs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_all_accesses(core, argv[1], mode, {.Arguments, .Locals})
}

@(export)
rz_analysis_function_vars_xrefs_args_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_all_accesses(core, argv[1], mode, {.Arguments})
}

@(export)
rz_analysis_function_vars_xrefs_vars_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_all_accesses(core, argv[1], mode, {.Locals})
}

@(private = "file")
print_accesses_of_kind :: proc "contextless" (
	core: ^Core,
	access: u8,
	name: cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	variable: ^arch.Analysis_Var
	if name != nil {
		variable = arch.rz_analysis_function_get_var_byname(function, name)
		if variable == nil {
			log_failure("core: Cannot find variable %s\n", name)
			return .Error
		}
	}
	pj := state.d.pj if state.mode == .Json else nil
	rz_cmd_state_output_array_start(state)
	if variable != nil {
		print_accesses(core.cons, variable, access, pj)
	} else {
		print_chosen_accesses(core, function, access, nil, .All, pj)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_analysis_function_vars_reads_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_accesses_of_kind(core, arch.VAR_ACCESS_TYPE_READ, argv[1], state)
}

@(export)
rz_analysis_function_vars_writes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_accesses_of_kind(core, arch.VAR_ACCESS_TYPE_WRITE, argv[1], state)
}

@(private = "file")
put_disassembly :: proc "contextless" (
	core: ^Core,
	variable: ^arch.Analysis_Var,
	access: u8,
	key: cstring,
	pj: ^util.Pj,
) {
	util.pj_ka(pj, key)
	for item in vector_elements(&variable.accesses, arch.Analysis_Var_Access) {
		if item.type & access == 0 {
			continue
		}
		addr := variable.fcn.addr + u64(item.offset)
		text := rz_core_disasm_instruction(core, addr, addr, variable.fcn, false)
		util.pj_o(pj)
		util.pj_kn(pj, "addr", addr)
		util.pj_ks(pj, "disasm", text_or_empty(text))
		util.pj_end(pj)
		util.free(rawptr(text))
	}
	util.pj_end(pj)
}

@(private = "file")
print_disassembly :: proc "contextless" (
	core: ^Core,
	variable: ^arch.Analysis_Var,
	access: u8,
	format: cstring,
) {
	for item in vector_elements(&variable.accesses, arch.Analysis_Var_Access) {
		if item.type & access == 0 {
			continue
		}
		addr := variable.fcn.addr + u64(item.offset)
		cons.rz_cons_printf(core.cons, format, addr)
		rz_core_seek(core, addr, true)
		rz_core_print_disasm_instructions(core, 0, 1)
	}
}

// Prints the instructions which use the variables.
@(export)
rz_analysis_function_vars_dis_refs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if state.mode == .Json {
		pj := state.d.pj
		util.pj_a(pj)
		for item in vector_pointers(&function.vars) {
			variable := (^arch.Analysis_Var)(item)
			util.pj_o(pj)
			util.pj_ks(pj, "name", variable.name)
			put_disassembly(core, variable, arch.VAR_ACCESS_TYPE_READ, "reads", pj)
			put_disassembly(core, variable, arch.VAR_ACCESS_TYPE_WRITE, "writes", pj)
			util.pj_end(pj)
		}
		util.pj_end(pj)
		return .Ok
	}
	offset := core.offset
	for item in vector_pointers(&function.vars) {
		variable := (^arch.Analysis_Var)(item)
		cons.rz_cons_printf(core.cons, "* %s\n", variable.name)
		print_disassembly(core, variable, arch.VAR_ACCESS_TYPE_READ, "R 0x%llx  ")
		print_disassembly(core, variable, arch.VAR_ACCESS_TYPE_WRITE, "W 0x%llx  ")
	}
	rz_core_seek(core, offset, false)
	return .Ok
}
