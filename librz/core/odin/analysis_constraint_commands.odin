// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The constraints of local and global variables.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
print_constraints :: proc "contextless" (
	console: ^cons.Cons,
	state: ^Command_Output,
	name, text: cstring,
	constraints: ^util.Vector,
	with_name: bool,
) {
	if state.mode == .Json {
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", name)
		util.pj_ks(pj, "constraints", text_or_empty(text))
		util.pj_ka(pj, "conditions")
		for constraint in vector_elements(constraints, types.Constraint) {
			util.pj_o(pj)
			util.pj_ks(pj, "cond", types.rz_type_cond_tostring(constraint.cond))
			util.pj_kn(pj, "value", constraint.val)
			util.pj_end(pj)
		}
		util.pj_end(pj)
		util.pj_end(pj)
	} else if with_name {
		cons.rz_cons_printf(console, "%s: %s\n", name, text_or_empty(text))
	} else if text != nil {
		cons.rz_cons_println(console, text)
	}
}

// Prints the constraints of the variable. In a list, variables without any are left out.
@(private = "file")
print_constraints_of :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	name: cstring,
	constraints: ^util.Vector,
	is_in_list: bool,
) {
	text := types.rz_type_interval_constraints_as_string(constraints)
	if !is_in_list || !util.str_is_empty(text) {
		print_constraints(core.cons, state, name, text, constraints, is_in_list)
	}
	util.free(rawptr(text))
}

@(private = "file")
local_variable :: proc "contextless" (core: ^Core, name: cstring) -> ^arch.Analysis_Var {
	function := current_function(core)
	if function == nil {
		return nil
	}
	variable := arch.rz_analysis_function_get_var_byname(function, name)
	if variable == nil {
		log_failure("core: Cannot find variable \"%s\" in the current function\n", name)
	}
	return variable
}

@(export)
rz_analysis_function_vars_constraints_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	if argc > 1 {
		variable := local_variable(core, argv[1])
		if variable == nil {
			return .Error
		}
		print_constraints_of(core, state, variable.name, &variable.constraints, false)
		return .Ok
	}
	for item in vector_pointers(&function.vars) {
		variable := (^arch.Analysis_Var)(item)
		print_constraints_of(core, state, variable.name, &variable.constraints, true)
	}
	return .Ok
}

// Parses the text into a vector which the caller has to finalize.
@(private = "file")
parse_constraints :: proc "contextless" (text: cstring, parsed: ^util.Vector) -> bool {
	util.rz_vector_init(parsed, size_of(types.Constraint), nil, nil)
	return bool(types.rz_type_interval_constraints_from_string(text, parsed))
}

@(export)
rz_analysis_function_vars_constraints_set_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	variable := local_variable(core, argv[1])
	if variable == nil {
		return .Error
	}
	parsed: util.Vector
	defer util.rz_vector_fini(&parsed)
	if !parse_constraints(argv[2], &parsed) {
		return .Error
	}
	arch.rz_analysis_var_clear_constraints(variable)
	for &constraint in vector_elements(&parsed, types.Constraint) {
		arch.rz_analysis_var_add_constraint(variable, &constraint)
	}
	return .Ok
}

@(export)
rz_analysis_function_vars_constraints_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	variable := local_variable(core, argv[1])
	if variable == nil {
		return .Error
	}
	arch.rz_analysis_var_clear_constraints(variable)
	return .Ok
}

@(export)
rz_analysis_global_variable_constraints_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	if argc > 1 {
		global := global_variable(core, argv[1])
		if global == nil {
			return .Error
		}
		print_constraints_of(core, state, global.name, &global.constraints, false)
		return .Ok
	}
	globals := arch.rz_analysis_var_global_get_all(core.analysis)
	for node := globals.head if globals != nil else nil; node != nil; node = node.next {
		global := (^arch.Analysis_Var_Global)(node.val)
		print_constraints_of(core, state, global.name, &global.constraints, true)
	}
	util.rz_list_free(globals)
	return .Ok
}

@(export)
rz_analysis_global_variable_constraints_set_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	global := global_variable(core, argv[1])
	if global == nil {
		return .Error
	}
	parsed: util.Vector
	defer util.rz_vector_fini(&parsed)
	if !parse_constraints(argv[2], &parsed) {
		return .Error
	}
	arch.rz_analysis_var_global_clear_constraints(global)
	for &constraint in vector_elements(&parsed, types.Constraint) {
		arch.rz_analysis_var_global_add_constraint(global, &constraint)
	}
	return .Ok
}

@(export)
rz_analysis_global_variable_constraints_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	global := global_variable(core, argv[1])
	if global == nil {
		return .Error
	}
	arch.rz_analysis_var_global_clear_constraints(global)
	return .Ok
}
