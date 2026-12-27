// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands afv: the arguments and local variables of a function.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
SIZE_OF_NEW_VARIABLE :: 4

// The width of the column of the names in the stack frame.
@(private = "file")
FRAME_NAME_WIDTH :: 10

@(private = "file")
Variable_Colors :: struct {
	kind, type, addr, reset: cstring,
}

@(private = "file")
variable_colors :: proc "contextless" (core: ^Core) -> Variable_Colors {
	if i64(config.rz_config_get_i(core.config, "scr.color")) <= 0 ||
	   !config.rz_config_get_b(core.config, "scr.color.args") {
		return {"", "", "", ""}
	}
	palette := &core.cons.current.pal
	return {palette.func_var, palette.func_var_type, palette.func_var_addr, util.COLOR_RESET_ALL}
}

@(private = "file")
compare_storage :: proc "c" (a, b, user: rawptr) -> c.int {
	if a == nil || b == nil {
		return 0
	}
	return arch.rz_analysis_var_storage_cmp(
		&(^arch.Analysis_Var)(a).storage,
		&(^arch.Analysis_Var)(b).storage,
	)
}

@(private = "file")
put_variable :: proc "contextless" (pj: ^util.Pj, variable: ^arch.Analysis_Var, type: cstring) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", variable.name)
	util.pj_kb(pj, "arg", arch.rz_analysis_var_is_arg(variable))
	util.pj_ks(pj, "type", type)
	arch.rz_analysis_var_storage_dump_pj(pj, variable, &variable.storage)
	util.pj_end(pj)
}

// The texts of a variable, which are owned.
@(private = "file")
Variable_Texts :: struct {
	type, storage: cstring,
	// Can be nil
	constraints:   cstring,
	// Only of variables from DWARF
	location:      cstring,
}

@(private = "file")
variable_texts :: proc "contextless" (core: ^Core, variable: ^arch.Analysis_Var) -> Variable_Texts {
	texts := Variable_Texts {
		type        = types.rz_type_as_string(
			arch.rz_analysis_get_type_db(core.analysis),
			variable.type,
		),
		storage     = arch.rz_analysis_var_storage_to_string(core.analysis, variable, &variable.storage),
		constraints = arch.rz_analysis_var_get_constraints_readable(variable),
	}
	if variable.origin.kind == .Dwarf {
		options := binary.Dwarf_Dump_Options {
			dwarf_register_mapping = arch.rz_analysis_get_debug_info(core.analysis).dwarf_register_mapping,
			loclist_sep            = ",\t",
			loclist_indent         = "",
			expr_sep               = ",\t",
			expr_indent            = "",
			composite_sep          = ",\t",
			composite_indent       = "",
		}
		texts.location = cstring(
			binary.rz_bin_dwarf_location_to_string(variable.origin.dw_var.location, &options),
		)
	}
	return texts
}

@(private = "file")
free_texts :: proc "contextless" (texts: Variable_Texts) {
	util.free(rawptr(texts.type))
	util.free(rawptr(texts.storage))
	util.free(rawptr(texts.constraints))
	util.free(rawptr(texts.location))
}

@(private = "file")
print_variable :: proc "contextless" (
	core: ^Core,
	variable: ^arch.Analysis_Var,
	texts: Variable_Texts,
	colors: Variable_Colors,
	is_long: bool,
) {
	kind: cstring = "arg" if arch.rz_analysis_var_is_arg(variable) else "var"
	separator: cstring = "" if util.rz_str_endswith(texts.type, "*") else " "
	cons.rz_cons_printf(
		core.cons,
		"%s%s %s%s%s%s",
		colors.kind,
		kind,
		colors.type,
		texts.type,
		separator,
		variable.name,
	)
	cons.rz_cons_printf(core.cons, " %s", colors.addr)
	if texts.constraints != nil {
		cons.rz_cons_printf(core.cons, " { %s} ", texts.constraints)
	}
	if is_long && variable.origin.kind == .Dwarf {
		cons.rz_cons_printf(core.cons, "%sorigin=DWARF @ %s\n", colors.reset, texts.location)
	} else {
		cons.rz_cons_printf(core.cons, "@ %s%s\n", texts.storage, colors.reset)
	}
}

// Sorts and prints the variables, which can be nil.
@(private = "file")
print_variables :: proc "contextless" (core: ^Core, state: ^Command_Output, variables: ^util.List) {
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"bsssss",
		cstring("is_arg"),
		cstring("name"),
		cstring("type"),
		cstring("constraints"),
		cstring("origin"),
		cstring("addr"),
	)
	if list_is_empty(variables) {
		return
	}
	util.rz_list_sort(variables, compare_storage, nil)
	colors := variable_colors(core)
	for node := variables.head; node != nil; node = node.next {
		variable := (^arch.Analysis_Var)(node.val)
		texts := variable_texts(core, variable)
		#partial switch state.mode {
		case .Json:
			put_variable(state.d.pj, variable, texts.type)
		case .Standard, .Long:
			print_variable(core, variable, texts, colors, state.mode == .Long)
		case .Table:
			is_dwarf := variable.origin.kind == .Dwarf
			util.rz_table_add_rowf(
				state.d.t,
				"bsssss",
				c.int(arch.rz_analysis_var_is_arg(variable)),
				variable.name,
				texts.type,
				texts.constraints,
				cstring("DWARF") if is_dwarf else cstring("rizin"),
				texts.location if is_dwarf else texts.storage,
			)
		}
		free_texts(texts)
	}
}

@(private)
print_variables_in :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	kind: arch.Analysis_Var_Storage_Type,
	state: ^Command_Output,
) {
	if list := arch.rz_analysis_var_list(function, kind); list != nil {
		print_variables(core, state, list)
		util.rz_list_free(list)
	}
}

@(export)
rz_analysis_function_vars_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	#partial switch state.mode {
	case .Standard, .Long, .Table:
		for kind in arch.Analysis_Var_Storage_Type {
			print_variables_in(core, function, kind, state)
		}
	case .Json:
		util.pj_o(state.d.pj)
		for kind in arch.Analysis_Var_Storage_Type {
			list := arch.rz_analysis_var_list(function, kind)
			if !list_is_empty(list) {
				util.pj_k(state.d.pj, arch.rz_analysis_var_storage_type_to_string(kind))
				print_variables(core, state, list)
			}
			util.rz_list_free(list)
		}
		util.pj_end(state.d.pj)
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

@(private = "file")
find_variable :: proc "contextless" (
	function: ^arch.Analysis_Function,
	name, message: cstring,
) -> ^arch.Analysis_Var {
	variable := arch.rz_analysis_function_get_var_byname(function, name)
	if variable == nil {
		log_failure(message, name)
	}
	return variable
}

@(export)
rz_analysis_function_vars_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if argv[1] == "*" {
		arch.rz_analysis_function_delete_all_vars(function)
		return .Ok
	}
	variable := find_variable(function, argv[1], "Variable \"%s\" not found.\n")
	if variable == nil {
		return .Error
	}
	arch.rz_analysis_var_delete(variable)
	return .Ok
}

@(export)
rz_analysis_function_vars_detect_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	arch.rz_analysis_function_delete_all_vars(function)
	rz_core_recover_vars(core, function, false)
	return .Ok
}

// Prints the value of one variable or of all.
@(export)
rz_analysis_function_vars_display_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if argc == 1 {
		print_owned(core.cons, rz_core_analysis_all_vars_display(core, function, true))
		return .Ok
	}
	variable := find_variable(function, argv[1], "core: Cannot find variable '%s' in current function\n")
	if variable == nil {
		return .Error
	}
	print_owned(core.cons, rz_core_analysis_var_display(core, variable, true))
	return .Ok
}

// Sorts variables on the stack from the highest to the lowest offset.
@(private = "file")
compare_offsets :: proc "c" (a, b, user: rawptr) -> c.int {
	first, second := &(^arch.Analysis_Var)(a).storage, &(^arch.Analysis_Var)(b).storage
	if first.type != second.type {
		return c.int(first.type) - c.int(second.type)
	}
	if first.type == .Stack {
		return c.int(second.stack_off > first.stack_off) - c.int(second.stack_off < first.stack_off)
	}
	return 0
}

@(export)
rz_analysis_function_vars_stackframe_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	variables := util.rz_pvector_new(nil)
	defer util.rz_pvector_free(variables)
	for item in vector_pointers(&function.vars) {
		push_pointer(variables, item)
	}
	util.rz_pvector_sort(variables, compare_offsets, nil)
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	rz_cmd_state_output_array_start(state)
	for item in vector_pointers(variables) {
		variable := (^arch.Analysis_Var)(item)
		if variable.storage.type != .Stack {
			continue
		}
		type := types.rz_type_as_string(typedb, variable.type)
		if state.mode == .Json {
			put_variable(state.d.pj, variable, text_or_empty(type))
		} else {
			offset := variable.storage.stack_off
			cons.rz_cons_printf(
				core.cons,
				"%c0x%08llx  %s:%*s%s\n",
				c.int('-' if offset < 0 else '+'),
				abs(offset),
				variable.name,
				c.int(max(FRAME_NAME_WIDTH - int(util.strlen(variable.name)), 0)),
				cstring(""),
				type,
			)
		}
		util.free(rawptr(type))
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// Arguments: the new name and optionally the old one.
@(export)
rz_analysis_function_vars_rename_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_analysis_var_rename(core, argv[2], argv[1]))
}

@(export)
rz_analysis_function_vars_type_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	variable := find_variable(function, argv[1], "core: Cannot find variable %s\n")
	if variable == nil {
		return .Error
	}
	type := parse_type_argument(core, argv[2], "core: Cannot parse type \"%s\":\n%s\n")
	if type == nil {
		return .Error
	}
	arch.rz_analysis_var_set_type(variable, type, true)
	return .Ok
}

@(private = "file")
delete_variable :: proc "contextless" (
	core: ^Core,
	kind: arch.Analysis_Var_Storage_Type,
	name: cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	rz_core_analysis_function_delete_var(core, function, kind, name)
	return .Ok
}

@(private = "file")
delete_variables :: proc "contextless" (core: ^Core, kind: arch.Analysis_Var_Storage_Type) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	arch.rz_analysis_function_delete_vars_by_storage_type(function, kind)
	return .Ok
}

@(private = "file")
add_variable :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	storage: arch.Analysis_Var_Storage,
	name, type_name: cstring,
) -> Command_Status {
	type := parse_type_argument(core, type_name, "core: Cannot parse type \"%s\":\n%s\n")
	if type == nil {
		return .Error
	}
	place := storage
	arch.rz_analysis_function_set_var(function, &place, type, SIZE_OF_NEW_VARIABLE, name)
	types.rz_type_free(type)
	return .Ok
}

// Records that the instruction at the address reads or writes the variable.
@(private = "file")
set_access :: proc "contextless" (
	core: ^Core,
	storage: arch.Analysis_Var_Storage,
	addr: u64,
	access: c.int,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	place := storage
	variable := arch.rz_analysis_function_get_var_at(function, &place)
	if variable == nil {
		text := arch.rz_analysis_var_storage_to_string(core.analysis, nil, &place)
		log_failure("core: Cannot find variable with %s\n", text)
		util.free(rawptr(text))
		return .Error
	}
	op := rz_core_analysis_op(core, addr, 0)
	// This is the address on the stack instead of what the access adds to the register.
	addend := storage.stack_off if storage.type == .Stack else 0
	// An access always has a register name.
	register := text_or_empty(op.ireg if op != nil else nil)
	arch.rz_analysis_var_set_access(variable, register, addr, access, addend)
	arch.rz_analysis_op_free(op)
	return .Ok
}

// Prints the variables on the stack, or adds one with an offset, a name and optionally a type.
@(export)
rz_analysis_function_vars_stack_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if argc == 1 {
		print_variables_in(core, function, .Stack, state)
		return .Ok
	}
	if argc == 2 {
		// A new variable needs a name
		return .Wrong_Args
	}
	storage := arch.Analysis_Var_Storage {
		type      = .Stack,
		stack_off = i64(i32(evaluate(core, argv[1]))),
	}
	return add_variable(core, function, storage, argv[2], argv[3] if argc > 3 else "int")
}

@(export)
rz_analysis_function_vars_stack_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return delete_variable(core, .Stack, argv[1])
}

@(export)
rz_analysis_function_vars_stack_del_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return delete_variables(core, .Stack)
}

@(private = "file")
set_stack_access :: proc "contextless" (core: ^Core, argv: [^]cstring, access: c.int) -> Command_Status {
	storage := arch.Analysis_Var_Storage {
		type      = .Stack,
		stack_off = i64(evaluate(core, argv[1])),
	}
	return set_access(core, storage, evaluate(core, argv[2]), access)
}

@(export)
rz_analysis_function_vars_stack_getref_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_stack_access(core, argv, arch.VAR_ACCESS_TYPE_READ)
}

@(export)
rz_analysis_function_vars_stack_setref_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_stack_access(core, argv, arch.VAR_ACCESS_TYPE_WRITE)
}

@(private = "file")
register_storage :: proc "contextless" (
	core: ^Core,
	name: cstring,
) -> (
	storage: arch.Analysis_Var_Storage,
	ok: bool,
) {
	item := regs.rz_reg_get(arch.rz_analysis_get_reg(core.analysis), name, REGISTER_TYPE_ANY)
	if item == nil {
		log_failure("core: Register not found\n")
		return
	}
	storage.type = .Reg
	storage.reg = item.name
	return storage, true
}

// Prints the variables in registers, or adds one with a register, a name and optionally a type.
@(export)
rz_analysis_function_vars_regs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if argc == 1 {
		print_variables_in(core, function, .Reg, state)
		return .Ok
	}
	if argc == 2 {
		// A new variable needs a name
		return .Wrong_Args
	}
	storage, ok := register_storage(core, argv[1])
	if !ok {
		return .Error
	}
	return add_variable(core, function, storage, argv[2], argv[3] if argc > 3 else "int")
}

@(export)
rz_analysis_function_vars_regs_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return delete_variable(core, .Reg, argv[1])
}

@(export)
rz_analysis_function_vars_regs_del_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return delete_variables(core, .Reg)
}

@(private = "file")
set_register_access :: proc "contextless" (core: ^Core, argv: [^]cstring, access: c.int) -> Command_Status {
	storage, ok := register_storage(core, argv[1])
	if !ok {
		return .Error
	}
	return set_access(core, storage, evaluate(core, argv[2]), access)
}

@(export)
rz_analysis_function_vars_regs_getref_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_register_access(core, argv, arch.VAR_ACCESS_TYPE_READ)
}

@(export)
rz_analysis_function_vars_regs_setref_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return set_register_access(core, argv, arch.VAR_ACCESS_TYPE_WRITE)
}
