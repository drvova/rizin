// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Shows, renames and removes variables.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	// cprint.c
	rz_core_print_hexdump_refs :: proc(core: ^Core, addr: u64, length: c.size_t, word_size: c.int) -> cstring ---
	rz_core_print_format :: proc(core: ^Core, format: cstring, mode: c.int, addr: u64) -> cstring ---
}

// Mirrors RZ_PRINT_MUSTSEE.
@(private = "file")
FORMAT_PRINT :: 1

// Renames the variable, or the one which the instruction at the seek uses if name is nil.
@(export)
rz_core_analysis_var_rename :: proc "c" (core: ^Core, name, newname: cstring) -> c.bool {
	old := name
	op := rz_core_analysis_op(core, core.offset, arch.OP_MASK_BASIC)
	defer arch.rz_analysis_op_free(op)
	if old == nil {
		used: ^arch.Analysis_Var
		if op != nil {
			used = arch.rz_analysis_get_used_function_var(core.analysis, op.addr)
		}
		if used == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: cannot find var at 0x%08llx\n",
				core.offset,
			)
			return false
		}
		old = used.name
	}
	fcn := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_ANY)
	if fcn == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot find function at 0x%08llx\n",
			core.offset,
		)
		return false
	}
	message: cstring
	variable := arch.rz_analysis_function_get_var_byname(fcn, old)
	owner := arch.rz_analysis_function_get_var_byname(fcn, newname) if variable != nil else nil
	if variable == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find var by name (%s)\n", old)
		return false
	} else if owner != nil && owner != variable {
		message = "core: var name already in use (%s)\n"
	} else if owner == nil && !arch.rz_analysis_var_rename(variable, newname, false) {
		message = "core: invalid var name (%s)\n"
	}
	if message != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, message, newname)
		return false
	}
	return true
}

// Deletes the variable with the name, or the offset for one on the stack.
@(export)
rz_core_analysis_function_delete_var :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	kind: arch.Analysis_Var_Storage_Type,
	id: cstring,
) -> c.bool {
	variable: ^arch.Analysis_Var
	first := ([^]u8)(id)[0]
	if kind == .Stack && first >= '0' && first <= '9' {
		offset := i64(util.rz_num_math_ut64(core.num, id))
		variable = arch.rz_analysis_function_get_stack_var_at(fcn, offset)
	} else {
		variable = arch.rz_analysis_function_get_var_byname(fcn, id)
	}
	if variable == nil || variable.storage.type != kind {
		return false
	}
	arch.rz_analysis_var_delete(variable)
	return true
}

// The address of a variable on the stack for the current base pointer, or max(u64).
@(export)
rz_core_analysis_var_addr :: proc "c" (core: ^Core, var: ^arch.Analysis_Var) -> u64 {
	if !util.precondition(core != nil && var != nil) || var.storage.type != .Stack {
		return max(u64)
	}
	base := rz_core_reg_getv_by_role_or_name(core, "BP")
	return base + u64(var.fcn.bp_off) + u64(var.storage.stack_off)
}

// The caller owns the text. It is nil if there is nothing to show.
@(private = "file")
value_text :: proc "contextless" (
	core: ^Core,
	variable: ^arch.Analysis_Var,
	format: cstring,
) -> cstring {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	is_number := bool(
		types.rz_type_is_strictly_atomic(typedb, variable.type) &&
		types.rz_type_atomic_str_eq(typedb, variable.type, "int"),
	)
	word_size := arch.rz_analysis_get_address_bits(core.analysis) / 8
	#partial switch variable.storage.type {
	case .Reg:
		name := variable.storage.reg
		if is_number {
			value := debug.rz_debug_reg_get(core.dbg, name)
			return rz_core_print_hexdump_refs(core, value, c.size_t(word_size), word_size)
		}
		// Not rz_debug_reg_get(), so that the value is also right without a debugger
		reg := rz_core_reg_default(core)
		item := regs.rz_reg_get(reg, name, REGISTER_TYPE_ANY) if reg != nil else nil
		value := regs.rz_reg_get_value(reg, item) if item != nil else 0
		return util.rz_str_newf("  : %s : 0x%08llx\n", name, value)
	case .Stack:
		addr := rz_core_analysis_var_addr(core, variable)
		if is_number {
			return rz_core_print_hexdump_refs(core, addr, c.size_t(word_size), word_size)
		}
		return rz_core_print_format(core, format, FORMAT_PRINT, addr)
	}
	return util.rz_str_dup("unimplemented")
}

// The value of the variable as text, which the caller owns.
@(export)
rz_core_analysis_var_display :: proc "c" (
	core: ^Core,
	var: ^arch.Analysis_Var,
	add_name: c.bool,
) -> cstring {
	text := util.rz_strbuf_new(nil)
	format := types.rz_type_as_format(arch.rz_analysis_get_type_db(core.analysis), var.type)
	if format == nil {
		return cstring(util.rz_strbuf_drain(text))
	}
	if add_name {
		kind: cstring = "arg" if arch.rz_analysis_var_is_arg(var) else "var"
		util.rz_strbuf_appendf(text, "%s %s = ", kind, var.name)
	}
	if value := value_text(core, var, format); value != nil {
		util.rz_strbuf_append(text, value)
		util.free(rawptr(value))
	}
	util.free(rawptr(format))
	return cstring(util.rz_strbuf_drain(text))
}

@(export)
rz_core_analysis_all_vars_display :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	add_name: c.bool,
) -> cstring {
	text := util.rz_strbuf_new(nil)
	for item in util.pointers(&fcn.vars) {
		value := rz_core_analysis_var_display(core, (^arch.Analysis_Var)(item), add_name)
		util.rz_strbuf_append(text, value)
		util.free(rawptr(value))
	}
	return cstring(util.rz_strbuf_drain(text))
}

@(private = "file")
add_global_json :: proc "contextless" (
	pj: ^util.Pj,
	global: ^arch.Analysis_Var_Global,
	type: cstring,
	size: u64,
) {
	addr: [32]u8
	util.snprintf(&addr[0], len(addr), "0x%llx", global.addr)
	util.pj_o(pj)
	util.pj_ks(pj, "name", global.name)
	util.pj_ks(pj, "type", type)
	util.pj_kn(pj, "size", size)
	util.pj_ks(pj, "addr", cstring(&addr[0]))
	if !util.str_is_empty(global.coord.decl_file) {
		util.pj_ks(pj, "decl_file", global.coord.decl_file)
	}
	if global.coord.decl_line != max(u32) {
		util.pj_kn(pj, "decl_line", u64(global.coord.decl_line))
	}
	if global.coord.decl_col != max(u32) {
		util.pj_kn(pj, "decl_col", u64(global.coord.decl_col))
	}
	util.pj_end(pj)
}

@(private = "file")
show_global :: proc "contextless" (
	console: ^cons.Cons,
	analysis: ^arch.Analysis,
	global: ^arch.Analysis_Var_Global,
	state: ^Command_Output,
) {
	typedb := arch.rz_analysis_get_type_db(analysis)
	type := types.rz_type_as_string(typedb, global.type)
	if type == nil {
		return
	}
	defer util.free(rawptr(type))
	size := types.rz_type_db_get_bitsize(typedb, global.type) / 8
	file := global.coord.decl_file
	line, column := c.int(global.coord.decl_line), c.int(global.coord.decl_col)
	has_file := !util.str_is_empty(file)
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_println(console, global.name)
	case .Standard:
		cons.rz_cons_printf(console, "global %s %s @ 0x%llx", type, global.name, global.addr)
		if has_file {
			cons.rz_cons_printf(console, " %s:%d%d\n", file, line, column)
		} else {
			cons.rz_cons_strcat(console, "\n")
		}
	case .Json:
		add_global_json(state.d.pj, global, type, size)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"ssxxsdd",
			global.name,
			type,
			size,
			global.addr,
			file if has_file else cstring("-"),
			line,
			column,
		)
	}
}

// Prints the global variable with the name, or all for nil.
@(export)
rz_analysis_var_global_list_show :: proc "c" (
	analysis: ^arch.Analysis,
	state: ^Command_Output,
	name: cstring,
	console: ^cons.Cons,
) -> c.bool {
	if !util.precondition(analysis != nil && state != nil && console != nil) {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"ssxxsnn",
		cstring("name"),
		cstring("type"),
		cstring("size"),
		cstring("address"),
		cstring("decl_file"),
		cstring("decl_line"),
		cstring("decl_col"),
	)
	if name != nil {
		global := arch.rz_analysis_var_global_get_byname(analysis, name)
		if global != nil {
			show_global(console, analysis, global, state)
		} else {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Global variable '%s' does not exist!\n",
				name,
			)
		}
		return true
	}
	iterator := util.rz_rbtree_first(arch.rz_analysis_get_global_var_tree(analysis)^)
	for iterator.length > 0 {
		node := iterator.path[iterator.length - 1]
		show_global(console, analysis, container_of(node, arch.Analysis_Var_Global, "rb"), state)
		util.rz_rbtree_iter_next(&iterator)
	}
	return true
}

// Describes the variable with its type, constraints and where it is. The caller owns the text.
@(export)
rz_core_analysis_var_to_string :: proc "c" (core: ^Core, var: ^arch.Analysis_Var) -> cstring {
	if !util.precondition(core != nil && var != nil) {
		return nil
	}
	text := util.rz_strbuf_new(nil)
	if text == nil {
		return nil
	}
	colors: [3]cstring = {"", "", ""}
	if config.rz_config_get_i(core.config, "scr.color") > 0 &&
	   config.rz_config_get_b(core.config, "scr.color.args") {
		palette := &core.cons.current.pal
		colors = {palette.func_var, palette.func_var_type, palette.func_var_addr}
	}
	type := types.rz_type_as_string(arch.rz_analysis_get_type_db(core.analysis), var.type)
	constraints := arch.rz_analysis_var_get_constraints_readable(var)
	util.rz_strbuf_appendf(
		text,
		"%s%s %s%s%s%s %s%s%s%s@ ",
		colors[0],
		cstring("arg") if arch.rz_analysis_var_is_arg(var) else cstring("var"),
		colors[1],
		type,
		cstring("") if util.rz_str_endswith(type, "*") else cstring(" "),
		var.name,
		colors[2],
		cstring(" { ") if constraints != nil else cstring(""),
		text_or_empty(constraints),
		cstring("} ") if constraints != nil else cstring(""),
	)
	util.free(rawptr(type))
	util.free(rawptr(constraints))
	arch.rz_analysis_var_storage_dump(core.analysis, text, var, &var.storage)
	return cstring(util.rz_strbuf_drain(text))
}
