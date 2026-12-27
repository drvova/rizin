// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The lines above the first instruction of a function: its signature, variables and imports.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The value of asm.var.summary to list the variables together with their values
@(private = "file")
SHOW_VALUES :: -1

@(private = "file")
Variable_Counts :: struct {
	stack, registers: c.int,
}

@(private = "file")
count_variables :: proc "contextless" (list: ^util.List) -> (variables, arguments: Variable_Counts) {
	node := list.head
	for variable in next_list_value(&node, ^arch.Analysis_Var) {
		counts := &arguments if arch.rz_analysis_var_is_arg(variable) else &variables
		#partial switch variable.storage.type {
		case .Stack:
			counts.stack += 1
		case .Reg:
			counts.registers += 1
		}
	}
	return
}

@(private = "file")
print_count :: proc "contextless" (ds: ^Disassembly, count: c.int) {
	reset := color_of(ds, cons.ANSI_RESET)
	color := palette_of(ds).num if count != 0 else reset
	cons.rz_cons_printf(ds.core.cons, "%s%d%s", color, count, reset)
}

// Prints how many variables there are on the stack and in registers for asm.var.summary=2.
@(private = "file")
print_short_summary_line :: proc "contextless" (ds: ^Disassembly, title: cstring, counts: Variable_Counts) {
	begin_line(ds)
	print_border(ds)
	print_text(ds.core, title)
	print_count(ds, counts.stack)
	print_text(ds.core, " ")
	print_count(ds, counts.registers)
	end_line(ds)
}

@(private = "file")
print_summary_line :: proc "contextless" (ds: ^Disassembly, title: cstring, variables, arguments: c.int) {
	begin_line(ds)
	print_border(ds)
	print_text(ds.core, title)
	print_count(ds, variables + arguments)
	print_text(ds.core, " (vars ")
	print_count(ds, variables)
	print_text(ds.core, ", args ")
	print_count(ds, arguments)
	print_text(ds.core, ")")
	end_line(ds)
}

@(private = "file")
print_variable_summary :: proc "contextless" (ds: ^Disassembly, list: ^util.List, summary: c.int) {
	SHORT :: 2
	if list_is_empty(list) {
		return
	}
	variables, arguments := count_variables(list)
	if summary == SHORT {
		print_short_summary_line(ds, "vars: ", variables)
		print_short_summary_line(ds, "args: ", arguments)
	} else {
		print_summary_line(ds, "stack: ", variables.stack, arguments.stack)
		print_summary_line(ds, "rg: ", variables.registers, arguments.registers)
	}
}

// Whether a folded line can show where the variable is.
@(private = "file")
is_foldable :: proc "contextless" (variable: ^arch.Analysis_Var) -> bool {
	type := variable.storage.type
	return !arch.rz_analysis_var_is_arg(variable) && (type == .Stack || type == .Reg)
}

// The number of variables in a row which have the same type and can be folded.
@(private = "file")
count_foldable :: proc "contextless" (typedb: ^types.Type_DB, node: ^util.List_Node, type: cstring) -> (count: int) {
	for node := node; node != nil; node = node.next {
		variable := (^arch.Analysis_Var)(node.val)
		if !is_foldable(variable) {
			break
		}
		other := types.rz_type_as_string(typedb, variable.type)
		is_same := other != nil && util.strcmp(other, type) == 0
		util.free(rawptr(other))
		if !is_same {
			break
		}
		count += 1
	}
	return
}

// Prints several variables of the same type on one line, for the option asm.var.fold. Returns how
// many ones it covers, or 0 if there is nothing to fold.
@(private = "file")
print_folded_variables :: proc "contextless" (ds: ^Disassembly, node: ^util.List_Node) -> int {
	FEWEST :: 3
	HIDING_SHOWN :: 2
	mode := ds.settings.variable_folding
	first := (^arch.Analysis_Var)(node.val)
	if util.strcmp(mode, "none") == 0 || !is_foldable(first) {
		return 0
	}
	typedb := arch.rz_analysis_get_type_db(ds.core.analysis)
	type := types.rz_type_as_string(typedb, first.type)
	defer util.free(rawptr(type))
	if type == nil {
		return 0
	}
	count := count_foldable(typedb, node, type)
	if count < FEWEST {
		return 0
	}
	shown := FEWEST if util.strcmp(mode, "group") == 0 else HIDING_SHOWN

	console := ds.core.cons
	begin_line(ds)
	print_margin_above(ds)
	cons.rz_cons_printf(console, "%s; var %s [", argument_color(ds, palette_of(ds).func_var), type)
	node := node
	for i in 0 ..< shown {
		variable := (^arch.Analysis_Var)(node.val)
		cons.rz_cons_printf(console, "%s%s @ ", cstring("") if i == 0 else cstring("; "), variable.name)
		if variable.storage.type == .Reg {
			print_text(ds.core, variable.storage.reg)
		} else {
			offset := i64(variable.storage.stack_off)
			sign: cstring = "+" if offset >= 0 else "-"
			cons.rz_cons_printf(console, "stack %s 0x%llx", sign, abs(offset))
		}
		node = node.next
	}
	is_hiding := util.strcmp(mode, "hide") == 0
	print_text(ds.core, " ...]" if is_hiding else "]")
	print_color_reset(ds)
	end_line(ds)
	return count if is_hiding else shown
}

@(private = "file")
print_variable :: proc "contextless" (ds: ^Disassembly, variable: ^arch.Analysis_Var) {
	core := ds.core
	begin_line(ds)
	print_margin_above(ds)
	if ds.settings.flag_offsets {
		print_offset(ds)
	}
	print_text(core, argument_color(ds, palette_of(ds).func_var))
	print_text(core, "; ")
	text := rz_core_analysis_var_to_string(core, variable)
	if text != nil {
		print_text(core, text)
		util.free(rawptr(text))
	}
	if ds.settings.variable_summary == SHOW_VALUES {
		value := rz_core_analysis_var_display(core, variable, false)
		if value != nil {
			util.rz_str_replace_char(([^]u8)(value), '\n', 0)
			cons.rz_cons_printf(core.cons, " = %s", value)
			util.free(rawptr(value))
		}
	}
	if variable.comment != nil {
		color := color_of(ds, palette_of(ds).comment)
		cons.rz_cons_printf(core.cons, "    %s; %s", color, variable.comment)
	}
	print_color_reset(ds)
	end_line(ds)
}

// Whether the line of a variable shows more than the signature, which has its type, name and
// location.
@(private = "file")
has_details :: proc "contextless" (variable: ^arch.Analysis_Var) -> bool {
	if variable.comment != nil {
		return true
	}
	constraints := arch.rz_analysis_var_get_constraints_readable(variable)
	defer util.free(rawptr(constraints))
	return constraints != nil
}

// Prints a line for each variable. The signature shows some of them already.
@(private = "file")
print_variables :: proc "contextless" (
	ds: ^Disassembly,
	variables: ^util.List,
	in_signature: ^util.Pointer_Vector,
) {
	remaining: ^util.List
	defer util.rz_list_free(remaining)
	if in_signature.v.len > 0 {
		remaining = util.rz_list_new()
		node := variables.head
		for variable in next_list_value(&node, ^arch.Analysis_Var) {
			if util.rz_pvector_contains(in_signature, variable) == nil || has_details(variable) {
				util.rz_list_append(remaining, variable)
			}
		}
	}
	list := remaining if remaining != nil else variables
	node := list.head if list != nil else nil
	for node != nil {
		folded := print_folded_variables(ds, node)
		if folded == 0 {
			print_variable(ds, (^arch.Analysis_Var)(node.val))
			folded = 1
		}
		for _ in 0 ..< folded {
			node = node.next
		}
	}
}

// The name of a function to show in its signature.
@(private = "file")
shown_name :: proc "contextless" (flags: ^flag.Flag, function: ^arch.Analysis_Function) -> cstring {
	if flags.realnames {
		item := flag.rz_flag_get(flags, function.name)
		if item != nil && item.realname != nil {
			return item.realname
		}
	}
	return function.name
}

@(private = "file")
print_signature_margin :: proc "contextless" (ds: ^Disassembly, function: ^arch.Analysis_Function) {
	if function.type == arch.FCN_TYPE_LOC {
		print_location_border(ds)
		return
	}
	if ds.settings.lines_function {
		ds.border = .Head
	}
	print_border(ds)
	if ds.settings.flag_offsets {
		print_left_columns(ds, ds.row)
		print_offset(ds)
	}
}

// Prints the signature. Adds the variables whose location is a part of it to shown.
@(private = "file")
print_signature :: proc "contextless" (
	ds: ^Disassembly,
	function: ^arch.Analysis_Function,
	variables: ^arch.Analysis_Fcn_Vars_Cache,
	shown: ^util.Pointer_Vector,
) {
	core := ds.core
	color := color_of(ds, palette_of(ds).fname)
	print_text(core, color)
	switch function.type {
	case arch.FCN_TYPE_FCN, arch.FCN_TYPE_SYM:
	case arch.FCN_TYPE_IMP:
		print_text(core, "(imp) ")
	case:
		print_text(core, "(loc) ")
	}
	if ds.settings.function_size {
		cons.rz_cons_printf(core.cons, "%lld: ", i64(arch.rz_analysis_function_realsize(function)))
	}
	name := shown_name(core.flags, function)
	signature: cstring
	if ds.settings.signature {
		signature = arch.rz_analysis_fcn_format_sig(
			core.analysis,
			function,
			name,
			variables,
			color,
			color_of(ds, cons.ANSI_RESET),
			shown,
		)
	}
	print_text(core, signature if signature != nil else name)
	util.free(rawptr(signature))
}

@(private = "file")
print_imports :: proc "contextless" (ds: ^Disassembly, title: cstring, imports: ^util.List) {
	node := imports.head if imports != nil else nil
	for name in next_list_value(&node, cstring) {
		begin_line(ds)
		print_border(ds)
		print_left_columns(ds, ds.row)
		cons.rz_cons_printf(ds.core.cons, "%s %s", title, name)
		end_line(ds)
	}
}

// A long list of variables is replaced by a summary if it does not fit on the screen.
@(private = "file")
variable_summary :: proc "contextless" (ds: ^Disassembly, variables: ^util.List) -> c.int {
	MARGIN :: 10
	summary := ds.settings.variable_summary
	if !ds.interactive || summary != 0 {
		return summary
	}
	count := c.int(list_length(variables))
	return 1 if count > MARGIN && count + MARGIN > ds.line_limit else 0
}

// Prints the start of a function if there is one at the current address.
@(private)
print_function :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.functions {
		return
	}
	core := ds.core
	function := arch.rz_analysis_get_function_at(core.analysis, ds.at)
	if function == nil {
		return
	}
	begin_line(ds)
	variables: arch.Analysis_Fcn_Vars_Cache
	arch.rz_analysis_fcn_vars_cache_init(core.analysis, &variables, function)
	defer arch.rz_analysis_fcn_vars_cache_fini(&variables)
	summary := variable_summary(ds, variables.sorted_vars)

	in_signature: util.Pointer_Vector
	util.rz_pvector_init(&in_signature, nil)
	defer util.rz_pvector_fini(&in_signature)
	print_signature_margin(ds, function)
	// The locations are in the signature only if they replace the lines of the arguments
	has_locations := ds.settings.signature_locations && ds.settings.variables && summary == 0
	print_signature(ds, function, &variables, &in_signature if has_locations else nil)
	end_line(ds)

	if ds.settings.lines_function {
		ds.border = .Middle
	}
	if ds.settings.variables {
		if summary == 0 || summary == SHOW_VALUES {
			print_variables(ds, variables.sorted_vars, &in_signature)
		} else {
			print_variable_summary(ds, variables.sorted_vars, summary)
		}
	}
	if ds.function != nil {
		print_imports(ds, ".import", ds.function.imports)
	}
	print_imports(ds, ".globalimport", arch.rz_analysis_get_imports(core.analysis))
}
