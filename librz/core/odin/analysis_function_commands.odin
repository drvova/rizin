// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands af which create, change and describe functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The number of bytes of a string which afx shows.
@(private = "file")
SHOWN_STRING_SIZE :: 8

@(export)
rz_analysis_function_add_nodepth_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_fcn(core, core.offset, max(u64), c.int(arch.Xref_Type.Null), 1)
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function != nil && rz_core_analysis_is_golang_fcn(core, function) {
		rz_core_analysis_resolve_golang_fcn_strings(core, function)
	}
	return .Ok
}

// The command af follows calls if the configuration tells so, and af+ always.
@(export)
rz_analysis_function_add_recu_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	is_recursive := argv[0] != "af" || config.rz_config_get_b(core.config, "analysis.calls")
	name := argv[1] if argc == 2 else nil
	return status_of(rz_core_analysis_function_add(core, name, core.offset, is_recursive))
}

@(private = "file")
function_type_of_letter :: proc "contextless" (letter: u8) -> c.int {
	switch letter {
	case 'l':
		return arch.FCN_TYPE_LOC
	case 'i':
		return arch.FCN_TYPE_IMP
	case 's':
		return arch.FCN_TYPE_SYM
	}
	return arch.FCN_TYPE_FCN
}

// Creates a function without blocks.
@(export)
rz_analysis_function_create_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	type := c.int(arch.FCN_TYPE_FCN)
	if argc >= 3 {
		type = function_type_of_letter(([^]u8)(argv[2])[0])
	}
	if arch.rz_analysis_create_function(core.analysis, argv[1], core.offset, type) == nil {
		log_failure("Cannot add function (duplicated)\n")
		return .Error
	}
	return .Ok
}

@(export)
rz_analysis_function_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	addr := function.addr
	rz_core_analysis_undefine(core, addr)
	arch.rz_analysis_fcn_del_locs(core.analysis, addr)
	arch.rz_analysis_fcn_del(core.analysis, addr)
	return .Ok
}

@(export)
rz_analysis_function_del_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	next: ^util.List_Node
	for node := first_node(arch.rz_analysis_function_list(core.analysis)); node != nil; node = next {
		next = node.next
		function := (^arch.Analysis_Function)(node.val)
		arch.rz_analysis_del_jmprefs(core.analysis, function)
		rz_core_analysis_undefine(core, function.addr)
	}
	return .Ok
}

@(export)
rz_analysis_function_until_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	end := evaluate(core, argv[1])
	if end < core.offset {
		log_failure("core: Invalid address ranges\n")
		return .Error
	}
	rz_core_analysis_function_until(core, end)
	return .Ok
}

// Arguments: the address of the table and the number of its elements.
@(export)
rz_analysis_function_analyze_jmptable_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	blocks := arch.rz_analysis_get_blocks_in(core.analysis, core.offset)
	if blocks == nil {
		return .Error
	}
	defer util.rz_list_free(blocks)
	block := (^arch.Analysis_Block)(list_first(blocks))
	if block == nil || list_is_empty(block.fcns) {
		log_failure("No function defined here\n")
		return .Ok
	}
	table, count := evaluate(core, argv[1]), evaluate(core, argv[2])
	arch.rz_analysis_jmptbl(
		core.analysis,
		(^arch.Analysis_Function)(list_first(block.fcns)),
		block,
		core.offset,
		table,
		count,
		max(u64),
		arch.rz_analysis_block_get_sp_at(block, core.offset),
	)
	return .Ok
}

@(export)
rz_analysis_function_analyze_args_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if argv[0] == "afa" || config.rz_config_get_b(core.config, "dbg.funcarg") {
		rz_core_print_func_args(core)
	}
	return .Ok
}

@(export)
rz_analysis_functions_merge_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_fcn_merge(core, core.offset, evaluate(core, argv[1]))
	return .Ok
}

@(export)
rz_analysis_function_rename_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_analysis_function_rename(core, core.offset, argv[1]))
}

// Prints a name which fits to what the function does.
@(export)
rz_analysis_function_autoname_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	name := rz_core_analysis_function_autoname(core, function)
	if name == nil {
		return .Error
	}
	cons.rz_cons_println(core.cons, name)
	util.free(rawptr(name))
	return .Ok
}

@(export)
rz_analysis_function_strings_handler :: proc "c" (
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
	rz_core_analysis_function_strings_print(core, function, state.d.pj if state.mode == .Json else nil)
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// Infers the types of the variables from the calls.
@(export)
rz_analysis_function_type_matching_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	offset := core.offset
	arch.rz_analysis_esil_set_pc(arch.rz_analysis_get_esil(core.analysis), function.addr)
	rz_core_analysis_type_match(core, function, nil)
	rz_core_seek(core, offset, true)
	return .Ok
}

@(export)
rz_analysis_function_stacksz_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	function.maxstack = c.int(u32(evaluate(core, argv[1])))
	return .Ok
}

@(export)
rz_analysis_function_address_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	#partial switch mode {
	case .Standard:
		cons.rz_cons_printf(core.cons, "0x%08llx\n", function.addr)
	case .Json:
		pj := util.pj_new()
		util.pj_o(pj)
		util.pj_kn(pj, "address", function.addr)
		util.pj_end(pj)
		print_json_document(core.cons, pj)
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

// Prints the names of all functions which contain the current address with the distance.
@(export)
rz_analysis_function_describe_offset_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list := arch.rz_analysis_get_functions_in(core.analysis, core.offset)
	defer util.rz_list_free(list)
	if list_is_empty(list) {
		log_failure("No function found in 0x%08llx.\n", core.offset)
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	for node := first_node(list); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		delta := i64(core.offset - function.addr)
		if state.mode == .Json {
			util.pj_o(state.d.pj)
			util.pj_ks(state.d.pj, "name", function.name)
			util.pj_kn(state.d.pj, "addr", function.addr)
			util.pj_kN(state.d.pj, "delta", delta)
			util.pj_end(state.d.pj)
		} else if delta == 0 {
			cons.rz_cons_println(core.cons, function.name)
		} else {
			format: cstring = "%s + %lld\n" if delta > 0 else "%s - %lld\n"
			cons.rz_cons_printf(core.cons, format, function.name, abs(delta))
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// Prints or, with an argument, sets the calling convention.
@(export)
rz_analysis_function_cc_set_get_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if argc == 1 {
		cons.rz_cons_println(core.cons, text_or_empty(function.cc))
		return .Ok
	}
	if !arch.rz_analysis_function_set_cc(core.analysis, function, argv[1]) {
		log_failure("Unknown calling convention. See `afcl` for available ones.\n")
		return .Wrong_Args
	}
	return .Ok
}

@(export)
rz_analysis_function_cc_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	rz_core_types_calling_conventions_print(core, mode)
	return .Ok
}

@(export)
rz_analysis_function_cc_load_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !util.rz_file_exists(argv[1]) {
		log_failure("File \"%s\" does not exist\n", argv[1])
		return .Wrong_Args
	}
	db := util.sdb_new(nil, argv[1], 0)
	if db == nil {
		return .Error
	}
	util.sdb_merge(arch.rz_analysis_get_sdb_cc(core.analysis), db)
	util.sdb_close(db)
	util.sdb_free(db)
	return .Ok
}

@(export)
rz_analysis_function_cc_reg_usage_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if function.cc == nil {
		log_failure("The function has no calling convention. Set one with `afc`.\n")
		return .Error
	}
	rz_core_analysis_cc_print(core, function.cc, state.d.pj if state.mode == .Json else nil)
	return .Ok
}

@(private = "file")
print_reference :: proc "contextless" (core: ^Core, xref: ^arch.Xref) {
	cons.rz_cons_printf(core.cons, "%c 0x%08llx -> ", xref_letter(xref.type), xref.from)
	switch xref.type {
	case .Null:
		cons.rz_cons_printf(core.cons, "0x%08llx\n", xref.to)
	case .Mem_Write, .Code, .Call, .Data:
		cons.rz_cons_printf(core.cons, "0x%08llx ", xref.to)
		rz_core_seek(core, xref.from, true)
		rz_core_print_disasm_instructions(core, 0, 1)
	case .String:
		word_size := arch.rz_analysis_get_address_bits(core.analysis) / 8
		text := rz_core_print_hexdump_refs(core, xref.to, SHOWN_STRING_SIZE, word_size)
		if text != nil {
			line := ([^]u8)(text)
			length := 0
			for line[length] != 0 && line[length] != '\n' {
				length += 1
			}
			cons.rz_cons_memcat(core.cons, line, c.int(length))
			util.free(rawptr(text))
		}
		cons.rz_cons_newline(core.cons)
	}
}

@(export)
rz_analysis_function_xrefs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	offset := core.offset
	list := arch.rz_analysis_function_get_xrefs_from(function)
	defer util.rz_list_free(list)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	for node := first_node(list); node != nil; node = node.next {
		#partial switch state.mode {
		case .Standard:
			print_reference(core, xref_of(node))
		case .Json:
			put_xref(state.d.pj, xref_of(node))
		case:
			util.warn_if_reached()
			return .Wrong_Args
		}
	}
	rz_core_seek(core, offset, true)
	return .Ok
}

@(private = "file")
free_text :: proc "c" (text: rawptr) {
	util.free(text)
}

@(private = "file")
add_import :: proc "contextless" (function: ^arch.Analysis_Function, name: cstring) -> bool {
	if function.imports == nil {
		function.imports = util.rz_list_newf(free_text)
	}
	text := util.rz_str_dup(name)
	if function.imports == nil || text == nil || util.rz_list_append(function.imports, rawptr(text)) == nil {
		util.free(rawptr(text))
		return false
	}
	return true
}

// Prints the imports or, with an argument, adds one. An addition prints the list only as JSON.
@(export)
rz_analysis_function_import_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	if argc == 2 {
		if !add_import(function, argv[1]) {
			return .Error
		}
		if state.mode != .Json {
			return .Ok
		}
	}
	rz_cmd_state_output_array_start(state)
	for node := first_node(function.imports); node != nil; node = node.next {
		if state.mode == .Json {
			util.pj_s(state.d.pj, cstring(node.val))
		} else {
			cons.rz_cons_println(core.cons, cstring(node.val))
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_analysis_function_import_list_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	util.rz_list_free(function.imports)
	function.imports = nil
	return .Ok
}
