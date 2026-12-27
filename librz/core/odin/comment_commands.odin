// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands CC for comments at addresses and Cv for comments of variables.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
BASE64_PREFIX :: "base64:"

@(private = "file")
decode :: proc "contextless" (encoded: cstring) -> cstring {
	return cstring(util.sdb_decode(cstring(([^]u8)(encoded)[len(BASE64_PREFIX):]), nil))
}

// Adds a comment unless the old one contains it already.
@(export)
rz_core_meta_comment_add :: proc "c" (core: ^Core, comment: cstring, addr: u64) {
	old := arch.rz_meta_get_string(core.analysis, .Comment, addr)
	if old == nil || libc.strstr(old, comment) == nil {
		arch.rz_meta_set_string(core.analysis, .Comment, addr, comment)
	}
}

@(export)
rz_comment_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_meta_append(core, argv[1], .Comment, core.offset)
	return .Ok
}

@(export)
rz_comment_append_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_meta_append(core, argv[1], .Comment, core.offset)
	return .Ok
}

@(export)
rz_comment_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_meta_print_list_all(core, .Comment, state)
	return .Ok
}

@(export)
rz_comment_at_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	comment := arch.rz_meta_get_string(core.analysis, .Comment, core.offset)
	if comment != nil {
		cons.rz_cons_println(core.cons, comment)
	}
	return .Ok
}

@(export)
rz_comment_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_meta_del(core.analysis, .Comment, core.offset, 1)
	return .Ok
}

@(export)
rz_comment_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_meta_del(core.analysis, .Comment, max(u64), max(u64))
	return .Ok
}

@(export)
rz_comment_editor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_meta_editor(core, .Comment, core.offset)
	return .Ok
}

@(export)
rz_comment_unique_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	is_encoded := bool(util.rz_str_startswith(argv[1], BASE64_PREFIX))
	comment := decode(argv[1]) if is_encoded else util.rz_str_dup(argv[1])
	if comment != nil {
		rz_core_meta_comment_add(core, comment, core.offset)
		util.free(rawptr(comment))
	}
	return .Ok
}

// Adds the link ",(file)" to the comment, or prints the path of the first one.
@(export)
rz_comment_filelink_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	comment := arch.rz_meta_get_string(core.analysis, .Comment, core.offset)
	if argc > 1 {
		linked: cstring
		if util.str_is_empty(comment) {
			linked = util.rz_str_newf(",(%s)", argv[1])
		} else {
			linked = util.rz_str_newf("%s ,(%s)", comment, argv[1])
		}
		arch.rz_meta_set_string(core.analysis, .Comment, core.offset, linked)
		util.free(rawptr(linked))
		return .Ok
	}
	if util.str_is_empty(comment) {
		return .Ok
	}
	file := util.rz_str_between(comment, ",(", ")")
	defer util.free(file)
	if !util.str_is_empty(cstring(file)) {
		directory := getcommapath(core)
		cons.rz_cons_printf(core.cons, "%s/%s\n", directory, cstring(file))
		util.free(rawptr(directory))
	}
	return .Ok
}

@(export)
rz_comment_function_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_meta_print_list_in_function(core, .Comment, core.offset, state)
	return .Ok
}

@(private = "file")
remove_comments_of :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function) {
	for block in util.pointers(function.bbs) {
		block := (^arch.Analysis_Block)(block)
		for i in 0 ..< block.size {
			arch.rz_meta_del(core.analysis, .Comment, block.addr + i, 1)
		}
	}
}

@(private = "file")
current_function :: proc "contextless" (core: ^Core) -> ^arch.Analysis_Function {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find the function at the 0x%08llx offset\n",
			core.offset,
		)
	}
	return function
}

@(export)
rz_comment_function_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	remove_comments_of(core, function)
	return .Ok
}

@(export)
rz_comment_function_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		remove_comments_of(core, (^arch.Analysis_Function)(node.val))
	}
	return .Ok
}

@(private = "file")
find_variable :: proc "contextless" (core: ^Core, name: cstring) -> ^arch.Analysis_Var {
	function := current_function(core)
	if function == nil {
		return nil
	}
	variable := arch.rz_analysis_function_get_var_byname(function, name)
	if variable == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Can't find variable named `%s`\n", name)
	}
	return variable
}

// Prints the current comment if the new one is empty.
@(export)
rz_meta_var_comment_append_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	variable := find_variable(core, argv[1])
	if variable == nil {
		return .Error
	}
	comment := argv[2]
	decoded: cstring
	defer util.free(rawptr(decoded))
	if comment != nil && util.rz_str_startswith(comment, BASE64_PREFIX) {
		decoded = decode(comment)
		comment = decoded
	}
	switch {
	case variable.comment == nil:
		variable.comment = util.rz_str_dup(comment)
	case util.str_is_empty(comment):
		cons.rz_cons_println(core.cons, variable.comment)
	case:
		extended := util.rz_str_newf("%s\n%s", variable.comment, comment)
		util.free(rawptr(variable.comment))
		variable.comment = extended
	}
	return .Ok
}

@(export)
rz_meta_var_comment_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	variable := find_variable(core, argv[1])
	if variable == nil {
		return .Error
	}
	util.free(rawptr(variable.comment))
	variable.comment = nil
	return .Ok
}

@(export)
rz_meta_var_comment_editor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	variable := find_variable(core, argv[1])
	if variable == nil {
		return .Error
	}
	if comment := rz_core_editor(core, nil, variable.comment); comment != nil {
		util.free(rawptr(variable.comment))
		variable.comment = comment
	}
	return .Ok
}

@(private = "file")
print_variable :: proc "contextless" (core: ^Core, variable: ^arch.Analysis_Var, state: ^Command_Output) {
	#partial switch state.mode {
	case .Json:
		util.pj_o(state.d.pj)
		util.pj_ks(state.d.pj, "name", variable.name)
		util.pj_ks(state.d.pj, "comment", variable.comment)
		util.pj_end(state.d.pj)
	case .Standard:
		cons.rz_cons_printf(core.cons, "%s : %s\n", variable.name, variable.comment)
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
list_variables :: proc "contextless" (
	core: ^Core,
	storages: bit_set[arch.Analysis_Var_Storage_Type],
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	for variable in util.pointers(&function.vars) {
		variable := (^arch.Analysis_Var)(variable)
		if variable.comment != nil && variable.storage.type in storages {
			print_variable(core, variable, state)
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_meta_var_comment_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_variables(core, ~{}, state)
}

@(export)
rz_meta_var_reg_comment_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_variables(core, {.Reg}, state)
}

@(export)
rz_meta_var_stack_comment_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return list_variables(core, {.Stack}, state)
}
