// SPDX-FileCopyrightText: 2022 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Macros and the commands `(`.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
free_macro_content :: proc "contextless" (macro: ^Command_Macro) {
	util.free(rawptr(macro.name))
	util.free(rawptr(macro.code))
	for argument in macro.args[:macro.nargs] {
		util.free(rawptr(argument))
	}
	util.free(macro.args)
}

free_macro :: proc "c" (macro: rawptr) {
	if macro != nil {
		free_macro_content((^Command_Macro)(macro))
		util.free(macro)
	}
}

// Copies a list of strings which ends with nil.
@(private = "file")
copy_names :: proc "contextless" (names: [^]cstring) -> (copies: [^]cstring, count: c.size_t, ok: bool) {
	for names[count] != nil {
		count += 1
	}
	// calloc() may return nil for 0 elements.
	copies = ([^]cstring)(util.calloc(max(count, 1), size_of(cstring)))
	if copies == nil {
		return nil, 0, false
	}
	for name, i in names[:count] {
		copies[i] = util.rz_str_dup(name)
		if copies[i] == nil {
			return copies, count, false
		}
	}
	return copies, count, true
}

@(private = "file")
fill_macro :: proc "contextless" (name: cstring, arguments: [^]cstring, code: cstring) -> (macro: Command_Macro, ok: bool) {
	macro.name = util.rz_str_dup(name)
	macro.code = util.rz_str_dup(code)
	macro.args, macro.nargs, ok = copy_names(arguments)
	if !ok || macro.name == nil || macro.code == nil {
		free_macro_content(&macro)
		return {}, false
	}
	return macro, true
}

// Adds a macro with the names of its arguments, which end with nil. Fails if the name is taken.
@(export)
rz_cmd_macro_add :: proc "c" (
	registry: ^Command_Registry,
	name: cstring,
	arguments: [^]cstring,
	code: cstring,
) -> c.bool {
	if !util.precondition(registry != nil && name != nil && arguments != nil && code != nil) {
		return false
	}
	content := fill_macro(name, arguments, code) or_return
	macro := new_zeroed(Command_Macro)
	if macro == nil {
		free_macro_content(&content)
		return false
	}
	macro^ = content
	if !util.ht_sp_insert(registry.macros, macro.name, macro) {
		free_macro(macro)
		return false
	}
	return true
}

// Replaces the arguments and the code of a macro.
@(export)
rz_cmd_macro_update :: proc "c" (
	registry: ^Command_Registry,
	name: cstring,
	arguments: [^]cstring,
	code: cstring,
) -> c.bool {
	if !util.precondition(registry != nil && name != nil && arguments != nil && code != nil) {
		return false
	}
	macro := (^Command_Macro)(util.ht_sp_find(registry.macros, name, nil))
	if macro == nil {
		return false
	}
	content := fill_macro(name, arguments, code) or_return
	free_macro_content(macro)
	macro^ = content
	return true
}

@(export)
rz_cmd_macro_rm :: proc "c" (registry: ^Command_Registry, name: cstring) -> c.bool {
	if !util.precondition(registry != nil && name != nil) {
		return false
	}
	return util.ht_sp_delete(registry.macros, name)
}

@(export)
rz_cmd_macro_get :: proc "c" (registry: ^Command_Registry, name: cstring) -> ^Command_Macro {
	if !util.precondition(registry != nil && name != nil) {
		return nil
	}
	return (^Command_Macro)(util.ht_sp_find(registry.macros, name, nil))
}

@(private = "file")
append_macro :: proc "c" (user: rawptr, _: cstring, macro: rawptr) -> c.bool {
	util.rz_list_append((^util.List)(user), macro)
	return true
}

// The caller owns the list, but not the macros.
@(export)
rz_cmd_macro_list :: proc "c" (registry: ^Command_Registry) -> ^util.List {
	if !util.precondition(registry != nil) {
		return nil
	}
	list := util.rz_list_new()
	if list != nil {
		util.ht_sp_foreach(registry.macros, append_macro, list)
	}
	return list
}

// Mirrors RzCmdForeachMacroCb.
Macro_Callback :: proc "c" (registry: ^Command_Registry, macro: ^Command_Macro, user: rawptr) -> c.bool

@(private = "file")
Macro_Visitor :: struct {
	registry: ^Command_Registry,
	callback: Macro_Callback,
	user:     rawptr,
}

@(private = "file")
visit_macro :: proc "c" (user: rawptr, _: cstring, macro: rawptr) -> c.bool {
	visitor := (^Macro_Visitor)(user)
	return visitor.callback(visitor.registry, (^Command_Macro)(macro), visitor.user)
}

// Calls the callback until it returns false.
@(export)
rz_cmd_macro_foreach :: proc "c" (registry: ^Command_Registry, callback: Macro_Callback, user: rawptr) {
	if !util.precondition(registry != nil && callback != nil) {
		return
	}
	visitor := Macro_Visitor{registry, callback, user}
	util.ht_sp_foreach(registry.macros, visit_macro, &visitor)
}

// Runs the code with the values of the arguments. The code can change or remove the macro, which
// must not be used afterwards.
@(private = "file")
run_macro :: proc "contextless" (
	registry: ^Command_Registry,
	macro: ^Command_Macro,
	values: []cstring,
) -> Command_Status {
	code := ([^]u8)(util.rz_str_dup(macro.code))
	defer util.free(code)
	for value, i in values {
		key := util.rz_str_newf("${%s}", macro.args[i])
		code = util.rz_str_replace(code, key, value, 1)
		util.free(rawptr(key))
	}
	status := rz_core_cmd_lines_rzshell(registry.core, cstring(code))
	if registry.has_cons {
		cons.rz_cons_flush(registry.core.cons)
	}
	return status
}

@(private = "file")
find_macro :: proc "contextless" (registry: ^Command_Registry, name: cstring) -> ^Command_Macro {
	macro := rz_cmd_macro_get(registry, name)
	if macro == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No macro named '%s' was found.\n", name)
	}
	return macro
}

@(private = "file")
values_until_nil :: proc "contextless" (values: [^]cstring) -> []cstring {
	count := 0
	for values[count] != nil {
		count += 1
	}
	return values[:count]
}

@(private = "file")
report_count :: proc "contextless" (macro: ^Command_Macro, name: cstring, count: int) -> Command_Status {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Macro '%s' expects %zu args, not %zu\n",
		name,
		macro.nargs,
		c.size_t(count),
	)
	return .Invalid
}

// Runs a macro with the values, which end with nil.
@(export)
rz_cmd_macro_call :: proc "c" (registry: ^Command_Registry, name: cstring, values: [^]cstring) -> Command_Status {
	if !util.precondition(registry != nil && name != nil && values != nil) {
		return .Invalid
	}
	macro := find_macro(registry, name)
	if macro == nil {
		return .Nonexisting_Cmd
	}
	values := values_until_nil(values)
	if len(values) != int(macro.nargs) {
		return report_count(macro, name, len(values))
	}
	return run_macro(registry, macro, values)
}

// Runs a macro once for each group of as many values as it has arguments.
@(export)
rz_cmd_macro_call_multiple :: proc "c" (
	registry: ^Command_Registry,
	name: cstring,
	values: [^]cstring,
) -> Command_Status {
	if !util.precondition(registry != nil && name != nil && values != nil) {
		return .Invalid
	}
	macro := find_macro(registry, name)
	if macro == nil {
		return .Nonexisting_Cmd
	}
	values := values_until_nil(values)
	count := int(macro.nargs)
	if (count == 0 || len(values) == 0) && len(values) != count {
		return report_count(macro, name, len(values))
	}
	if count != 0 && len(values) % count != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Macro '%s' expects %zu args and %zu is not a multiple of %zu\n",
			name,
			macro.nargs,
			c.size_t(len(values)),
			macro.nargs,
		)
		return .Invalid
	}
	for {
		status := run_macro(registry, macro, values[:count])
		values = values[count:]
		if status != .Ok || len(values) == 0 {
			return status
		}
		macro = rz_cmd_macro_get(registry, name)
		if macro == nil || int(macro.nargs) != count {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Macro '%s' was removed or changed by its own code\n",
				name,
			)
			return .Error
		}
	}
}

// Defines or replaces a macro, and runs it if there are values.
@(export)
rz_macros_handler :: proc "c" (
	core: ^Core,
	name: cstring,
	arguments: [^]cstring,
	code: cstring,
	values: [^]cstring,
) -> Command_Status {
	if !util.precondition(core != nil && name != nil && arguments != nil && code != nil) {
		return .Invalid
	}
	if rz_cmd_macro_get(core.rcmd, name) == nil {
		if !rz_cmd_macro_add(core.rcmd, name, arguments, code) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot add macro '%s'\n", name)
			return .Error
		}
	} else if !rz_cmd_macro_update(core.rcmd, name, arguments, code) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot update macro '%s'\n", name)
		return .Error
	}
	return rz_cmd_macro_call(core.rcmd, name, values) if values != nil else .Ok
}

@(private = "file")
print_macro :: proc "c" (registry: ^Command_Registry, macro: ^Command_Macro, user: rawptr) -> c.bool {
	state := (^Command_Output)(user)
	arguments := macro.args[:macro.nargs]
	#partial switch state.mode {
	case .Standard:
		if !registry.has_cons {
			return true
		}
		console := registry.core.cons
		cons.rz_cons_printf(console, "(%s", macro.name)
		for argument in arguments {
			cons.rz_cons_printf(console, " %s", argument)
		}
		cons.rz_cons_printf(console, "%s)\n", macro.code)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", macro.name)
		util.pj_ka(pj, "args")
		for argument in arguments {
			util.pj_s(pj, argument)
		}
		util.pj_end(pj)
		util.pj_ks(pj, "code", macro.code)
		util.pj_end(pj)
	case:
		util.warn_if_reached()
		return false
	}
	return true
}

@(export)
rz_macros_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	rz_cmd_macro_foreach(core.rcmd, print_macro, state)
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_macros_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_from_success(bool(rz_cmd_macro_rm(core.rcmd, argv[1])))
}
