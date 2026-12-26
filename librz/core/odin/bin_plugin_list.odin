// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists of the plugins of rz_bin.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

@(export)
rz_core_bin_plugin_print :: proc "c" (
	plugin: ^binary.Bin_Plugin,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if !util.precondition(plugin != nil && state != nil && console != nil) {
		return .Error
	}
	rz_cmd_state_output_set_columnsf(
		state,
		"sssss",
		cstring("name"),
		cstring("license"),
		cstring("author"),
		cstring("description"),
		cstring("version"),
	)
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_printf(console, "%s\n", plugin.name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", plugin.name)
		util.pj_ks(pj, "description", plugin.desc)
		if plugin.license != nil {
			util.pj_ks(pj, "license", plugin.license)
		}
		if plugin.version != nil {
			util.pj_ks(pj, "version", plugin.version)
		}
		if plugin.author != nil {
			util.pj_ks(pj, "author", plugin.author)
		}
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(
			console,
			"%-12s %-9s %-15s %-38s %s\n",
			plugin.name,
			plugin.license if plugin.license != nil else "???",
			text_or_empty(plugin.author),
			plugin.desc,
			text_or_empty(plugin.version),
		)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"sssss",
			plugin.name,
			text_or_empty(plugin.license),
			text_or_empty(plugin.author),
			plugin.desc,
			text_or_empty(plugin.version),
		)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

@(export)
rz_core_binxtr_plugin_print :: proc "c" (
	plugin: ^binary.Bin_Xtr_Plugin,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if !util.precondition(plugin != nil && state != nil && console != nil) {
		return .Error
	}
	rz_cmd_state_output_set_columnsf(
		state,
		"ssss",
		cstring("name"),
		cstring("license"),
		cstring("author"),
		cstring("description"),
	)
	license := plugin.license if plugin.license != nil else "???"
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_println(console, plugin.name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", plugin.name)
		util.pj_ks(pj, "description", plugin.desc)
		util.pj_ks(pj, "license", license)
		util.pj_end(pj)
	case .Standard:
		// "xtr.fat" is shown as ".fat".
		name := plugin.name
		if util.rz_str_startswith(name, "xtr.") {
			name = cstring(([^]u8)(name)[len("xtr"):])
		}
		cons.rz_cons_printf(console, "%-12s %-9s %-15s %s\n", name, license, cstring(""), plugin.desc)
	case .Table:
		util.rz_table_add_rowf(state.d.t, "ssss", plugin.name, plugin.license, cstring(""), plugin.desc)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

// Both kinds of plugins start with their name.
@(private = "file")
compare_names :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	return util.strcmp((^cstring)(a)^, (^cstring)(b)^)
}

#assert(offset_of(binary.Bin_Plugin, name) == 0)
#assert(offset_of(binary.Bin_Xtr_Plugin, name) == 0)

@(private = "file")
print_sorted :: proc "contextless" (
	plugins: ^util.HtSP,
	$T: typeid,
	print: proc "c" (_: ^T, _: ^Command_Output, _: ^cons.Cons) -> Command_Status,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	iterator: util.Iterator
	defer util.rz_iterator_fini(&iterator)
	if !util.ht_sp_as_iter(plugins, &iterator) {
		return .Error
	}
	sorted := util.rz_list_new_from_iterator(&iterator)
	if sorted == nil {
		return .Error
	}
	defer util.rz_list_free(sorted)
	util.rz_list_sort(sorted, compare_names, nil)
	for node := sorted.head; node != nil; node = node.next {
		status := print((^T)(node.val), state, console)
		if status != .Ok {
			return status
		}
	}
	return .Ok
}

@(export)
rz_core_bin_plugins_print :: proc "c" (
	bin: ^binary.Bin,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if !util.precondition(bin != nil && state != nil && console != nil) {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	status := print_sorted(bin.plugins, binary.Bin_Plugin, rz_core_bin_plugin_print, state, console)
	if status != .Ok {
		return status
	}
	return print_sorted(bin.binxtrs, binary.Bin_Xtr_Plugin, rz_core_binxtr_plugin_print, state, console)
}
