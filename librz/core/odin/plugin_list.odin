// SPDX-FileCopyrightText: 2021 theopechli <theofilos.pechlivanis@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists of the plugins of rz_lang and RzParse.
package rz_core

import arch "rz:arch/odin"
import cons "rz:cons/odin"
import lang "rz:lang/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

@(private = "file")
print_lang_plugin :: proc "contextless" (
	console: ^cons.Cons,
	plugin: ^lang.Plugin,
	state: ^Command_Output,
) -> Command_Status {
	name := text_or_empty(plugin.name)
	description := text_or_empty(plugin.description)
	license := text_or_empty(plugin.license)
	#partial switch state.mode {
	case .Table:
		util.rz_table_add_rowf(state.d.t, "sss", name, description, license)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", name)
		util.pj_ks(pj, "description", description)
		util.pj_ks(pj, "license", license)
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(console, "%s: %s (%s)\n", name, description, license)
	case .Quiet:
		cons.rz_cons_println(console, name)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

@(export)
rz_core_lang_plugins_print :: proc "c" (
	registry: ^lang.Lang,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if registry == nil {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(state, "sss", cstring("name"), cstring("description"), cstring("license"))
	for node := registry.plugins.head; node != nil; node = node.next {
		status := print_lang_plugin(console, (^lang.Plugin)(node.val), state)
		if status != .Ok {
			return status
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_core_parser_plugin_print :: proc "c" (
	plugin: ^arch.Parse_Plugin,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	name := text_or_empty(plugin.name)
	description := text_or_empty(plugin.desc)
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_println(console, name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", name)
		util.pj_ks(pj, "desc", description)
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(console, "%-15s %s\n", name, description)
	case .Table:
		util.rz_table_add_rowf(state.d.t, "ss", name, description)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

@(export)
rz_core_parser_plugins_print :: proc "c" (
	parser: ^arch.Parse,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if parser == nil {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(state, "ss", cstring("name"), cstring("description"))
	for node := parser.parsers.head; node != nil; node = node.next {
		rz_core_parser_plugin_print((^arch.Parse_Plugin)(node.val), state, console)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}
