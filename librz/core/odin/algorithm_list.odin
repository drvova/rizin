// SPDX-FileCopyrightText: 2021 theopechli <theofilos.pechlivanis@gmail.com>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists of the plugins of rz_hash and rz_crypto.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import crypto "rz:crypto/odin"
import hash "rz:hash/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

@(private = "file")
Description :: struct {
	name:        cstring,
	license:     cstring,
	author:      cstring,
	description: cstring,
}

@(private = "file")
print_description :: proc "contextless" (
	console: ^cons.Cons,
	state: ^Command_Output,
	plugin: ^Description,
	line_format: cstring,
) -> Command_Status {
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_println(console, plugin.name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", plugin.name)
		util.pj_ks(pj, "license", plugin.license)
		util.pj_ks(pj, "author", plugin.author)
		util.pj_ks(pj, "description", plugin.description)
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(console, line_format, plugin.name, plugin.license, plugin.author, plugin.description)
	case .Table:
		util.rz_table_add_rowf(state.d.t, "ssss", plugin.name, plugin.license, plugin.author, plugin.description)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

// Prints the plugins of the table, whose values are of type ^Plugin, sorted by name.
@(private = "file")
print_algorithms :: proc "contextless" (
	plugins: ^util.HtSP,
	$Plugin: typeid,
	state: ^Command_Output,
	console: ^cons.Cons,
	line_format: cstring,
) -> Command_Status {
	compare_names :: proc "c" (value, other, _: rawptr) -> c.int {
		return util.rz_str_cmp((^Plugin)(value).name, (^Plugin)(other).name, -1)
	}

	iterator: util.Iterator
	if !util.ht_sp_as_iter(plugins, &iterator) {
		return .Error
	}
	defer util.rz_iterator_fini(&iterator)
	sorted := util.rz_list_new_from_iterator(&iterator)
	if sorted == nil {
		return .Error
	}
	defer util.rz_list_free(sorted)
	util.rz_list_sort(sorted, compare_names, nil)

	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"ssss",
		cstring("algorithm"),
		cstring("license"),
		cstring("author"),
		cstring("description"),
	)
	for node := sorted.head; node != nil; node = node.next {
		plugin := (^Plugin)(node.val)
		text := Description {
			name        = text_or_empty(plugin.name),
			license     = text_or_empty(plugin.license),
			author      = text_or_empty(plugin.author),
			description = text_or_empty(plugin.description),
		}
		print_description(console, state, &text, line_format) or_return
	}
	return .Ok
}

@(export)
rz_core_hash_plugins_print :: proc "c" (
	registry: ^hash.Hash,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if !util.precondition(registry != nil && state != nil && console != nil) {
		return .Error
	}
	return print_algorithms(registry.plugins, hash.Hash_Plugin, state, console, "%-14s %-10s %-30s %s\n")
}

@(export)
rz_core_crypto_plugins_print :: proc "c" (
	registry: ^crypto.Crypto,
	state: ^Command_Output,
	console: ^cons.Cons,
) -> Command_Status {
	if !util.precondition(registry != nil && state != nil && console != nil) {
		return .Error
	}
	return print_algorithms(registry.plugins, crypto.Crypto_Plugin, state, console, "%-14s %-10s %-24s %s\n")
}
