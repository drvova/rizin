// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands iD for demangling names.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import demangler "rz:demangler/odin"
import util "rz:util/odin"

@(private = "file")
print_demangler :: proc "contextless" (core: ^Core, state: ^Command_Output, plugin: ^demangler.Demangler_Plugin) {
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_println(core.cons, plugin.language)
	case .Json:
		util.pj_o(state.d.pj)
		util.pj_ks(state.d.pj, "language", plugin.language)
		util.pj_ks(state.d.pj, "license", plugin.license)
		util.pj_ks(state.d.pj, "author", plugin.author)
		util.pj_end(state.d.pj)
	case .Standard:
		cons.rz_cons_printf(core.cons, "%-8s %-12s %s\n", plugin.language, plugin.license, plugin.author)
	case .Table:
		util.rz_table_add_rowf(state.d.t, "sss", plugin.language, plugin.license, plugin.author)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_cmd_info_demangle_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(state, "sss", cstring("language"), cstring("license"), cstring("author"))
	for node := core.bin.demangler.plugins.head; node != nil; node = node.next {
		print_demangler(core, state, (^demangler.Demangler_Plugin)(node.val))
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_cmd_info_demangle_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	language, name := argv[1], argv[2]
	result: cstring
	if demangler.rz_demangler_resolve(core.bin.demangler, name, language, &result) {
		cons.rz_cons_println(core.cons, result if result != nil else name)
		util.free(rawptr(result))
		return .Ok
	}
	cons.rz_cons_printf(core.cons, "Language '%s' is unsupported\nList of supported languages:\n", language)
	for node := core.bin.demangler.plugins.head; node != nil; node = node.next {
		plugin := (^demangler.Demangler_Plugin)(node.val)
		cons.rz_cons_printf(core.cons, "%-6s %-8s %s\n", plugin.language, plugin.license, plugin.author)
	}
	return .Error
}

// The names of all languages, with nil at the end. The caller owns the array and the names.
@(export)
rz_cmd_info_demangle_lang_choices :: proc "c" (core: ^Core) -> [^]cstring {
	plugins := core.bin.demangler.plugins
	languages := ([^]cstring)(util.calloc(c.size_t(plugins.length) + 1, size_of(cstring)))
	if languages == nil {
		return nil
	}
	index := 0
	for node := plugins.head; node != nil; node = node.next {
		languages[index] = util.rz_str_dup((^demangler.Demangler_Plugin)(node.val).language)
		index += 1
	}
	return languages
}
