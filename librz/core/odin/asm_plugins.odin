// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists of the architectures and their CPUs.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
}

// One letter for assembling, disassembling, analysis, ESIL and RzIL, or '_'.
@(private = "file")
Features :: [6]u8

@(private = "file")
features_of :: proc "contextless" (core: ^Core, plugin: ^arch.Asm_Plugin) -> Features {
	features := Features{'_', '_', '_', '_', '_', 0}
	if plugin.assemble != nil {
		features[0] = 'a'
	}
	if plugin.disassemble != nil {
		features[1] = 'd'
	}
	analysis := (^arch.Analysis_Plugin)(util.ht_sp_find(core.analysis.plugins, plugin.name, nil))
	if analysis != nil {
		features[2] = 'A'
		if analysis.esil != 0 {
			features[3] = 'e'
		}
		if analysis.il_config != nil {
			features[4] = 'I'
		}
	}
	return features
}

@(private = "file")
has_all_features :: proc "contextless" (features: Features, required: cstring) -> bool {
	features := features
	next: for flag in string(required) {
		for feature in features[:len(features) - 1] {
			if flag == rune(feature) {
				continue next
			}
		}
		return false
	}
	return true
}

// Mirrors the bits of RzAsmPlugin. 27 is a value of its own.
@(private = "file")
write_bits :: proc "contextless" (bits: c.int, text: ^[32]u8) {
	Width :: struct {
		mask: c.int,
		text: string,
	}
	@(static, rodata)
	WIDTHS := [?]Width{{4, "4 "}, {8, "8 "}, {16, "16 "}, {32, "32 "}, {64, "64"}}

	switch bits {
	case 27:
		copy(text[:], "27")
		return
	case 0:
		copy(text[:], "any")
		return
	}
	length := 0
	for i in 0 ..< len(WIDTHS) {
		if bits & WIDTHS[i].mask != 0 {
			length += copy(text[length:], WIDTHS[i].text)
		}
	}
}

@(private = "file")
print_plugin :: proc "contextless" (
	core: ^Core,
	plugin: ^arch.Asm_Plugin,
	state: ^Command_Output,
	required: cstring,
) -> Command_Status {
	features := features_of(core, plugin)
	if required != nil && !has_all_features(features, required) {
		return .Ok
	}
	bits: [32]u8
	write_bits(plugin.bits, &bits)
	features_text, bits_text := cstring(&features[0]), cstring(&bits[0])
	name := text_or_empty(plugin.name)
	license := text_or_empty(plugin.license)
	description := text_or_empty(plugin.desc)

	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_println(core.cons, name)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"sssssss",
			features_text,
			bits_text,
			name,
			license,
			text_or_empty(plugin.version),
			text_or_empty(plugin.author),
			description,
		)
	case .Json:
		pj := state.d.pj
		util.pj_ko(pj, name)
		util.pj_ks(pj, "bits", bits_text)
		util.pj_ks(pj, "license", license)
		util.pj_ks(pj, "description", description)
		util.pj_ks(pj, "features", features_text)
		if plugin.author != nil {
			util.pj_ks(pj, "author", plugin.author)
		}
		if plugin.version != nil {
			util.pj_ks(pj, "version", plugin.version)
		}
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(
			core.cons,
			"%s %-10s %-11s %-7s %s",
			features_text,
			bits_text,
			name,
			license,
			description,
		)
		if plugin.author != nil {
			cons.rz_cons_printf(core.cons, " (by %s)", plugin.author)
		}
		if plugin.version != nil {
			cons.rz_cons_printf(core.cons, " v%s", plugin.version)
		}
		cons.rz_cons_newline(core.cons)
	case:
		util.warn_if_reached()
		return .Nonexisting_Cmd
	}
	return .Ok
}

// Prints the names of the CPUs of an architecture.
@(export)
rz_core_asm_cpu_plugin_print :: proc "c" (core: ^Core, state: ^Command_Output, name: cstring) -> Command_Status {
	if !util.precondition(core != nil && state != nil) {
		return .Error
	}
	if util.str_is_empty(name) {
		return .Wrong_Args
	}
	plugin := arch.rz_asm_plugin_find(core.rasm, name)
	if plugin == nil {
		return .Wrong_Args
	}
	rz_cmd_state_output_array_start(state)
	if !util.str_is_empty(plugin.cpus) {
		cpus := util.rz_str_split_duplist(plugin.cpus, ",", true)
		if cpus == nil {
			return .Error
		}
		defer util.rz_list_free(cpus)
		node := cpus.head
		for cpu in next_list_value(&node, cstring) {
			#partial switch state.mode {
			case .Standard:
				cons.rz_cons_println(core.cons, cpu)
			case .Json:
				util.pj_s(state.d.pj, cpu)
			case:
				util.warn_if_reached()
			}
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// Mirrors rz_asm_plugin_cmp().
@(private = "file")
compare_names :: proc "c" (value, other, _: rawptr) -> c.int {
	return util.rz_str_cmp((^arch.Asm_Plugin)(value).name, (^arch.Asm_Plugin)(other).name, -1)
}

@(private = "file")
sorted_plugins :: proc "contextless" (assembler: ^arch.Asm) -> ^util.List {
	iterator: util.Iterator
	if !arch.rz_asm_plugin_iterator(assembler, &iterator) {
		return nil
	}
	defer util.rz_iterator_fini(&iterator)
	plugins := util.rz_list_new_from_iterator(&iterator)
	if plugins != nil {
		util.rz_list_sort(plugins, compare_names, nil)
	}
	return plugins
}

// Prints the plugins which have all required features, the letters of which are those
// of the first column.
@(export)
rz_core_asm_plugins_print :: proc "c" (core: ^Core, state: ^Command_Output, required: cstring) -> Command_Status {
	if !util.precondition(core != nil && state != nil) {
		return .Error
	}
	plugins := sorted_plugins(core.rasm)
	if plugins == nil {
		return .Error
	}
	defer util.rz_list_free(plugins)
	if state.mode == .Json {
		util.pj_o(state.d.pj)
	}
	rz_cmd_state_output_set_columnsf(
		state,
		"sssssss",
		cstring("features"),
		cstring("bits"),
		cstring("name"),
		cstring("license"),
		cstring("version"),
		cstring("author"),
		cstring("description"),
	)
	node := plugins.head
	for plugin in next_list_value(&node, ^arch.Asm_Plugin) {
		if status := print_plugin(core, plugin, state, required); status != .Ok {
			return status
		}
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return .Ok
}

// Prints the CPUs of an architecture with their descriptions.
@(export)
rz_core_cpu_descs_print :: proc "c" (core: ^Core, name: cstring) -> Command_Status {
	if !util.precondition(core != nil && name != nil && core.rasm != nil) {
		return .Error
	}
	plugin := (^arch.Asm_Plugin)(util.ht_sp_find(core.rasm.plugins, name, nil))
	if plugin == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown asm plugin '%s'\n", name)
		return .Error
	}
	if plugin.cpus == nil || plugin.get_cpu_desc == nil {
		return .Ok
	}
	descriptions := plugin.get_cpu_desc()
	if descriptions == nil {
		return .Error
	}
	// Pairs of a name and its description
	for i := 0; descriptions[i] != nil; i += 2 {
		cons.rz_cons_printf(core.cons, "%-15s %s", descriptions[i], descriptions[i + 1])
		cons.rz_cons_newline(core.cons)
	}
	return .Ok
}
