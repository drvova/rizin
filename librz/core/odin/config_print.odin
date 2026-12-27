// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the variables of a configuration for the commands e, ed, el, ej and similar.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Larger integers are printed in hexadecimal.
@(private = "file")
MAX_DECIMAL :: 0x1000

// The escape sequences are empty without colors.
@(private = "file")
Config_Printer :: struct {
	console:                     ^cons.Cons,
	state:                       ^Command_Output,
	prefix:                      cstring,
	name, value, details, reset: [32]u8,
}

// What a config.Variable and a config.Node have in common.
@(private = "file")
Entry_Summary :: struct {
	name, description: cstring,
	options:           ^util.String_Set,
	flags:             u32,
}

// Prints the variables whose name starts with the prefix. The prefix can be nil.
@(export)
rz_core_config_print_all :: proc "c" (
	configuration: ^config.Config,
	prefix: cstring,
	state: ^Command_Output,
	console: ^cons.Cons,
) {
	if !util.precondition(configuration != nil && console != nil) {
		return
	}
	printer := Config_Printer {
		console = console,
		state   = state,
		prefix  = prefix,
	}
	has_colors := config.rz_config_get_i(configuration, "scr.color") > 0
	#partial switch state.mode {
	case .Long_Json:
		util.pj_a(state.d.pj)
	case .Json:
		util.pj_o(state.d.pj)
	case .Long:
		if has_colors {
			set_color(console, &printer.name, "label")
			set_color(console, &printer.value, "args")
			set_color(console, &printer.details, "comment")
			set_color(console, &printer.reset, "help")
		}
	case .Standard:
		if has_colors {
			set_color(console, &printer.name, "label")
			set_color(console, &printer.reset, "help")
		}
	}
	config.rz_config_iterate_over(configuration, print_entry, &printer)
	if state.mode == .Long_Json || state.mode == .Json {
		util.pj_end(state.d.pj)
	}
}

@(private = "file")
set_color :: proc "contextless" (console: ^cons.Cons, output: ^[32]u8, name: cstring) {
	color := cons.rz_cons_pal_get(console, name)
	cons.rz_cons_rgb_str(console, raw_data(output), len(output), &color)
}

@(private = "file")
summarize_entry :: proc "contextless" (entry: ^config.Entry) -> Entry_Summary {
	if entry.is_variable {
		variable := &entry.variable
		return {
			name = config.rz_config_var_get_name(variable),
			description = config.rz_config_var_get_desc(variable),
			options = config.rz_config_var_get_options(variable),
			flags = config.rz_config_var_get_flags(variable),
		}
	}
	return {
		name = entry.node.name,
		description = entry.node.desc if entry.node.desc != nil else "",
		options = entry.node.options,
		flags = config.rz_config_node_get_var_flags(&entry.node),
	}
}

@(private = "file")
print_entry :: proc "c" (entry: ^config.Entry, user: rawptr) -> c.bool {
	printer := (^Config_Printer)(user)
	name := config.rz_config_entry_get_name(entry)
	if !util.str_is_empty(printer.prefix) && !util.rz_str_startswith(name, printer.prefix) {
		return true
	}
	summary := summarize_entry(entry)
	state, console := printer.state, printer.console

	#partial switch state.mode {
	case .Json:
		print_json_value(state.d.pj, entry, summary.name)
	case .Long_Json:
		print_long_json(state.d.pj, entry, summary)
	case .Long:
		types := config.rz_config_var_flags_as_string(summary.flags)
		cons.rz_cons_printf(console, "%s%20s = %s", &printer.name, summary.name, &printer.value)
		print_value(console, entry, summary.flags)
		cons.rz_cons_printf(
			console,
			" %s(%s); %s%s ",
			&printer.details,
			types,
			&printer.reset,
			summary.description,
		)
		if util.rz_set_s_size(summary.options) > 0 {
			print_set(console, summary.options)
		}
		cons.rz_cons_println(console, "")
		util.free(rawptr(types))
	case .Quiet:
		cons.rz_cons_printf(console, "%s=", summary.name)
		print_value(console, entry, summary.flags)
		cons.rz_cons_println(console, "")
	case .Standard:
		cons.rz_cons_printf(
			console,
			"%s%20s: %s%s\n",
			&printer.name,
			summary.name,
			&printer.reset,
			summary.description,
		)
	case .Str_Buf:
		types := config.rz_config_var_flags_as_string(summary.flags)
		util.rz_strbuf_appendf(state.d.sbuf, "%20s: %10s - %s\n", summary.name, types, summary.description)
		util.free(rawptr(types))
	case:
		util.precondition(false)
	}
	return true
}

@(private = "file")
print_value :: proc "contextless" (console: ^cons.Cons, entry: ^config.Entry, flags: u32) {
	#partial switch config.Type(flags & config.TYPE_MASK) {
	case .Integer:
		value := config.rz_config_entry_get_integer(entry)
		cons.rz_cons_printf(console, "0x%llx" if value > MAX_DECIMAL else "%llu", value)
	case .Boolean:
		cons.rz_cons_strcat(console, util.rz_str_bool(c.int(config.rz_config_entry_get_bool(entry))))
	case .String:
		cons.rz_cons_strcat(console, config.rz_config_entry_get_string(entry))
	case .Set:
		set := config.rz_config_var_get_set(&entry.variable)
		print_set(console, set)
		util.rz_set_s_free(set)
	case .Interval:
		interval := config.rz_config_var_get_interval(&entry.variable)
		cons.rz_cons_printf(console, "[0x%08llx,0x%08llx]", interval.addr, interval.addr + interval.size)
	}
}

@(private = "file")
print_set :: proc "contextless" (console: ^cons.Cons, set: ^util.String_Set) {
	cons.rz_cons_strcat(console, "[")
	defer cons.rz_cons_strcat(console, "]")
	iterator: util.Iterator
	if !util.rz_set_s_as_iter(set, &iterator) {
		return
	}
	defer util.rz_iterator_fini(&iterator)
	separator := cstring("")
	for element := next_string(&iterator); element != nil; element = next_string(&iterator) {
		cons.rz_cons_strcat(console, separator)
		cons.rz_cons_strcat(console, element)
		separator = ", "
	}
}

@(private = "file")
print_long_json :: proc "contextless" (json: ^util.Pj, entry: ^config.Entry, summary: Entry_Summary) {
	types := config.rz_config_var_flags_as_string(summary.flags)
	defer util.free(rawptr(types))
	util.pj_o(json)
	util.pj_ks(json, "name", summary.name)
	util.pj_ks(json, "desc", summary.description if summary.description != nil else "")
	util.pj_ks(json, "flags", types if types != nil else "")
	util.pj_ka(json, "options")
	iterator: util.Iterator
	if summary.options != nil && util.rz_set_s_as_iter(summary.options, &iterator) {
		for option := next_string(&iterator); option != nil; option = next_string(&iterator) {
			util.pj_s(json, option)
		}
		util.rz_iterator_fini(&iterator)
	}
	util.pj_end(json)
	print_json_value(json, entry, "value")
	util.pj_end(json)
}

@(private = "file")
print_json_value :: proc "contextless" (json: ^util.Pj, entry: ^config.Entry, key: cstring) {
	if entry.is_variable {
		config.rz_config_var_as_json(&entry.variable, json, key)
		return
	}
	value := entry.node.value
	switch {
	case bool(util.rz_str_isnumber(value)):
		util.pj_kn(json, key, util.rz_num_math_ut64(nil, value))
	case bool(util.rz_str_is_bool(value)):
		util.pj_kb(json, key, util.rz_str_is_true(value))
	case:
		util.pj_ks(json, key, value)
	}
}
