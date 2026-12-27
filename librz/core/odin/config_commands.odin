// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands e, except ec for colors.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
print_variables :: proc "contextless" (core: ^Core, configuration: ^config.Config, prefix: cstring) {
	state: Command_Output
	rz_cmd_state_output_init(&state, .Quiet, core)
	rz_core_config_print_all(configuration, prefix, &state, core.cons)
	rz_cmd_state_output_print(&state, core.cons)
	rz_cmd_state_output_fini(&state)
}

@(private = "file")
print_plugin_variables :: proc "contextless" (core: ^Core) {
	state: Command_Output
	rz_cmd_state_output_init(&state, .Quiet, core)
	iterator: util.Iterator
	if util.ht_sp_as_iter(core.plugin_configs, &iterator) {
		for {
			entry := (^^config.Config)(util.rz_iterator_next(&iterator))
			if entry == nil {
				break
			}
			rz_core_config_print_all(entry^, "", &state, core.cons)
		}
	}
	util.rz_iterator_fini(&iterator)
	rz_cmd_state_output_print(&state, core.cons)
	rz_cmd_state_output_fini(&state)
}

// The name of the plugin in a key like "plugins.name.variable". The caller owns it. It is
// nil if the key has none.
@(private = "file")
plugin_of :: proc "contextless" (key: cstring) -> cstring {
	dot := libc.strchr(key, '.')
	if dot == nil || dot[1] == 0 {
		return nil
	}
	name := dot[1:]
	return util.rz_str_ndup(name, int(libc.strcspn(cstring(name), ".")))
}

// Returns the configuration with the key. Without one, all variables of the plugins are
// printed, and status is what the command returns.
@(private = "file")
find_config :: proc "contextless" (
	core: ^Core,
	key: cstring,
) -> (
	configuration: ^config.Config,
	status: Command_Status,
) {
	if !util.rz_str_startswith(key, "plugins") {
		return core.config, .Ok
	}
	plugin := plugin_of(key)
	if plugin == nil {
		print_plugin_variables(core)
		return nil, .Ok
	}
	defer util.free(rawptr(plugin))
	configuration = (^config.Config)(util.ht_sp_find(core.plugin_configs, plugin, nil))
	if configuration == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"Did not find plugin config with name '%s'\n",
			key,
		)
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid config key '%s'\n", key)
		return nil, .Error
	}
	return configuration, .Ok
}

// Prints or changes one variable, the argument is "key", "prefix." or "key=value".
@(private = "file")
get_or_set :: proc "contextless" (core: ^Core, argument: cstring) -> (status: Command_Status, stop: bool) {
	parts := util.rz_str_split_duplist_n(argument, "=", 1, false)
	if parts == nil {
		return .Error, true
	}
	defer util.rz_list_free(parts)
	if parts.length == 0 {
		return .Error, true
	}
	key := cstring(parts.head.val)
	if util.str_is_empty(key) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: No string specified before `=`. Make sure to use the format <key>=<value> without spaces.\n",
		)
		return .Ok, false
	}
	configuration: ^config.Config
	configuration, status = find_config(core, key)
	if configuration == nil {
		return status, true
	}
	if parts.length > 1 {
		value := cstring(parts.head.next.val)
		// the setters list the accepted values for `?` instead of setting it
		is_done := config.rz_config_set_any(configuration, key, value) || value == "?"
		return data_status(bool(is_done)), false
	}
	if util.rz_str_endswith(key, ".") {
		print_variables(core, configuration, key)
		return .Ok, false
	}
	value := config.rz_config_get_as_string(configuration, key)
	if value == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid config key '%s'\n", key)
		return .Error, true
	}
	cons.rz_cons_printf(core.cons, "%s\n", value)
	util.free(rawptr(value))
	return .Ok, false
}

@(export)
rz_eval_getset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	result := Command_Status.Ok
	for argument in argv[1:argc] {
		status, stop := get_or_set(core, argument)
		if stop {
			return status
		}
		if status != .Ok {
			result = status
		}
	}
	return result
}

@(export)
rz_eval_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	prefix := argv[1] if argc > 1 else ""
	configuration, status := find_config(core, prefix)
	if configuration != nil {
		rz_core_config_print_all(configuration, prefix, state, core.cons)
	}
	return status
}

@(export)
rz_eval_reset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	config.rz_config_free(core.config)
	return data_status(rz_core_config_init(core) != 0)
}

@(export)
rz_eval_bool_invert_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	configuration, status := find_config(core, argv[1])
	if configuration != nil && !config.rz_config_toggle(configuration, argv[1]) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot toggle config key '%s'\n", argv[1])
		return .Error
	}
	return status
}

@(export)
rz_eval_editor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	configuration, status := find_config(core, argv[1])
	if configuration == nil {
		return status
	}
	value := config.rz_config_get_as_string(configuration, argv[1])
	if value == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid config key '%s'\n", argv[1])
		return .Error
	}
	edited := rz_core_editor(core, nil, value)
	util.free(rawptr(value))
	if edited == nil {
		return .Error
	}
	util.rz_str_replace_char(([^]u8)(edited), '\n', ';')
	config.rz_config_set_any(configuration, argv[1], edited)
	util.free(rawptr(edited))
	return .Ok
}

@(export)
rz_eval_readonly_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	configuration, status := find_config(core, argv[1])
	if configuration != nil && !config.rz_config_set_readonly(configuration, argv[1], true) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot make eval '%s' readonly.\n", argv[1])
		return .Error
	}
	return status
}

@(export)
rz_eval_spaces_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	names := rz_core_config_in_space(core, data_argument(argc, argv, 1))
	if names == nil {
		return .Error
	}
	for node := names.head; node != nil; node = node.next {
		cons.rz_cons_println(core.cons, cstring(node.val))
	}
	util.rz_list_free(names)
	return .Ok
}

@(export)
rz_eval_type_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	configuration, status := find_config(core, argv[1])
	if configuration == nil {
		return status
	}
	node := config.rz_config_node_get(configuration, argv[1])
	if node == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find eval '%s'.\n", argv[1])
		return .Error
	}
	type := config.rz_config_node_type(node)
	if type == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find type of eval '%s'.\n", argv[1])
		return .Error
	}
	cons.rz_cons_println(core.cons, type)
	return .Ok
}
