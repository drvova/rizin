// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands `?+`, `?*`, `?**` and `?***`, which show the help of all commands.
package rz_core

import "base:intrinsics"
import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The columns which the menu puts before each line
@(private = "file")
MENU_GUTTER :: 3

@(private = "file")
free_text :: proc "c" (text: rawptr) {
	util.free(text)
}

@(private = "file")
is_colored :: proc "contextless" (core: ^Core) -> bool {
	return .Color in core.print.flags
}

@(private = "file")
check_interactive :: proc "contextless" (core: ^Core) -> bool {
	if cons.rz_cons_is_interactive(core.cons) {
		return true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"HUD mode requires interactive console (scr.interactive=true).\n",
	)
	return false
}

// "?+"
@(export)
rz_cmd_catalog_json_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if mode != .Json {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Command ?+ does not support output mode %d. Only json is supported.\n",
			c.int(mode),
		)
		return .Error
	}
	pj := util.pj_new()
	defer util.pj_free(pj)
	if pj == nil || !rz_cmd_get_tree_json(core.rcmd, pj) {
		return .Error
	}
	cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
	return .Ok
}

@(private = "file")
add_help_json :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor, user: rawptr) -> c.bool {
	return rz_cmd_get_help_json(registry, descriptor, (^util.Pj)(user))
}

@(private = "file")
append_summary :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor, user: rawptr) -> c.bool {
	return rz_cmd_get_help_strbuf(registry, descriptor, c.bool(is_colored(registry.core)), (^util.String_Buffer)(user), 0)
}

// "?*": the help of all commands, or of those below one.
@(export)
rz_cmd_help_search_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	begin: ^Command_Descriptor
	if argc == 2 && !util.str_is_empty(argv[1]) {
		begin = rz_cmd_get_desc(core.rcmd, argv[1])
		if begin == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Command '%s' does not exist.\n", argv[1])
			return .Error
		}
	}
	if mode == .Json {
		pj := util.pj_new()
		if pj == nil {
			return .Error
		}
		defer util.pj_free(pj)
		util.pj_o(pj)
		rz_cmd_foreach_cmdname(core.rcmd, begin, add_help_json, pj)
		util.pj_end(pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
		return .Ok
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	rz_cmd_foreach_cmdname(core.rcmd, begin, append_summary, &buffer)
	cons.rz_cons_strcat(core.cons, cstring(util.rz_strbuf_get(&buffer)))
	return .Ok
}

// Shows lines in the menu of the terminal.
@(private = "file")
search_lines :: proc "contextless" (core: ^Core, collect: Command_Name_Callback) -> Command_Status {
	if !check_interactive(core) {
		return .Error
	}
	lines := util.rz_list_newf(free_text)
	if lines == nil {
		return .Error
	}
	defer util.rz_list_free(lines)
	rz_cmd_foreach_cmdname(core.rcmd, nil, collect, lines)
	util.free(rawptr(cons.rz_cons_hud(core.cons, lines, nil)))
	return .Ok
}

@(private = "file")
collect_summary :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor, user: rawptr) -> c.bool {
	buffer := util.rz_strbuf_new(nil)
	if buffer == nil {
		return false
	}
	rz_cmd_get_help_strbuf(registry, descriptor, c.bool(is_colored(registry.core)), buffer, MENU_GUTTER)
	line := util.rz_str_trim_tail(util.rz_strbuf_drain(buffer))
	util.rz_list_append((^util.List)(user), line)
	return true
}

// "?**"
@(export)
rz_cmd_help_search_interactive_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return search_lines(core, collect_summary)
}

// "?**e"
@(export)
rz_cmd_help_search_interactive_settings_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !check_interactive(core) {
		return .Error
	}
	state: Command_Output
	rz_cmd_state_output_init(&state, .Str_Buf, core)
	defer rz_cmd_state_output_fini(&state)
	rz_core_config_print_all(core.config, "", &state, core.cons)
	iterator: util.Iterator
	defer util.rz_iterator_fini(&iterator)
	if util.ht_sp_as_iter(core.plugin_configs, &iterator) {
		for {
			entry := (^^config.Config)(util.rz_iterator_next(&iterator))
			if entry == nil {
				break
			}
			rz_core_config_print_all(entry^, "", &state, core.cons)
		}
	}
	util.free(rawptr(cons.rz_cons_hud_string(core.cons, cstring(util.rz_strbuf_get(state.d.sbuf)))))
	return .Ok
}

// Adds the lines of the help with the name of the command. A wrapped line starts with spaces for
// the menu and the name, they are replaced.
@(private = "file")
collect_details :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor, user: rawptr) -> c.bool {
	command := util.rz_str_newf("%s??", descriptor.name)
	defer util.free(rawptr(command))
	args := rz_cmd_parsed_args_newcmd(command)
	defer rz_cmd_parsed_args_free(args)
	prefix := util.rz_str_newf("%s | ", descriptor.name)
	defer util.free(rawptr(prefix))
	if command == nil || args == nil || prefix == nil {
		return false
	}
	help := rz_cmd_get_help(registry, args, c.bool(is_colored(registry.core)), c.int(MENU_GUTTER + len(prefix)))
	if help == nil {
		return false
	}
	defer util.free(rawptr(help))
	lines := util.rz_str_split_list_regex(([^]u8)(help), "\\n+", 0)
	if lines == nil {
		return false
	}
	defer util.rz_list_free(lines)
	node := lines.head
	for line in next_list_value(&node, cstring) {
		bytes := ([^]u8)(line)
		result: cstring
		if bytes[0] == ' ' && len(line) >= MENU_GUTTER + len(prefix) {
			result = util.rz_str_dup(cstring(bytes[MENU_GUTTER:]))
			if result != nil {
				intrinsics.mem_copy_non_overlapping(rawptr(result), rawptr(prefix), len(prefix))
			}
		} else {
			result = util.rz_str_newf("%s%s", prefix, line)
		}
		if result == nil {
			return false
		}
		util.rz_list_append((^util.List)(user), rawptr(result))
	}
	return true
}

// "?***"
@(export)
rz_cmd_help_search_interactive_everything_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return search_lines(core, collect_details)
}
