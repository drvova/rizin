// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables cmd.* and key.*, whose values are commands.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"

@(private = "file")
FUNCTION_KEY_COUNT :: 12

@(rodata, private)
COMMAND_SETTINGS := [?]Setting {
	{kind = .Integer, name = "cmd.depth", number = 10, set = set_cmd_depth, description = "Maximum command depth"},
	{name = "cmd.bp", value = "", description = "Run when a breakpoint is hit"},
	{name = "cmd.onsyscall", value = "", description = "Run when a syscall is hit"},
	{
		kind = .Integer,
		name = "cmd.hitinfo",
		number = 1,
		set = set_cmd_hitinfo,
		description = "Show info when a tracepoint/breakpoint is hit",
	},
	{name = "cmd.stack", value = "", description = "Command to display the stack in visual debug mode"},
	{name = "cmd.cprompt", value = "", description = "Column visual prompt commands"},
	{name = "cmd.gprompt", value = "", description = "Graph visual prompt commands"},
	{name = "cmd.hit", value = "", description = "Command to run on every search hit."},
	{name = "cmd.open", value = "", description = "Run when file is opened"},
	{name = "cmd.load", value = "", description = "Run when binary is loaded"},
	{name = "cmd.prompt", value = "", description = "Prompt commands"},
	{
		name = "cmd.repeat",
		value = "false",
		set = set_cmd_repeat,
		description = "Empty command an alias for '..' (repeat last command)",
	},
	{name = "cmd.fcn.new", value = "", description = "Run when new function is analyzed"},
	{name = "cmd.fcn.delete", value = "", description = "Run when a function is deleted"},
	{name = "cmd.fcn.rename", value = "", description = "Run when a function is renamed"},
	{name = "cmd.visual", value = "", description = "Replace current print mode"},
	{name = "cmd.vprompt", value = "", description = "Visual prompt commands"},
}

@(rodata, private = "file")
KEYS_SETTINGS := [?]Setting {
	{name = "key.s", value = "", description = "override step into action"},
	{name = "key.S", value = "", description = "override step over action"},
}

@(private)
add_key_settings :: proc "contextless" (core: ^Core) -> bool {
	add_settings(core, KEYS_SETTINGS[:]) or_return
	for key in 1 ..= FUNCTION_KEY_COUNT {
		name: [16]u8
		description: [64]u8
		libc.snprintf(raw_data(&name), len(name), "key.f%d", c.int(key))
		libc.snprintf(
			raw_data(&description),
			len(description),
			"Run this when F%d key is pressed in visual mode",
			c.int(key),
		)
		config.rz_config_set(core.config, cstring(raw_data(&name)), "")
		config.rz_config_desc(core.config, cstring(raw_data(&name)), cstring(raw_data(&description)))
	}
	return true
}

@(private)
set_cmd_times :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cmdtimes = node_text(data)
	return true
}

@(private)
set_cmd_depth :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.max_cmd_depth = node_integer(data)
	core.cons.current.cmd_depth = core.max_cmd_depth
	return true
}

@(private)
set_cmd_hitinfo :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).dbg.hitinfo = node_integer(data)
	return true
}

@(private)
set_cmd_repeat :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cmdrepeat = node_integer(data)
	return true
}
