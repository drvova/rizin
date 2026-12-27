// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables esil.*, cmd.esil.*, rzil.* and inquiry.*. Those of ESIL are the fields of
// arch.Esil_Config.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
MIN_ESIL_STACK_DEPTH :: 3

@(rodata, private)
RZIL_SETTINGS := [?]Setting {
	{
		kind = .Plain_Boolean,
		name = "rzil.step.events.read",
		value = "false",
		description = "enables/disables printing aezse read event",
	},
	{
		kind = .Plain_Boolean,
		name = "rzil.step.events.write",
		value = "true",
		description = "enables/disables printing aezse write event",
	},
	{
		name = "rzil.step.events.halt_on_exc",
		value = "div0,fp_invalid_op",
		set = set_or_print_options,
		description = "Enables/disable exceptions the VM should halt if reached.",
		options = "div0,fp_div0,fp_inexact,fp_underflow,fp_overflow,fp_invalid_op,none,all",
	},
	{kind = .Integer, name = "rzil.step.max", description = "Maximum number of steps for aezsu/aezsue (0 = unlimited)"},
}

// These are not stored in projects.
@(rodata, private = "file")
INQUIRY_SETTINGS := [?]Setting {
	{
		kind = .Variable_Boolean,
		name = "inquiry.comment",
		value = "false",
		description = "Experimental: Write comments at each address describing the state during abstract interpretation for debugging",
	},
	{
		kind = .Variable_Set,
		name = "inquiry.trace",
		description = "Print information during analysis for debugging (options: ilblock, evalblock, bounds. Set log.level=2)",
	},
	{
		kind = .Variable_Integer,
		name = "inquiry.threads",
		number = 1,
		description = "Number of threads to use for abstract interpreter",
	},
}

@(private)
add_inquiry_settings :: proc "contextless" (core: ^Core) -> bool {
	add_settings(core, INQUIRY_SETTINGS[:]) or_return
	config.rz_config_set_validator(core.config, "inquiry.threads", is_positive, nil)
	return true
}

@(private = "file")
is_positive :: proc "c" (user, value: rawptr) -> c.bool {
	return (^i64)(value)^ > 0
}

@(private)
add_esil_settings :: proc "contextless" (core: ^Core) -> bool {
	F :: arch.Esil_Config
	add_flag :: add_esil_flag
	add_number :: add_esil_number
	add_text :: add_esil_text

	add_flag(core, "esil.prestep", "Step before esil evaluation in `de` commands", offset_of(F, prestep)) or_return
	add_variable(
		core,
		"esil.fillstack",
		"Initialize ESIL stack with (random, debrujn, sequence, zeros, ...)",
		.String,
		get_esil_fillstack,
		set_esil_fillstack,
	) or_return
	add_number(core, "esil.verbose", "Show ESIL verbose level (0, 1, 2)", offset_of(F, verbose)) or_return
	add_number(
		core,
		"esil.gotolimit",
		"Maximum number of gotos per ESIL expression",
		offset_of(F, gotolimit),
	) or_return
	add_variable(
		core,
		"esil.stack.depth",
		"Number of elements that can be pushed on the esilstack",
		.Integer,
		get_esil_stack_depth,
		set_esil_stack_depth,
	) or_return
	add_number(core, "esil.stack.size", "Set stack size in ESIL VM", offset_of(F, stack_size)) or_return
	add_number(core, "esil.stack.addr", "Set stack address in ESIL VM", offset_of(F, stack_addr)) or_return
	add_number(
		core,
		"esil.addr.size",
		"Maximum address size in accessed by the ESIL VM",
		offset_of(F, addr_size),
	) or_return
	add_flag(
		core,
		"esil.breakoninvalid",
		"Break esil execution when instruction is invalid",
		offset_of(F, breakoninvalid),
	) or_return
	add_number(
		core,
		"esil.timeout",
		"A timeout (in seconds) for when we should give up emulating",
		offset_of(F, timeout_sec),
	) or_return
	add_flag(
		core,
		"esil.exectrap",
		"trap when executing code in non-executable memory",
		offset_of(F, exectrap),
	) or_return
	add_flag(core, "esil.iotrap", "invalid read or writes produce a trap exception", offset_of(F, iotrap)) or_return
	add_flag(core, "esil.romem", "Set memory as read-only for ESIL", offset_of(F, romem)) or_return
	add_flag(core, "esil.stats", "Statistics from ESIL emulation stored in sdb", offset_of(F, stats)) or_return
	add_flag(
		core,
		"esil.noNULL",
		"Prevent memory read, memory write at null pointer",
		offset_of(F, no_null),
	) or_return
	add_text(
		core,
		"esil.mdev.range",
		"Specify a range of memory to be handled by cmd.esil.mdev",
		offset_of(F, mdev_range),
	) or_return
	add_text(
		core,
		"cmd.esil.step",
		"Command to run before performing a step in the emulator",
		offset_of(F, cmd_step),
	) or_return
	add_text(
		core,
		"cmd.esil.stepout",
		"Command to run after performing a step in the emulator",
		offset_of(F, cmd_stepout),
	) or_return
	add_text(
		core,
		"cmd.esil.mdev",
		"Command to run when memory device address is accessed",
		offset_of(F, cmd_mdev),
	) or_return
	add_text(core, "cmd.esil.intr", "Command to run when an esil interrupt happens", offset_of(F, cmd_intr)) or_return
	add_text(core, "cmd.esil.trap", "Command to run when an esil trap happens", offset_of(F, cmd_trap)) or_return
	add_text(
		core,
		"cmd.esil.todo",
		"Command to run when the esil instruction contains TODO",
		offset_of(F, cmd_todo),
	) or_return
	add_text(
		core,
		"cmd.esil.ioer",
		"Command to run when esil fails to IO (invalid read/write)",
		offset_of(F, cmd_ioer),
	) or_return
	return bool(
		config.rz_config_set_options2(
			core.config,
			"esil.fillstack",
			cstring(""),
			cstring("d"),
			cstring("debrujn"),
			cstring("s"),
			cstring("seq"),
			cstring("r"),
			cstring("random"),
			cstring("z"),
			cstring("zero"),
			rawptr(nil),
		),
	)
}

@(private = "file")
esil_config :: #force_inline proc "contextless" (user: rawptr) -> ^arch.Esil_Config {
	return arch.rz_analysis_get_esil_config((^Core)(user).analysis)
}

@(private = "file")
add_variable :: proc "contextless" (
	core: ^Core,
	name, description: cstring,
	type: config.Type,
	get: config.Bind_Get,
	set: config.Bind_Set,
) -> bool {
	return bool(config.rz_config_add_bind(core.config, name, description, u32(type), get, set, nil, core))
}

// The value of these variables is the field at the offset in arch.Esil_Config.
@(private = "file")
add_esil_flag :: proc "contextless" (core: ^Core, name, description: cstring, $OFFSET: uintptr) -> bool {
	get, set := field_access(c.bool, OFFSET)
	return add_variable(core, name, description, .Boolean, get, set)
}

@(private = "file")
add_esil_number :: proc "contextless" (core: ^Core, name, description: cstring, $OFFSET: uintptr) -> bool {
	get, set := field_access(u64, OFFSET)
	return add_variable(core, name, description, .Integer, get, set)
}

@(private = "file")
field_access :: proc "contextless" ($T: typeid, $OFFSET: uintptr) -> (config.Bind_Get, config.Bind_Set) {
	get :: proc "c" (user, value: rawptr) -> c.bool {
		(^T)(value)^ = (^T)(uintptr(esil_config(user)) + OFFSET)^
		return true
	}
	set :: proc "c" (user, value: rawptr) -> c.bool {
		(^T)(uintptr(esil_config(user)) + OFFSET)^ = (^T)(value)^
		return true
	}
	return get, set
}

@(private = "file")
add_esil_text :: proc "contextless" (core: ^Core, name, description: cstring, $OFFSET: uintptr) -> bool {
	get :: proc "c" (user, value: rawptr) -> c.bool {
		(^cstring)(value)^ = (^cstring)(uintptr(esil_config(user)) + OFFSET)^
		return true
	}
	set :: proc "c" (user, value: rawptr) -> c.bool {
		replace_text((^cstring)(uintptr(esil_config(user)) + OFFSET), cstring(value))
		if esil := arch.rz_analysis_get_esil((^Core)(user).analysis); esil != nil {
			esil.cmd = rz_core_esil_cmd
		}
		return true
	}
	return add_variable(core, name, description, .String, get, set)
}

@(private = "file")
get_esil_stack_depth :: proc "c" (user, value: rawptr) -> c.bool {
	(^u64)(value)^ = esil_config(user).stack_depth
	return true
}

@(private = "file")
set_esil_stack_depth :: proc "c" (user, value: rawptr) -> c.bool {
	depth := (^u64)(value)^
	if depth < MIN_ESIL_STACK_DEPTH {
		util.rz_log(#procedure, #file, #line, .Error, nil, "esil.stack.depth: value cannot be < 3\n")
		return false
	}
	esil_config(user).stack_depth = depth
	return true
}

@(private = "file")
get_esil_fillstack :: proc "c" (user, value: rawptr) -> c.bool {
	name := cstring("")
	switch esil_config(user).fillstack {
	case 'd':
		name = "debrujn"
	case 's':
		name = "seq"
	case 'r':
		name = "random"
	case 'z':
		name = "zero"
	}
	(^cstring)(value)^ = name
	return true
}

@(private = "file")
set_esil_fillstack :: proc "c" (user, value: rawptr) -> c.bool {
	esil_config(user).fillstack = (^i8)(value)^
	return true
}
