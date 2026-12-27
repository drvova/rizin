// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands `.`, which run scripts, macros and the output of other commands.
package rz_core

import "core:c"
import util "rz:util/odin"

@(export)
rz_interpret_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	switch argc {
	case 1:
		rz_core_cmd_lastcmd_repeat(core, false)
		return .Ok
	case 2:
		is_html := core.cons.is_html
		core.cons.is_html = false
		output := rz_core_cmd_str(core, argv[1])
		core.cons.is_html = is_html
		if output == nil {
			return .Error
		}
		defer util.free(rawptr(output))
		rz_core_cmd(core, output, 0)
		return .Ok
	}
	return .Error
}

@(export)
rz_interpret_output_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	output := rz_core_cmd_str_pipe(core, argv[1])
	if output == nil {
		return .Error
	}
	defer util.free(rawptr(output))
	rz_core_cmd(core, output, 0)
	return .Ok
}

@(export)
rz_repeat_forward_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_cmd_lastcmd_repeat(core, true)
	return .Ok
}

@(export)
rz_interpret_script_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	file := argv[1]
	if ([^]u8)(file)[0] == '$' {
		rz_core_cmd0(core, file)
		return .Ok
	}
	if !rz_core_run_script(core, file) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find script '%s'\n", file)
		core.num.value = 1
		return .Error
	}
	core.num.value = 0
	return .Ok
}

@(export)
rz_interpret_editor_2_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_run_script(core, "-")
	return .Ok
}

@(export)
rz_interpret_pipe_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_run_script(core, argv[1])
	return .Ok
}

@(private = "file")
macro_status :: proc "contextless" (name: cstring, status: Command_Status) -> Command_Status {
	if status != .Nonexisting_Cmd {
		return status
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "Macro '%s' does not exist.\n", name)
	return .Error
}

@(export)
rz_interpret_macro_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return macro_status(argv[1], rz_cmd_macro_call(core.rcmd, argv[1], argv[2:]))
}

@(export)
rz_interpret_macro_multiple_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return macro_status(argv[1], rz_cmd_macro_call_multiple(core.rcmd, argv[1], argv[2:]))
}
