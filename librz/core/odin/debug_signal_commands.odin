// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dk for the signals of the debugged process.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

// dk
@(export)
rz_cmd_debug_signal_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	debug.rz_debug_kill(core.dbg, core.dbg.pid, core.dbg.tid, int_argument(core, argv[1]))
	return .Ok
}

// dkl
@(export)
rz_cmd_debug_signal_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_debug_signal_print(core.dbg, state)
	return .Ok
}

// dkn
@(export)
rz_cmd_debug_signal_name_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	name := util.rz_signal_to_string(int_argument(core, argv[1]))
	if name == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid signal number\n")
		return .Error
	}
	cons.rz_cons_println(core.cons, name)
	return .Ok
}

// dkN
@(export)
rz_cmd_debug_signal_number_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number := util.rz_signal_from_string(argv[1])
	if number <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid signal name\n")
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%d\n", number)
	return .Ok
}

// dko
@(export)
rz_cmd_debug_signal_option_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number := int_argument(core, argv[1])
	option: c.int
	switch argv[2] {
	case "skip":
		option = debug.SIGNAL_SKIP
	case "continue":
		option = debug.SIGNAL_CONT
	case "reset":
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid option: %s\n", argv[2])
		return .Error
	}
	debug.rz_debug_signal_setup(core.dbg, number, option)
	return .Ok
}
