// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What the commands of the debugger, d, have in common.
package rz_core

import "core:c"
import debug "rz:debug/odin"
import util "rz:util/odin"

// Logs an error if there is no debugged program. It is not printed, because the output of a
// command, JSON for example, is no place for it.
@(private)
has_process :: proc "contextless" (core: ^Core) -> bool {
	if debug.rz_debug_is_dead(core.dbg) {
		message := cstring("core: Debugging is not enabled. Run 'ood' first.\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return false
	}
	return true
}

@(private)
debug_status :: proc "contextless" (ok: bool) -> Command_Status {
	return .Ok if ok else .Error
}

@(private)
int_argument :: proc "contextless" (core: ^Core, argument: cstring) -> c.int {
	return c.int(util.rz_num_math_ut64(core.num, argument))
}

// The first argument, which is optional.
@(private)
int_argument_or :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring, default: c.int) -> c.int {
	return int_argument(core, argv[1]) if argc > 1 else default
}

// Lets Ctrl+C stop the debugged program until util.rz_interrupt_break_pop().
@(private)
push_debug_stop :: proc "contextless" (core: ^Core) {
	util.rz_interrupt_break_push(core.intr, rz_core_static_debug_stop, core.dbg)
}

@(export)
rz_core_static_debug_stop :: proc "c" (user: rawptr) {
	debug.rz_debug_stop((^debug.Debug)(user))
}

// Whether the user or the end of the program ends a loop of steps.
@(private)
has_stepping_ended :: proc "contextless" (core: ^Core) -> bool {
	return bool(util.rz_interrupt_is_breaked(core.intr)) || bool(debug.rz_debug_is_dead(core.dbg))
}
