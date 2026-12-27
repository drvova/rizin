// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands de for watchpoints which are expressions of ESIL.
package rz_core

import "core:c"
import debug "rz:debug/odin"
import util "rz:util/odin"

// de
@(export)
rz_cmd_debug_esil_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	permissions := util.rz_str_rwx(argv[1])
	kind := c.int(i8(([^]u8)(argv[2])[0]))
	debug.rz_debug_esil_watch(core.dbg, permissions, kind, argv[3])
	return .Ok
}

// de-*
@(export)
rz_cmd_debug_esil_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	debug.rz_debug_esil_watch_reset(core.dbg)
	return .Ok
}

// del
@(export)
rz_cmd_debug_esil_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_debug_esil_watch_print(core.dbg, state)
	return .Ok
}

// dec
@(export)
rz_cmd_debug_esil_continue_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if debug.rz_debug_esil_watch_empty(core.dbg) != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Error: no esil watchpoints defined\n")
		return .Error
	}
	rz_core_analysis_esil_reinit(core)
	debug.rz_debug_esil_continue(core.dbg)
	return .Ok
}

// des
@(export)
rz_cmd_debug_esil_step_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_reinit(core)
	debug.rz_debug_esil_step(core.dbg, u32(util.rz_num_math_ut64(core.num, argv[1])))
	return .Ok
}

// desu
@(export)
rz_cmd_debug_esil_step_until_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	target := util.rz_num_math_ut64(core.num, argv[1])
	rz_core_analysis_esil_reinit(core)
	addr := debug.rz_debug_reg_get(core.dbg, "PC")
	for addr != target {
		debug.rz_debug_esil_step(core.dbg, 1)
		next := debug.rz_debug_reg_get(core.dbg, "PC")
		if next == addr {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "core: Detected loophole\n")
			break
		}
		addr = next
	}
	return .Ok
}
