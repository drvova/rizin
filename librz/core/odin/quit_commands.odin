// SPDX-FileCopyrightText: 2009-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands `q`. The last value tells the program what to do with the debugged process and the
// project, or is its exit status.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import util "rz:util/odin"

// Mirrors RZ_QUIT_VALUE_*. The first two and the last two are added.
@(private = "file")
QUIT_KILL :: 5
@(private = "file")
QUIT_NO_KILL :: 1
@(private = "file")
QUIT_SAVE :: 10
@(private = "file")
QUIT_NO_SAVE :: 2

@(private = "file")
quit :: proc "contextless" (core: ^Core, value: u64) -> Command_Status {
	core.num.value = value
	return .Exit
}

@(export)
rz_cmd_quit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return quit(core, 0)
}

@(export)
rz_quit_kill_save_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return quit(core, QUIT_KILL + QUIT_SAVE)
}

@(export)
rz_quit_kill_nosave_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return quit(core, QUIT_KILL + QUIT_NO_SAVE)
}

@(export)
rz_quit_nokill_nosave_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return quit(core, QUIT_NO_KILL + QUIT_NO_SAVE)
}

@(export)
rz_quit_nokill_save_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return quit(core, QUIT_NO_KILL + QUIT_SAVE)
}

// `q!` does not save the history, `q!!` ends the program at once.
@(export)
rz_cmd_force_quit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	suffix := ([^]u8)(argv[0])[1:]
	if suffix[0] == '!' {
		if suffix[1] == '!' {
			libc.exit(0)
		}
		config.rz_config_set(core.config, "scr.histsave", "false")
	}
	switch suffix[0] {
	case '0' ..= '9', ' ':
		return quit(core, util.rz_num_math_ut64(core.num, cstring(suffix)))
	}
	return quit(core, max(u64))
}

@(export)
rz_cmd_force_quit_without_history_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return rz_cmd_force_quit_handler(core, argc, argv)
}
