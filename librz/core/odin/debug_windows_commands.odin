// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dbW and dW, which exist for all systems and only work on Windows.
package rz_core

when ODIN_OS == .Windows {
	#panic("the commands for windows and their messages are not ported")
}

import "core:c"
import util "rz:util/odin"

// dbW
@(export)
rz_cmd_debug_set_cond_bp_win_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	message := cstring("This command is only meant for Windows systems and cannot be used by your system\n")
	util.rz_log(#procedure, #file, #line, .Error, nil, message)
	return .Ok
}

// dW
@(export)
rz_cmd_debug_windows_list_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_log(#procedure, #file, #line, .Error, nil, "This command works only on Microsoft Windows\n")
	return .Error
}

// dWi
@(export)
rz_cmd_debug_window_identify_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_log(#procedure, #file, #line, .Error, nil, "This command works only on Microsoft Windows\n")
	return .Error
}
