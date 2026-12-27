// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands `H` for the history of the prompt.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(export)
rz_history_list_or_exec_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc == 1 {
		cons.rz_line_hist_list(core.cons.line)
		return .Ok
	}
	index := libc.atoi(argv[1])
	if index < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "index must be a positive number.\n")
		return .Error
	}
	command := cons.rz_line_hist_get(core.cons.line, index)
	if command == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "cannot find command with index %d.\n", index)
		return .Error
	}
	return status_from_success(rz_core_cmd0(core, command) == 0)
}

@(export)
rz_history_clear_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_line_hist_free(core.cons.line)
	return .Ok
}

@(export)
rz_history_save_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	path := util.rz_path_home_history()
	defer util.free(path)
	cons.rz_line_hist_save(core.cons.line, cstring(path))
	return .Ok
}
