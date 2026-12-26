// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// What rizin, rz-asm, rz-ax, rz-bin and rz-hash have in common: colors of the help
// and the version.
package rz_main

import "core:c"
import util "rz:util/odin"

// Mirrors Color_CYAN of rz_cons.h, in which the help prints its titles.
TITLE_COLOR :: "\x1b[36m"
TITLE_RESET :: util.COLOR_RESET_ALL

// Returns the exit code.
print_tool_version :: proc "contextless" (program: cstring) -> c.int {
	sys_path := util.rz_path_new()
	if sys_path == nil {
		return 1
	}
	defer util.rz_path_free(sys_path)
	rz_main_version_print(sys_path, program)
	return 0
}
