// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of other parts of rz_core which the commands for searching call.
package rz_core

import "core:c"

@(private, default_calling_convention = "c")
foreign _ {
	// cmd_analysis.c
	rz_analysis_syscall_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	// cmd_api.c
	rz_cmd_desc_details_free :: proc(details: [^]Detail) ---
}
