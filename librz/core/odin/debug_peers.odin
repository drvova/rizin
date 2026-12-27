// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions which the commands of the debugger call and which are ported at the same time.
package rz_core

import "core:c"

@(private, default_calling_convention = "c")
foreign _ {
	// cmd/cmd_open.c
	rz_open_maps_list_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_list_cur_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_open_maps_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
}
