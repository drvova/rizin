// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Declarations of modules which are ported at the same time.
package rz_core

import "core:c"
import cons "rz:cons/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_cmd_debug_display_bt_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_state_output_print :: proc(state: ^Command_Output, console: ^cons.Cons) ---
	rz_core_cmd_file :: proc(core: ^Core, file: cstring) -> c.int ---
	rz_debug_regs_args_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
}
