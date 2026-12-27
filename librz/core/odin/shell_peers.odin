// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of other command modules which the shell calls.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_core_config_print_all :: proc(configuration: ^config.Config, prefix: cstring, state: ^Command_Output, console: ^cons.Cons) ---
	rz_core_rtr_cmd :: proc(core: ^Core, input: cstring) ---
	rz_core_rtr_http :: proc(core: ^Core, open_browser: c.bool) -> c.bool ---
	rz_core_seek_opcode :: proc(core: ^Core, count: c.int, is_silent: c.bool) -> c.int ---
	rzshell_cmddescs_init :: proc(core: ^Core) ---
}
