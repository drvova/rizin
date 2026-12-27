// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions which other modules of rz_core export. The declarations go away once
// the modules are in the same package.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	getcommapath :: proc(core: ^Core) -> cstring ---
	rz_cmd_alias_get :: proc(registry: ^Command_Registry, name: cstring, is_remote: c.int) -> cstring ---
	rz_cmd_escape_arg :: proc(argument: cstring, escape: Command_Escape) -> cstring ---
	rz_cmd_get_desc :: proc(registry: ^Command_Registry, name: cstring) -> ^Command_Descriptor ---
	rz_cmd_state_output_print :: proc(state: ^Command_Output, console: ^cons.Cons) ---
	rz_core_cmd_file :: proc(core: ^Core, file: cstring) -> c.int ---
	rz_core_config_in_space :: proc(core: ^Core, space: cstring) -> ^util.List ---
	rz_core_config_init :: proc(core: ^Core) -> c.int ---
	rz_core_config_print_all :: proc(configuration: ^config.Config, prefix: cstring, state: ^Command_Output, console: ^cons.Cons) ---
	rz_core_kuery_print :: proc(core: ^Core, query: cstring) ---
	rz_line_hist_sdb_down :: proc(line: ^cons.Line) -> c.int ---
	rz_line_hist_sdb_up :: proc(line: ^cons.Line) -> c.int ---
}
