// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of rz_core which are still written in C.
package rz_main

import "core:c"
import cons "rz:cons/odin"
import core "rz:core/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_cmd_get_tree_json :: proc(registry: ^core.Command_Registry, writer: ^util.Pj) -> c.bool ---
	rz_cmd_state_output_fini :: proc(state: ^core.Command_Output) ---
	rz_cmd_state_output_init :: proc(state: ^core.Command_Output, mode: core.Output_Mode, target: ^core.Core) -> c.bool ---
	rz_cmd_state_output_print :: proc(state: ^core.Command_Output, console: ^cons.Cons) ---
	rz_core_analysis_everything :: proc(target: ^core.Core, experimental: c.bool, debug_handler: [^]u8) -> c.bool ---
	rz_core_analysis_function_add :: proc(target: ^core.Core, name: cstring, address: u64, recursively: c.bool) -> c.bool ---
	rz_core_cmd0 :: proc(target: ^core.Core, command: cstring) -> c.int ---
	rz_core_cmd_file :: proc(target: ^core.Core, path: cstring) -> c.int ---
	rz_core_cmd_lines_rzshell :: proc(target: ^core.Core, lines: cstring) -> core.Command_Status ---
	rz_core_cmd_str :: proc(target: ^core.Core, command: cstring) -> [^]u8 ---
	rz_core_parse_rizinrc :: proc(target: ^core.Core) ---
	rz_core_perform_auto_analysis :: proc(target: ^core.Core, type: core.Analysis_Type) ---
	rz_core_print_disasm :: proc(target: ^core.Core, address: u64, data: [^]u8, length, line_count: c.int, output: rawptr, options: ^core.Disassembly_Options) -> c.int ---
	rz_core_rtr_add :: proc(target: ^core.Core, uri: cstring) ---
	rz_core_rtr_enable :: proc(target: ^core.Core, remote: cstring) ---
	rz_core_run_script :: proc(target: ^core.Core, path: cstring) -> c.bool ---
	rz_core_theme_load :: proc(target: ^core.Core, name: cstring) -> c.bool ---
}
