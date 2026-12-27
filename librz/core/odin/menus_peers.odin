// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions which the menus call and which other files of the visual mode implement.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(private, default_calling_convention = "c")
foreign _ {
	// cprint.c. The text is released with free().
	rz_core_print_cons_disassembly :: proc(core: ^Core, addr: u64, byte_count, op_count: u32) -> [^]u8 ---
	@(link_name = "rz_core_print_disasm_strings")
	menu_disassembly_strings :: proc(core: ^Core, mode: Disassembly_Strings_Mode, byte_count: u64, function: ^arch.Analysis_Function) -> [^]u8 ---
	@(link_name = "rz_agraph_get_node")
	menu_graph_node :: proc(graph: ^Ascii_Graph, title: cstring) -> ^Ascii_Node ---
	@(link_name = "rz_core_visual")
	menu_visual_mode :: proc(core: ^Core, input: cstring) -> c.int ---
	// The help consists of keys, arguments and descriptions and ends with nil
	@(link_name = "rz_core_visual_append_help")
	append_menu_keys :: proc(core: ^Core, output: ^util.String_Buffer, title: cstring, help: [^]cstring) ---
	rz_core_visual_asm :: proc(core: ^Core, addr: u64) ---
	rz_core_visual_config_hud :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_hudclasses :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_hudstuff :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_offset :: proc(core: ^Core) ---
	rz_core_visual_prompt :: proc(core: ^Core) -> c.int ---
	rz_core_visual_showcursor :: proc(core: ^Core, show: c.int) ---
	rz_core_visual_xrefs :: proc(core: ^Core, to_function, uses_function: c.bool) -> c.int ---
}
