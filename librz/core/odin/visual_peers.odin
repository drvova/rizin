// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions which the visual mode calls and which are ported in parallel.
package rz_core

import "core:c"
import arch "rz:arch/odin"

@(private, default_calling_convention = "c")
foreign _ {
	rz_core_bb_starts_in_middle :: proc(core: ^Core, addr: u64, length: c.int) -> c.int ---
	rz_core_flag_in_middle :: proc(core: ^Core, addr: u64, length: c.int, setting: ^c.int) -> c.int ---
	rz_core_print_cons_disassembly :: proc(core: ^Core, addr: u64, byte_count, op_count: u32) -> cstring ---
	rz_core_print_disasm_strings :: proc(core: ^Core, mode: Disassembly_Strings_Mode, byte_count: u64, function: ^arch.Analysis_Function) -> [^]u8 ---
	rz_core_print_hexdump_or_hexdiff_str :: proc(core: ^Core, mode: Output_Mode, addr: u64, length: c.int, shows_comments: c.bool) -> [^]u8 ---
	rz_core_print_stack_command :: proc(core: ^Core) -> cstring ---
	rz_core_visual_analysis :: proc(core: ^Core, input: cstring) ---
	rz_core_visual_analysis_classes :: proc(core: ^Core) -> c.int ---
	rz_core_visual_bit_editor :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_classes :: proc(core: ^Core) -> c.int ---
	rz_core_visual_colors :: proc(core: ^Core) ---
	rz_core_visual_comments :: proc(core: ^Core) -> c.int ---
	rz_core_visual_config :: proc(core: ^Core) ---
	rz_core_visual_debugtraces :: proc(core: ^Core, input: cstring) ---
	rz_core_visual_define :: proc(core: ^Core, keys: cstring, repetitions: c.int) ---
	rz_core_visual_esil :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_graph :: proc(core: ^Core, graph: ^Ascii_Graph, function: rawptr, is_interactive: c.int) -> c.int ---
	rz_core_visual_mark :: proc(core: ^Core, key: u8) ---
	rz_core_visual_mark_del :: proc(core: ^Core, key: u8) ---
	rz_core_visual_mark_dump :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_mark_seek :: proc(core: ^Core, key: u8) ---
	rz_core_visual_panels_root :: proc(core: ^Core, root: ^Panels_Root) -> c.bool ---
	rz_core_visual_trackflags :: proc(core: ^Core) -> c.int ---
	rz_core_visual_view_graph :: proc(core: ^Core) -> c.int ---
	rz_panels_root_free :: proc(root: ^Panels_Root) ---
}
