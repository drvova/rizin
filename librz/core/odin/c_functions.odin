// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of rz_core which are still written in C and which several files call.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	getcommapath :: proc(core: ^Core) -> cstring ---
	rz_agraph_add_edge :: proc(graph: ^Ascii_Graph, from, to: ^Ascii_Node) ---
	rz_agraph_add_node :: proc(graph: ^Ascii_Graph, title, body: cstring) -> ^Ascii_Node ---
	rz_agraph_free :: proc(graph: ^Ascii_Graph) ---
	rz_agraph_get_sdb :: proc(graph: ^Ascii_Graph) -> ^util.Sdb ---
	rz_agraph_new :: proc(canvas: ^cons.Canvas, console: ^cons.Cons) -> ^Ascii_Graph ---
	rz_agraph_print :: proc(graph: ^Ascii_Graph) ---
	rz_agraph_set_title :: proc(graph: ^Ascii_Graph, title: cstring) ---
	rz_core_backward_offset :: proc(core: ^Core, current: u64, opcodes, bytes: ^c.int) -> u64 ---
	rz_core_disasm_instruction :: proc(core: ^Core, addr, relative_addr: u64, function: ^arch.Analysis_Function, color: c.bool) -> cstring ---
	rz_core_disasm_pdi :: proc(core: ^Core, count, byte_count, format: c.int) -> c.int ---
	rz_core_print_disasm :: proc(core: ^Core, addr: u64, data: [^]u8, length, lines: c.int, state: ^Command_Output, options: ^Disassembly_Options) -> c.int ---
	rz_core_print_disasm_instructions :: proc(core: ^Core, byte_count, op_count: c.int) -> c.int ---
	rz_core_print_disasm_json :: proc(core: ^Core, addr: u64, data: [^]u8, length, lines: c.int, pj: ^util.Pj) -> c.int ---
	rz_core_print_dump :: proc(core: ^Core, mode: Output_Mode, addr: u64, word_size: u8, length: c.int, format: Print_Format_Type) -> c.bool ---
	rz_core_print_format :: proc(core: ^Core, format: cstring, mode: c.int, address: u64) -> [^]u8 ---
	rz_core_print_hexdiff :: proc(core: ^Core, addr1: u64, data1: [^]u8, addr2: u64, data2: [^]u8, length, is_wide: c.int) ---
	rz_core_print_hexdump :: proc(core: ^Core, addr: u64, bytes: [^]u8, length, base, step: c.int, zoom_size: c.size_t) ---
	rz_core_print_hexdump_refs :: proc(core: ^Core, addr: u64, length: c.size_t, word_size: c.int) -> cstring ---
}
