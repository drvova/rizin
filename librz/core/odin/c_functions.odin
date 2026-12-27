// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of rz_core which are still written in C and which several files call.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_agraph_add_edge :: proc(graph: ^Ascii_Graph, from, to: ^Ascii_Node) ---
	rz_agraph_add_node :: proc(graph: ^Ascii_Graph, title, body: cstring) -> ^Ascii_Node ---
	rz_agraph_free :: proc(graph: ^Ascii_Graph) ---
	rz_agraph_get_sdb :: proc(graph: ^Ascii_Graph) -> ^util.Sdb ---
	rz_agraph_new :: proc(canvas: ^cons.Canvas, console: ^cons.Cons) -> ^Ascii_Graph ---
	rz_agraph_print :: proc(graph: ^Ascii_Graph) ---
	rz_agraph_set_title :: proc(graph: ^Ascii_Graph, title: cstring) ---
	rz_core_meta_comment_add :: proc(core: ^Core, comment: cstring, addr: u64) ---
	rz_core_print_disasm_instructions :: proc(core: ^Core, byte_count, op_count: c.int) -> c.int ---
	rz_core_print_format :: proc(core: ^Core, format: cstring, mode: c.int, address: u64) -> [^]u8 ---
	rz_core_print_hexdump :: proc(core: ^Core, addr: u64, bytes: [^]u8, length, base, step: c.int, zoom_size: c.size_t) ---
	rz_core_seek_to_register :: proc(core: ^Core, name: cstring, is_silent: c.bool) -> c.bool ---
}
