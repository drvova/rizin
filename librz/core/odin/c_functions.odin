// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of rz_core which are still written in C and which several files call.
package rz_core

import "core:c"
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
}
