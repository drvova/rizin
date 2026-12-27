// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of tui/*.c which the interactive graph calls. This file is deleted when they are ported.
package rz_core

import "core:c"
import cons "rz:cons/odin"

@(private, default_calling_convention = "c")
foreign _ {
	rz_core_visual_toggle_decompiler_disasm :: proc(core: ^Core, for_graph, only_reset: c.bool) ---
	rz_core_visual_scrollbar :: proc(core: ^Core) ---
	rz_core_visual_browse :: proc(core: ^Core, input: cstring) ---
	rz_core_visual_xrefs :: proc(core: ^Core, is_incoming, of_function: c.bool) -> c.int ---
	rz_core_visual_toggle_hints :: proc(core: ^Core) ---
	rz_core_visual_prompt_input :: proc(core: ^Core) ---
	rz_core_visual_hudstuff :: proc(core: ^Core) -> c.bool ---
	rz_line_hist_offset_up :: proc(line: ^cons.Line) -> c.int ---
	rz_line_hist_offset_down :: proc(line: ^cons.Line) -> c.int ---
	rz_core_visual_panels_root :: proc(core: ^Core, root: ^Panels_Root) -> c.bool ---
	rz_core_visual_define :: proc(core: ^Core, argument: cstring, distance: c.int) ---
	rz_core_visual_analysis :: proc(core: ^Core, input: cstring) ---
	rz_core_visual_trackflags :: proc(core: ^Core) -> c.int ---
}
