// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of the visual mode which other files implement.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private, default_calling_convention = "c")
foreign _ {
	rz_core_visual :: proc(core: ^Core, input: cstring) -> c.int ---
	// The help consists of keys, arguments and descriptions and ends with nil
	rz_core_visual_append_help :: proc(core: ^Core, output: ^util.String_Buffer, title: cstring, help: [^]cstring) ---
	rz_core_visual_applyDisMode :: proc(core: ^Core, mode: c.int) ---
	rz_core_visual_applyHexMode :: proc(core: ^Core, mode: c.int) ---
	rz_core_visual_asm :: proc(core: ^Core, addr: u64) ---
	rz_core_visual_browse :: proc(core: ^Core, input: cstring) ---
	rz_core_visual_define :: proc(core: ^Core, keys: cstring, distance: c.int) ---
	rz_core_visual_disasm_down :: proc(core: ^Core, op: ^arch.Asm_Op, columns: ^c.int) ---
	rz_core_visual_disasm_up :: proc(core: ^Core, columns: ^c.int) ---
	rz_core_visual_graph :: proc(core: ^Core, graph: ^Ascii_Graph, function: rawptr, is_interactive: c.int) -> c.int ---
	rz_core_visual_hud :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_hudstuff :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_jump :: proc(core: ^Core, key: u8) ---
	rz_core_visual_mark :: proc(core: ^Core, key: u8) ---
	rz_core_visual_mark_del :: proc(core: ^Core, key: u8) ---
	rz_core_visual_mark_dump :: proc(core: ^Core) -> c.bool ---
	rz_core_visual_mark_seek :: proc(core: ^Core, key: u8) ---
	rz_core_visual_offset :: proc(core: ^Core) ---
	rz_core_visual_prompt_input :: proc(core: ^Core) ---
	rz_core_visual_seek_animation_redo :: proc(core: ^Core) ---
	rz_core_visual_seek_animation_undo :: proc(core: ^Core) ---
	rz_core_visual_showcursor :: proc(core: ^Core, show: c.int) ---
	rz_core_visual_toggle_hints :: proc(core: ^Core) ---
	rz_core_visual_xrefs :: proc(core: ^Core, to_function, uses_function: c.bool) -> c.int ---
	rz_line_hist_offset_down :: proc(line: ^cons.Line) -> c.int ---
	rz_line_hist_offset_up :: proc(line: ^cons.Line) -> c.int ---
}
