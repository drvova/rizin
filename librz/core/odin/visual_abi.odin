// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The types of the visual mode and of the panels, from core_private.h and rz_panels.h.
// test_core_layout.c checks the C side.
package rz_core

import "core:c"
import config "rz:config/odin"
import util "rz:util/odin"

// Mirrors RzCoreVisualMode.
Visual_Mode :: enum c.uint {
	Hexdump     = 0,
	Disassembly = 1,
	Debug       = 2,
	Overview    = 3,
	Strings     = 4,
}

// Mirrors RzCoreVisualTab.
Visual_Tab :: struct {
	print_mode:       Visual_Mode,
	offset:           u64,
	cursor_enabled:   c.bool,
	cursor:           c.int,
	other_cursor:     c.int,
	columns:          c.int,
	disassembly_mode: c.int,
	hexdump_mode:     c.int,
	asm_offset:       c.int,
	asm_instr:        c.int,
	asm_indent:       c.int,
	asm_bytes:        c.int,
	asm_cmt_col:      c.int,
	print_format:     c.int,
	format_3:         c.int,
	format_4:         c.int,
	format_5:         c.int,
	dump_columns:     c.int,
	name:             [32]u8 `fmt:"s,0"`,
}

#assert(offset_of(Visual_Tab, name) == 80)
#assert(size_of(Visual_Tab) == 112)

// Mirrors RzVisualUtil.
Visual_Util :: struct {
	hold:           ^config.Hold,
	old_pc:         u64,
	old_seek:       u64,
	debug_refresh:  [512]u8,
	debug_core:     [512]u8,
	number:         [32]u8,
	number_length:  c.int,
	sort_mode:      c.int,
}

#assert(offset_of(Visual_Util, number_length) == 1080)
#assert(size_of(Visual_Util) == 1088)

// Mirrors RzCoreVisualView.
Visual_View :: struct {
	level:            c.int,
	delta:            i64,
	column_lines:     u64,
	// The text of the last preview: scrolling does not run its command again
	output:           cstring,
	output_mode:      c.int,
	output_addr:      u64,
	output_cols:      c.int,
	output_rows:      c.int,
	output_x:         c.int,
	output_y:         c.int,
	option:           c.int,
	variable_option:  c.int,
	print_mode:       c.int,
	select_panel:     c.bool,
	hide_legend:      c.bool,
	is_inputing:      c.bool,
	// The filter which the user types
	inputing:         cstring,
	// The theme of the output
	theme:            cstring,
}

#assert(offset_of(Visual_View, print_mode) == 72)
#assert(size_of(Visual_View) == 96)

// Mirrors RzCoreVisual.
Visual :: struct {
	// Of ^Visual_Tab
	tabs:             ^util.List,
	tab:              c.int,
	print_mode:       Visual_Mode,
	block_size:       c.int,
	auto_block_size:  c.bool,
	disassembly_mode: c.int,
	hexdump_mode:     c.int,
	print_format:     c.int,
	color:            c.int,
	debug:            c.int,
	insert_mode:      c.bool,
	insert_nibble:    c.int,
	split_view:       c.bool,
	split_address:    u64,
	current_format:   c.int,
	format_0:         c.int,
	format_3:         c.int,
	format_4:         c.int,
	format_5:         c.int,
	panels_root:      ^Panels_Root,
	// Of the file, of the current address
	percentage:       f32,
	view:             ^Visual_View,
	util:             Visual_Util,
}

#assert(offset_of(Visual, print_mode) == 12)
#assert(offset_of(Visual, split_address) == 56)
#assert(offset_of(Visual, panels_root) == 88)
#assert(offset_of(Visual, util) == 112)
#assert(size_of(Visual) == 1200)

// Mirrors RzPanelsRootState.
Panels_Root_State :: enum c.uint {
	Default,
	Rotate,
	Delete,
	Quit,
}

// Mirrors RzPanelsRoot.
Panels_Root :: struct {
	cur_tab:     c.int,
	// Of ^Panels_Tab, which only the panels access
	tabs:        util.Pointer_Vector,
	active_tab:  ^Panels_Tab,
	state:       Panels_Root_State,
	// Of cstring
	themes:      ^util.Pointer_Vector,
	from_visual: c.bool,
}

#assert(offset_of(Panels_Root, active_tab) == 64)
#assert(size_of(Panels_Root) == 96)

@(private)
visual_of :: #force_inline proc "contextless" (core: ^Core) -> ^Visual {
	return (^Visual)(core.visual)
}
