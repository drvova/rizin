// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The margin of a listing: the lines of functions and those which connect jumps with their
// destinations. Every line starts with begin_line() and ends with end_line().
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// What the line of the function shows next to a line of the listing.
@(private)
Border :: enum {
	// Not even spaces
	None,
	Empty,
	Head,
	Middle,
	Tail,
}

// Mirrors LINE_VERT, ... of rz_cons.h, the indices of Cons.vline.
@(private = "file")
Glyph :: enum {
	Vertical,
	Cross,
	Horizontal,
	Up,
	Bottom_Right,
	Bottom_Left,
	Top_Left,
	Top_Right,
	Arrow_Right,
	Arrow_Left,
	Self_Loop,
}

@(rodata, private = "file")
ASCII_GLYPHS := [Glyph]cstring {
	.Vertical     = "|",
	.Cross        = "|-",
	.Horizontal   = "-",
	.Up           = ":",
	.Bottom_Right = ",",
	.Bottom_Left  = "\\",
	.Top_Left     = "/",
	.Top_Right    = "`",
	.Arrow_Right  = "->",
	.Arrow_Left   = "=<",
	.Self_Loop    = "@",
}

@(rodata, private = "file")
UTF8_GLYPHS := [Glyph]cstring {
	.Vertical     = "│",
	.Cross        = "├",
	.Horizontal   = "─",
	.Up           = "╎",
	.Bottom_Right = "┘",
	.Bottom_Left  = "└",
	.Top_Left     = "┌",
	.Top_Right    = "┐",
	.Arrow_Right  = ">",
	.Arrow_Left   = "<",
	.Self_Loop    = "@",
}

@(rodata, private = "file")
CURVED_GLYPHS := [Glyph]cstring {
	.Vertical     = "│",
	.Cross        = "├",
	.Horizontal   = "─",
	.Up           = "╎",
	.Bottom_Right = "╯",
	.Bottom_Left  = "╰",
	.Top_Left     = "╭",
	.Top_Right    = "╮",
	.Arrow_Right  = ">",
	.Arrow_Left   = "<",
	.Self_Loop    = "@",
}

@(private)
select_glyphs :: proc "contextless" (core: ^Core) {
	glyphs := &ASCII_GLYPHS
	if config.rz_config_get_b(core.config, "scr.utf8") {
		glyphs = &CURVED_GLYPHS if config.rz_config_get_b(core.config, "scr.utf8.curvy") else &UTF8_GLYPHS
	}
	core.cons.vline = ([^]cstring)(glyphs)
}

@(private = "file")
glyph :: proc "contextless" (ds: ^Disassembly, glyph: Glyph) -> cstring {
	return ds.core.cons.vline[int(glyph)]
}

// The glyph for a letter of a reference row.
@(private = "file")
glyph_of_letter :: proc "contextless" (ds: ^Disassembly, letter: u8) -> cstring {
	switch letter {
	case '<':
		return glyph(ds, .Arrow_Left)
	case '>':
		return glyph(ds, .Arrow_Right)
	case ':':
		return glyph(ds, .Up)
	case '|':
		return glyph(ds, .Vertical)
	case '=', '-':
		return glyph(ds, .Horizontal)
	case ',', '.':
		return glyph(ds, .Top_Left)
	case '`':
		return glyph(ds, .Bottom_Left)
	case '@':
		return glyph(ds, .Self_Loop)
	}
	return " "
}

// Options for rz_analysis_reflines_str().
@(private)
reference_line_options :: proc "contextless" (ds: ^Disassembly) -> c.int {
	options: c.int
	if ds.settings.lines_wide {
		options |= arch.REFLINE_TYPE_WIDE
	}
	if ds.settings.utf8 && ds.core.cons.vline != nil {
		options |= arch.REFLINE_TYPE_UTF8
	}
	return options
}

// The rows would only disturb output which is filtered or read by another program.
@(private)
are_reference_rows_hidden :: proc "contextless" (core: ^Core) -> bool {
	grep := &core.cons.current.grep
	return(
		bool(core.is_pipe) ||
		bool(core.cons.filter) ||
		grep.str != nil ||
		grep.nstrings > 0 ||
		grep.tokens_used > 0 ||
		grep.line >= 0 ||
		grep.less > 0 ||
		grep.json > 0 \
	)
}

// Finds the jumps of the whole listing.
@(private)
find_reference_lines :: proc "contextless" (ds: ^Disassembly) {
	forget_reference_lines(ds)
	if !ds.settings.lines_blocks && ds.texts == nil && ds.pj == nil {
		return
	}
	analysis := ds.core.analysis
	input := &ds.input
	settings := &ds.settings
	lines: ^util.Pointer_Vector
	if input.is_limited {
		lines = arch.rz_analysis_reflines_get(
			analysis,
			input.addr,
			raw_data(input.bytes),
			u64(len(input.bytes)),
			ds.line_limit,
			c.int(settings.lines_outside),
			c.int(settings.lines_calls),
		)
	} else {
		lines = arch.rz_analysis_reflines_get_count(
			analysis,
			input.addr,
			ds.line_limit,
			settings.lines_outside,
			settings.lines_calls,
			decode_for_reference_lines,
			ds,
		)
	}
	arch.rz_analysis_set_reflines(analysis, lines)
}

@(private)
forget_reference_lines :: proc "contextless" (ds: ^Disassembly) {
	lines := arch.rz_analysis_get_reflines(ds.core.analysis)
	arch.rz_analysis_set_reflines(ds.core.analysis, nil)
	util.rz_pvector_free(lines)
}

// The destination of the jump at the current address.
@(private = "file")
arrow_target :: proc "contextless" (ds: ^Disassembly) -> (target: u64, ok: bool) {
	lines := arch.rz_analysis_get_reflines(ds.core.analysis)
	if lines != nil {
		for line in pointers_of(lines, ^arch.Analysis_Refline) {
			if line.from == ds.virtual_at {
				return line.to, true
			}
		}
	}
	return max(u64), false
}

@(private = "file")
free_row :: proc "contextless" (row: ^Reference_Row) {
	util.free(rawptr(row.glyphs))
	util.free(rawptr(row.colors))
	row^ = {}
}

@(private)
free_reference_rows :: proc "contextless" (ds: ^Disassembly) {
	free_row(&ds.row)
	free_row(&ds.row_before)
}

@(private = "file")
row_at :: proc "contextless" (ds: ^Disassembly, position: c.int) -> Reference_Row {
	text := arch.rz_analysis_reflines_str(ds.core, ds.at, ds.line_options | position)
	if text == nil {
		return {}
	}
	defer util.free(text)
	return {text.str, text.cols}
}

@(private)
update_reference_rows :: proc "contextless" (ds: ^Disassembly) {
	free_reference_rows(ds)
	if !ds.settings.lines_blocks {
		return
	}
	ds.row = row_at(ds, 0)
	ds.row_before = row_at(ds, arch.REFLINE_TYPE_MIDDLE_BEFORE)
	if ds.row.glyphs == nil {
		ds.indentation = 0
		return
	}
	if libc.strchr(ds.row.glyphs, '<') != nil {
		ds.indentation += 1
	}
	if libc.strchr(ds.row.glyphs, '>') != nil {
		ds.indentation -= 1
	}
}

@(private)
print_reference_row :: proc "contextless" (ds: ^Disassembly, row: Reference_Row) {
	if ds.rows_hidden || row.glyphs == nil {
		return
	}
	console := ds.core.cons
	has_glyphs := bool(console.use_utf8) || ds.line_options & arch.REFLINE_TYPE_UTF8 != 0
	if !ds.settings.colors && !has_glyphs {
		print_text(ds.core, row.glyphs)
		return
	}
	palette := palette_of(ds)
	colors := ([^]u8)(row.colors)
	for letter, i in ([^]u8)(row.glyphs)[:util.strlen(row.glyphs)] {
		single := [2]u8{letter, 0}
		text := glyph_of_letter(ds, letter) if has_glyphs else cstring(&single[0])
		if !ds.settings.colors || letter == ' ' {
			print_text(ds.core, text)
		} else {
			print_colored(ds, palette.flow if colors[i] == 'd' else palette.flow2, text)
		}
	}
}

// Updates the border for the current address.
@(private = "file")
update_border :: proc "contextless" (ds: ^Disassembly) {
	ds.comment_count = 0
	if !ds.settings.functions || !ds.settings.lines_function {
		ds.border = .None
		return
	}
	ds.border = .Empty
	function := function_around(ds, ds.at, arch.FCN_TYPE_NULL)
	if function == nil {
		return
	}
	size := u64(ds.analysis_op.size)
	switch {
	case function.addr == ds.at:
		ds.border = .Tail if size == arch.rz_analysis_function_linear_size(function) else .Middle
	case arch.rz_analysis_function_max_addr(function) - size == ds.at &&
	     function.addr == arch.rz_analysis_function_min_addr(function):
		ds.border = .Tail
	case bool(arch.rz_analysis_function_contains(function, ds.at)):
		ds.border = .Middle
	}
}

@(private)
print_border :: proc "contextless" (ds: ^Disassembly) {
	corner: Glyph
	switch ds.border {
	case .None:
		return
	case .Empty:
		print_text(ds.core, "  ")
		return
	case .Head:
		corner = .Top_Left
	case .Middle:
		corner = .Vertical
	case .Tail:
		corner = .Bottom_Left
	}
	print_colored(ds, palette_of(ds).fline, glyph(ds, corner))
	print_text(ds.core, " ")
}

@(private)
print_new_border :: proc "contextless" (ds: ^Disassembly) {
	update_border(ds)
	print_border(ds)
}

// The start of the line with the name of a function which has only one block.
@(private)
print_location_border :: proc "contextless" (ds: ^Disassembly) {
	print_text(ds.core, color_of(ds, palette_of(ds).fline))
	print_text(ds.core, glyph(ds, .Cross))
	print_text(ds.core, " ")
}

// Prints the margin of a line above the instruction.
@(private)
print_margin_before :: proc "contextless" (ds: ^Disassembly) {
	print_new_border(ds)
	print_left_columns(ds, ds.row_before)
}

// Prints the margin of a comment or a flag. At the start of a function it does not
// belong to that yet.
@(private)
print_margin_above :: proc "contextless" (ds: ^Disassembly, is_outside_of_function := false) {
	update_border(ds)
	if ds.border != .None && ds.border != .Empty {
		ds.border = .Empty if is_outside_of_function else .Middle
	}
	if is_outside_of_function {
		print_text(ds.core, "  ")
	} else {
		print_border(ds)
	}
	print_left_columns(ds, ds.row_before)
	if !ds.settings.offset && ds.settings.marks {
		print_marks(ds)
	}
}

@(private)
begin_line :: proc "contextless" (ds: ^Disassembly) {
	if ds.texts != nil {
		return
	}
	if ds.pj != nil {
		util.pj_o(ds.pj)
		util.pj_kn(ds.pj, "offset", ds.virtual_at)
		if target, ok := arrow_target(ds); ok {
			util.pj_kn(ds.pj, "arrow", target)
		}
		util.pj_k(ds.pj, "text")
	}
	ds.line_start = cons.rz_cons_get_buffer_len(ds.core.cons)
	if ds.pj == nil && ds.settings.hint_position == -1 && !print_shortcuts(ds) {
		print_text(ds.core, "    ")
	}
}

@(private)
end_line :: proc "contextless" (ds: ^Disassembly) {
	console := ds.core.cons
	switch {
	case ds.texts != nil:
		text := new_zeroed(Disassembly_Text)
		if text == nil {
			return
		}
		target, _ := arrow_target(ds)
		text^ = {ds.virtual_at, target, cons.rz_cons_get_buffer_dup(console)}
		cons.rz_cons_reset(console)
		util.rz_vector_push(&ds.texts.v, &text)
	case ds.pj != nil:
		text := cstring(cons.rz_cons_get_buffer(console))
		if config.rz_config_get_b(ds.core.config, "scr.html") {
			html := cons.rz_cons_html_filter(console, text, nil)
			util.pj_s(ds.pj, html)
			util.free(rawptr(html))
		} else {
			util.pj_s(ds.pj, text)
		}
		cons.rz_cons_reset(console)
		util.pj_end(ds.pj)
	case:
		cons.rz_cons_newline(console)
	}
}

// Starts a line for more comments of the same instruction.
@(private)
continue_line :: proc "contextless" (ds: ^Disassembly) {
	begin_line(ds)
	print_new_border(ds)
	if !ds.settings.lines_right && ds.row.glyphs != nil {
		row := row_at(ds, arch.REFLINE_TYPE_MIDDLE_AFTER)
		print_reference_row(ds, row)
		free_row(&row)
	}
}

// Prints a line between two blocks for the option asm.bb.line.
@(private)
print_block_line :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.block_line || ds.at == 0 {
		return
	}
	before: ^arch.Analysis_Function
	if ds.function != nil {
		block := arch.rz_analysis_fcn_bbget_at(ds.core.analysis, ds.function, ds.at)
		if block == nil || ds.function.addr == ds.at {
			return
		}
	} else {
		before = function_around(ds, ds.at - 1, arch.FCN_TYPE_NULL)
		if before == nil {
			return
		}
	}
	begin_line(ds)
	ds.comment_count = 0
	ds.border = .None
	if ds.settings.functions && ds.settings.lines_function {
		if before == nil {
			before = function_around(ds, ds.at - 1, arch.FCN_TYPE_NULL)
		}
		ds.border = .Middle if before == ds.function else .Empty
	}
	print_border(ds)
	if !ds.settings.lines_right && ds.row.glyphs != nil {
		// This changes the indentation once more
		update_reference_rows(ds)
		print_reference_row(ds, ds.row_before)
	}
	print_text(ds.core, "|")
	end_line(ds)
}

// Prints a line after a return for the option asm.lines.ret.
@(private)
print_return_line :: proc "contextless" (ds: ^Disassembly) {
	if ds.row.glyphs == nil || !ds.settings.lines_returns || ds.analysis_op.type != arch.OP_TYPE_RET {
		return
	}
	if libc.strchr(ds.row.glyphs, '>') != nil {
		util.memset(rawptr(ds.row.glyphs), ' ', util.rz_str_utf8_cols(ds.row.glyphs))
	}
	begin_line(ds)
	print_border(ds)
	print_reference_row(ds, ds.row)
	print_text(ds.core, "; --------------------------------------")
	end_line(ds)
}
