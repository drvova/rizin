// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Text of the lines at one address of the disassembly, like ",==< ".
package rz_arch

import "base:intrinsics"
import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors the first members of RzCore.
@(private = "file")
Core_Head :: struct {
	rasm:             ^Asm,
	ptr_alignment_i:  u8,
	analysis:         ^Analysis,
	ptr_alignment_ii: u8,
	bin:              rawptr,
	ptr_alignment_iii: u8,
	io:               rawptr,
	plugins:          ^util.HtSP,
	plugin_contexts:  ^util.HtSP,
	config:           rawptr,
	plugin_configs:   ^util.HtSP,
	offset:           u64,
	prompt_offset:    u64,
	block_size:       u32,
	block_size_max:   u32,
	block:            [^]u8,
	yank_buffer:      ^util.Buffer,
	yank_addr:        u64,
	is_temporary:     c.bool,
	is_visual:        c.bool,
	interrupted:      c.int,
	cons:             ^cons.Cons,
}

// test_arch_layout.c checks the C side.
when size_of(rawptr) == 8 {
	#assert(offset_of(Core_Head, analysis) == 16)
	#assert(offset_of(Core_Head, cons) == 144)
}

// Padding which fits the lines to the width is cut to this length.
@(private = "file")
MAX_PADDING :: 127

// The state of the text and of its colors, which have the letter 't' or 'd' for each
// character: 't' for lines to lower addresses.
@(private = "file")
Row :: struct {
	text:   ^util.Buffer,
	colors: ^util.Buffer,
	// Columns of a level, 2 for wide lines.
	scale:  c.int,
}

@(private = "file")
compare_by_level :: proc "c" (a, b, user: rawptr) -> c.int {
	left, right := (^Analysis_Refline)(a).level, (^Analysis_Refline)(b).level
	return c.int(left < right) - c.int(left > right)
}

@(private = "file")
is_shown :: proc "contextless" (line: ^Analysis_Refline, addr: u64, is_after: bool) -> bool {
	if addr < min(line.from, line.to) || addr > max(line.from, line.to) {
		return false
	}
	// The line starts or ends in the row above.
	return !is_after || addr != (line.from if line.direction < 0 else line.to)
}

@(private = "file")
corner_of :: proc "contextless" (line: ^Analysis_Refline, addr: u64, is_before: bool) -> cstring {
	if line.from == line.to {
		return "@"
	}
	is_upwards := line.from > line.to
	if addr == line.to {
		if is_before {
			return " " if is_upwards else "|"
		}
		return "." if is_upwards else "`"
	}
	if is_before {
		return "|" if is_upwards else " "
	}
	return "`" if is_upwards else ","
}

// Append count characters, or write them at position if it is not negative.
@(private = "file")
put_repeated :: proc "contextless" (buffer: ^util.Buffer, character: u8, count: c.int, position: c.int = -1) {
	if count <= 0 {
		return
	}
	text := util.rz_str_pad(i8(character), int(count))
	if text == nil {
		return
	}
	if position < 0 {
		util.rz_buf_append_string(buffer, cstring(text))
	} else {
		util.rz_buf_write_at(buffer, u64(position), text, u64(count))
	}
	util.free(text)
}

@(private = "file")
put_corner :: proc "contextless" (buffer: ^util.Buffer, corner: cstring, position: c.int) {
	util.rz_buf_write_at(buffer, u64(i64(position)), ([^]u8)(corner), 1)
}

// Fill the columns between the line before, if any, and the one with this level.
@(private = "file")
put_gap :: proc "contextless" (row: ^Row, level, previous_level: c.int) {
	if previous_level != -1 {
		count := (previous_level - level) * row.scale - 1
		put_repeated(row.text, ' ', count)
		put_repeated(row.colors, ' ', count)
	}
}

// The lines which are shown at addr as ^Analysis_Refline, from left to right. Returns
// nil if the user interrupts it or there is no memory.
@(private = "file")
find_lines :: proc "contextless" (
	core: ^Core_Head,
	addr: u64,
	max_level: c.int,
	is_after: bool,
) -> ^util.List {
	lines := util.rz_list_new()
	if lines == nil {
		return nil
	}
	for element in util.pointers(core.analysis.reflines) {
		if util.rz_interrupt_is_breaked(core.cons.intr) {
			util.rz_list_free(lines)
			return nil
		}
		line := (^Analysis_Refline)(element)
		if line.level <= max_level && is_shown(line, addr, is_after) {
			util.rz_list_add_sorted(lines, line, compare_by_level, nil)
		}
	}
	return lines
}

@(private = "file")
Arrow :: enum {
	None,
	Arriving,
	Leaving,
}

// Draw the lines from left to right. Returns false if the user interrupts it.
@(private = "file")
draw_lines :: proc "contextless" (
	core: ^Core_Head,
	row: ^Row,
	lines: ^util.List,
	addr: u64,
	is_before, is_after: bool,
) -> (
	arrow: Arrow,
	ok: bool,
) {
	// The level of the line on the left, or 0 once a horizontal line reaches the right end.
	previous_level: c.int = -1
	leftmost_level: c.int = -1
	util.rz_buf_append_string(row.colors, " ")
	util.rz_buf_append_string(row.text, " ")
	for node := lines.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.cons.intr) {
			return
		}
		line := (^Analysis_Refline)(node.val)
		is_upwards := line.from >= line.to
		color := cstring("t") if is_upwards else "d"
		if (line.from == addr || line.to == addr) && !is_after {
			corner := corner_of(line, addr, is_before)
			fill: u8 = '=' if line.from == addr else '-'
			fill_color: u8 = 't' if is_upwards else 'd'
			fill_count := line.level * row.scale - 1
			if previous_level == 0 {
				position := (leftmost_level + 1 - line.level) * row.scale - (row.scale - 1)
				put_corner(row.text, corner, position)
				put_corner(row.colors, color, position)
				put_repeated(row.text, fill, fill_count, position + 1)
				put_repeated(row.colors, fill_color, fill_count, position + 1)
			} else {
				put_gap(row, line.level, previous_level)
				util.rz_buf_append_string(row.text, corner)
				util.rz_buf_append_string(row.colors, color)
				if !is_before {
					put_repeated(row.text, fill, fill_count)
					put_repeated(row.colors, fill_color, fill_count)
				}
			}
			if is_before {
				previous_level = line.level
			} else {
				arrow = .Arriving if line.to == addr else .Leaving
				previous_level = 0
			}
		} else {
			if previous_level == 0 {
				continue
			}
			put_gap(row, line.level, previous_level)
			util.rz_buf_append_string(row.text, ":" if is_upwards else "|")
			util.rz_buf_append_string(row.colors, color)
			previous_level = line.level
		}
		if leftmost_level == -1 {
			leftmost_level = line.level
		}
	}
	put_gap(row, 0, previous_level)
	return arrow, true
}

// Cut text and colors, which have the same length, on the left or pad them there.
@(private = "file")
fit_width :: proc "contextless" (text, colors: ^[^]u8, width: c.int) {
	length := c.int(util.strlen(cstring(text^)))
	if length > width {
		excess := length - width
		intrinsics.mem_copy(text^, text^[excess:], int(width) + 1)
		tail := colors^[excess:]
		intrinsics.mem_copy(colors^, tail, int(util.strlen(cstring(tail))) + 1)
	} else if length < width {
		buffer: [MAX_PADDING + 1]u8
		count := min(width - length, MAX_PADDING)
		util.memset(&buffer[0], ' ', c.size_t(count))
		padding := cstring(&buffer[0])
		text^ = util.rz_str_prepend(text^, padding)
		colors^ = util.rz_str_prepend(colors^, padding)
	}
}

// core_pointer is a ^RzCore, and options a set of REFLINE_TYPE_*. Returns nil if the
// user interrupts it. The caller releases the result with rz_analysis_reflines_str_free().
@(export)
rz_analysis_reflines_str :: proc "c" (core_pointer: rawptr, addr: u64, options: c.int) -> ^Analysis_Ref_Str {
	core := (^Core_Head)(core_pointer)
	analysis := core.analysis
	if !util.precondition(core.cons != nil && analysis != nil && analysis.reflines != nil) {
		return nil
	}
	is_before := options & REFLINE_TYPE_MIDDLE_BEFORE != 0
	is_after := options & REFLINE_TYPE_MIDDLE_AFTER != 0
	width := analysis.lineswidth
	row := Row {
		scale = 2 if options & REFLINE_TYPE_WIDE != 0 else 1,
	}
	// Lines which do not fit into the width are left out. Their vertical parts would be
	// cut off, but the horizontal ones would erase the lines which are visible.
	max_level := max(c.int)
	if width > 0 {
		max_level = (width - 1) / 2 if row.scale == 2 else width
	}
	lines := find_lines(core, addr, max_level, is_after)
	if lines == nil {
		return nil
	}
	defer util.rz_list_free(lines)

	row.text = util.rz_buf_new_with_bytes(nil, 0)
	row.colors = util.rz_buf_new_with_bytes(nil, 0)
	arrow, ok := draw_lines(core, &row, lines, addr, is_before, is_after)
	text, colors: [^]u8
	if ok {
		text = util.rz_buf_to_string(row.text)
		colors = util.rz_buf_to_string(row.colors)
	}
	util.rz_buf_free(row.text)
	util.rz_buf_free(row.colors)
	if text == nil || colors == nil {
		util.free(text)
		util.free(colors)
		return nil
	}
	if width > 0 {
		fit_width(&text, &colors, width)
	}
	last_color := colors[util.strlen(cstring(colors)) - 1]
	switch arrow {
	case .None:
		text = util.rz_str_append(text, "   ")
	case .Arriving:
		text = util.rz_str_append(text, "-> ")
	case .Leaving:
		text = util.rz_str_append(text, "=< ")
	}
	colors = util.rz_str_append(colors, "tt " if last_color == 't' else "dd ")
	result := (^Analysis_Ref_Str)(util.malloc(size_of(Analysis_Ref_Str)))
	if result == nil {
		util.free(text)
		util.free(colors)
		return nil
	}
	result^ = {cstring(text), cstring(colors)}
	return result
}

@(export)
rz_analysis_reflines_str_free :: proc "c" (row: ^Analysis_Ref_Str) {
	util.free(rawptr(row.str))
	util.free(rawptr(row.cols))
	util.free(row)
}
