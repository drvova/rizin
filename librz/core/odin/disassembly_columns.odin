// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The columns of a line between its border and the operands.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private)
print_spaces :: proc "contextless" (ds: ^Disassembly, count: c.int) {
	if count > 0 {
		cons.rz_cons_memset(ds.core.cons, ' ', count)
	}
}

// Prints a text which is cut if it is wider than the column.
@(private = "file")
print_cell :: proc "contextless" (ds: ^Disassembly, text: cstring, width: c.int, color: cstring) {
	MINIMUM :: 8
	console := ds.core.cons
	columns := max(width, MINIMUM)
	print_text(ds.core, color_of(ds, color))
	if util.strlen(text) > uint(columns) {
		cons.rz_cons_printf(console, " %.*s..", columns - 2, text)
	} else {
		cons.rz_cons_printf(console, " %s", text)
	}
	print_color_reset(ds)
	print_text(ds.core, " ")
}

@(private = "file")
print_section :: proc "contextless" (ds: ^Disassembly) {
	core := ds.core
	settings := &ds.settings
	text: [^]u8
	if core.bin != nil && core.bin.cur != nil && (settings.section_permissions || settings.section_name) {
		is_virtual := config.rz_config_get_i(core.config, "io.va") != 0
		section := binary.rz_bin_get_section_at(core.bin.cur.o, ds.at, c.bool(is_virtual))
		if settings.section_permissions {
			text = util.rz_str_append(nil, util.rz_str_rwx_i(c.int(section.perm)) if section != nil else "---")
		}
		if settings.section_name && section != nil {
			if text != nil {
				text = util.rz_str_append(text, " ")
			}
			text = util.rz_str_appendf(text, "%10.10s", section.name)
		}
	}
	print_cell(ds, text_or_empty(cstring(text)), settings.section_width, palette_of(ds).reg)
	util.free(text)
}

@(private = "file")
print_symbol :: proc "contextless" (ds: ^Disassembly) {
	name: cstring
	delta: i64
	width := ds.settings.symbol_width
	color := palette_of(ds).num
	if rz_core_addr_get_reloff_info(ds.core, ds.at, true, true, &name, &delta) && name != nil {
		text := util.rz_str_newf("%s + %-4lld", name, delta)
		print_cell(ds, text, width, color)
		util.free(rawptr(text))
		util.free(rawptr(name))
	} else {
		print_cell(ds, " + 0   ", width, color)
	}
}

// Prints everything on the left of the offset except for the border.
@(private)
print_left_columns :: proc "contextless" (ds: ^Disassembly, row: Reference_Row) {
	if ds.settings.lines_right {
		return
	}
	if ds.settings.section {
		print_section(ds)
	}
	if ds.settings.symbol {
		print_symbol(ds)
	}
	print_reference_row(ds, row)
}

// The color of a flag, which is released with free().
@(private)
flag_color :: proc "contextless" (ds: ^Disassembly, item: ^flag.Flag_Item) -> cstring {
	if !ds.settings.colors || item.color == nil {
		return nil
	}
	return cons.rz_cons_pal_parse(ds.core.cons, item.color, nil)
}

// Finds the function or the flag before the address for the option asm.reloff.
@(private = "file")
relative_offset :: proc "contextless" (ds: ^Disassembly) -> (label: cstring, delta: c.int) {
	core := ds.core
	at := ds.virtual_at
	function := arch.rz_analysis_get_function_at(core.analysis, at)
	if function == nil {
		function = arch.rz_analysis_get_fcn_in(core.analysis, at, arch.FCN_TYPE_NULL)
	}
	if function != nil {
		ds.nearest = {function.name, function.addr, true}
		return function.name, c.int(at - function.addr)
	}
	if !ds.settings.offset_from_flags {
		return nil, -1 if ds.nearest.known else 0
	}
	item := flag.rz_flag_get_at(core.flags, at, true)
	if item != nil {
		ds.nearest = {item.name, item.offset, true}
	}
	if !ds.nearest.known {
		return nil, 0
	}
	return ds.nearest.name, c.int(at - ds.nearest.offset)
}

@(private)
print_offset :: proc "contextless" (ds: ^Disassembly) {
	core := ds.core
	settings := &ds.settings
	at := ds.virtual_at

	has_color := false
	item := flag.rz_flag_get_at(core.flags, at, true)
	if item != nil && item.offset <= ds.at && ds.at < item.offset + item.size && !util.str_is_empty(item.color) {
		color := flag_color(ds, item)
		if color != nil {
			print_text(core, color)
			util.free(rawptr(color))
			has_color = true
		}
	}
	util.rz_print_set_screenbounds(core.print, at)
	if !settings.offset {
		return
	}

	label: cstring
	delta: c.int = -1
	granularity := c.int(config.rz_config_get_i(core.config, "asm.seggrn"))
	if settings.offset_relative {
		label, delta = relative_offset(ds)
	}
	is_marked := at == ds.marked || (ds.hint != nil && ds.hint.high)
	if settings.trace && !is_marked {
		point := debug.rz_debug_trace_get(core.dbg, ds.at)
		is_marked = point != nil && point.count != 0
	}
	is_segmented := c.int(config.rz_config_get_b(core.config, "asm.segoff"))
	flags := core.print.flags
	if has_color {
		// Keep the color of the flag
		core.print.flags = {}
	}
	rz_print_offset_sg(
		core.print,
		at,
		c.int(is_marked),
		is_segmented,
		granularity,
		c.int(settings.offset_decimal),
		delta,
		label,
	)
	if has_color {
		core.print.flags = flags
		print_text(core, cons.ANSI_RESET)
	}
	print_spaces(ds, settings.offset_padding)
}

// Prints where a breakpoint, a flag or a block in the middle, and the cursor are.
@(private)
print_marks :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.marks {
		return
	}
	core := ds.core
	text := [6]u8{' ', ' ', ' ', ' ', ' ', 0}
	find_middle_flag(ds)
	if ds.settings.in_middle_of_block {
		find_middle_block(ds)
	}
	if debug.rz_bp_get_at(core.dbg.bp, ds.at) != nil {
		text[0] = 'b'
	}
	if ds.middle.has_flag || ds.middle.has_block {
		text[1] = '~'
	}
	distance := ds.cursor - ds.index
	if core.print.cur_enabled && 0 <= distance && distance < ds.asm_op.size {
		switch {
		case distance == 0:
			text[2] = '*'
		case distance > 9:
			text[2] = '0' + u8(distance / 10)
			text[3] = '0' + u8(distance % 10)
		case:
			text[2] = '0' + u8(distance)
		}
	}
	print_text(core, cstring(&text[0]))
}

// Whether metadata is shown instead of an instruction
@(private)
is_shown_metadata :: proc "contextless" (type: arch.Analysis_Meta_Type) -> bool {
	#partial switch type {
	case .Data, .String, .Format, .Magic, .Hide:
		return true
	}
	return false
}

@(private = "file")
is_instruction :: proc "contextless" (ds: ^Disassembly) -> bool {
	metadata := arch.rz_meta_get_all_in(ds.core.analysis, ds.at, .Any)
	if metadata == nil {
		return false
	}
	defer util.rz_pvector_free(metadata)
	for node in pointers_of(metadata, ^util.Interval_Node) {
		if is_shown_metadata((^arch.Analysis_Meta_Item)(node.data).type) {
			return false
		}
	}
	return true
}

@(private)
print_size :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.size && is_instruction(ds) {
		cons.rz_cons_printf(ds.core.cons, "%d ", ds.length)
	}
}

// The width of the indentation by a number of events is limited.
@(private = "file")
INDENTATION_LIMIT :: 30

@(private)
print_trace :: proc "contextless" (ds: ^Disassembly) {
	settings := &ds.settings
	if !settings.trace && !settings.trace_indentation {
		return
	}
	times, count: c.int
	point := debug.rz_debug_trace_get(ds.core.dbg, ds.at)
	if point != nil {
		times, count = point.times, point.count
	}
	if settings.trace {
		cons.rz_cons_printf(ds.core.cons, "%02x:%04x ", times, count)
	}
	if settings.trace_indentation {
		print_spaces(ds, min(times, INDENTATION_LIMIT))
	}
}

@(private)
print_cycles :: proc "contextless" (ds: ^Disassembly) {
	op := &ds.analysis_op
	if ds.settings.cycles {
		if op.failcycles == 0 {
			cons.rz_cons_printf(ds.core.cons, "%3d     ", op.cycles)
		} else {
			cons.rz_cons_printf(ds.core.cons, "%3d %3d ", op.cycles, op.failcycles)
		}
	}
	if ds.settings.cycle_indentation {
		print_spaces(ds, min(op.cycles / 4, INDENTATION_LIMIT))
	}
}

@(private)
print_family :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.family {
		family := arch.rz_analysis_op_family_to_string(c.int(ds.analysis_op.family))
		cons.rz_cons_printf(ds.core.cons, "%5s ", text_or_empty(family))
	}
}

@(private = "file")
stack_pointer_at :: proc "contextless" (ds: ^Disassembly, addr: u64) -> arch.Stack_Addr {
	if ds.function == nil {
		return arch.STACK_ADDR_INVALID
	}
	block := arch.rz_analysis_fcn_bbget_in(ds.core.analysis, ds.function, addr)
	if block == nil {
		return arch.STACK_ADDR_INVALID
	}
	return arch.rz_analysis_block_get_sp_at(block, addr)
}

// Prints the stack pointer and how the instruction changes it, like "  -12 -= 4  ".
@(private)
print_stack_pointer :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.stack_pointer {
		return
	}
	pointer := stack_pointer_at(ds, ds.at)
	if pointer == arch.STACK_ADDR_INVALID {
		print_text(ds.core, "    ? ")
	} else {
		cons.rz_cons_printf(ds.core.cons, "%5lld ", i64(pointer))
	}
	effect := arch.rz_analysis_op_describe_sp_effect(&ds.analysis_op)
	cons.rz_cons_printf(ds.core.cons, "%-6s", text_or_empty(effect))
	util.free(rawptr(effect))
}

// Prints the bytes of the instruction, or its flags for the option asm.flags.inbytes.
@(private)
print_bytes :: proc "contextless" (ds: ^Disassembly) {
	settings := &ds.settings
	width := 1 + settings.byte_count * 2 if settings.byte_count != 0 else 0
	if !settings.bytes || width < 1 {
		return
	}
	printer := ds.core.print
	flags := printer.flags
	defer printer.flags = flags
	if !settings.color_bytes {
		printer.flags -= {.Color}
	}

	text: [^]u8
	before, after: c.int = 0, 1
	if settings.flags_in_bytes {
		text, before = flags_cell(ds, width)
	} else {
		text = hexadecimal_cell(ds, width)
		padding := width - c.int(util.rz_str_ansi_len(cstring(text))) + 1
		if printer.bytespace != 0 {
			padding += width / 2 + 1
		}
		if padding > 0 {
			// More does not fit
			padding = padding if padding <= LONGEST_PADDING else 18
			if settings.bytes_left_aligned {
				after = padding
			} else {
				before = padding
			}
		}
	}
	print_spaces(ds, before)
	print_text(ds.core, text_or_empty(cstring(text)))
	print_text(ds.core, " ")
	print_spaces(ds, after)
	util.free(text)
}

@(private = "file")
LONGEST_PADDING :: 64

@(private = "file")
flags_cell :: proc "contextless" (ds: ^Disassembly, width: c.int) -> (text: [^]u8, padding: c.int) {
	padding = width - 1
	names := flag.rz_flag_get_liststr(ds.core.flags, ds.at)
	if names != nil {
		text = util.rz_str_append(names, ":")
		padding -= c.int(util.strlen(cstring(text)))
		if padding < 0 {
			text[width - 1] = 0
		}
	}
	if padding < 0 || padding > LONGEST_PADDING {
		padding = 0
	}
	return
}

@(private = "file")
hexadecimal_cell :: proc "contextless" (ds: ^Disassembly, width: c.int) -> [^]u8 {
	printer := ds.core.print
	digits := arch.rz_asm_op_get_hex(&ds.asm_op)
	defer util.free(rawptr(digits))
	if c.int(util.rz_str_ansi_len(digits)) > width {
		end := ([^]u8)(util.rz_str_ansi_chrn(digits, uint(width)))
		if end != nil {
			end[0], end[1] = '.', 0
		}
	}
	printer.cur_enabled = ds.cursor != -1
	return util.rz_print_hexpair(printer, digits, ds.index)
}

@(private)
print_operation_type :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.operation_type {
		return
	}
	WIDTH :: 8
	type := arch.rz_analysis_optype_to_string(c.int(ds.analysis_op.type))
	print_color_reset(ds)
	cons.rz_cons_printf(ds.core.cons, "[%s]", type)
	print_spaces(ds, WIDTH - c.int(util.strlen(type)))
}

@(private)
print_operands :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.indent {
		LONGEST :: 127
		print_spaces(ds, min(ds.indentation * ds.settings.indent_width, LONGEST))
	}
	if ds.settings.instruction {
		print_text(ds.core, cstring(ds.text.shown))
		print_color_reset(ds)
	}
}
