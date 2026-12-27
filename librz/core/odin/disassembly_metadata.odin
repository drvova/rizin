// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Metadata in a listing: data, strings, structures and hidden bytes instead of instructions.
package rz_core

import "base:intrinsics"
import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The values of the hint for the base of immediates which change how data is shown
@(private = "file")
IMMEDIATE_BASE_BINARY :: 1
@(private = "file")
IMMEDIATE_BASE_PORT :: 3
@(private = "file")
IMMEDIATE_BASE_OCTAL :: 8
@(private = "file")
IMMEDIATE_BASE_DECIMAL :: 10

@(private = "file")
directive_for :: proc "contextless" (base, size: c.int) -> cstring {
	is_signed := base == IMMEDIATE_BASE_BINARY || base == IMMEDIATE_BASE_OCTAL || base == IMMEDIATE_BASE_DECIMAL
	switch size {
	case 1:
		return ".char" if is_signed else ".byte"
	case 2:
		return ".int16" if is_signed else ".word"
	case 3:
		return "htons"
	case 4:
		return ".int32" if is_signed else ".dword"
	case 8:
		return ".int64" if is_signed else ".qword"
	}
	return nil
}

@(private = "file")
hexadecimal_format :: proc "contextless" (size: c.int) -> cstring {
	switch size {
	case 1:
		return "%s 0x%02llx"
	case 2:
		return "%s 0x%04llx"
	case 4:
		return "%s 0x%08llx"
	case 8:
		return "%s 0x%016llx"
	}
	return nil
}

// Prints the flags of a pointer in the data.
@(private = "file")
print_pointed_flags :: proc "contextless" (core: ^Core, pointer, smallest_reference: u64) {
	target := pointer
	if has_prefix(config.rz_config_get(core.config, "asm.arch"), "arm") &&
	   u64(config.rz_config_get_i(core.config, "asm.bits")) < 64 {
		// Bit 0 selects Thumb
		target &~= 1
	}
	if target < smallest_reference {
		return
	}
	flags := flag.rz_flag_get_list(core.flags, target)
	node := flags.head if flags != nil else nil
	for item in next_list_value(&node, ^flag.Flag_Item) {
		cons.rz_cons_printf(core.cons, " ; %s", item.name)
	}
}

// Prints data as a directive like ".dword 0x00000001". Returns false if it has another size.
@(private)
print_data_value :: proc "contextless" (
	core: ^Core,
	data: [^]u8,
	base, size: c.int,
	color: cstring,
	smallest_reference: u64,
) -> bool {
	directive := directive_for(base, size)
	if directive == nil {
		return false
	}
	console := core.cons
	value := read_integer(data, core.print.big_endian != 0, int(size) * 8)
	print_text(core, color)
	switch base {
	case IMMEDIATE_BASE_BINARY:
		digits: [64 + 1]u8
		util.rz_str_bits(&digits[0], data, size * 8, nil)
		cons.rz_cons_printf(console, "%s %sb", directive, cstring(&digits[0]))
	case IMMEDIATE_BASE_PORT:
		cons.rz_cons_printf(console, "%s %d", directive, c.int(intrinsics.byte_swap(u16(value))))
	case IMMEDIATE_BASE_OCTAL:
		cons.rz_cons_printf(console, "%s %lloo", directive, value)
	case IMMEDIATE_BASE_DECIMAL:
		cons.rz_cons_printf(console, "%s %lld", directive, i64(value))
	case:
		format := hexadecimal_format(size)
		if format == nil {
			return false
		}
		cons.rz_cons_printf(console, format, directive, value)
	}
	if size == 4 || size == 8 {
		print_pointed_flags(core, value, smallest_reference)
	}
	return true
}

// Prints which byte of the data the cursor is at.
@(private = "file")
print_data_cursor :: proc "contextless" (ds: ^Disassembly, size: c.int) {
	distance := ds.cursor - ds.index
	is_inside := ds.core.print.cur_enabled && 0 <= distance && distance < size
	switch {
	case !is_inside:
		print_text(ds.core, "     ")
	case distance == 0:
		print_text(ds.core, "  *  ")
	case:
		cons.rz_cons_printf(ds.core.cons, "  %d  ", distance)
	}
}

// Prints a hexdump. Only the first bytes are available, the others are read in parts.
@(private = "file")
print_data_dump :: proc "contextless" (ds: ^Disassembly, available: []u8, size: c.int) {
	CHUNK :: 4096
	core := ds.core
	if int(size) <= len(available) {
		rz_core_print_hexdump(core, ds.at, raw_data(available), size, 16, 1, 1)
		return
	}
	chunk: [CHUNK]u8 = ---
	columns := clamp(core.print.cols, 1, CHUNK)
	largest := CHUNK - CHUNK % columns
	for offset: c.int = 0; offset < size && !util.rz_interrupt_is_breaked(core.intr); {
		length := min(size - offset, largest)
		addr := ds.at + u64(offset)
		read_listing_bytes(ds, addr, chunk[:length])
		rz_core_print_hexdump(core, addr, &chunk[0], length, 16, 1, 1)
		offset += length
	}
}

@(private = "file")
print_data :: proc "contextless" (ds: ^Disassembly, bytes: []u8, metadata_size: u64) {
	core := ds.core
	size := c.int(min(metadata_size, u64(len(bytes)) if ds.input.is_limited else u64(max(c.int))))
	ds.length = c.int(min(metadata_size, u64(max(c.int))))
	scalar: [8]u8
	data := bytes
	if int(size) <= len(scalar) && int(size) > len(bytes) {
		data = scalar[:size]
		read_listing_bytes(ds, ds.at, data)
	}
	core.print.flags -= {.Header}
	base := ds.hint.immbase if ds.hint != nil else 0
	if ds.settings.marks && directive_for(base, size) != nil {
		print_data_cursor(ds, size)
	}
	color := color_of(ds, palette_of(ds).mov)
	if !print_data_value(core, raw_data(data), base, size, color, ds.settings.smallest_reference) {
		cons.rz_cons_printf(core.cons, "hex length=%d delta=0\n", size)
		print_data_dump(ds, data, size)
	}
	core.print.flags += {.Header}
	ds.asm_op.size = size
}

// Returns false if there is no text.
@(private = "file")
print_metadata_string :: proc "contextless" (ds: ^Disassembly, item: ^arch.Analysis_Meta_Item, size: u64) -> bool {
	if item.str == nil {
		return false
	}
	options := util.Escape_Options {
		// The subtype is missing in old projects, which stored the text escaped
		esc_bslash        = ds.core.print.esc_bslash && item.subtype != 0,
		esc_double_quotes = true,
		keep_printable    = true,
	}
	text: [^]u8
	if item.subtype == c.int(util.String_Encoding.Utf8) {
		text = util.rz_str_escape_utf8(item.str, &options)
	} else {
		text = util.rz_str_escape_8bit(item.str, false, &options)
	}
	if text == nil {
		return false
	}
	cons.rz_cons_printf(
		ds.core.cons,
		"    .string %s\"%s\"%s ; len=%lld",
		color_of(ds, palette_of(ds).btext),
		cstring(text),
		color_of(ds, cons.ANSI_RESET),
		i64(size),
	)
	util.free(text)
	ds.length = c.int(size)
	ds.asm_op.size = c.int(min(size, u64(max(c.int))))
	return true
}

@(private = "file")
structure_palette :: proc "contextless" (ds: ^Disassembly) -> types.Pf_Palette {
	or_else_color :: proc "contextless" (color, default: cstring) -> cstring {
		return color if color != nil else default
	}
	palette := palette_of(ds)
	return {
		offset      = or_else_color(palette.offset, cons.ANSI_GREEN),
		name        = or_else_color(palette.fname, cons.ANSI_YELLOW),
		endian      = or_else_color(palette.meta, cons.ANSI_BLUE),
		hex_literal = or_else_color(palette.num, cons.ANSI_CYAN),
		label       = or_else_color(palette.flag, cons.ANSI_MAGENTA),
		reset       = or_else_color(palette.reset, cons.ANSI_RESET),
	}
}

@(private = "file")
print_structure :: proc "contextless" (
	ds: ^Disassembly,
	bytes: []u8,
	item: ^arch.Analysis_Meta_Item,
	size: u64,
) {
	DEEPEST :: 32
	core := ds.core
	console := core.cons
	cons.rz_cons_printf(console, "pf %s # size=%lld\n", item.str, i64(size))
	start := cons.rz_cons_get_buffer_len(console)

	typedb := arch.rz_analysis_get_type_db(core.analysis)
	format := types.rz_pf_resolve_name(typedb, item.str)
	if format == nil {
		format = item.str
	}
	pf_context := types.Pf_Context {
		typedb    = typedb,
		bits      = 64,
		max_depth = DEEPEST,
	}
	if typedb != nil && typedb.target != nil {
		pf_context.big_endian = typedb.target.big_endian
		pf_context.bits = c.int(typedb.target.bits)
	}
	palette := structure_palette(ds)
	options := types.Pf_Render_Options {
		palette = &palette if ds.settings.colors else nil,
		typedb  = typedb,
	}
	text := types.rz_pf_format(
		format,
		raw_data(bytes),
		c.int(len(bytes)),
		ds.at,
		&pf_context,
		.Text,
		&options,
	)
	if text != nil {
		print_text(core, text)
		util.free(rawptr(text))
	}
	end := cons.rz_cons_get_buffer_len(console)
	if end > start && cons.rz_cons_get_buffer(console)[end - 1] == '\n' {
		cons.rz_cons_drop(console, 1)
	}
	ds.length = c.int(min(size, u64(max(c.int))))
	ds.asm_op.size = ds.length
}

@(private = "file")
print_metadata_item :: proc "contextless" (
	ds: ^Disassembly,
	bytes: []u8,
	item: ^arch.Analysis_Meta_Item,
	size: u64,
) -> bool {
	#partial switch item.type {
	case .String:
		print_metadata_string(ds, item, size) or_return
	case .Hide:
		cons.rz_cons_printf(ds.core.cons, "(%lld bytes hidden)", i64(size))
		ds.length = c.int(min(size, u64(max(c.int))))
		ds.asm_op.size = ds.length
		return true
	case .Data:
		print_data(ds, bytes, size)
	case .Format:
		print_structure(ds, bytes, item, size)
	case:
		return false
	}
	free_reference_rows(ds)
	return true
}

// Prints the metadata which starts at the current address instead of the instruction. Returns
// whether there is some, and whether the last one is a structure.
@(private)
print_metadata :: proc "contextless" (ds: ^Disassembly, bytes: []u8) -> (is_found, is_structure: bool) {
	if !ds.settings.metadata {
		return
	}
	metadata := arch.rz_meta_get_all_in(ds.core.analysis, ds.at, .Any)
	if metadata == nil {
		return
	}
	defer util.rz_pvector_free(metadata)
	text: ^arch.Analysis_Meta_Item
	has_data := false
	for node in pointers_of(metadata, ^util.Interval_Node) {
		item := (^arch.Analysis_Meta_Item)(node.data)
		#partial switch item.type {
		case .Data:
			if !has_data && ds.settings.hint_position == 0 {
				if ds.settings.hint_pointers {
					print_shortcut(ds, node.start)
				} else {
					print_text(ds.core, "   ")
				}
			}
			has_data = true
		case .String:
			text = item
		}
	}
	for node in pointers_of(metadata, ^util.Interval_Node) {
		item := (^arch.Analysis_Meta_Item)(node.data)
		if node.start != ds.at || (text != nil && item != text) {
			continue
		}
		is_structure = item.type == .Format
		if print_metadata_item(ds, bytes, item, node.end - node.start + 1) {
			is_found = true
		}
	}
	return
}

@(private = "file")
print_bytes_below :: proc "contextless" (ds: ^Disassembly, bytes: []u8, comment: cstring) {
	for byte in bytes {
		cons.rz_cons_printf(ds.core.cons, "\n        0x%02x%s", c.uint(byte), comment)
	}
}

// The number of bytes behind the data which belongs to an instruction.
@(private)
payload_padding :: proc "contextless" (ds: ^Disassembly) -> c.int {
	alignment := arch.rz_analysis_archinfo(ds.core.analysis, .Data_Align)
	return ds.asm_op.payload % alignment if alignment > 0 else 0
}

// Prints the access to a variable for the option asm.var.access, and the data behind the
// instruction which belongs to it, like the table of a switch.
@(private)
print_payload :: proc "contextless" (ds: ^Disassembly, bytes: []u8) {
	console := ds.core.cons
	if ds.settings.variable_access {
		offset := i32(ds.analysis_op.ptr)
		kind: cstring = "local" if offset < 0 else "arg"
		#partial switch ds.analysis_op.stackop {
		case .Get:
			cons.rz_cons_printf(console, " ; %s.get %d", kind, abs(offset))
		case .Set:
			cons.rz_cons_printf(console, " ; %s.set %d", kind, abs(offset))
		}
	}
	size := ds.asm_op.payload
	if size == 0 {
		return
	}
	cons.rz_cons_printf(console, "\n; .. payload of %d byte(s)", size)
	if !ds.settings.payloads || ds.length < 0 || int(ds.length) >= len(bytes) {
		return
	}
	rest := bytes[ds.length:]
	payload := rest[:clamp(int(size), 0, len(rest))]
	print_bytes_below(ds, payload, "")
	rest = rest[len(payload):]
	print_bytes_below(ds, rest[:clamp(int(payload_padding(ds)), 0, len(rest))], " ; alignment")
}
