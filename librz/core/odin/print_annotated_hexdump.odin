// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The hexdump with flags, comments and formats above the bytes.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private)
HEXDUMP_COLUMNS_MAX :: 0xfffff

@(private = "file")
DEFAULT_COLUMNS :: 16

// Columns of the address in front of the bytes
@(private = "file")
ADDRESS_WIDTH :: 13

// Colours of the flags, which are used in turn
@(private = "file")
RAINBOW_LENGTH :: 10

@(private = "file")
NO_END :: max(u64)

@(private = "file")
Annotated_Dump :: struct {
	core:               ^Core,
	row_mapped_address: u64,
	columns:            int,
	flag_size:          int,
	has_color:          bool,
	is_html:            bool,
	is_compact:         bool,
	shows_section:      bool,
	// Spaces for addresses with more than 8 digits
	padding:            c.int,
	// The two parts of the current row
	bytes:              ^util.String_Buffer,
	characters:         ^util.String_Buffer,
	// One for every column, nil if it has none
	notes:              [^]cstring,
	has_notes:          bool,
	rainbow:            [RAINBOW_LENGTH]cstring,
	color_index:        int,
	current_flag:       ^flag.Flag_Item,
	// Address behind the current flag, or NO_END
	flag_end:           u64,
	previous_byte:      u8,
	// The row has an active colour
	is_colored:         bool,
}

@(private = "file")
append_both :: proc "contextless" (d: ^Annotated_Dump, text: cstring) {
	util.rz_strbuf_append(d.bytes, text)
	util.rz_strbuf_append(d.characters, text)
}

@(private = "file")
reset_color :: proc "contextless" (d: ^Annotated_Dump) {
	if d.has_color && !d.is_html {
		append_both(d, cons.ANSI_RESET)
	}
}

@(private = "file")
set_note :: proc "contextless" (d: ^Annotated_Dump, column: int, note: cstring) {
	util.free(rawptr(d.notes[column]))
	d.notes[column] = note
}

@(private = "file")
print_header :: proc "contextless" (d: ^Annotated_Dump) {
	core := d.core
	format: cstring = " %X %X" if d.is_compact else " %X %X "
	util.rz_strbuf_appendf(d.bytes, "%*s- offset -  ", d.padding, cstring(""))
	for column := 0; column < d.columns; column += 2 {
		util.rz_strbuf_appendf(d.bytes, format, c.int(column & 0xf), c.int((column + 1) & 0xf))
	}
	// A compact dump has no space after the last column
	util.rz_strbuf_slice(d.bytes, 0, util.rz_strbuf_length(d.bytes) - 1)
	util.rz_strbuf_append(d.bytes, "  ")
	for column in 0 ..< d.columns {
		// Only the last column has room for both digits of 0x10
		digit := column % 17
		if digit == 16 && column + 1 < d.columns {
			digit = 1
		}
		util.rz_strbuf_appendf(d.bytes, "%X", c.int(digit))
	}
	text := cstring(util.rz_strbuf_get(d.bytes))
	if d.has_color {
		color := core.cons.current.pal.offset
		print_text(core, color if color != nil else cons.ANSI_MAGENTA)
		print_text(core, text)
		print_text(core, cons.ANSI_RESET)
	} else {
		print_text(core, text)
	}
	cons.rz_cons_newline(core.cons)
}

@(private = "file")
append_address :: proc "contextless" (d: ^Annotated_Dump, addr: u64) {
	core := d.core
	if d.has_color {
		util.rz_strbuf_append(d.bytes, core.cons.current.pal.offset)
	}
	if d.shows_section {
		name := section_name_at(core, addr)
		defer util.free(rawptr(name))
		util.rz_strbuf_appendf(d.bytes, "%20s ", name)
	}
	util.rz_strbuf_appendf(d.bytes, "0x%08llx", addr)
	if d.has_color {
		util.rz_strbuf_append(d.bytes, cons.ANSI_RESET)
	}
	util.rz_strbuf_append(d.bytes, " |" if core.print.col == 1 else "  ")
}

// Prints the value of a format which starts at the byte. Returns whether there is one.
@(private = "file")
print_format_at :: proc "contextless" (d: ^Annotated_Dump, mapped_addr, addr: u64) -> bool {
	core := d.core
	node := arch.rz_meta_get_in(core.analysis, mapped_addr, .Format)
	item := (^arch.Analysis_Meta_Item)(node.data) if node != nil else nil
	if item == nil || item.type != .Format || node.start != addr {
		return false
	}
	cons.rz_cons_printf(core.cons, ".format %s ; size=", item.str)
	rz_core_cmdf(core, "pfs %s", item.str)
	text := rz_core_print_format(core, item.str, transmute(c.int)Format_Flags{.Must_See}, node.start)
	defer util.free(text)
	print_text(core, text_or_empty(cstring(text)))
	if d.has_color {
		append_both(d, cons.ANSI_INVERT)
	}
	return true
}

// Remembers a flag at the byte and its name as a note. Returns whether it starts here
// and whether the byte has the colour of a flag.
@(private = "file")
visit_flag :: proc "contextless" (d: ^Annotated_Dump, column: int, row_addr: u64) -> (is_start, is_inside: bool) {
	core := d.core
	addr := row_addr + u64(column)
	item := flag.rz_flag_get_i(core.flags, addr)
	if item == nil {
		is_inside = d.flag_end != NO_END && d.flag_end > addr
		if d.current_flag != nil && addr > d.current_flag.offset + d.current_flag.size {
			d.current_flag = nil
			is_inside = false
		}
		return
	}
	d.flag_end = row_addr + u64(d.flag_size) if d.flag_size != 0 else addr + item.size
	set_note(d, column, util.rz_str_newf("/%s", text_or_empty(item.name)))
	d.has_notes = true
	d.color_index = (d.color_index + 1) % RAINBOW_LENGTH
	d.current_flag = item
	if d.shows_section {
		cons.rz_cons_printf(core.cons, "%20s ", cstring(""))
	}
	is_start = item.offset == addr
	if is_start && d.has_color {
		append_both(d, cons.ANSI_INVERT)
	}
	return is_start, true
}

@(private = "file")
append_color :: proc "contextless" (d: ^Annotated_Dump, is_inside_flag: bool) {
	core := d.core
	if !is_inside_flag {
		if color := util.rz_print_byte_color(core.print, d.previous_byte); color != nil {
			append_both(d, color)
			d.is_colored = true
		}
		return
	}
	if d.is_colored {
		return
	}
	d.is_colored = true
	if d.current_flag == nil || d.current_flag.color == nil {
		append_both(d, d.rainbow[d.color_index])
		return
	}
	if color := cons.rz_cons_pal_parse(core.cons, d.current_flag.color, nil); color != nil {
		defer util.free(rawptr(color))
		append_both(d, color)
	}
}

// First and last byte of the selection
@(private = "file")
selection :: proc "contextless" (p: ^util.Print) -> (low, high: int) {
	if p.ocur == -1 {
		return int(p.cur), int(p.cur)
	}
	return int(min(p.cur, p.ocur)), int(max(p.cur, p.ocur))
}

@(private = "file")
append_byte :: proc "contextless" (d: ^Annotated_Dump, column: int, row_addr: u64, index: int, value: u8) {
	core := d.core
	addr := row_addr + u64(column)
	is_start := print_format_at(d, d.row_mapped_address + u64(column), addr)
	if comment := arch.rz_meta_get_string(core.analysis, .Comment, addr); comment != nil {
		set_note(d, column, util.rz_str_newf(";%s", comment))
		d.has_notes = true
	}
	is_flag_start, is_inside_flag := visit_flag(d, column, row_addr)
	is_start |= is_flag_start
	if d.has_color {
		append_color(d, is_inside_flag)
	}
	d.previous_byte = value

	low, high := selection(core.print)
	is_selected := index == low || low <= index && index < high
	if core.print.cur_enabled && is_selected {
		append_both(d, "[" if d.is_html || !d.has_color else cons.ANSI_INVERT)
	}
	util.rz_strbuf_appendf(d.bytes, "%02x", c.int(value))
	if is_start && d.has_color {
		append_both(d, cons.ANSI_INVERT_RESET)
	}
	util.rz_strbuf_appendf(d.characters, "%c", c.int(value if ' ' <= value && value <= '~' else '.'))
	if core.print.cur_enabled && high == index {
		reset_color(d)
		d.is_colored = false
	}
	if column < d.columns - 1 && column % 2 != 0 && !d.is_compact {
		util.rz_strbuf_append(d.bytes, " ")
	}
	if d.flag_end != NO_END && d.flag_end == addr + 1 {
		reset_color(d)
		d.flag_end = NO_END
		d.is_colored = false
	}
}

// Prints the notes of the row in one line above it, each starts over its byte.
@(private = "file")
print_notes :: proc "contextless" (d: ^Annotated_Dump) -> bool {
	core := d.core
	width := 12 + d.columns * 2 + d.columns / 2 + 17
	size := width + 20
	line := ([^]u8)(util.calloc(c.size_t(size), 1))
	if line == nil {
		return false
	}
	defer util.free(line)
	for &character in line[:width - 1] {
		character = ' '
	}
	has_line := false
	for column in 0 ..< d.columns {
		note := d.notes[column]
		if note == nil {
			continue
		}
		start := column * 3 - column / 2 + ADDRESS_WIDTH
		length := min(len(note), width - start)
		if d.is_compact {
			start -= column / 2
		} else {
			start -= column % 2
		}
		copy(line[start:][:length], ([^]u8)(note)[:length])
		if length < len(note) {
			line[start + length - 2] = '.'
			line[start + length - 1] = '.'
		}
		has_line = line[start] != ' '
		set_note(d, column, nil)
	}
	if has_line {
		cons.rz_cons_printf(core.cons, "%*s", d.padding, cstring(""))
		print_text(core, cstring(line))
		cons.rz_cons_newline(core.cons)
	}
	d.has_notes = false
	return true
}

@(private = "file")
print_comments :: proc "contextless" (d: ^Annotated_Dump, addr: u64) {
	p := d.core.print
	for column in 0 ..< d.columns {
		comment := p.get_comments(p.user, addr + u64(column))
		if comment == nil {
			continue
		}
		defer util.free(rawptr(comment))
		cons.rz_cons_printf(d.core.cons, " ; %s", comment)
	}
}

@(private = "file")
print_row :: proc "contextless" (d: ^Annotated_Dump, row: int, bytes: []u8) -> bool {
	core := d.core
	start := row * d.columns
	addr := core.offset + u64(start)
	util.rz_strbuf_set(d.bytes, "")
	util.rz_strbuf_set(d.characters, "")
	d.is_colored = false

	d.row_mapped_address = io.rz_io_p2v(core.io, addr) if core.print.pava else max(u64)
	if d.row_mapped_address == max(u64) {
		d.row_mapped_address = addr
	}
	append_address(d, d.row_mapped_address)
	for value, column in bytes[start:][:d.columns] {
		set_note(d, column, nil)
		append_byte(d, column, addr, start + column, value)
	}
	reset_color(d)
	switch core.print.col {
	case 1:
		util.rz_strbuf_append(d.bytes, "| ")
	case 2:
		util.rz_strbuf_append(d.bytes, " |")
		util.rz_strbuf_append(d.characters, "|")
	case:
		util.rz_strbuf_append(d.bytes, "  ")
	}

	if d.has_notes && !print_notes(d) {
		return false
	}
	print_text(core, cstring(util.rz_strbuf_get(d.bytes)))
	print_text(core, cstring(util.rz_strbuf_get(d.characters)))
	if core.print.use_comments {
		print_comments(d, addr)
	}
	cons.rz_cons_newline(core.cons)
	return true
}

// An even number
@(private = "file")
dump_columns :: proc "contextless" (settings: ^config.Config) -> int {
	columns := i32(config.rz_config_get_i(settings, "hex.cols"))
	if columns < 1 {
		return DEFAULT_COLUMNS
	}
	return int(clamp(columns - columns % 2, 2, HEXDUMP_COLUMNS_MAX))
}

// Prints full rows only.
@(private)
print_annotated_hexdump :: proc "contextless" (core: ^Core, length: c.int) {
	if length == 0 {
		return
	}
	bytes: [^]u8
	if length > 0 {
		bytes = bytes_at_seek(core, i64(length))
		if bytes == nil {
			return
		}
	}
	defer util.free(bytes)
	settings := core.config
	core.print.use_comments = config.rz_config_get_i(settings, "hex.comments") != 0
	address: [20]u8
	d := Annotated_Dump {
		core          = core,
		columns       = dump_columns(settings),
		flag_size     = int(c.int(config.rz_config_get_i(settings, "hex.flagsz"))),
		has_color     = c.int(config.rz_config_get_i(settings, "scr.color")) != 0,
		is_html       = c.int(config.rz_config_get_i(settings, "scr.html")) != 0,
		is_compact    = .Compact in core.print.flags,
		shows_section = config.rz_config_get_i(settings, "hex.section") != 0,
		padding       = util.snprintf(raw_data(address[:]), len(address), "%08llx", core.offset) - 8,
		bytes         = util.rz_strbuf_new(nil),
		characters    = util.rz_strbuf_new(nil),
		flag_end      = NO_END,
	}
	d.notes = ([^]cstring)(util.calloc(c.size_t(d.columns), size_of(cstring)))
	for &color, index in d.rainbow {
		color = cons.rz_cons_rainbow_get(core.cons, c.int(index), RAINBOW_LENGTH, false)
	}
	defer {
		if d.notes != nil {
			for note in d.notes[:d.columns] {
				util.free(rawptr(note))
			}
		}
		util.free(d.notes)
		util.rz_strbuf_free(d.bytes)
		util.rz_strbuf_free(d.characters)
		for color in d.rainbow {
			util.free(rawptr(color))
		}
	}
	if d.bytes == nil || d.characters == nil || d.notes == nil {
		return
	}
	print_header(&d)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for row in 0 ..< int(length) / d.columns {
		if util.rz_interrupt_is_breaked(core.intr) || !print_row(&d, row, bytes[:length]) {
			break
		}
	}
}
