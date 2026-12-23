// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

when ODIN_OS != .Linux {
	#panic("the layout of RzPrint was only ported for Linux")
}

// Bytes per row of rz_print_hexdiff_str().
@(private = "file")
DIFF_ROW :: 16

// Modes for RzPrint.hasrefs: only the name of the flag, or RZ_OUTPUT_MODE_STANDARD.
@(private = "file")
REFERENCE_FLAG :: 0
@(private = "file")
REFERENCE_DETAILS :: 1

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_interrupt_is_breaked :: proc(interrupt: rawptr) -> c.bool ---
}

@(private = "file")
Hexdump :: struct {
	print:           ^Print,
	// Copied from the RzPrint, which the command of the user may change.
	flags:           Print_Flags,
	stride:          int,
	output:          ^String_Buffer,
	data:            []u8,
	address:         u64,
	base:            int,
	step:            int,
	zoom:            u64,
	// Bytes per row.
	row:             int,
	// 0: none, 1: hexadecimal, 2: ASCII.
	selected_column: c.int,
	pairs:           bool,
	compact:         bool,
	// Words which are references, printed one per line.
	is_references:   bool,
	// False while words with the value 0 are left out.
	shows_value:     bool,
	showed_value:    bool,
	sparse_byte:     u8,
	sparse_rows:     int,
	row_count:       int,
}

// The row being printed.
@(private = "file")
Hexdump_Row :: struct {
	start:         int,
	// Bytes in front of the next flag, or the size of a full row.
	size:          int,
	address:       u64,
	// Column of the cursor, or -1.
	cursor_column: int,
}

@(private = "file")
load :: #force_inline proc "contextless" ($T: typeid, $U: typeid, bytes: []u8) -> u64 {
	return u64(U(intrinsics.unaligned_load((^T)(raw_data(bytes[:size_of(T)])))))
}

// Read a word of 1, 2, 4 or 8 bytes. Returns max(u64) for other sizes.
@(private = "file")
load_word :: proc "contextless" (bytes: []u8, big_endian: bool) -> u64 {
	switch len(bytes) {
	case 1:
		return u64(bytes[0])
	case 2:
		return load(u16be, u16, bytes) if big_endian else load(u16le, u16, bytes)
	case 4:
		return load(u32be, u32, bytes) if big_endian else load(u32le, u32, bytes)
	case 8:
		return load(u64be, u64, bytes) if big_endian else load(u64le, u64, bytes)
	}
	return max(u64)
}

print_cursor_begin :: #force_inline proc "contextless" (output: ^String_Buffer, p: ^Print, offset, length: int) {
	if p.cur_enabled && rz_print_have_cursor(p, c.int(offset), c.int(length)) {
		print_text(output, COLOR_INVERT)
	}
}

print_cursor_end :: #force_inline proc "contextless" (output: ^String_Buffer, p: ^Print, offset, length: int) {
	if p.cur_enabled && rz_print_have_cursor(p, c.int(offset), c.int(length)) {
		print_text(output, COLOR_INVERT_RESET)
	}
}

// Returns the upper part of a segmented address, which is 0 if the granularity
// is out of range.
@(private = "file")
segment_of :: proc "contextless" (p: ^Print, address: u64) -> u64 {
	if p.seggrn < 0 || p.seggrn >= 64 {
		return 0
	}
	return (address &~ 0xffff) >> uint(p.seggrn) & 0xffff
}

print_address :: proc "contextless" (output: ^String_Buffer, p: ^Print, address: u64) {
	address := address
	if p.pava {
		if virtual := p.iob.p2v(p.iob.io, address); virtual != max(u64) {
			address = virtual
		}
	}
	if .Color in p.flags {
		palette := print_palette(p)
		rz_strbuf_append(output, palette.offset if palette != nil && palette.offset != nil else COLOR_GREEN)
	}
	decimal := .Decimal_Address in p.flags
	if .Segment_Offset in p.flags {
		segment := segment_of(p, address)
		offset := address & 0xffff
		if decimal {
			offset_width := 1
			for rest := offset / 10; rest != 0; rest /= 10 {
				offset_width += 1
			}
			print_decimal(output, i64(segment), 8 - offset_width)
			print_text(output, ":")
			print_decimal(output, i64(offset), 0)
		} else {
			print_hexadecimal(output, segment, 4)
			print_text(output, ":")
			print_hexadecimal(output, offset, 4)
		}
	} else if decimal {
		print_decimal(output, i64(address), 10)
	} else {
		print_text(output, "0x")
		print_hexadecimal(output, address, 16 if p.wide_offsets else 8)
	}
	if .Color in p.flags {
		print_text(output, COLOR_RESET_ALL)
	}
	print_text(output, "|" if .Compact in p.flags && p.col == 1 else " ")
}

print_section :: proc "contextless" (output: ^String_Buffer, p: ^Print, address: u64) {
	if .Section in p.flags {
		name := p.get_section_name(p.user, address)
		rz_strbuf_appendf(output, "%20s ", name if name != nil else "")
	}
}

@(private = "file")
Byte_Format :: enum {
	Hexadecimal,
	Octal,
	Character,
}

@(private = "file")
print_byte :: #force_inline proc "contextless" (
	output: ^String_Buffer,
	p: ^Print,
	format: Byte_Format,
	offset: int,
	byte: u8,
) {
	digits := "0123456789abcdef"
	print_cursor_begin(output, p, offset, 1)
	colored := .Color in p.flags
	if colored {
		rz_strbuf_append(output, rz_print_byte_color(p, byte))
	}
	text: [3]u8 = ---
	size: int
	switch format {
	case .Hexadecimal:
		text[0], text[1] = digits[byte >> 4], digits[byte & 0xf]
		size = 2
	case .Octal:
		text = {'0' + byte >> 6, '0' + byte >> 3 & 7, '0' + byte & 7}
		size = 3
	case .Character:
		text[0] = byte if str_is_printable(byte) else '.'
		size = 1
	}
	print_text(output, string(text[:size]))
	if colored {
		print_text(output, COLOR_RESET_ALL)
	}
	print_cursor_end(output, p, offset, 1)
}

@(private = "file")
print_column_offset :: #force_inline proc "contextless" (output: ^String_Buffer, column: u64) {
	digits := "0123456789ABCDEF"
	digit := int(column & 0xf)
	print_text(output, digits[digit:digit + 1])
}

@(private = "file")
print_header :: proc "contextless" (dump: ^Hexdump) {
	p, output := dump.print, dump.output
	styled := .Style in dump.flags
	space := "." if styled else " "
	if styled {
		print_text(output, "..offset..")
	} else {
		print_text(output, "- offset -")
		if p.wide_offsets {
			print_text(output, "       ")
		}
	}
	// Offsets with more than 8 digits need more space.
	if .Segment_Offset not_in dump.flags {
		padding := 1
		for rest := dump.address >> 32; rest != 0; rest >>= 4 {
			padding += 1
		}
		if dump.compact {
			padding -= 1
		}
		for _ in 0 ..< padding {
			print_text(output, space)
		}
	}
	print_text(output, "|" if dump.selected_column == 1 else space)

	shows_offset := .Header_Offset in dump.flags
	low, high: u64
	if shows_offset {
		low = dump.address & 0xf
		high = dump.address >> 4 & 0xf
	}
	if .No_Hexadecimal not_in dump.flags {
		before: string
		switch dump.base {
		case -1:
			before = "  "
		case -10, 8, 10, 32, 64:
			before = " "
		}
		for i in 0 ..< dump.row {
			print_text(output, before)
			if dump.base < 0 && i & 1 != 0 {
				print_text(output, space)
			}
			column := u64(i) + low
			if shows_offset && dump.pairs {
				print_column_offset(output, column >> 4 + high)
			} else {
				print_text(output, " ")
			}
			print_column_offset(output, column)
			if !dump.compact && (i & 1 != 0 || !dump.pairs) {
				is_end := dump.selected_column == 1 && i + 1 >= dump.row
				print_text(output, "|" if is_end else space)
			}
		}
	}
	is_marked := dump.selected_column > 0 if dump.compact else dump.selected_column == 2
	print_text(output, "|" if is_marked else space)
	if .No_Ascii not_in p.flags {
		for i in 0 ..< dump.row {
			print_column_offset(output, u64(i) + low)
		}
	}
	if dump.selected_column == 2 {
		print_text(output, "|")
	}
	if p.use_comments && !dump.compact {
		if dump.selected_column != 2 {
			print_text(output, " ")
		}
		if !styled {
			print_text(output, " comment")
		}
	}
	print_text(output, "\n")
}

// Check if the bytes of the row at start are equal, and also equal to byte unless
// that is 0. A row behind the data counts as sparse.
@(private = "file")
is_sparse :: proc "contextless" (dump: ^Hexdump, start: int) -> bool {
	if start >= len(dump.data) {
		return true
	}
	row := dump.data[start:][:min(dump.row, len(dump.data) - start)]
	if dump.sparse_byte != 0 && dump.sparse_byte != row[0] {
		return false
	}
	for byte in row[1:] {
		if byte != row[0] {
			return false
		}
	}
	return true
}

// Returns true if the row is left out, because it and the next two are sparse and
// it is not the first one of them.
@(private = "file")
skip_sparse :: proc "contextless" (dump: ^Hexdump, start: int) -> bool {
	if !is_sparse(dump, start) {
		dump.sparse_rows = 0
		return false
	}
	if !is_sparse(dump, start + dump.row) || !is_sparse(dump, start + 2 * dump.row) {
		return false
	}
	dump.sparse_byte = dump.data[start]
	dump.sparse_rows += 1
	if dump.sparse_rows == 2 {
		print_text(dump.output, " ...\n")
	}
	return dump.sparse_rows >= 2
}

// Returns the size of the flag at offset, or -1 if there is none.
@(private = "file")
flag_size :: proc "contextless" (dump: ^Hexdump, offset: int) -> int {
	p := dump.print
	return int(p.offsize(p.user, dump.address + u64(offset))) if p.offsize != nil else -1
}

@(private = "file")
print_padding :: proc "contextless" (dump: ^Hexdump, offset: int, is_last: bool) {
	is_odd := offset % 2 != 0
	text := "   " if is_odd else "  "
	switch {
	case dump.selected_column == 1:
		if is_last {
			text = "  |" if is_odd else "| "
		}
	case dump.base == 32:
		text = "   " if offset % 4 != 0 else "  "
	case dump.base == 10:
		text = "     " if is_odd else "  "
	}
	print_text(dump.output, text)
}

// Returns the terminal sequence for a word, or nil without a color.
@(private = "file")
word_color :: proc "contextless" (dump: ^Hexdump, offset: int, value: u64) -> cstring {
	p := dump.print
	if p.colorfor == nil {
		return nil
	}
	color: cstring
	if p.iob.addr_is_mapped(p.iob.io, dump.address + u64(offset)) {
		color = p.colorfor(p.user, value, true)
	} else {
		color = p.cons.ctx.pal.ai_unmap
	}
	return color if color != nil && ([^]u8)(color)[0] != 0 else nil
}

@(private = "file")
print_word :: proc "contextless" (dump: ^Hexdump, row: ^Hexdump_Row, offset, size: int) {
	p, output := dump.print, dump.output
	value := load_word(dump.data[offset:][:size], p.big_endian != 0)
	print_cursor_begin(output, p, offset, size)
	color := word_color(dump, offset, value)
	dump.shows_value = !dump.is_references || value != 0
	if dump.shows_value {
		if dump.is_references && .Offset in dump.flags {
			print_section(output, p, row.address)
			print_address(output, p, dump.address + u64(offset) * dump.zoom)
		}
		print_optional(output, color)
		print_text(output, "0x")
		switch {
		case dump.base == 64:
			print_hexadecimal(output, value, 16)
		case dump.step == 2:
			print_hexadecimal(output, value & 0xffff, 4)
		case:
			print_hexadecimal(output, value & 0xffffffff, 8)
		}
		if color != nil {
			print_text(output, COLOR_RESET_ALL)
		}
		print_text(output, "  " if dump.base == 64 else " ")
	} else if dump.showed_value {
		name := p.offname(p.user, dump.address + u64(offset))
		print_section(output, p, row.address)
		print_address(output, p, dump.address + u64(offset) * dump.zoom)
		print_text(output, "..[ null bytes ]..   00000000 ")
		print_optional(output, name)
		print_text(output, "\n")
	}
	print_cursor_end(output, p, offset, size)
	dump.showed_value = dump.shows_value
}

// Print a signed integer of size bytes, or nothing if it is behind the data.
@(private = "file")
print_integer :: proc "contextless" (dump: ^Hexdump, offset, size, width: int) {
	if offset + size > len(dump.data) {
		return
	}
	value := load_word(dump.data[offset:][:size], dump.print.big_endian != 0)
	unused := uint(64 - 8 * size)
	print_cursor_begin(dump.output, dump.print, offset, size)
	print_decimal(dump.output, i64(value << unused) >> unused, width)
	print_text(dump.output, " ")
	print_cursor_end(dump.output, dump.print, offset, size)
}

@(private = "file")
is_unallocated :: #force_inline proc "contextless" (dump: ^Hexdump, offset: int) -> bool {
	p := dump.print
	return .Unallocated in dump.flags && !p.iob.is_valid_offset(p.iob.io, dump.address + u64(offset), 0)
}

@(private = "file")
print_single_byte :: proc "contextless" (dump: ^Hexdump, row: ^Hexdump_Row, offset, printed: int) {
	p, output := dump.print, dump.output
	if is_unallocated(dump, offset) {
		text := [2]u8{p.io_unalloc_ch, p.io_unalloc_ch}
		if p.io_unalloc_ch != 0 {
			print_text(output, string(text[:]))
		}
	} else {
		print_byte(output, p, .Octal if dump.base == 8 else .Hexadecimal, offset, dump.data[offset])
	}
	is_odd := offset & 1 != 0
	if dump.pairs && !dump.compact && dump.row & 1 != 0 {
		// Keep the pairs together if a row starts at an odd offset.
		if is_odd != (dump.row_count % 2 != 0) {
			print_text(output, " ")
		}
	} else if printed % 2 != 0 || !dump.pairs {
		if dump.selected_column == 1 && offset + 1 >= dump.row + row.start {
			print_text(output, "|")
		} else if !dump.compact {
			print_text(output, " ")
		}
	}
}

// Print the column with the values. Returns how many were printed and the offset
// behind the column.
@(private = "file")
print_values :: proc "contextless" (dump: ^Hexdump, row: ^Hexdump_Row) -> (printed, offset: int) {
	p, output := dump.print, dump.output
	aligned := .Align in dump.flags
	styled := .Style in dump.flags
	end := row.start + dump.row
	if !dump.compact && !dump.is_references {
		print_text(output, "|" if dump.selected_column == 1 else " ")
	}
	for offset = row.start; offset < end; offset += 1 {
		if offset != row.start && aligned && row.size == dump.row && flag_size(dump, offset) >= 0 {
			row.size = printed
		}
		if row.cursor_column == -1 && p.cur_enabled && rz_print_cursor_pointer(p, c.int(offset), 1) {
			row.cursor_column = offset - row.start
		}
		if !dump.compact && (offset >= len(dump.data) || printed >= row.size) {
			print_padding(dump, offset, offset + 1 >= end)
			continue
		}
		highlighted := styled && p.offname(p.user, dump.address + u64(offset)) != nil
		if highlighted {
			print_text(output, COLOR_INVERT)
		}
		switch dump.base {
		case 32, 64:
			size := 8 if dump.base == 64 else 2 if dump.step == 2 else 4
			size = min(size, len(dump.data) - row.start)
			if offset + size > len(dump.data) {
				offset += size
				continue
			}
			print_word(dump, row, offset, size)
			offset += dump.step - 1
		case -8:
			print_integer(dump, offset, 8, 23)
			offset += 7
		case -1:
			print_integer(dump, offset, 1, 4)
		case -10:
			print_integer(dump, offset, 2, 7)
			offset += 1
		case 10:
			print_integer(dump, offset, 4, 13)
			offset += 3
		case:
			if offset >= len(dump.data) {
				return
			}
			print_single_byte(dump, row, offset, printed)
		}
		if highlighted {
			print_text(output, COLOR_RESET_ALL)
		}
		printed += 1
	}
	return
}

// Same results as print_values() for the column with the characters.
@(private = "file")
print_characters :: proc "contextless" (dump: ^Hexdump, row: ^Hexdump_Row) -> (printed, offset: int) {
	aligned := .Align in dump.flags
	for offset = row.start; offset < row.start + dump.row; offset += 1 {
		at_end := aligned && printed >= row.size
		if at_end && offset != row.start && flag_size(dump, offset) >= 0 {
			print_text(dump.output, " ")
			return
		}
		if at_end || offset >= len(dump.data) {
			return
		}
		byte := ' ' if is_unallocated(dump, offset) else dump.data[offset]
		print_byte(dump.output, dump.print, .Character, offset, byte)
		printed += 1
	}
	return
}

@(private = "file")
print_reference :: proc "contextless" (dump: ^Hexdump, separator: string, address: u64, mode: c.int) {
	text := dump.print.hasrefs(dump.print.user, address, mode)
	if text != nil && ([^]u8)(text)[0] != 0 {
		print_text(dump.output, separator)
		rz_strbuf_append(dump.output, text)
	}
	free(rawptr(text))
}

// Print what the row and the pointer in it refer to.
@(private = "file")
print_references :: proc "contextless" (dump: ^Hexdump, row: ^Hexdump_Row) {
	switch dump.row {
	case 8, 4:
	case 2:
		if dump.base != 16 {
			return
		}
	case:
		return
	}
	if dump.print.hasrefs == nil || row.start + dump.row > len(dump.data) {
		return
	}
	// Always little endian.
	pointer := load_word(dump.data[row.start:][:dump.row], false)
	if pointer == max(u64) || (dump.row == 2 && pointer == 0) {
		return
	}
	print_reference(dump, " @ ", dump.address + u64(row.start), REFERENCE_FLAG)
	print_reference(dump, " ", pointer, REFERENCE_DETAILS)
}

// Print the names and comments of the bytes in the row. offset is the end of what
// was printed.
@(private = "file")
print_comments :: proc "contextless" (dump: ^Hexdump, row: ^Hexdump_Row, offset: int) {
	p, output := dump.print, dump.output
	for _ in offset ..< row.start + dump.row {
		print_text(output, " ")
	}
	size := min(row.size, dump.row) if .Align in dump.flags else dump.row
	for i in 0 ..< size {
		address := dump.address + u64(row.start + i)
		if p.offname != nil {
			name := p.offname(p.user, address)
			if p.colorfor != nil && name != nil && ([^]u8)(name)[0] != 0 {
				color := p.colorfor(p.user, address, true)
				print_optional(output, color)
				print_text(output, "  ; ")
				rz_strbuf_append(output, name)
				if color != nil {
					print_text(output, COLOR_RESET_ALL)
				}
			}
		}
		if comment := p.get_comments(p.user, address); comment != nil {
			if p.colorfor != nil {
				print_optional(output, p.colorfor(p.user, address, true))
			}
			print_text(output, "  ; ")
			rz_strbuf_append(output, comment)
			free(rawptr(comment))
		}
	}
}

// Underline the row up to the cursor and run the command of the user there.
@(private = "file")
run_cursor_command :: proc "contextless" (dump: ^Hexdump, row: ^Hexdump_Row) {
	p, output := dump.print, dump.output
	print_text(output, " _________")
	if !dump.compact {
		print_text(output, "_")
	}
	for i in 0 ..< row.cursor_column {
		print_text(output, "___" if !dump.pairs || (!dump.compact && i % 2 != 0) else "__")
	}
	print_text(output, "__|\n")
	print_text(output, "| cmd.hexcursor = ")
	rz_strbuf_append(output, p.cfmt)
	print_text(output, "\n")
	address := dump.address + u64(row.start + row.cursor_column)
	p.coreb.cmdf(p.coreb.core, "%s @ 0x%08llx", p.cfmt, c.ulonglong(address))
}

// Returns the distance to the next row, if printed bytes of this one were shown.
// The gap to the next row is kept if a flag cuts this one, an overlap is not.
@(private = "file")
row_distance :: proc "contextless" (dump: ^Hexdump, printed: int) -> int {
	switch {
	case dump.stride == 0:
		return printed
	case dump.stride < 0:
		// Only one row is printed.
		return len(dump.data)
	case dump.stride > dump.row:
		return dump.stride - dump.row + printed
	}
	return min(dump.stride, printed)
}

// Returns the distance to the next row.
@(private = "file")
print_row :: proc "contextless" (dump: ^Hexdump, start: int) -> (distance: int) {
	p, output := dump.print, dump.output
	distance = row_distance(dump, dump.row)
	row := Hexdump_Row {
		start         = start,
		size          = dump.row,
		address       = dump.address + u64(start) * dump.zoom,
		cursor_column = -1,
	}
	if .Align in dump.flags {
		// Flags without a size do not cut the row.
		if size := flag_size(dump, start); size > 0 {
			row.size = size
		}
	}
	if .Sparse in dump.flags && skip_sparse(dump, start) {
		return
	}
	if .Offset in dump.flags && (!dump.is_references || dump.row < 4) {
		print_section(output, p, row.address)
		print_address(output, p, row.address)
	}
	printed: int
	offset := start
	if .No_Hexadecimal not_in dump.flags {
		printed, offset = print_values(dump, &row)
	}
	if dump.shows_value {
		if dump.selected_column == 2 {
			print_text(output, "|")
		} else if !dump.compact || dump.selected_column == 0 {
			print_text(output, " ")
		}
		if .No_Ascii not_in p.flags {
			printed, offset = print_characters(dump, &row)
		}
		if dump.selected_column == 2 {
			print_text(output, "|")
		}
		if .References in p.flags {
			print_references(dump, &row)
		}
		if p.use_comments {
			print_comments(dump, &row, offset)
		}
		if .Align in dump.flags && row.size < dump.row && printed >= row.size {
			distance = row_distance(dump, printed)
		}
		print_text(output, "\n")
	}
	dump.row_count += 1
	if row.cursor_column != -1 && p.cfmt != nil && ([^]u8)(p.cfmt)[0] != 0 {
		run_cursor_command(dump, &row)
	}
	return
}

// Returns a dump of data, which the caller releases with free(), or nil if data
// is empty. base is the format of the values: 16 and 8 for bytes, 32 and 64 for
// words, 10, -1, -8 and -10 for signed integers with 4, 1, 8 and 2 bytes. step is
// the size of a word and zoom the factor for the offsets of the rows.
@(export)
rz_print_hexdump_str :: proc "c" (
	p: ^Print,
	address: u64,
	data: [^]u8,
	length, base, step: c.int,
	zoom: c.size_t,
) -> [^]u8 {
	if !precondition(p != nil && data != nil && length > 0) {
		return nil
	}
	step := max(int(step), 1)
	size := int(length)
	if step < size {
		size -= size % step
	}
	output: String_Buffer
	dump := Hexdump {
		print           = p,
		flags           = p.flags,
		stride          = int(p.stride),
		// Released before the function returns.
		output          = (^String_Buffer)(rawptr(&output)),
		data            = data[:size],
		address         = address,
		base            = int(base),
		step            = step,
		zoom            = max(u64(zoom), 1),
		row             = int(p.cols) * (4 if .No_Hexadecimal in p.flags else 1),
		selected_column = p.col,
		pairs           = p.pairs != 0,
		compact         = .Compact in p.flags,
		is_references   = .References in p.flags,
		shows_value     = true,
		showed_value    = true,
	}
	has_header := .Header in p.flags && (step != 1 || base >= 0)
	minimum := 1
	switch base {
	case -10, -1, 32:
		minimum = 4
	case 64:
		minimum = 8
	case 16:
		minimum = 2
		has_header &&= dump.row >= minimum
	}
	dump.row = max(dump.row, minimum)

	if has_header {
		colored := .Color in p.flags
		if colored {
			palette := print_palette(p)
			color := palette.offset if palette != nil else nil
			rz_strbuf_append(&output, color if color != nil else COLOR_MAGENTA)
		}
		if base < 32 {
			print_header(&dump)
		}
		if colored {
			print_text(&output, COLOR_RESET_ALL)
		}
	}
	rz_print_set_screenbounds(p, address)

	for start := 0; start < size; {
		if p.cons != nil && p.cons.ctx != nil && rz_interrupt_is_breaked(p.cons.ctx.intr) {
			break
		}
		start += print_row(&dump, start)
	}
	return rz_strbuf_drain_nofree(&output)
}

@(private = "file")
print_diff_byte :: #force_inline proc "contextless" (
	output: ^String_Buffer,
	p: ^Print,
	format: Byte_Format,
	offset: int,
	byte, other: u8,
) {
	digits := "0123456789abcdef"
	print_cursor_begin(output, p, offset, 1)
	colored := .Color in p.flags
	if colored {
		palette := &p.cons.ctx.pal
		print_optional(output, palette.graph_true if byte == other else palette.graph_false)
	}
	text := [2]u8{digits[byte >> 4], digits[byte & 0xf]}
	if format == .Character {
		text[0] = byte if str_is_printable(byte) else '.'
	}
	print_text(output, string(text[:1 if format == .Character else 2]))
	if colored {
		print_text(output, COLOR_RESET_ALL)
	}
	print_cursor_end(output, p, offset, 1)
}

@(private = "file")
print_diff_side :: proc "contextless" (output: ^String_Buffer, p: ^Print, offset: int, bytes, others: []u8) {
	for byte, i in bytes {
		print_diff_byte(output, p, .Hexadecimal, offset + i, byte, others[i])
	}
	print_text(output, " ")
	for byte, i in bytes {
		print_diff_byte(output, p, .Character, offset + i, byte, others[i])
	}
}

// Returns a comparison of two buffers with the same length, which the caller
// releases with free(). b is only shown if has_second_column is not 0.
@(export)
rz_print_hexdiff_str :: proc "c" (
	p: ^Print,
	address_a: u64,
	a: [^]u8,
	address_b: u64,
	b: [^]u8,
	length, has_second_column: c.int,
) -> [^]u8 {
	if !precondition(p != nil && a != nil && b != nil && length > 0) {
		return nil
	}
	output: String_Buffer
	for start := 0; start < int(length); start += DIFF_ROW {
		size := min(DIFF_ROW, int(length) - start)
		row_a := a[start:][:size]
		row_b := b[start:][:size]
		is_equal := string(row_a) == string(row_b)
		if is_equal && .Only_Differences in p.flags {
			continue
		}
		print_text(&output, "0x")
		print_hexadecimal(&output, address_a + u64(start), 8)
		print_text(&output, " ")
		print_diff_side(&output, p, start, row_a, row_b)
		print_text(&output, " |" if is_equal else " !")
		if has_second_column != 0 {
			print_text(&output, " 0x")
			print_hexadecimal(&output, address_b + u64(start), 8)
			print_text(&output, " ")
			print_diff_side(&output, p, start, row_b, row_a)
		}
		print_text(&output, "\n")
	}
	return rz_strbuf_drain_nofree(&output)
}

// Print rows of step bytes in the HexII format, without the ones that are zero.
@(export)
rz_print_hexii :: proc "c" (p: ^Print, address: u64, data: [^]u8, length, step: c.int) {
	write, user := p.cb_printf, p.cb_printf_user
	bytes := data[:max(length, 0)]
	row_size := max(int(step), 1)
	color_ff, color_text, color_other, reset: cstring = "", "", "", ""
	if .Color in p.flags {
		palette := print_palette(p)
		if palette == nil {
			palette = &no_palette
		}
		color_ff = palette.b0xff if palette.b0xff != nil else COLOR_RED
		color_text = palette.btext if palette.btext != nil else COLOR_MAGENTA
		color_other = palette.other if palette.other != nil else COLOR_WHITE
		reset = COLOR_RESET_ALL
	}
	if .Header in p.flags {
		write(user, "         ")
		for i in 0 ..< row_size {
			write(user, "%3X", c.int(i))
		}
		write(user, "\n")
	}
	text_format: cstring = "%s  %c%s" if .No_Dot in p.flags else "%s .%c%s"
	start := 0
	for ; start < len(bytes); start += row_size {
		row := bytes[start:][:min(row_size, len(bytes) - start)]
		is_zero := true
		for byte in row {
			if byte != 0 {
				is_zero = false
				break
			}
		}
		if is_zero {
			continue
		}
		if p.show_offset {
			write(user, "%8llx:", c.ulonglong(address + u64(start)))
		}
		for byte in row {
			switch {
			case byte == 0x00:
				write(user, "   ")
			case byte == 0xff:
				write(user, "%s ##%s", color_ff, reset)
			case str_is_printable(byte):
				write(user, text_format, color_text, c.int(byte), reset)
			case:
				write(user, "%s %02x%s", color_other, c.int(byte), reset)
			}
		}
		write(user, "\n")
	}
	write(user, "%8llx: ]\n", c.ulonglong(address + u64(start)))
}

// Returns a JSON array with the words of word_bits, which the caller releases
// with free(). A rest which is smaller than a word is left out.
@(export)
rz_print_jsondump_str :: proc "c" (p: ^Print, data: [^]u8, length, word_bits: c.int) -> [^]u8 {
	if !precondition(p != nil && data != nil && length > 0 && word_bits > 0) {
		return nil
	}
	word_size := max(int(word_bits) / 8, 1)
	is_supported := word_bits == 8 || word_bits == 16 || word_bits == 32 || word_bits == 64
	if word_bits < 8 {
		word_size = 8
	}
	j := pj_new()
	if j == nil {
		return nil
	}
	pj_a(j)
	for start := 0; start + word_size <= int(length); start += word_size {
		word := data[start:][:word_size]
		pj_n(j, load_word(word, p.big_endian != 0) if is_supported else max(u64))
	}
	pj_end(j)
	return pj_drain(j)
}
