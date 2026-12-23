// SPDX-FileCopyrightText: 2019-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file")
COLOR_RESET :: "\x1b[0m"
@(private = "file")
LONG_LINE_HORIZONTAL :: "―"

@(private = "file")
Border :: struct {
	vertical, horizontal:      string,
	left, right:               string,
	top_left, top_right:       string,
	bottom_left, bottom_right: string,
}

@(private = "file")
border_of :: proc "contextless" (mode: Table_Character_Mode) -> Border {
	#partial switch mode {
	case .ASCII:
		return {"|", "-", ")", "(", ".", ".", "`", "'"}
	case .UTF8_Curvy:
		return {"│", "─", "│", "│", "╭", "╮", "╰", "╯"}
	}
	return {"│", "─", "│", "│", "┌", "┐", "└", "┘"}
}

@(private = "file")
append_string :: #force_inline proc "contextless" (output: ^String_Buffer, text: string) {
	if len(text) > 0 {
		rz_strbuf_append_n(output, raw_data(text), c.size_t(len(text)))
	}
}

@(private = "file")
append_repeated :: proc "contextless" (output: ^String_Buffer, text: string, #any_int count: int) {
	for _ in 0 ..< count {
		append_string(output, text)
	}
}

@(private = "file")
append_spaces :: proc "contextless" (output: ^String_Buffer, #any_int count: int) {
	spaces := "                                                                "
	for left := count; left > 0; left -= len(spaces) {
		append_string(output, spaces[:min(left, len(spaces))])
	}
}

// Same as "%*s", and "%-*s" if is_left is set: width counts bytes, and a
// negative one also means left.
@(private = "file")
append_padded :: proc "contextless" (output: ^String_Buffer, text: string, width: int, is_left: bool) {
	padding := abs(width) - len(text)
	is_padded_left := !is_left && width >= 0
	if is_padded_left {
		append_spaces(output, padding)
	}
	append_string(output, text)
	if !is_padded_left {
		append_spaces(output, padding)
	}
}

// Returns the number of terminal columns of text, and the spaces which have to
// be added behind it. text is padded by its bytes, so that an ANSI sequence in
// it takes the space of its padding.
@(private = "file")
measure :: proc "contextless" (text: cstring, width: int) -> (length, padding: int) {
	length = int(rz_str_utf8_ansi_cols(text))
	if length < width && length < int(rz_str_utf8_cols(text)) {
		padding = width - length
	}
	return
}

// Append text in a color, which can be empty.
@(private = "file")
append_colored :: proc "contextless" (output: ^String_Buffer, text: string, width: int, is_left: bool, color: cstring) {
	append_string(output, string(color))
	append_padded(output, text, width, is_left)
	if color != nil {
		append_string(output, COLOR_RESET)
	}
}

@(private = "file")
append_centered :: proc "contextless" (output: ^String_Buffer, text: cstring, length, width: int, color: cstring) {
	padding := (width - length) / 2
	rest := width - (padding * 2 + length)
	append_padded(output, " ", padding, true)
	append_colored(output, string(text), padding + rest, true, color)
}

@(private = "file")
append_fancy_cell :: proc "contextless" (
	output: ^String_Buffer,
	border: ^Border,
	column: ^Table_Column,
	text: cstring,
	color: cstring,
) {
	width := int(column.width)
	length, padding := measure(text, width)
	append_string(output, border.vertical)
	#partial switch column.align {
	case .Right:
		append_colored(output, string(text), width, false, color)
		append_spaces(output, 1 + padding)
	case .Center:
		append_string(output, " ")
		append_centered(output, text, length, width, color)
	case:
		append_string(output, " ")
		append_colored(output, string(text), width, true, color)
		append_spaces(output, padding)
	}
}

// is_last leaves out the padding behind the cell.
@(private = "file")
append_simple_cell :: proc "contextless" (
	output: ^String_Buffer,
	column: ^Table_Column,
	text: cstring,
	is_last: bool,
	color: cstring,
) {
	width := int(column.width)
	length, padding := measure(text, width)
	#partial switch column.align {
	case .Right:
		append_colored(output, string(text), width - 1, false, color)
		append_spaces(output, 0 if is_last else 1 + padding)
	case .Center:
		append_centered(output, text, length, width, color)
		append_string(output, " ")
	case:
		append_colored(output, string(text), 0 if is_last else width, true, color)
		append_spaces(output, 0 if is_last else padding)
	}
}

@(private = "file")
cell_color :: proc "contextless" (table: ^Table, text: cstring, nth: int) -> cstring {
	if table.color == nil {
		return nil
	}
	column := table_columns(table)[nth]
	return table.color(text, column.name, c.size_t(nth), column.type, table.color_user)
}

// Sum up the numbers in a column, which is updated. Returns the sum as a text in
// buffer, or an empty text if there are no numbers.
@(private = "file")
column_total :: proc "contextless" (table: ^Table, nth: int, buffer: ^[32]u8) -> cstring {
	column := &table_columns(table)[nth]
	is_found := false
	total: u64
	if column.type == .Number {
		for row in table_rows(table) {
			cell := table_cell(row, c.size_t(nth))
			if !rz_str_isnumber(cell) {
				continue
			}
			is_found = true
			if ([^]u8)(cell)[0] != '-' {
				total += u64(libc.strtoull(cell, nil, 0))
			}
		}
	}
	if !is_found {
		column.total = -1
		return ""
	}
	column.total = c.int(min(total, u64(max(c.int))))
	snprintf(raw_data(buffer), size_of(buffer^), "%llu", c.ulonglong(total))
	return cstring(raw_data(buffer))
}

// Returns the table with borders, which the caller releases with free(). It
// always has a header.
@(export)
rz_table_tofancystring :: proc "c" (table: ^Table) -> [^]u8 {
	if !precondition(table != nil) {
		return nil
	}
	columns := table_columns(table)
	if len(columns) == 0 {
		return ([^]u8)(rz_str_dup(""))
	}
	border_value := border_of(table.character_mode)
	border := &border_value
	table_adjust(table)

	header := rz_strbuf_new(nil)
	for &column in columns {
		append_fancy_cell(header, border, &column, column.name, nil)
	}
	line_length := int(rz_str_utf8_ansi_cols(cstring(rz_strbuf_get(header)))) - 1
	append_line :: proc "contextless" (output: ^String_Buffer, border: ^Border, left, right: string, length: int) {
		append_string(output, left)
		append_repeated(output, border.horizontal, length)
		append_string(output, right)
		append_string(output, "\n")
	}
	end_row :: proc "contextless" (output: ^String_Buffer, border: ^Border) {
		append_string(output, border.vertical)
		append_string(output, "\n")
	}

	output := rz_strbuf_new(nil)
	append_line(output, border, border.top_left, border.top_right, line_length)
	rz_strbuf_append_n(output, rz_strbuf_get(header), rz_strbuf_length(header))
	rz_strbuf_free(header)
	end_row(output, border)
	append_line(output, border, border.left, border.right, line_length)
	for row in table_rows(table) {
		cells := table_cells(row)
		for cell, i in cells[:min(len(cells), len(columns))] {
			append_fancy_cell(output, border, &columns[i], cell, cell_color(table, cell, i))
		}
		end_row(output, border)
	}
	if table.show_sum {
		append_line(output, border, border.left, border.right, line_length)
		for &column, i in columns {
			buffer: [32]u8 = ---
			append_fancy_cell(output, border, &column, column_total(table, i, &buffer), nil)
		}
		end_row(output, border)
	}
	append_line(output, border, border.bottom_left, border.bottom_right, line_length)
	return rz_strbuf_drain(output)
}

// Returns the table in the configured format, or nil on failure. The caller
// releases it with free().
@(export)
rz_table_tostring :: proc "c" (table: ^Table) -> [^]u8 {
	switch {
	case !precondition(table != nil):
		return nil
	case bool(table.show_csv):
		return rz_table_tocsv(table)
	case bool(table.show_json):
		text := rz_table_tojson(table)
		defer free(text)
		return ([^]u8)(rz_str_newf("%s\n", cstring(text)))
	case bool(table.show_fancy):
		return rz_table_tofancystring(table)
	}
	return rz_table_tosimplestring(table)
}

@(export)
rz_table_tosimplestring :: proc "c" (table: ^Table) -> [^]u8 {
	if !precondition(table != nil) {
		return nil
	}
	columns := table_columns(table)
	if len(columns) == 0 {
		return ([^]u8)(rz_str_dup(""))
	}
	horizontal := "-" if table.character_mode == .ASCII else LONG_LINE_HORIZONTAL
	table_adjust(table)

	output := rz_strbuf_new(nil)
	// The highest number of bytes in a column name with its padding.
	name_length := 0
	if table.show_header {
		for &column in columns {
			before := int(rz_strbuf_length(output))
			append_simple_cell(output, &column, column.name, false, nil)
			name_length = max(name_length, int(rz_strbuf_length(output)) - before)
		}
		length := int(rz_str_utf8_ansi_cols(cstring(rz_strbuf_get(output))))
		append_string(output, "\n")
		append_repeated(output, horizontal, max(name_length, length))
		append_string(output, "\n")
	}
	for row in table_rows(table) {
		cells := table_cells(row)
		for cell, i in cells[:min(len(cells), len(columns))] {
			append_simple_cell(output, &columns[i], cell, i == len(cells) - 1, cell_color(table, cell, i))
		}
		append_string(output, "\n")
	}
	if table.show_sum {
		if name_length > 0 {
			append_string(output, "\n")
			append_repeated(output, horizontal, name_length)
			append_string(output, "\n")
		}
		for &column, i in columns {
			buffer: [32]u8 = ---
			append_simple_cell(output, &column, column_total(table, i, &buffer), i == len(columns) - 1, nil)
		}
	}
	return rz_strbuf_drain(output)
}

// Text with a comma is quoted, but quotes in it are not escaped.
@(private = "file")
append_csv_field :: proc "contextless" (output: ^String_Buffer, text: cstring, is_first: bool) {
	if !is_first {
		append_string(output, ",")
	}
	quote := "\"" if libc.strchr(text, ',') != nil else ""
	append_string(output, quote)
	append_string(output, string(text))
	append_string(output, quote)
}

@(export)
rz_table_tocsv :: proc "c" (table: ^Table) -> [^]u8 {
	if !precondition(table != nil) {
		return nil
	}
	columns := table_columns(table)
	if len(columns) == 0 {
		return ([^]u8)(rz_str_dup(""))
	}
	output := rz_strbuf_new(nil)
	if table.show_header {
		for column, i in columns {
			append_csv_field(output, column.name, i == 0)
		}
		append_string(output, "\n")
	}
	for row in table_rows(table) {
		cells := table_cells(row)
		for cell, i in cells[:min(len(cells), len(columns))] {
			append_csv_field(output, cell, i == 0)
		}
		append_string(output, "\n")
	}
	return rz_strbuf_drain(output)
}

// Returns an array with an object for every row. Empty cells and cells with the
// number 0 are left out.
@(export)
rz_table_tojson :: proc "c" (table: ^Table) -> [^]u8 {
	if !precondition(table != nil) {
		return nil
	}
	columns := table_columns(table)
	if len(columns) == 0 {
		return ([^]u8)(rz_str_dup("[]"))
	}
	j := pj_new()
	pj_a(j)
	for row in table_rows(table) {
		pj_o(j)
		cells := table_cells(row)
		for cell, i in cells[:min(len(cells), len(columns))] {
			column := &columns[i]
			first := ([^]u8)(cell)[0]
			if column.type == .Number {
				number := rz_num_get(nil, cell)
				if number != 0 {
					pj_kn(j, column.name, number)
					continue
				}
				if first == '0' {
					continue
				}
			}
			if first != 0 {
				pj_ks(j, column.name, cell)
			}
		}
		pj_end(j)
	}
	pj_end(j)
	return pj_drain(j)
}
