// SPDX-FileCopyrightText: 2019-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file")
Filter :: enum {
	Greater,
	Greater_Equal,
	Less,
	Less_Equal,
	Equal,
	Not_Equal,
	Contains,
	Length_Equal,
	Length_Greater,
	Length_Less,
	Head,
	Tail,
	Page,
}

@(private = "file")
HELP :: "RzTableQuery> colon-separated (e.g. <cmd>t:c/gt/0x800:c/sort/rev:*/head/10). 'c' stands for column name.\n" +
	" c/sort[/rev]      sort rows by given colname (append /rev for descending)\n" +
	" c/sortlen[/rev]   sort rows by strlen() (append /rev for descending)\n" +
	" c/cols/c1/c2      only show selected columns\n" +
	" c                 only show column c\n" +
	" c/gt/0x800        grep rows matching col0 > 0x800\n" +
	" c/ge/0x800        grep rows matching col0 >= 0x800\n" +
	" c/lt/0x800        grep rows matching col0 < 0x800\n" +
	" c/le/0x800        grep rows matching col0 <= 0x800\n" +
	" c/eq/0x800        grep rows matching col0 == 0x800\n" +
	" c/ne/0x800        grep rows matching col0 != 0x800\n" +
	" */uniq            get the first row of each that col0 is unique\n" +
	" */head/10         same as | head -n 10\n" +
	" */tail/10         same as | tail -n 10\n" +
	" */page/1/10       show the first 10 rows (/page/2/10 will show the 2nd)\n" +
	" c/str/warn        grep rows matching col(name).str(warn)\n" +
	" c/strlen/3        grep rows matching strlen(col) == X\n" +
	" c/minlen/3        grep rows matching strlen(col) > X\n" +
	" c/maxlen/3        grep rows matching strlen(col) < X\n" +
	" c/sum             sum all the values of given column\n" +
	" :csv              .tostring() == .tocsv()\n" +
	" :json             .tostring() == .tojson()\n" +
	" :fancy            fancy table output with lines\n" +
	" :simple           simple table output without lines\n" +
	" :quiet            do not print column names header, implies :simple\n"

@(private = "file")
find_numeric_column :: proc "contextless" (table: ^Table, name: cstring) -> (index: c.size_t, found: bool) {
	index = table_find_column(table, name) or_return
	return index, table_columns(table)[index].type != .String
}

// Names in queries work across tables with slightly different headers. The
// aliases only stand for columns with numbers.
table_find_column_or_alias :: proc "contextless" (table: ^Table, name: cstring) -> (index: c.size_t, found: bool) {
	if index, found = table_find_column(table, name); found {
		return
	}
	switch name {
	case "addr":
		if index, found = find_numeric_column(table, "vaddr"); found {
			return
		}
		if index, found = find_numeric_column(table, "address"); found {
			return
		}
		return find_numeric_column(table, "paddr")
	case "length":
		return find_numeric_column(table, "len")
	}
	return 0, false
}

// name can also be "[n]", or "*" or empty for the first column.
@(private = "file")
find_queried_column :: proc "contextless" (table: ^Table, name: cstring) -> (index: c.size_t, found: bool) {
	if index, found = table_find_column_or_alias(table, name); found {
		return
	}
	count := len(table_columns(table))
	if ([^]u8)(name)[0] == '[' {
		number := int(libc.atoi(cstring(([^]u8)(name)[1:])))
		if number >= 0 && number < count {
			return c.size_t(number), true
		}
	}
	return 0, count > 0 && (name == "" || name == "*")
}

@(private = "file")
find_queried_column_or_log :: proc "contextless" (table: ^Table, name: cstring) -> (index: c.size_t, found: bool) {
	index, found = find_queried_column(table, name)
	if !found {
		rz_log(#procedure, #file, #line, .Error, nil, "table: Invalid column (%s)\n", name)
	}
	return
}

@(private = "file")
select_column :: proc "contextless" (table: ^Table, name: cstring) {
	index, found := find_queried_column_or_log(table, name)
	if !found {
		return
	}
	names := rz_list_new()
	if names == nil {
		return
	}
	// The selection releases the names of dropped columns only at its end.
	rz_list_append(names, rawptr(table_columns(table)[index].name))
	rz_table_columns_select(table, names)
	rz_list_free(names)
}

// Select the column name and the ones in others, which are separated by '/'.
@(private = "file")
select_columns :: proc "contextless" (table: ^Table, name, others: cstring) -> bool {
	buffer := rz_str_dup(others if others != nil else "")
	if buffer == nil {
		return false
	}
	defer free(rawptr(buffer))
	names := rz_str_split_list(([^]u8)(buffer), "/", 0)
	if names == nil {
		return false
	}
	defer rz_list_free(names)
	if index, found := find_queried_column(table, name); found {
		rz_list_prepend(names, rawptr(table_columns(table)[index].name))
	} else if name != "" {
		rz_list_prepend(names, rawptr(name))
	}
	rz_table_columns_select(table, names)
	return true
}

// Replace all rows by one with the sum of the column name as a size with a unit.
@(private = "file")
sum_column :: proc "contextless" (table: ^Table, name, others: cstring) {
	if !select_columns(table, name, others) {
		return
	}
	columns := table_columns(table)
	if len(columns) == 0 {
		return
	}
	sum: u64
	for row in table_rows(table) {
		sum += table_cell_number(&columns[0], table_cell(row, 0))
		table_free_row(row)
	}
	table.rows.len = 0
	rz_table_add_rowf(table, "u", sum)
}

@(private = "file")
filter_rows :: proc "contextless" (table: ^Table, nth: c.size_t, filter: Filter, operand: cstring) {
	column := &table_columns(table)[nth]
	rows := table_rows(table)
	is_text := column.type == .String && (filter == .Equal || filter == .Not_Equal)
	number: u64
	length: int
	// The rows which are kept by .Head, .Tail and .Page.
	first, end: c.size_t = 0, max(c.size_t)
	switch filter {
	case .Greater, .Greater_Equal, .Less, .Less_Equal, .Equal, .Not_Equal:
		if !is_text {
			number = table_cell_number(column, operand)
		}
	case .Contains:
	case .Length_Equal, .Length_Greater, .Length_Less:
		length = int(libc.atoi(operand))
	case .Head:
		end = c.size_t(min(rz_num_math_ut64(nil, operand), u64(max(c.size_t))))
	case .Tail:
		count := rz_num_math_ut64(nil, operand)
		if u64(len(rows)) > count {
			first = c.size_t(u64(len(rows)) - count)
		}
	case .Page:
		page, page_size: c.size_t
		libc.sscanf(operand, "%zd/%zd", &page, &page_size)
		page = max(page, 1)
		first = page_size * (page - 1)
		end = page_size * page
	}

	kept := 0
	for row, i in rows {
		cell := table_cell(row, nth)
		is_match := true
		switch filter {
		case .Greater:
			is_match = table_cell_number(column, cell) > number
		case .Greater_Equal:
			is_match = table_cell_number(column, cell) >= number
		case .Less:
			is_match = table_cell_number(column, cell) < number
		case .Less_Equal:
			is_match = table_cell_number(column, cell) <= number
		case .Equal:
			is_match = cell != nil && cell == operand if is_text else table_cell_number(column, cell) == number
		case .Not_Equal:
			is_match = cell == nil || cell != operand if is_text else table_cell_number(column, cell) != number
		// Rows without the cell are kept by the filters for its text.
		case .Contains:
			is_match = cell == nil || strstr(cell, operand) != nil
		case .Length_Equal:
			is_match = cell == nil || int(strlen(cell)) == length
		case .Length_Greater:
			is_match = cell == nil || int(strlen(cell)) > length
		case .Length_Less:
			is_match = cell == nil || int(strlen(cell)) < length
		case .Head, .Tail, .Page:
			is_match = c.size_t(i) >= first && c.size_t(i) < end
		}
		if is_match {
			rows[kept] = row
			kept += 1
		} else {
			table_free_row(row)
		}
	}
	table.rows.len = c.size_t(kept)
}

// Apply the name of an output format. Returns false if it is not one.
@(private = "file")
set_format :: proc "contextless" (table: ^Table, name: cstring) -> bool {
	switch name {
	case "quiet":
		table.show_header = false
		table.show_fancy = false
	case "fancy":
		table.show_fancy = true
	case "simple":
		table.show_fancy = false
	case "csv":
		table.show_csv = true
		table.show_json = false
	case "json":
		table.show_json = true
		table.show_csv = false
	case:
		return false
	}
	return true
}

@(private = "file")
filter_of :: proc "contextless" (operation: cstring) -> (filter: Filter, found: bool) {
	switch operation {
	case "gt":
		filter = .Greater
	case "ge":
		filter = .Greater_Equal
	case "lt":
		filter = .Less
	case "le":
		filter = .Less_Equal
	case "eq":
		filter = .Equal
	case "ne":
		filter = .Not_Equal
	case "str":
		filter = .Contains
	case "strlen":
		filter = .Length_Equal
	case "minlen":
		filter = .Length_Greater
	case "maxlen":
		filter = .Length_Less
	case "head":
		filter = .Head
	case "tail":
		filter = .Tail
	case "page":
		filter = .Page
	case:
		return
	}
	return filter, true
}

@(private = "file")
apply_operation :: proc "contextless" (table: ^Table, name, operation, operand: cstring) {
	switch operation {
	case "sum":
		sum_column(table, name, operand)
		return
	case "cols":
		select_columns(table, name, operand)
		return
	case "sort", "sortlen", "uniq":
		index, found := find_queried_column_or_log(table, name)
		if !found {
			return
		}
		is_reverse := c.bool(operand != nil && operand == "rev")
		switch operation {
		case "sort":
			rz_table_sort(table, index, is_reverse)
		case "sortlen":
			rz_table_sortlen(table, index, is_reverse)
		case "uniq":
			rz_table_group(table, index, nil)
		}
		return
	case "join":
		// Accepted, but it has no effect.
		return
	}
	filter, is_filter := filter_of(operation)
	if !is_filter {
		rz_log(#procedure, #file, #line, .Error, nil, "table: Invalid operation (%s)\n", operation)
		return
	}
	if operand == nil {
		return
	}
	if index, found := find_queried_column_or_log(table, name); found {
		filter_rows(table, index, filter, operand)
	}
}

// Apply a query, which HELP describes. Unknown columns and operations are logged
// and skipped. Returns false if the query asks for the help.
@(export)
rz_table_query :: proc "c" (table: ^Table, query: cstring) -> c.bool {
	if !precondition(table != nil) {
		return false
	}
	query := query
	if query != nil {
		query = rz_str_trim_head_ro(query)
		if ([^]u8)(query)[0] == ':' {
			query = rz_str_trim_head_ro(cstring(([^]u8)(query)[1:]))
		}
	}
	if query == nil || ([^]u8)(query)[0] == 0 {
		table_adjust(table)
		return true
	}
	if ([^]u8)(query)[0] == '?' {
		libc.fprintf(libc.stderr, "%s", cstring(HELP))
		return false
	}

	buffer := rz_str_dup(query)
	if buffer == nil {
		return false
	}
	defer free(rawptr(buffer))
	steps := rz_str_split_list(([^]u8)(buffer), ":", 0)
	defer rz_list_free(steps)
	for step := steps.head; step != nil; step = step.next {
		text := cstring(step.val)
		is_format := set_format(table, text)
		parts := rz_str_split_list(([^]u8)(text), "/", 2)
		defer rz_list_free(parts)
		if parts.length < 2 && (is_format || ([^]u8)(text)[0] == 0) {
			continue
		}
		name := cstring(rz_list_get_n(parts, 0))
		if name == nil {
			rz_log(#procedure, #file, #line, .Error, nil, "table: Column name is NULL for (%s)\n", text)
			continue
		}
		operation := cstring(rz_list_get_n(parts, 1))
		if operation == nil {
			select_column(table, name)
		} else {
			apply_operation(table, name, operation, cstring(rz_list_get_n(parts, 2)))
		}
	}
	table_adjust(table)
	return true
}
