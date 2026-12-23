// SPDX-FileCopyrightText: 2019-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

Table_Align :: enum c.uint {
	Left,
	Right,
	Center,
}

Table_Column_Type :: enum c.uint {
	String,
	Number,
	Bool,
}

Table_Character_Mode :: enum c.uint {
	ASCII,
	UTF8,
	UTF8_Curvy,
}

// The cells are nil if their row has fewer cells than the table has columns.
Table_Compare :: proc "c" (a, b: rawptr) -> c.int
// Merges row into accumulated before row is removed.
Table_Selector :: proc "c" (accumulated, row: ^Table_Row, nth: c.size_t)
// Returns an ANSI sequence, or nil for the default color.
Table_Color_Selector :: proc "c" (
	value, column: cstring,
	nth: c.size_t,
	type: Table_Column_Type,
	user: rawptr,
) -> cstring

// Mirrors RzTableColumn in rz_table.h, whose fields C callers can access.
// test_rz_table_layout checks the C side of the layouts in this file.
Table_Column :: struct {
	name:    cstring,
	type:    Table_Column_Type,
	compare: Table_Compare,
	align:   Table_Align,
	// Number of terminal columns, including one for the space between columns.
	width:   c.int,
	// Limited to the maximum of the type, and -1 without numbers. Only
	// computed for the output.
	total:   c.int,
}

#assert(offset_of(Table_Column, name) == 0)
#assert(offset_of(Table_Column, type) == size_of(rawptr))
#assert(offset_of(Table_Column, compare) == 2 * size_of(rawptr))
#assert(offset_of(Table_Column, align) == 3 * size_of(rawptr))
#assert(offset_of(Table_Column, width) == 3 * size_of(rawptr) + 4)
#assert(offset_of(Table_Column, total) == 3 * size_of(rawptr) + 8)
#assert(size_of(Table_Column) == (40 when size_of(rawptr) == 8 else 24))

// Mirrors RzTableRow. The items are strings which the row owns. There can be
// more or fewer than the table has columns.
Table_Row :: struct {
	items: ^Pointer_Vector,
}

#assert(size_of(Table_Row) == size_of(rawptr))

// Mirrors RzTable.
Table :: struct {
	rows:           ^Vector,
	columns:        ^Vector,
	// The highest number of cells in a row which was added.
	total_columns:  c.size_t,
	show_header:    c.bool,
	show_fancy:     c.bool,
	show_json:      c.bool,
	show_csv:       c.bool,
	show_sum:       c.bool,
	character_mode: Table_Character_Mode,
	color:          Table_Color_Selector,
	color_user:     rawptr,
}

#assert(offset_of(Table, rows) == 0)
#assert(offset_of(Table, columns) == size_of(rawptr))
#assert(offset_of(Table, total_columns) == 2 * size_of(rawptr))
#assert(offset_of(Table, show_header) == 3 * size_of(rawptr))
#assert(offset_of(Table, show_fancy) == 3 * size_of(rawptr) + 1)
#assert(offset_of(Table, show_json) == 3 * size_of(rawptr) + 2)
#assert(offset_of(Table, show_csv) == 3 * size_of(rawptr) + 3)
#assert(offset_of(Table, show_sum) == 3 * size_of(rawptr) + 4)
#assert(offset_of(Table, character_mode) == 3 * size_of(rawptr) + 8)
#assert(offset_of(Table, color) == (40 when size_of(rawptr) == 8 else 24))
#assert(offset_of(Table, color_user) == (48 when size_of(rawptr) == 8 else 28))
#assert(size_of(Table) == (56 when size_of(rawptr) == 8 else 32))

table_columns :: #force_inline proc "contextless" (table: ^Table) -> []Table_Column {
	return ([^]Table_Column)(table.columns.a)[:table.columns.len] if table.columns != nil else nil
}

table_rows :: #force_inline proc "contextless" (table: ^Table) -> []Table_Row {
	return ([^]Table_Row)(table.rows.a)[:table.rows.len] if table.rows != nil else nil
}

table_cells :: #force_inline proc "contextless" (row: Table_Row) -> []cstring {
	return ([^]cstring)(row.items.v.a)[:row.items.v.len]
}

// Returns nil if the row has fewer cells.
table_cell :: #force_inline proc "contextless" (row: Table_Row, nth: c.size_t) -> cstring {
	cells := table_cells(row)
	return cells[nth] if nth < c.size_t(len(cells)) else nil
}

@(private = "file")
compare_strings :: proc "c" (a, b: rawptr) -> c.int {
	if a == nil || b == nil {
		return c.int(a != nil) - c.int(b != nil)
	}
	return strcmp(cstring(a), cstring(b))
}

@(private = "file")
three_way :: #force_inline proc "contextless" (a, b: $T) -> c.int {
	return c.int(a > b) - c.int(a < b)
}

// Addresses in the upper half are positive, and only a number with a sign is
// negative.
@(private = "file")
is_negative :: proc "contextless" (cell: rawptr, number: u64) -> bool {
	return cell != nil && (^u8)(cell)^ == '-' && i64(number) < 0
}

@(private = "file")
compare_numbers :: proc "c" (a, b: rawptr) -> c.int {
	number_a, number_b := rz_num_get(nil, cstring(a)), rz_num_get(nil, cstring(b))
	negative_a, negative_b := is_negative(a, number_a), is_negative(b, number_b)
	if negative_a != negative_b {
		return -1 if negative_a else 1
	}
	return three_way(number_a, number_b)
}

@(private = "file")
bool_number :: proc "contextless" (cell: cstring) -> u64 {
	return 1 if cell == "true" else rz_num_math_ut64(nil, cell)
}

@(private = "file")
compare_bools :: proc "c" (a, b: rawptr) -> c.int {
	return three_way(bool_number(cstring(a)), bool_number(cstring(b)))
}

// Returns the number in a cell, or in an operand which is compared to one.
table_cell_number :: proc "contextless" (column: ^Table_Column, cell: cstring) -> u64 {
	return bool_number(cell) if column.type == .Bool else rz_num_math_ut64(nil, cell)
}

table_free_row :: proc "contextless" (row: Table_Row) {
	rz_pvector_free(row.items)
}

@(private = "file")
free_row_element :: proc "c" (element, user: rawptr) {
	table_free_row((^Table_Row)(element)^)
}

@(private = "file")
free_column_element :: proc "c" (element, user: rawptr) {
	free(rawptr((^Table_Column)(element).name))
}

@(private = "file")
push_cell :: #force_inline proc "contextless" (items: ^Pointer_Vector, cell: cstring) {
	cell := cell
	rz_vector_push(&items.v, &cell)
}

// Set the widths to the longest cells. Without a header, they never shrink.
table_adjust :: proc "contextless" (table: ^Table) {
	columns := table_columns(table)
	if table.show_header {
		for &column in columns {
			column.width = c.int(rz_str_utf8_ansi_cols(column.name)) + 1
		}
	}
	for row in table_rows(table) {
		cells := table_cells(row)
		for &column, i in columns[:min(len(columns), len(cells))] {
			column.width = max(column.width, c.int(rz_str_utf8_ansi_cols(cells[i])) + 1)
		}
	}
}

table_find_column :: proc "contextless" (table: ^Table, name: cstring) -> (index: c.size_t, found: bool) {
	if name == nil {
		return 0, false
	}
	for column, i in table_columns(table) {
		// Not ==, which computes the length of both strings first.
		if column.name != nil && strcmp(column.name, name) == 0 {
			return c.size_t(i), true
		}
	}
	return 0, false
}

// Does nothing if there is already a column with this name.
@(private = "file")
add_column :: proc "contextless" (table: ^Table, type: Table_Column_Type, name: cstring) {
	if _, found := table_find_column(table, name); found {
		return
	}
	column := Table_Column {
		name  = rz_str_dup(name),
		type  = type,
		width = c.int(rz_str_utf8_ansi_cols(name)) + 1,
		total = -1,
	}
	switch type {
	case .String:
		column.compare = compare_strings
	case .Number:
		column.compare = compare_numbers
		column.align = .Right
	case .Bool:
		column.compare = compare_bools
	}
	rz_vector_push(table.columns, &column)
}

@(export)
rz_table_new :: proc "c" () -> ^Table {
	table := (^Table)(calloc(1, size_of(Table)))
	if table == nil {
		return nil
	}
	table.show_header = true
	table.columns = rz_vector_new(size_of(Table_Column), free_column_element, nil)
	table.rows = rz_vector_new(size_of(Table_Row), free_row_element, nil)
	return table
}

@(export)
rz_table_free :: proc "c" (table: ^Table) {
	if table != nil {
		rz_vector_free(table.columns)
		rz_vector_free(table.rows)
		free(table)
	}
}

@(export)
rz_table_add_column :: proc "c" (table: ^Table, type: Table_Column_Type, name: cstring) {
	if precondition(table != nil && type <= max(Table_Column_Type) && name != nil && ([^]u8)(name)[0] != 0) {
		add_column(table, type, name)
	}
}

@(private = "file")
is_format :: #force_inline proc "contextless" (format: cstring) -> bool {
	return format != nil && ([^]u8)(format)[0] != 0
}

// Add a column for every character of format. The arguments are their names, and
// a nil ends them early.
@(export)
rz_table_set_vcolumnsf :: proc "c" (table: ^Table, format: cstring, arguments: Va_List_Argument) {
	if !precondition(table != nil && is_format(format)) {
		return
	}
	arguments := arguments
	list := va_list_pointer(&arguments)
	for character in transmute([]u8)string(format) {
		name := intrinsics.c_va_arg(list, cstring)
		if name == nil {
			return
		}
		switch character {
		case 'b':
			add_column(table, .Bool, name)
		case 's', 'z':
			add_column(table, .String, name)
		case 'i', 'd', 'n', 'x', 'X':
			add_column(table, .Number, name)
		case:
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"table: invalid format string char '%c'\n",
				c.int(character),
			)
		}
	}
}

@(export)
rz_table_set_columnsf :: proc "c" (table: ^Table, format: cstring, #c_vararg args: ..any) {
	if !precondition(table != nil && is_format(format)) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	rz_table_set_vcolumnsf(table, format, va_list_argument(&arguments))
}

// Append a cell for every character of format, which selects the type of its
// argument and how it is converted to text.
@(private = "file")
add_formatted_cells :: proc "contextless" (items: ^Pointer_Vector, format: cstring, list: ^c.va_list) {
	for character in transmute([]u8)string(format) {
		cell: cstring
		switch character {
		case 's', 'z':
			text := intrinsics.c_va_arg(list, cstring)
			cell = rz_str_dup(text if text != nil else "")
		case 'b':
			cell = rz_str_dup(rz_str_bool(intrinsics.c_va_arg(list, c.int)))
		case 'i', 'd':
			cell = rz_str_newf("%d", intrinsics.c_va_arg(list, c.int))
		case 'n':
			cell = rz_str_newf("%lld", intrinsics.c_va_arg(list, c.longlong))
		case 'u':
			cell = cstring(rz_num_units(nil, 32, intrinsics.c_va_arg(list, u64)))
		case 'f':
			cell = rz_str_newf("%8lf", intrinsics.c_va_arg(list, f64))
		case 'x':
			number := intrinsics.c_va_arg(list, c.ulonglong)
			cell = rz_str_dup("-1") if number == max(c.ulonglong) else rz_str_newf("0x%llx", number)
		case 'X':
			number := intrinsics.c_va_arg(list, c.ulonglong)
			cell = rz_str_dup("----------") if number == max(c.ulonglong) else rz_str_newf("0x%08llx", number)
		case:
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"table: Invalid format string char '%c'\n",
				c.int(character),
			)
			continue
		}
		push_cell(items, cell)
	}
}

// Append cells to the last row, or to a new one if there is none.
@(export)
rz_table_add_row_columnsf :: proc "c" (table: ^Table, format: cstring, #c_vararg args: ..any) {
	if !precondition(table != nil && is_format(format)) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	rows := table_rows(table)
	if len(rows) == 0 {
		rz_table_add_vrowf(table, format, va_list_argument(&arguments))
		return
	}
	items := rows[len(rows) - 1].items
	add_formatted_cells(items, format, &arguments)
	table.total_columns = max(table.total_columns, items.v.len)
}

@(export)
rz_table_add_vrowf :: proc "c" (table: ^Table, format: cstring, arguments: Va_List_Argument) {
	if !precondition(table != nil && is_format(format)) {
		return
	}
	arguments := arguments
	items := rz_pvector_new(free)
	add_formatted_cells(items, format, va_list_pointer(&arguments))
	rz_table_add_row_vec(table, items)
}

@(export)
rz_table_add_rowf :: proc "c" (table: ^Table, format: cstring, #c_vararg args: ..any) {
	if !precondition(table != nil && is_format(format)) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	rz_table_add_vrowf(table, format, va_list_argument(&arguments))
}

// Add a row with copies of first and the other strings up to a nil. Strings
// without a column are dropped.
@(export)
rz_table_add_row :: proc "c" (table: ^Table, first: cstring, #c_vararg args: ..any) {
	if !precondition(table != nil && is_format(first)) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	columns := table_columns(table)
	items := rz_pvector_new(free)
	text := first
	for i := 0; text != nil; i += 1 {
		if i < len(columns) {
			columns[i].width = max(columns[i].width, c.int(rz_str_utf8_ansi_cols(text)))
			push_cell(items, rz_str_dup(text))
		}
		text = intrinsics.c_va_arg(&arguments, cstring)
	}
	rz_table_add_row_vec(table, items)
}

// Takes ownership of items, which must own its strings.
@(export)
rz_table_add_row_vec :: proc "c" (table: ^Table, items: ^Pointer_Vector) {
	if !precondition(table != nil && items != nil) {
		return
	}
	row := Table_Row{items}
	rz_vector_push(table.rows, &row)
	table.total_columns = max(table.total_columns, items.v.len)
}

@(private = "file")
Row_Order :: struct {
	nth:     c.size_t,
	compare: Table_Compare,
}

@(private = "file")
compare_rows :: proc "c" (a, b, user: rawptr) -> c.int {
	order := (^Row_Order)(user)
	cell_a, cell_b := table_cell((^Table_Row)(a)^, order.nth), table_cell((^Table_Row)(b)^, order.nth)
	return order.compare(rawptr(cell_a), rawptr(cell_b))
}

// Rows with equal cells may change their order.
@(export)
rz_table_sort :: proc "c" (table: ^Table, nth: c.size_t, reverse: c.bool) {
	if !precondition(table != nil) {
		return
	}
	columns := table_columns(table)
	if nth >= c.size_t(len(columns)) || columns[nth].compare == nil {
		return
	}
	order := Row_Order{nth, columns[nth].compare}
	// The order does not escape.
	rz_vector_sort(table.rows, compare_rows, reverse, rawptr(&order))
}

@(private = "file")
compare_lengths :: proc "c" (a, b: rawptr) -> c.int {
	length_a := strlen(cstring(a)) if a != nil else 0
	length_b := strlen(cstring(b)) if b != nil else 0
	return three_way(length_a, length_b)
}

@(export)
rz_table_sortlen :: proc "c" (table: ^Table, nth: c.size_t, reverse: c.bool) {
	if !precondition(table != nil) || nth >= c.size_t(len(table_columns(table))) {
		return
	}
	order := Row_Order{nth, compare_lengths}
	rz_vector_sort(table.rows, compare_rows, reverse, rawptr(&order))
}

@(private = "file")
have_equal_cells :: proc "contextless" (table: ^Table, a, b: Table_Row) -> bool {
	cells_a, cells_b := table_cells(a), table_cells(b)
	columns := table_columns(table)
	for column, i in columns[:min(len(columns), len(cells_a), len(cells_b))] {
		if column.compare(rawptr(cells_a[i]), rawptr(cells_b[i])) != 0 {
			return false
		}
	}
	// Checked last, because the evaluation of a number can log a warning.
	return len(cells_a) == len(cells_b)
}

@(private = "file")
remove_row :: proc "contextless" (table: ^Table, index: c.size_t) {
	removed: Table_Row
	rz_vector_remove_at(table.rows, index, &removed)
	table_free_row(removed)
}

// Remove rows which are equal to an earlier one.
@(export)
rz_table_uniq :: proc "c" (table: ^Table) {
	if !precondition(table != nil) {
		return
	}
	next: for i: c.size_t = 0; i < table.rows.len; {
		rows := table_rows(table)
		for earlier in rows[:i] {
			if have_equal_cells(table, earlier, rows[i]) {
				remove_row(table, i)
				continue next
			}
		}
		i += 1
	}
}

// Remove rows whose cell in the column nth is equal to the one of an earlier row
// with the same number of cells. selector can merge them before.
@(export)
rz_table_group :: proc "c" (table: ^Table, nth: c.size_t, selector: Table_Selector) {
	if !precondition(table != nil) || nth >= c.size_t(len(table_columns(table))) {
		return
	}
	compare := table_columns(table)[nth].compare
	next: for i: c.size_t = 0; i < table.rows.len; {
		rows := table_rows(table)
		row := &rows[i]
		cell := rawptr(table_cell(row^, nth))
		for &earlier in rows[:i] {
			if compare(rawptr(table_cell(earlier, nth)), cell) != 0 ||
			   earlier.items.v.len != row.items.v.len {
				continue
			}
			if selector != nil {
				selector(&earlier, row, nth)
			}
			remove_row(table, i)
			continue next
		}
		i += 1
	}
}

@(export)
rz_table_align :: proc "c" (table: ^Table, nth: c.size_t, align: Table_Align) -> c.bool {
	if !precondition(table != nil && align <= max(Table_Align)) {
		return false
	}
	columns := table_columns(table)
	if nth >= c.size_t(len(columns)) {
		return false
	}
	columns[nth].align = align
	return true
}

@(export)
rz_table_show_header :: proc "c" (table: ^Table, show_header: c.bool) {
	if precondition(table != nil) {
		table.show_header = show_header
	}
}

@(export)
rz_table_set_char_mode :: proc "c" (table: ^Table, mode: Table_Character_Mode) {
	if precondition(table != nil) {
		table.character_mode = mode
	}
}

@(export)
rz_table_set_color_selector :: proc "c" (table: ^Table, selector: Table_Color_Selector, user: rawptr) {
	if precondition(table != nil) {
		table.color = selector
		table.color_user = user
	}
}

// Returns a table whose rows are the columns of table. If its rows have more
// cells than it has columns, these are named like the last column.
@(export)
rz_table_transpose :: proc "c" (table: ^Table) -> ^Table {
	if !precondition(table != nil) {
		return nil
	}
	transposed := rz_table_new()
	if transposed == nil {
		return nil
	}
	rows := table_rows(table)
	add_column(transposed, .String, "Name")
	if len(rows) == 1 {
		add_column(transposed, .String, "Value")
	} else {
		for i in 1 ..= len(rows) {
			name: [20]u8 = ---
			snprintf(raw_data(&name), size_of(name), "Value%d", c.int(i))
			add_column(transposed, .String, cstring(raw_data(&name)))
		}
	}
	columns := table_columns(table)
	if len(columns) > 0 {
		for i in 0 ..< table.total_columns {
			rz_table_add_row(transposed, columns[min(int(i), len(columns) - 1)].name, cstring(nil))
		}
	}
	transposed_rows := table_rows(transposed)
	for row in rows {
		cells := table_cells(row)
		for cell, i in cells[:min(len(cells), len(transposed_rows))] {
			push_cell(transposed_rows[i].items, rz_str_dup(cell))
		}
	}
	return transposed
}

@(private = "file")
Column_Source :: struct {
	index:   c.size_t,
	// The column was selected before, so its strings have to be copied.
	is_copy: bool,
}

@(private = "file")
select_cells :: proc "contextless" (row: ^Table_Row, sources: []Column_Source, is_dropped: []bool) {
	items := rz_pvector_new(free)
	for source, i in sources {
		cell := table_cell(row^, source.index)
		if cell == nil {
			continue
		}
		// Keep the cell in its column if cells before it are missing.
		for items.v.len < c.size_t(i) {
			push_cell(items, rz_str_dup(""))
		}
		push_cell(items, rz_str_dup(cell) if source.is_copy else cell)
	}
	for cell, i in table_cells(row^) {
		if i >= len(is_dropped) || is_dropped[i] {
			free(rawptr(cell))
		}
	}
	// The other cells were moved.
	row.items.v.free = nil
	rz_pvector_free(row.items)
	row.items = items
}

// Replace the columns by the ones in names, which can contain a name several
// times and aliases. Unknown names are ignored.
@(export)
rz_table_columns_select :: proc "c" (table: ^Table, names: ^List) {
	if !precondition(table != nil && names != nil) {
		return
	}
	columns := table_columns(table)
	is_dropped := ([^]bool)(calloc(max(c.size_t(len(columns)), 1), size_of(bool)))[:len(columns)]
	sources := ([^]Column_Source)(calloc(max(c.size_t(names.length), 1), size_of(Column_Source)))[:names.length]
	defer free(raw_data(is_dropped))
	defer free(raw_data(sources))
	if raw_data(is_dropped) == nil || raw_data(sources) == nil {
		return
	}
	for &dropped in is_dropped {
		dropped = true
	}
	count := 0
	for node := names.head; node != nil; node = node.next {
		index := table_find_column_or_alias(table, cstring(node.val)) or_continue
		sources[count] = {index, !is_dropped[index]}
		is_dropped[index] = false
		count += 1
	}
	sources = sources[:count]

	for &row in table_rows(table) {
		select_cells(&row, sources, is_dropped)
	}
	selected := rz_vector_new(size_of(Table_Column), free_column_element, nil)
	for source in sources {
		column := columns[source.index]
		if source.is_copy {
			column.name = rz_str_dup(column.name)
		}
		rz_vector_push(selected, &column)
	}
	for column, i in columns {
		if is_dropped[i] {
			free(rawptr(column.name))
		}
	}
	// The other names were moved.
	table.columns.free = nil
	rz_vector_free(table.columns)
	table.columns = selected
	if table.total_columns > 0 {
		table.total_columns = c.size_t(count)
	}
}
