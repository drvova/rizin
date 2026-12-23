// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_diff

import "core:c"
import util "rz:util/odin"

@(private = "file")
CONTEXT_SIZE :: 3

@(private = "file")
CONTEXT_SIZE_BYTES :: 8

// Bytes in a line of the output.
@(private = "file")
BYTES_PER_LINE :: 32

@(private = "file")
COLOR_RANGE :: "\x1b[94m"

@(private = "file")
COLOR_RESET_BACKGROUND :: "\x1b[49m"

// Reads a range of an array as lines of the output.
@(private = "file")
Line_Reader :: struct {
	diff:       ^Diff,
	array:      rawptr,
	index, end: i32,
	is_started: bool,
	// Memory for the lines, which depends on the kind of the arrays.
	hex:        [2 * BYTES_PER_LINE + 1]u8,
	line:       util.String_Buffer,
}

@(private = "file")
Side :: enum {
	A,
	B,
}

// A range which begins in front of the array is cut off. The caller has to call
// line_reader_fini().
@(private = "file")
line_reader_init :: proc "contextless" (reader: ^Line_Reader, diff: ^Diff, operation: ^Operation, side: Side) {
	reader^ = {
		diff = diff,
	}
	switch side {
	case .A:
		reader.array, reader.index, reader.end = diff.a, operation.a_beg, operation.a_end
	case .B:
		reader.array, reader.index, reader.end = diff.b, operation.b_beg, operation.b_end
	}
	reader.index = max(reader.index, 0)
}

@(private = "file")
line_reader_fini :: proc "contextless" (reader: ^Line_Reader) {
	// The buffer does not store the address of itself.
	util.rz_strbuf_fini((^util.String_Buffer)(rawptr(&reader.line)))
}

@(private = "file")
read_hex :: proc "contextless" (reader: ^Line_Reader) -> string {
	DIGITS :: "0123456789abcdef"
	digits := DIGITS
	size := min(int(reader.end) - int(reader.index), BYTES_PER_LINE)
	bytes := ([^]u8)(reader.array)[reader.index:][:size]
	for byte, i in bytes {
		reader.hex[2 * i] = digits[byte >> 4]
		reader.hex[2 * i + 1] = digits[byte & 0xf]
	}
	reader.hex[2 * size] = 0
	reader.index += i32(size)
	return string(reader.hex[:2 * size])
}

// Joins elements until one ends with a newline.
@(private = "file")
read_elements :: proc "contextless" (reader: ^Line_Reader) -> string {
	methods := &reader.diff.methods
	line := (^util.String_Buffer)(rawptr(&reader.line))
	util.rz_strbuf_fini(line)
	for reader.index < reader.end {
		text: util.String_Buffer
		methods.stringify(methods.elem_at(reader.array, u32(reader.index)), (^util.String_Buffer)(rawptr(&text)))
		reader.index += 1
		length: c.size_t
		data := util.rz_strbuf_getbin((^util.String_Buffer)(rawptr(&text)), (^c.size_t)(rawptr(&length)))
		is_end := length > 0 && data[length - 1] == '\n'
		util.rz_strbuf_append_n(line, data, length)
		util.rz_strbuf_fini((^util.String_Buffer)(rawptr(&text)))
		if is_end {
			break
		}
	}
	return string(util.rz_strbuf_get(line)[:reader.line.length])
}

// Returns the next line with its newline, if it has one. It is followed by a
// NUL, and valid until the next call. An empty range has one empty line.
@(private = "file")
next_line :: proc "contextless" (reader: ^Line_Reader) -> (line: string, ok: bool) {
	if reader.index >= reader.end {
		if reader.is_started {
			return "", false
		}
		reader.is_started = true
		return string(reader.hex[:0]), true
	}
	reader.is_started = true
	switch reader.diff.kind {
	case .Bytes:
		line = read_hex(reader)
	case .Lines:
		line = line_text(reader.array, reader.index)
		// Only the last line can be without a newline. What follows in the
		// range is behind the array and empty.
		reader.index = reader.index + 1 if has_newline(line) else reader.end
	case .Generic:
		line = read_elements(reader)
	}
	return line, true
}

// A line behind the array is empty, because the bounds of an operation can come
// from the caller.
@(private = "file")
line_text :: #force_inline proc "contextless" (lines: rawptr, index: i32) -> string {
	lines := (^util.Pointer_Vector)(lines)
	if u64(index) >= u64(lines.v.len) {
		return ""
	}
	return string(cstring(util.pointers(lines)[index]))
}

@(private = "file")
has_newline :: #force_inline proc "contextless" (line: string) -> bool {
	return len(line) > 0 && line[len(line) - 1] == '\n'
}

@(private = "file")
without_newline :: #force_inline proc "contextless" (line: string) -> string {
	return line[:len(line) - 1] if has_newline(line) else line
}

@(private = "file")
append_text :: proc "contextless" (output: ^util.String_Buffer, text: string) {
	if len(text) > 0 {
		util.rz_strbuf_append_n(output, raw_data(text), c.size_t(len(text)))
	}
}

@(private = "file")
append_range :: proc "contextless" (output: ^util.String_Buffer, group: ^util.List, is_colored: bool) {
	first, last := (^Operation)(group.head.val), (^Operation)(group.tail.val)
	util.rz_strbuf_appendf(
		output,
		"%s@@ -%d,%d +%d,%d @@%s\n",
		cstring(COLOR_RANGE) if is_colored else "",
		c.int(first.a_beg + 1),
		c.int(last.a_end - first.a_beg),
		c.int(first.b_beg + 1),
		c.int(last.b_end - first.b_beg),
		cstring(util.COLOR_RESET_ALL) if is_colored else "",
	)
}

// How the lines of an operation are shown. All members are empty without colors,
// except for the prefix.
@(private = "file")
Style :: struct {
	prefix:     string,
	color:      string,
	// Background of the part of a line which was changed.
	background: string,
	reset:      string,
}

@(private = "file")
Change :: enum {
	Kept,
	Deleted,
	Inserted,
}

@(private = "file")
get_style :: proc "contextless" (change: Change, is_colored: bool) -> (style: Style) {
	switch change {
	case .Kept:
		style = {" ", "", "", util.COLOR_RESET_ALL}
	case .Deleted:
		style = {"-", "\x1b[91m", "\x1b[48;5;52m", util.COLOR_RESET_ALL}
	case .Inserted:
		style = {"+", "\x1b[92m", "\x1b[48;5;22m", util.COLOR_RESET_ALL}
	}
	if !is_colored {
		style = {
			prefix = style.prefix,
		}
	}
	return style
}

@(private = "file")
append_lines :: proc "contextless" (
	output: ^util.String_Buffer,
	diff: ^Diff,
	operation: ^Operation,
	side: Side,
	style: Style,
) {
	reader: Line_Reader
	line_reader_init(&reader, diff, operation, side)
	defer line_reader_fini(&reader)
	for line in next_line(&reader) {
		append_text(output, style.color)
		append_text(output, style.prefix)
		append_text(output, without_newline(line))
		append_text(output, style.reset)
		append_text(output, "\n")
	}
}

@(private = "file")
count_newlines :: proc "contextless" (lines: rawptr, begin, end: i32) -> i32 {
	if begin >= end {
		return 0
	}
	// Only the last line can be without a newline.
	return end - begin - 1 + i32(has_newline(line_text(lines, end - 1)))
}

// Returns the lengths of the common prefix and suffix of two lines without their
// newlines. ok is false if they have none.
@(private = "file")
common_parts :: proc "contextless" (a, b: string) -> (prefix, suffix: int, ok: bool) {
	if len(a) == 0 || len(b) == 0 || a[0] != b[0] && a[len(a) - 1] != b[len(b) - 1] {
		return 0, 0, false
	}
	prefix = common_prefix(transmute([]u8)(a), transmute([]u8)(b))
	size := min(len(a), len(b)) - prefix
	for suffix < size && a[len(a) - 1 - suffix] == b[len(b) - 1 - suffix] {
		suffix += 1
	}
	return prefix, suffix, true
}

// Appends the lines and highlights what is different from the line at the same
// position of the other side.
@(private = "file")
append_highlighted_lines :: proc "contextless" (
	output: ^util.String_Buffer,
	lines: rawptr,
	begin, end: i32,
	other_lines: rawptr,
	other_begin, other_end: i32,
	style: Style,
) {
	for index in begin ..< end {
		line := without_newline(line_text(lines, index))
		append_text(output, style.color)
		append_text(output, style.prefix)
		prefix, suffix: int
		is_similar: bool
		if other_index := other_begin + index - begin; other_index < other_end {
			prefix, suffix, is_similar = common_parts(line, without_newline(line_text(other_lines, other_index)))
		}
		if is_similar {
			append_text(output, line[:prefix])
			append_text(output, style.background)
			append_text(output, line[prefix:len(line) - suffix])
			append_text(output, COLOR_RESET_BACKGROUND)
			append_text(output, line[len(line) - suffix:])
		} else {
			append_text(output, line)
		}
		append_text(output, style.reset)
		append_text(output, "\n")
	}
}

@(private = "file")
append_replacement :: proc "contextless" (
	output: ^util.String_Buffer,
	diff: ^Diff,
	operation: ^Operation,
	is_colored: bool,
) {
	deleted, inserted := get_style(.Deleted, is_colored), get_style(.Inserted, is_colored)
	a_begin, a_end, b_begin, b_end := operation.a_beg, operation.a_end, operation.b_beg, operation.b_end
	if is_colored &&
	   diff.kind == .Lines &&
	   count_newlines(diff.a, a_begin, a_end) == count_newlines(diff.b, b_begin, b_end) {
		append_highlighted_lines(output, diff.a, a_begin, a_end, diff.b, b_begin, b_end, deleted)
		append_highlighted_lines(output, diff.b, b_begin, b_end, diff.a, a_begin, a_end, inserted)
		return
	}
	append_lines(output, diff, operation, .A, deleted)
	append_lines(output, diff, operation, .B, inserted)
}

@(export)
rz_diff_unified_text_grouped :: proc "c" (diff: ^Diff) -> ^util.List {
	if !util.precondition(diff != nil) {
		return nil
	}
	return rz_diff_opcodes_grouped_new(diff, CONTEXT_SIZE_BYTES if diff.kind == .Bytes else CONTEXT_SIZE)
}

@(export)
rz_diff_unified_text :: proc "c" (diff: ^Diff, from, to: cstring, show_time, color: c.bool) -> [^]u8 {
	if !util.precondition(diff != nil) {
		return nil
	}
	groups := rz_diff_unified_text_grouped(diff)
	if groups == nil {
		return nil
	}
	defer util.rz_list_free(groups)
	output := util.rz_strbuf_new(nil)
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_unified: cannot allocate sb\n")
		return nil
	}
	from := from if from != nil else "/original"
	to := to if to != nil else "/modified"
	if show_time {
		time := util.rz_time_date_now_to_string()
		shown := time if time != nil else ""
		util.rz_strbuf_appendf(output, "--- %s %s\n+++ %s %s\n", from, shown, to, shown)
		util.free(rawptr(time))
	} else {
		util.rz_strbuf_appendf(output, "--- %s\n+++ %s\n", from, to)
	}

	is_colored := bool(color)
	for group_node := groups.head; group_node != nil; group_node = group_node.next {
		group := (^util.List)(group_node.val)
		append_range(output, group, is_colored)
		for node := group.head; node != nil; node = node.next {
			operation := (^Operation)(node.val)
			switch operation.type {
			case .Delete:
				append_lines(output, diff, operation, .A, get_style(.Deleted, is_colored))
			case .Equal:
				append_lines(output, diff, operation, .A, get_style(.Kept, is_colored))
			case .Insert:
				append_lines(output, diff, operation, .B, get_style(.Inserted, is_colored))
			case .Replace, .Invalid:
				append_replacement(output, diff, operation, is_colored)
			}
		}
	}
	return util.rz_strbuf_drain(output)
}

// Returns the lines of the range of A or B, each one with a newline.
@(export)
rz_diff_op_stringify :: proc "c" (diff: ^Diff, operation: ^Operation, is_a: c.bool) -> [^]u8 {
	if !util.precondition(diff != nil && operation != nil) {
		return ([^]u8)(util.rz_str_dup(""))
	}
	output := util.rz_strbuf_new(nil)
	if output == nil {
		return nil
	}
	append_lines(output, diff, operation, .A if is_a else .B, {})
	return util.rz_strbuf_drain(output)
}

@(private = "file")
append_json_range :: proc "contextless" (json: ^util.Pj, key: cstring, begin, end: i32) {
	util.pj_ka(json, key)
	util.pj_N(json, i64(begin + 1))
	util.pj_N(json, i64(end - begin))
	util.pj_end(json)
}

@(private = "file")
append_json_lines :: proc "contextless" (
	json: ^util.Pj,
	diff: ^Diff,
	operation: ^Operation,
	side: Side,
	name: cstring,
) {
	reader: Line_Reader
	line_reader_init(&reader, diff, operation, side)
	defer line_reader_fini(&reader)
	for line in next_line(&reader) {
		util.pj_o(json)
		util.pj_ks(json, "op", name)
		// The line is followed by a NUL.
		util.pj_ks(json, "value", cstring(raw_data(line)))
		util.pj_end(json)
	}
}

@(export)
rz_diff_unified_json :: proc "c" (diff: ^Diff, from, to: cstring, show_time: c.bool) -> ^util.Pj {
	if !util.precondition(diff != nil) {
		return nil
	}
	groups := rz_diff_opcodes_grouped_new(diff, CONTEXT_SIZE)
	if groups == nil {
		return nil
	}
	defer util.rz_list_free(groups)
	json := util.pj_new()
	if json == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_unified: failed to allocate json\n")
		return nil
	}
	util.pj_o(json)
	if show_time {
		time := util.rz_time_date_now_to_string()
		if time == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_unified: failed to allocate timestamp\n")
			util.pj_free(json)
			return nil
		}
		util.pj_ks(json, "timestamp", time)
		util.free(rawptr(time))
	}
	util.pj_ks(json, "from", from if from != nil else "/original")
	util.pj_ks(json, "to", to if to != nil else "/modified")
	util.pj_ka(json, "diff")
	for group_node := groups.head; group_node != nil; group_node = group_node.next {
		group := (^util.List)(group_node.val)
		first, last := (^Operation)(group.head.val), (^Operation)(group.tail.val)
		util.pj_o(json)
		append_json_range(json, "from", first.a_beg, last.a_end)
		append_json_range(json, "to", first.b_beg, last.b_end)
		util.pj_ka(json, "ops")
		for node := group.head; node != nil; node = node.next {
			operation := (^Operation)(node.val)
			switch operation.type {
			case .Equal:
				append_json_lines(json, diff, operation, .A, "equal")
			case .Delete:
				append_json_lines(json, diff, operation, .A, "delete")
			case .Insert:
				append_json_lines(json, diff, operation, .B, "insert")
			case .Replace:
				append_json_lines(json, diff, operation, .A, "delete")
				append_json_lines(json, diff, operation, .B, "insert")
			case .Invalid:
			}
		}
		util.pj_end(json)
		util.pj_end(json)
	}
	util.pj_end(json)
	util.pj_end(json)
	return json
}
