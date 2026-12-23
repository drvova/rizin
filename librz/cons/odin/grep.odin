// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The filter of the output, see grep_parse.odin for its expressions
package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cons_hud_string :: proc(cons: ^Cons, text: cstring) -> cstring ---
	rz_cons_less_str :: proc(cons: ^Cons, text, exit_keys: cstring) -> c.int ---
	rz_cons_newline :: proc(cons: ^Cons) ---
	rz_cons_println :: proc(cons: ^Cons, text: cstring) ---
}

@(private = "file")
ESCAPE :: 0x1b

// Value of Grep.sort if the lines keep their order.
@(private = "file")
UNSORTED :: -1

@(private = "file")
grep_word :: #force_inline proc "contextless" (grep: ^Grep, i: c.int) -> cstring {
	return cstring(&grep.strings[i][0])
}

// Check if line ends with word, which must not be in an escape sequence.
@(private = "file")
ends_with_word :: proc "contextless" (line, word: cstring, ignore_case: bool) -> bool {
	line_length, word_length := util.strlen(line), util.strlen(word)
	if word_length > line_length {
		return false
	}
	tail := cstring(([^]u8)(line)[line_length - word_length:])
	difference := util.rz_str_casecmp(tail, word) if ignore_case else util.strcmp(tail, word)
	if difference != 0 {
		return false
	}
	escape := libc.strrchr(([^]u8)(line), ESCAPE)
	if escape == nil {
		return true
	}
	found := util.rz_strstr_ansi(cstring(escape), word, c.bool(ignore_case))
	return found != nil && uintptr(rawptr(found)) <= uintptr(rawptr(tail))
}

// Check if line has word where the expression wants it.
@(private = "file")
matches_word :: proc "contextless" (grep: ^Grep, line, word: cstring) -> bool {
	found := util.rz_strstr_ansi(line, word, grep.icase != 0)
	if found == nil {
		return false
	}
	if grep.begin == 0 {
		return grep.end == 0 || ends_with_word(line, word, grep.icase != 0)
	}
	if grep.end != 0 && util.strlen(found) != util.strlen(word) {
		return false
	}
	bytes := ([^]u8)(line)
	for i := int(uintptr(rawptr(found)) - uintptr(rawptr(line))) - 1; i >= 0; i -= 1 {
		if bytes[i] != ' ' && bytes[i] != '\t' {
			return false
		}
	}
	return true
}

@(private = "file")
matches_expression :: proc "contextless" (grep: ^Grep, line: cstring) -> bool {
	if grep.nstrings <= 0 {
		return true
	}
	if grep.amp != 0 {
		// All words must be anywhere in the line.
		for i in 0 ..< grep.nstrings {
			if util.rz_strstr_ansi(line, grep_word(grep, i), grep.icase != 0) == nil {
				return false
			}
		}
		return true
	}
	found := false
	for i := c.int(0); !found && i < grep.nstrings; i += 1 {
		found = matches_word(grep, line, grep_word(grep, i))
	}
	return found != (grep.neg != 0)
}

@(private = "file")
selects_columns :: proc "contextless" (cons: ^Cons, grep: ^Grep) -> bool {
	if grep.tokens_used == 0 {
		return false
	}
	switch grep.range_line {
	case GREP_ONE_LINE:
		return grep.line == cons.lines
	case GREP_LINE_RANGE:
		return cons.lines >= grep.f_line && cons.lines <= grep.l_line
	}
	return true
}

@(private = "file")
is_column_delimiter :: #force_inline proc "contextless" (character: u8) -> bool {
	switch character {
	case ' ', '|', ',', ';', '=', '\t':
		return true
	}
	return false
}

// Replace the line by its selected columns, which are separated by spaces. Returns
// the new length, or 0 if there are none.
@(private = "file")
keep_columns :: proc "contextless" (grep: ^Grep, line: []u8) -> int {
	used, position := 0, 0
	for is_selected in grep.tokens {
		for position < len(line) && is_column_delimiter(line[position]) {
			position += 1
		}
		if position >= len(line) {
			break
		}
		start := position
		for position < len(line) && !is_column_delimiter(line[position]) {
			position += 1
		}
		if is_selected == 0 {
			continue
		}
		if used > 0 {
			line[used] = ' '
			used += 1
		}
		// The columns never overtake the input.
		used += copy(line[used:], line[start:position])
	}
	return used
}

// Apply the words and columns of the filter to a line of length bytes, which can
// become shorter. Returns the new length, or 0 if the line does not match.
@(export)
rz_cons_grep_line :: proc "c" (cons: ^Cons, line: [^]u8, length: c.int) -> c.int {
	grep := &cons.current.grep
	size := int(length)
	text := util.str_new(line, c.size_t(size))
	if text == nil {
		return 0
	}
	defer util.free(text)
	if !matches_expression(grep, cstring(text)) {
		return 0
	}
	if !selects_columns(cons, grep) {
		return length
	}
	used := keep_columns(grep, text[:util.strlen(cstring(text))])
	if used == 0 {
		return 0
	}
	intrinsics.mem_zero(text[used:], size - used)
	if used < size {
		text[used] = ' '
	}
	intrinsics.mem_copy_non_overlapping(line, text, size)
	return c.int(used)
}

@(private = "file")
is_line_shown :: proc "contextless" (cons: ^Cons, grep: ^Grep) -> bool {
	switch grep.range_line {
	case GREP_ONE_LINE:
		return grep.line == cons.lines
	case GREP_LINE_RANGE:
		// A range which ends before it starts has no end.
		is_behind := grep.l_line >= grep.f_line && cons.lines >= grep.l_line
		return grep.f_line >= 0 && cons.lines >= grep.f_line && !is_behind
	}
	return true
}

// Negative numbers count from the last line of the text.
@(private = "file")
resolve_line_numbers :: proc "contextless" (grep: ^Grep, text: []u8) {
	is_one := grep.range_line == GREP_ONE_LINE && grep.line < 0
	is_range := grep.range_line == GREP_LINE_RANGE && (grep.f_line < 0 || grep.l_line <= 0)
	if !is_one && !is_range {
		return
	}
	total: c.int
	for character in text {
		total += c.int(character == '\n')
	}
	if is_one {
		grep.line += total
		return
	}
	if grep.f_line < 0 {
		grep.f_line += total
	}
	if grep.l_line <= 0 {
		grep.l_line += total
	}
}

// The filtered lines. They replace the text while it is read, because they are not
// longer than their input. Only highlighted lines need another buffer.
@(private = "file")
Grep_Output :: struct {
	grep:        ^Grep,
	text:        [^]u8,
	used:        int,
	highlighted: ^util.String_Buffer,
}

@(private = "file")
put_highlighted_line :: proc "contextless" (output: ^Grep_Output, line: []u8) {
	grep := output.grep
	text := util.str_new(raw_data(line), len(line))
	for i := c.int(0); text != nil && i < grep.nstrings; i += 1 {
		word := grep_word(grep, i)
		replacement: [len(ANSI_INVERT) + GREP_WORD_SIZE + len(ANSI_RESET)]u8
		used := copy(replacement[:], ANSI_INVERT)
		used += copy(replacement[used:], string(word))
		copy(replacement[used:], ANSI_RESET)
		if grep.icase != 0 {
			text = util.rz_str_replace_icase(text, word, cstring(&replacement[0]), 1, 1)
		} else {
			text = util.rz_str_replace(text, word, cstring(&replacement[0]), 1)
		}
	}
	if text != nil {
		util.rz_strbuf_append(output.highlighted, cstring(text))
		util.rz_strbuf_append(output.highlighted, "\n")
	}
	util.free(text)
}

@(private = "file")
put_line :: proc "contextless" (output: ^Grep_Output, line: []u8) {
	if output.highlighted != nil {
		put_highlighted_line(output, line)
		return
	}
	output.used += copy(output.text[output.used:][:len(line)], line)
	output.text[output.used] = '\n'
	output.used += 1
}

// A line which waits for being sorted. The text is stored behind it.
@(private = "file")
Sorted_Line :: struct {
	length: int,
	// Lines are compared by their numbers if both have one, and otherwise by the key,
	// which is the selected column or the whole line.
	key:    cstring,
	// The start of the number, or nil. It is evaluated by each comparison, because
	// that can print warnings.
	number: cstring,
}

@(private = "file")
sorted_line_text :: #force_inline proc "contextless" (line: ^Sorted_Line) -> [^]u8 {
	return ([^]u8)(line)[size_of(Sorted_Line):]
}

@(private = "file")
sorted_line_new :: proc "contextless" (text: []u8, column: c.int) -> ^Sorted_Line {
	size := len(text) + 1
	// The second copy is split into columns.
	line := (^Sorted_Line)(util.malloc(c.size_t(size_of(Sorted_Line) + 2 * size)))
	if line == nil {
		return nil
	}
	bytes := sorted_line_text(line)
	copy(bytes[:len(text)], text)
	bytes[len(text)] = 0
	start := util.rz_str_trim_head_ro(cstring(bytes))
	line.length = len(text)
	line.key = cstring(bytes)
	if column > 0 {
		words := bytes[size:]
		copy(words[:size], string(start))
		words[util.strlen(start)] = 0
		start = util.rz_str_word_get0(cstring(words), column) if util.rz_str_word_set0(words) > column else ""
		line.key = start
	}
	first := ([^]u8)(start)[0]
	line.number = start if first >= '0' && first <= '9' else nil
	return line
}

@(private = "file")
compare_lines :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Sorted_Line)(a), (^Sorted_Line)(b)
	if a.number != nil && b.number != nil {
		number_a, number_b := util.rz_num_get(nil, a.number), util.rz_num_get(nil, b.number)
		return c.int(number_a > number_b) - c.int(number_a < number_b)
	}
	return util.strcmp(a.key, b.key)
}

@(private = "file")
free_line :: proc "c" (line: rawptr) {
	util.free(line)
}

// Write the lines and release the list. Returns the number of lines.
@(private = "file")
put_lines :: proc "contextless" (output: ^Grep_Output, lines: ^util.List) -> c.int {
	if lines == nil {
		return 0
	}
	defer util.rz_list_free(lines)
	for node := lines.head; node != nil; node = node.next {
		line := (^Sorted_Line)(node.val)
		put_line(output, sorted_line_text(line)[:line.length])
	}
	return c.int(lines.length)
}

// Replace the buffer by its lines which match the expression.
@(private = "file")
filter_lines :: proc "contextless" (cons: ^Cons) {
	ctx := cons.current
	grep := &ctx.grep
	if ctx.buffer == nil {
		// buffer_sz can still be the size of a buffer that was released.
		ctx.buffer = ([^]u8)(util.calloc(1, 1))
		if ctx.buffer == nil {
			return
		}
		ctx.buffer_sz = 1
	}
	text := ctx.buffer[:int(util.rz_str_nlen(ctx.buffer, ctx.buffer_len))]
	total_length := len(text)
	resolve_line_numbers(grep, text)

	is_counter := grep.counter != 0
	is_sorted := !is_counter && grep.sort != UNSORTED
	// Without words also the empty lines are counted.
	keeps_empty_lines := grep.range_line != GREP_ALL_LINES && ([^]u8)(grep.str)[0] == 0
	output := Grep_Output {
		grep = grep,
		text = ctx.buffer,
	}
	if cons.grep_highlight && !is_counter {
		output.highlighted = util.rz_strbuf_new("")
	}
	sorted, unsorted: ^util.List
	if is_sorted {
		sorted, unsorted = util.rz_list_newf(free_line), util.rz_list_newf(free_line)
	}

	cons.lines = 0
	position := 0
	for position < len(text) {
		rest := text[position:]
		end := ([^]u8)(libc.memchr(raw_data(rest), '\n', len(rest)))
		if end == nil {
			break
		}
		line := rest[:int(uintptr(end) - uintptr(raw_data(rest)))]
		position += len(line) + 1
		if len(line) == 0 && !keeps_empty_lines {
			continue
		}
		end[0] = 0
		if !cons.grep_color {
			line = line[:util.rz_str_ansi_filter(raw_data(line), nil, nil, c.int(len(line)))]
		}
		if !matches_expression(grep, cstring(raw_data(line))) {
			line = {}
		} else if selects_columns(cons, grep) {
			line = line[:keep_columns(grep, line)]
		}
		if len(line) == 0 && !keeps_empty_lines {
			continue
		}
		if !is_counter && is_line_shown(cons, grep) {
			if is_sorted {
				util.rz_list_append(
					sorted if cons.lines >= grep.sort_row else unsorted,
					sorted_line_new(line, grep.sort),
				)
			} else {
				put_line(&output, line)
			}
		}
		cons.lines += 1
	}

	if is_counter {
		count := c.int(total_length) if grep.charCounter else cons.lines
		if cons.num != nil {
			cons.num.value = u64(cons.lines)
		}
		number: [16]u8
		output.used = int(libc.snprintf(&number[0], len(number), "%d\n", count))
		if c.size_t(output.used) >= ctx.buffer_sz {
			buffer := util.str_new(&number[0], c.size_t(output.used))
			if buffer == nil {
				return
			}
			util.free(ctx.buffer)
			ctx.buffer = buffer
			ctx.buffer_sz = c.size_t(output.used) + 1
		}
		copy(ctx.buffer[:output.used], number[:output.used])
	} else if is_sorted {
		grep.sorted_column = grep.sort
		util.rz_list_sort(sorted, compare_lines, nil)
		if grep.sort_invert {
			util.rz_list_reverse(sorted)
		}
		cons.lines = put_lines(&output, unsorted) + put_lines(&output, sorted)
	}
	if output.highlighted != nil {
		output.used = int(output.highlighted.length)
		if c.size_t(output.used) >= ctx.buffer_sz {
			util.free(ctx.buffer)
			ctx.buffer = util.rz_strbuf_drain(output.highlighted)
			ctx.buffer_sz = c.size_t(output.used) + 1
		} else {
			copy(ctx.buffer[:output.used], util.rz_strbuf_get(output.highlighted)[:output.used])
			util.rz_strbuf_free(output.highlighted)
		}
	}
	ctx.buffer_sz = max(ctx.buffer_sz, c.size_t(output.used) + 1)
	ctx.buffer[output.used] = 0
	ctx.buffer_len = c.size_t(output.used)
}

// Replace the buffer, which is then owned by the context.
@(private = "file")
set_buffer :: proc "contextless" (ctx: ^Context, text: [^]u8) {
	util.free(ctx.buffer)
	ctx.buffer = text
	ctx.buffer_len = util.strlen(cstring(text))
	ctx.buffer_sz = ctx.buffer_len + 1
}

@(private = "file")
zoom_buffer :: proc "contextless" (ctx: ^Context) {
	grep := &ctx.grep
	height := grep.zoomy if grep.zoomy != 0 else grep.zoom
	if text := util.rz_str_scale(cstring(ctx.buffer), grep.zoom * 2, height); text != nil {
		set_buffer(ctx, text)
	}
	grep.zoom = 0
	grep.zoomy = 0
}

@(private = "file")
filter_json_path :: proc "contextless" (cons: ^Cons) {
	ctx := cons.current
	grep := &ctx.grep
	if value := evaluate_json_path(cstring(ctx.buffer), grep.json_path); value != nil {
		set_buffer(ctx, value)
		rz_cons_newline(cons)
	} else {
		ctx.buffer_len = 0
		ctx.buffer[0] = 0
	}
	grep.json = 0
	util.free(rawptr(grep.json_path))
	grep.json_path = nil
}

@(private = "file")
indent_json :: proc "contextless" (cons: ^Cons) {
	ctx := cons.current
	grep := &ctx.grep
	source := ([^]u8)(util.rz_str_dup(cstring(ctx.buffer)))
	if source == nil {
		return
	}
	util.rz_str_ansi_filter(source, nil, nil, -1)
	text: [^]u8
	if grep.human {
		text = util.rz_print_json_human(cstring(source))
	} else {
		palette := util.Json_Palette {
			.False = ctx.pal.graph_false,
			.True  = ctx.pal.graph_true,
			.Key   = ctx.pal.num,
			.Value = ctx.pal.comment,
			.Reset = ANSI_RESET,
		}
		text = util.rz_print_json_indent(cstring(source), ctx.color_mode != 0, "  ", &palette)
	}
	util.free(source)
	if text == nil {
		return
	}
	set_buffer(ctx, text)
	grep.json = 0
	if grep.hud {
		grep.hud = false
		util.free(rawptr(rz_cons_hud_string(cons, cstring(ctx.buffer))))
	} else if grep.less != 0 {
		grep.less = 0
		rz_cons_less_str(cons, cstring(ctx.buffer), nil)
	}
}

@(private = "file")
browse_buffer :: proc "contextless" (cons: ^Cons) {
	ctx := cons.current
	mode := ctx.grep.less
	ctx.grep.less = 0
	if mode == GREP_HUD {
		if entry := rz_cons_hud_string(cons, cstring(ctx.buffer)); entry != nil {
			rz_cons_println(cons, entry)
			util.free(rawptr(entry))
		}
		return
	}
	rz_cons_less_str(cons, cstring(ctx.buffer), nil)
	ctx.buffer_len = 0
	util.free(ctx.buffer)
	ctx.buffer = nil
}

// Apply the filter of the current context to its buffer.
@(export)
rz_cons_grepbuf :: proc "c" (cons: ^Cons) {
	ctx := cons.current
	grep := &ctx.grep
	ctx.row = 0
	ctx.col = 0
	ctx.rowcol_calc_start = 0
	if cons.filter {
		ctx.buffer_len = 0
		util.free(ctx.buffer)
		ctx.buffer = nil
		return
	}
	if grep.json != 0 || grep.less != 0 || grep.zoom != 0 {
		if ctx.buffer_len == 0 || ctx.buffer == nil || ctx.buffer[0] == 0 {
			grep.json = 0
			grep.less = 0
			grep.hud = false
			grep.zoom = 0
			grep.zoomy = 0
			return
		}
	}
	switch {
	case grep.zoom != 0:
		zoom_buffer(ctx)
	case grep.json != 0 && grep.json_path != nil:
		filter_json_path(cons)
	case grep.json != 0:
		indent_json(cons)
	case grep.less != 0:
		browse_buffer(cons)
	case grep.str != nil:
		filter_lines(cons)
	}
}

// Set the filter to the expression and apply it.
@(export)
rz_cons_grep :: proc "c" (cons: ^Cons, expression: cstring) {
	parse_grep_expression(cons, expression)
	rz_cons_grepbuf(cons)
}
