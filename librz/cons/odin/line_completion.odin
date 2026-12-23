// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_cons_printf :: proc(cons: ^Cons, format: cstring, #c_vararg args: ..any) -> c.int ---
	rz_cons_get_size :: proc(cons: ^Cons, rows: ^c.int) -> c.int ---
}

@(private = "file")
CAPACITY_WARNING :: "WARNING: Maximum completion capacity reached, increase scr.maxtab"

@(private = "file")
OPTIONS_SEPARATOR :: 3

@(export)
rz_line_completion_init :: proc "c" (completion: ^Line_Completion, args_limit: c.size_t) {
	completion.run = nil
	completion.run_user = nil
	completion.args_limit = args_limit
	util.rz_pvector_init(&completion.args, util.free)
}

@(export)
rz_line_completion_fini :: proc "c" (completion: ^Line_Completion) {
	rz_line_completion_clear(completion)
}

// Add a copy of text. Options above the limit are dropped with one warning.
@(export)
rz_line_completion_push :: proc "c" (completion: ^Line_Completion, text: cstring) {
	if !util.precondition(completion != nil && text != nil) {
		return
	}
	if completion.quit {
		return
	}
	if completion.args.v.len >= completion.args_limit {
		completion.quit = true
		print_error_text(CAPACITY_WARNING)
		return
	}
	copy := util.rz_str_dup(text)
	if copy != nil {
		util.rz_vector_push(&completion.args.v, (^cstring)(rawptr(&copy)))
	}
}

@(export)
rz_line_completion_set :: proc "c" (completion: ^Line_Completion, argc: c.int, argv: [^]cstring) {
	if !util.precondition(completion != nil && argc >= 0) {
		return
	}
	rz_line_completion_clear(completion)
	if c.size_t(argc) > completion.args_limit {
		print_error_text(CAPACITY_WARNING)
	}
	count := min(c.size_t(argc), completion.args_limit)
	util.rz_vector_reserve(&completion.args.v, count)
	for text in argv[:count] {
		rz_line_completion_push(completion, text)
	}
}

@(export)
rz_line_completion_clear :: proc "c" (completion: ^Line_Completion) {
	if !util.precondition(completion != nil) {
		return
	}
	completion.quit = false
	util.rz_pvector_clear(&completion.args)
}

@(private = "file")
compare_options :: proc "c" (a, b: rawptr) -> c.int {
	return util.strcmp(cstring(a), cstring(b))
}

@(private = "file")
hash_option :: proc "c" (option: rawptr) -> u32 {
	return util.sdb_hash(cstring(option))
}

// Create a result without options, which replaces the bytes from start to end.
// The borrowed end_string is inserted after the option if it is the only one,
// nil stands for a space.
@(export)
rz_line_ns_completion_result_new :: proc "c" (start, end: c.size_t, end_string: cstring) -> ^Line_Ns_Completion_Result {
	result := (^Line_Ns_Completion_Result)(util.calloc(1, size_of(Line_Ns_Completion_Result)))
	if result == nil {
		return nil
	}
	util.rz_pvector_init(&result.options, util.free)
	options := util.HtPPOptions {
		compare = compare_options,
		hash    = hash_option,
	}
	// The options are copied.
	result.options_ht = util.ht_pp_new_opt((^util.HtPPOptions)(rawptr(&options)))
	result.start = start
	result.end = end
	result.end_string = end_string if end_string != nil else " "
	return result
}

@(export)
rz_line_ns_completion_result_free :: proc "c" (result: ^Line_Ns_Completion_Result) {
	if result == nil {
		return
	}
	util.ht_pp_free(result.options_ht)
	util.rz_pvector_fini(&result.options)
	util.free(result)
}

// Add a copy of option, unless the result has it already.
@(export)
rz_line_ns_completion_result_add :: proc "c" (result: ^Line_Ns_Completion_Result, option: cstring) {
	if util.ht_pp_find(result.options_ht, rawptr(option), nil) != nil {
		return
	}
	copy := util.rz_str_dup(option)
	util.rz_vector_push(&result.options.v, (^cstring)(rawptr(&copy)))
	util.ht_pp_insert(result.options_ht, rawptr(copy), rawptr(copy))
}

// Add option if it starts with the entered text.
@(export)
rz_line_ns_completion_result_propose :: proc "c" (
	result: ^Line_Ns_Completion_Result,
	option, entered: cstring,
	entered_length: c.size_t,
) {
	if libc.strncmp(option, entered, entered_length) == 0 {
		rz_line_ns_completion_result_add(result, option)
	}
}

@(private = "file")
option_at :: #force_inline proc "contextless" (options: ^util.Pointer_Vector, index: int) -> cstring {
	return cstring(util.pointers(options)[index])
}

// The stricter limit of start and end together with the length of the new text
// decides when a completion is refused.
@(private = "file")
replacement_fits :: proc "contextless" (line: ^Line, start, end, length: c.size_t) -> bool {
	used := c.size_t(line.buffer.length)
	limit := c.size_t(LINE_BUFFER_SIZE - 1)
	return(
		start <= end &&
		length >= end - start &&
		end <= used &&
		length < limit &&
		end < limit - length &&
		used - (end - start) + length < LINE_BUFFER_SIZE \
	)
}

// Replace the bytes from start to end and keep the cursor at the same distance
// from the end. The text is unchanged if the result is too long, or if text is
// shorter than the bytes it replaces.
@(private = "file")
complete_range :: proc "contextless" (line: ^Line, start, end: c.size_t, text: string) {
	if !replacement_fits(line, start, end, c.size_t(len(text))) {
		return
	}
	data := line_bytes(line)
	old := string(data[start:end])
	if old == text {
		return
	}
	index := line.buffer.index
	line_replace_text(line, int(start), int(end), text)
	line.buffer.index = index + c.int(len(text) - len(old))
}

// Shorten a common start of texts which ends inside of a character of text.
@(private = "file")
trim_common_length :: proc "contextless" (text: [^]u8, length: int) -> int {
	trimmed := length
	for trimmed > 0 && is_utf8_continuation(text[trimmed]) {
		trimmed -= 1
	}
	return trimmed
}

@(private = "file")
common_start :: proc "contextless" (options: []rawptr) -> string {
	reference := ([^]u8)(options[0])
	common := int(util.strlen(cstring(reference)))
	for option in options[1:] {
		text := ([^]u8)(option)
		same := 0
		for same < common && text[same] == reference[same] {
			same += 1
		}
		common = same
	}
	return string(reference[:trim_common_length(reference, common)])
}

// Print the options in columns.
@(private = "file")
print_options :: proc "contextless" (line: ^Line, options: []rawptr) {
	columns := c.int(f64(rz_cons_get_size(line.cons, nil)) * 0.82)
	width: c.int = 10
	for option in options {
		width = max(width, OPTIONS_SEPARATOR + c.int(util.strlen(cstring(option))))
		if width > columns >> 1 {
			width = columns >> 1
			break
		}
	}
	used: c.size_t
	for option in options {
		if used + c.size_t(width) > c.size_t(columns) {
			rz_cons_printf(line.cons, "\n")
			used = 0
		}
		rz_cons_printf(line.cons, "%-*s   ", width - OPTIONS_SEPARATOR, cstring(option))
		used += c.size_t(max(c.int(util.strlen(cstring(option))), width) + OPTIONS_SEPARATOR)
	}
	rz_cons_printf(line.cons, "\n")
}

@(private = "file")
print_text_and_options :: proc "contextless" (line: ^Line, options: []rawptr) {
	rz_cons_printf(line.cons, "%s%s\n", line.prompt, cstring(line_bytes(line)))
	print_options(line, options)
}

@(private = "file")
autocomplete_range :: proc "contextless" (line: ^Line) {
	completion := &line.ns_completion
	result := completion.run(&line.buffer, line.prompt_type, completion.run_user)
	if result == nil {
		return
	}
	line_undo_group_begin(line)
	options := util.pointers(&result.options)
	switch len(options) {
	case 0:
	case 1:
		is_at_end := line.buffer.length == line.buffer.index
		complete_range(line, result.start, result.end, string(cstring(options[0])))
		if is_at_end && result.end_string != nil {
			end := c.size_t(line.buffer.length)
			complete_range(line, end, end, string(result.end_string))
		}
	case:
		complete_range(line, result.start, result.end, common_start(options))
		print_text_and_options(line, options)
	}
	line_undo_group_end(line)
	rz_line_ns_completion_result_free(result)
}

// Start of the argument before the cursor.
@(private = "file")
argument_start :: proc "contextless" (line: ^Line, is_option: bool) -> int {
	text := cstring(line_bytes(line))
	separators := [2]i8{'=' if is_option else ' ', '@'}
	for separator in separators {
		found := util.rz_sub_str_lchr(text, 0, line.buffer.index, separator)
		if found != nil {
			return int(uintptr(rawptr(found)) - uintptr(rawptr(text))) + 1
		}
	}
	return 0
}

// Replace the word around the cursor with the only option.
@(private = "file")
insert_option :: proc "contextless" (line: ^Line, start: int, option: string) {
	data := line_bytes(line)
	length := int(line.buffer.length)
	tail := int(line.buffer.index)
	for tail < length && data[tail] != ' ' {
		tail += 1
	}
	if tail == length {
		// Without another word, the rest behind the cursor is kept.
		tail = int(line.buffer.index)
	}
	tail_length := length - tail
	if start + len(option) + 1 + tail_length >= LINE_BUFFER_SIZE {
		return
	}
	end := start + len(option)
	if tail_length > 0 {
		needs_space := data[tail] != ' '
		intrinsics.mem_copy(data[end + int(needs_space):], data[tail:], tail_length)
		if needs_space {
			data[end] = ' '
			end += 1
		}
		end += tail_length
	} else if len(option) == 0 || option[len(option) - 1] != '/' {
		data[end] = ' '
		end += 1
	}
	intrinsics.mem_copy(data[start:], raw_data(option), len(option))
	data[end] = 0
	line.buffer.length = c.int(end)
	line.buffer.index = c.int(end)
}

// Replace the argument before the cursor with the text all options start with.
@(private = "file")
insert_common_start :: proc "contextless" (line: ^Line, start: int, options: []rawptr) {
	data := line_bytes(line)
	index := int(line.buffer.index)
	tail_length := int(line.buffer.length) - index
	common := common_start(options)
	if start + len(common) + tail_length >= LINE_BUFFER_SIZE {
		return
	}
	end := start + len(common)
	intrinsics.mem_copy(data[end:], data[index:], tail_length)
	intrinsics.mem_copy(data[start:], raw_data(common), len(common))
	data[end + tail_length] = 0
	line.buffer.length = c.int(end + tail_length)
	line.buffer.index = c.int(end)
}

// Complete the text at the cursor with the options of the callback, and print
// them if there is more than one.
@(export)
rz_line_autocomplete :: proc "c" (line: ^Line) {
	if !util.precondition(line != nil) {
		return
	}
	if line.ns_completion.run != nil {
		autocomplete_range(line)
		return
	}

	completion := &line.completion
	options: []rawptr
	if completion.run != nil {
		completion.opt = false
		completion.run(completion, &line.buffer, line.prompt_type, completion.run_user)
		options = util.pointers(&completion.args)
	}
	if line.sel_widget != nil && !line.sel_widget.complete_common {
		line_selection_update(line)
		return
	}

	data := line_bytes(line)
	old: [LINE_BUFFER_SIZE]u8 = ---
	old_length := int(line.buffer.length)
	intrinsics.mem_copy_non_overlapping(&old, data, old_length)
	start := argument_start(line, completion.run != nil && bool(completion.opt))
	if len(options) == 1 {
		insert_option(line, start, string(cstring(options[0])))
	} else if len(options) > 1 && data[start] != 0 {
		insert_common_start(line, start, options)
	}
	if string(old[:old_length]) != string(line_text(line)) {
		line_undo_add(line, 0, string(old[:old_length]), string(line_text(line)))
	}

	if line.prompt_type != .Default || line.cons.show_autocomplete_widget {
		line_selection_update(line)
		if line.sel_widget != nil {
			line.sel_widget.complete_common = false
		}
		return
	}
	if len(options) > 1 && line.echo != 0 {
		print_text_and_options(line, options)
	}
}
