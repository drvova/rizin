// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2019 Judge_Dredd <the.guard@mail.ru>
// SPDX-License-Identifier: LGPL-3.0-only

// The internal pager, which is used if the pager is "..". It replaces less.c
// and pager.c.
package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cons_hud_string :: proc(cons: ^Cons, text: cstring) -> cstring ---
	rz_line_readline :: proc(line: ^Line) -> cstring ---
	rz_line_set_prompt :: proc(line: ^Line, prompt: cstring) ---
}

@(private = "file")
HELP :: " u/space  - page up/down\n" +
	" jk       - line down/up\n" +
	" gG       - begin/end buffer\n" +
	" /        - search in buffer\n" +
	" _        - enter the hud mode\n" +
	" n/p      - next/prev search result\n" +
	" q        - quit\n" +
	" ?        - show this help\n" +
	"\n"

@(private = "file")
is_help_shown: bool

@(private = "file")
Page_Line :: struct {
	text:    cstring,
	// The elements are ^util.Regex_Match. nil before the first search.
	matches: ^util.Pointer_Vector,
}

// Split text at its newlines, which are replaced by NUL. There is at least one
// line, the last one is empty if the text ends with a newline.
@(private = "file")
split_lines :: proc "contextless" (text: [^]u8) -> []Page_Line {
	count := 1
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == '\n' {
			count += 1
		}
	}
	lines := ([^]Page_Line)(util.calloc(c.size_t(count), size_of(Page_Line)))
	if lines == nil {
		return nil
	}
	lines[0].text = cstring(text)
	used := 1
	for i := 0; used < count; i += 1 {
		if text[i] == '\n' {
			text[i] = 0
			lines[used].text = cstring(text[i + 1:])
			used += 1
		}
	}
	return lines[:count]
}

// Copy line to output with its matches highlighted.
@(private = "file")
color_line :: proc "contextless" (line: Page_Line, output: ^util.String_Pool) {
	util.rz_strpool_empty(output)
	text := ([^]u8)(line.text)
	offset: c.size_t
	matches := util.pointers(line.matches) if line.matches != nil else nil
	for element in matches {
		match := (^util.Regex_Match)(element)
		util.rz_strpool_memcat(output, text[offset:], c.int(match.start - offset))
		util.rz_strpool_memcat(output, raw_data(string(ANSI_INVERT)), len(ANSI_INVERT))
		copy := ([^]u8)(util.rz_str_ndup(text[match.start:], int(match.length)))
		if copy == nil {
			continue
		}
		// A color inside of the match would end the highlighting.
		length := util.rz_str_ansi_filter(copy, nil, nil, c.int(match.length))
		util.rz_strpool_memcat(output, copy, max(length, 0))
		util.rz_strpool_memcat(output, raw_data(string(ANSI_INVERT_RESET)), len(ANSI_INVERT_RESET))
		offset = match.start + match.length
		util.free(copy)
	}
	util.rz_strpool_append(output, cstring(text[offset:]))
}

@(private = "file")
print_page :: proc "contextless" (cons: ^Cons, lines: []Page_Line, width: c.int) {
	rz_cons_clear00(cons)
	output := util.rz_strpool_new(0)
	if output == nil {
		return
	}
	for line, i in lines {
		color_line(line, output)
		util.rz_strpool_ansi_chop(output, width)
		rz_cons_reset_colors(cons)
		rz_cons_strcat(cons, cstring(output.str))
		if i + 1 < len(lines) {
			rz_cons_newline(cons)
		}
	}
	util.rz_strpool_free(output)
	rz_cons_flush(cons)
}

@(private = "file")
has_match :: #force_inline proc "contextless" (line: Page_Line) -> bool {
	return line.matches != nil && line.matches.v.len > 0
}

// Returns the next line with a match, or from.
@(private = "file")
next_match :: proc "contextless" (lines: []Page_Line, from: c.int) -> c.int {
	for i := int(from) + 1; i < len(lines); i += 1 {
		if has_match(lines[i]) {
			return c.int(i)
		}
	}
	return from
}

// Returns the last line with a match before from, or from.
@(private = "file")
previous_match :: proc "contextless" (lines: []Page_Line, from: c.int) -> c.int {
	for i := from - 1; i >= 0; i -= 1 {
		if has_match(lines[i]) {
			return i
		}
	}
	return from
}

// Replace the matches of the last search. Returns whether there are any.
@(private = "file")
find_matches :: proc "contextless" (lines: []Page_Line, regex: rawptr) -> (found: bool) {
	for &line in lines {
		util.rz_pvector_free(line.matches)
		line.matches = util.rz_regex_match_all_not_grouped(regex, line.text, util.REGEX_ZERO_TERMINATED, 0, 0)
		found |= has_match(line)
	}
	return
}

// Show text in an interactive console until the user quits. A key of exit_keys
// also ends it, and is returned. Otherwise, the result is 0.
@(export)
rz_cons_less_str :: proc "c" (cons: ^Cons, text, exit_keys: cstring) -> c.int {
	if !util.precondition(cons != nil && len(text) > 0) {
		return 0
	}
	if !rz_cons_is_interactive(cons) {
		libc.fprintf(libc.stderr, "Internal less requires scr.interactive=true.\n")
		return 0
	}

	// text can be the output, which is dropped.
	original := util.rz_str_dup(text)
	defer util.free(rawptr(original))
	buffer := ([^]u8)(util.rz_str_dup(text))
	defer util.free(buffer)
	if original == nil || buffer == nil {
		return 0
	}
	lines := split_lines(buffer)
	if lines == nil {
		return 0
	}
	regex: rawptr
	defer {
		for line in lines {
			util.rz_pvector_free(line.matches)
		}
		util.free(raw_data(lines))
		util.rz_regex_free(regex)
	}

	rz_cons_set_raw(cons, true)
	rz_cons_show_cursor(cons, 0)
	rz_cons_reset(cons)
	count := c.int(len(lines))
	from: c.int
	loop: for {
		height: c.int
		width := rz_cons_get_size(cons, &height)
		to := min(count, from + height)
		from = max(min(from, count - 3), 0)
		print_page(cons, lines[from:max(from, to)], width)

		key := rz_cons_readchar(cons)
		if exit_keys != nil && libc.strchr(exit_keys, key) != nil {
			return key
		}
		switch rz_cons_arrow_to_hjkl(cons, key) {
		case '_':
			util.free(rawptr(rz_cons_hud_string(cons, original)))
		case '?':
			if !is_help_shown {
				is_help_shown = true
				rz_cons_less_str(cons, HELP, nil)
				is_help_shown = false
			}
		case 'u', 'K':
			from = max(from - height, 0)
		case ' ', 'J':
			from += height
		case 'g':
			from = 0
		case 'G':
			from = count - height
		case -1, '\x03', 'q':
			break loop
		case '\r', '\n', 'j':
			from += 1
		case 'k':
			from = max(from - 1, 0)
		case '/':
			rz_cons_reset_colors(cons)
			rz_line_set_prompt(cons.line, "/")
			pattern := rz_line_readline(cons.line)
			if pattern == nil {
				break
			}
			from = min(count - 1, from)
			// An empty pattern repeats the last search.
			if len(pattern) == 0 {
				from = next_match(lines, from)
				break
			}
			util.rz_regex_free(regex)
			regex = util.rz_regex_new(pattern, util.REGEX_EXTENDED | util.REGEX_MULTILINE, 0, nil)
			if regex != nil && find_matches(lines, regex) {
				from = next_match(lines, from)
			}
		case 'n':
			if regex != nil {
				from = next_match(lines, from)
			}
		case 'N', 'p':
			if regex != nil {
				from = previous_match(lines, from)
			}
		}
	}
	rz_cons_reset_colors(cons)
	rz_cons_set_raw(cons, false)
	rz_cons_show_cursor(cons, 1)
	return 0
}

// Show the output in the pager.
@(export)
rz_cons_less :: proc "c" (cons: ^Cons) {
	rz_cons_less_str(cons, cstring(cons.current.buffer), nil)
}
