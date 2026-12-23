// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The expressions behind '~' in a command
package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cons_cmd_help :: proc(cons: ^Cons, help: [^]cstring, use_color: c.bool) ---
}

// Longest expression with its NUL.
@(private = "file")
EXPRESSION_SIZE :: 4096

// Values of Grep.less.
GREP_LESS :: 1
GREP_HUD :: 2

// Values of Grep.range_line.
GREP_ONE_LINE :: 0
GREP_LINE_RANGE :: 1
GREP_ALL_LINES :: 2

// Triples of an item, its argument and its description.
@(private = "file")
Help :: struct {
	lines: [108]cstring,
	end:   cstring,
}

@(private = "file", rodata)
grep_help := Help {
	lines = {
		"Usage: [command]~[modifier][word,word][endmodifier][[column]][:line]\nmodifier:",
		"", "",
		" &", "", "all words must match to grep the line",
		" $[n]", "", "sort numerically / alphabetically the Nth column",
		" $!", "", "sort in inverse order",
		" ,", "", "token to define another keyword",
		" +", "", "case insensitive grep (grep -i)",
		" ^", "", "words must be placed at the beginning of line, after whitespace if any",
		" <", "", "perform zoom operation on the buffer",
		" !", "", "negate grep",
		" ?", "", "count number of matching lines",
		" ?.", "", "count number chars",
		" ??", "", "show this help message",
		" :s..e", "", "show lines s-e",
		" ..", "", "internal 'less'",
		" ...", "", "internal 'hud' (like V_)",
		" {:", "", "human friendly indentation (yes, it's a smiley)",
		" {:..", "", "less the output of {:",
		" {:...", "", "hud the output of {:",
		" {}", "", "json indentation",
		" {}..", "", "less json indentation",
		" {}...", "", "hud json indentation",
		" {path}", "", "json path grep (e.g. {[0].key} or {.[]\\|{k1,k2}})",
		"endmodifier:", "", "",
		" $", "", "words must be placed at the end of line",
		"column:", "", "",
		" [n]", "", "show only column n",
		" [n-m]", "", "show column n to m",
		" [n-]", "", "show all columns starting from column n",
		" [i,j,k]", "", "show the columns i, j and k",
		"Examples:", "", "",
		" i~:0", "", "show first line of 'i' output",
		" i~:-2", "", "show the second to last line of 'i' output",
		" i~:0..3", "", "show first three lines of 'i' output",
		" pd~mov", "", "disasm and grep for mov",
		" pi~[0]", "", "show only opcode",
		" i~0x400$", "", "show lines ending with 0x400",
	},
}

@(export)
rz_cons_grep_help :: proc "c" (cons: ^Cons) {
	rz_cons_cmd_help(cons, &grep_help.lines[0], true)
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

@(private = "file")
has_prefix :: #force_inline proc "contextless" (text: [^]u8, prefix: cstring) -> bool {
	return libc.strncmp(cstring(text), prefix, util.strlen(prefix)) == 0
}

// Delete the first byte of text.
@(private = "file")
remove_first :: #force_inline proc "contextless" (text: [^]u8) {
	intrinsics.mem_copy(text, text[1:], int(util.strlen(cstring(text))))
}

// Find character and remove the backslashes in front of the escaped ones before it.
@(private = "file")
find_unescaped :: proc "contextless" (text: [^]u8, character: u8) -> [^]u8 {
	rest := text
	for {
		found := libc.strchr(cstring(rest), c.int(character))
		if found == nil {
			return nil
		}
		offset := int(uintptr(found) - uintptr(rest))
		if offset == 0 || rest[offset - 1] != '\\' {
			return found
		}
		remove_first(rest[offset - 1:])
		rest = rest[offset:]
	}
}

// Returns the path of "{path}", or nil if the closing brace is missing.
@(private = "file")
json_path_dup :: proc "contextless" (expression: [^]u8) -> cstring {
	content := expression[1:]
	end := libc.strrchr(content, '}')
	if end == nil {
		return nil
	}
	return util.rz_str_ndup(content, int(uintptr(end) - uintptr(content)))
}

// Handle "{:", "{}" and "{path}". Returns whether more can follow.
@(private = "file")
parse_json_modifier :: proc "contextless" (grep: ^Grep, text: [^]u8) -> bool {
	switch text[1] {
	case ':', '}':
		if text[1] == ':' {
			grep.human = true
		}
		grep.json = 1
		if has_prefix(text[2:], "...") {
			grep.hud = true
		} else if has_prefix(text[2:], "..") {
			grep.less = GREP_LESS
		}
		return true
	}
	if path := json_path_dup(text); path != nil {
		util.free(rawptr(grep.json_path))
		grep.json_path = path
		grep.json = 1
	}
	return false
}

// Handle the characters before the words. Returns the words, or nil if the
// expression is complete without them.
@(private = "file")
parse_modifiers :: proc "contextless" (cons: ^Cons, expression: [^]u8) -> [^]u8 {
	grep := &cons.current.grep
	text := expression
	for text[0] != 0 {
		switch text[0] {
		case '.':
			if text[1] == '.' {
				grep.less = GREP_HUD if text[2] == '.' else GREP_LESS
				return nil
			}
			text = text[1:]
		case '{':
			if !parse_json_modifier(grep, text) {
				return nil
			}
			text = text[1:]
		case '$':
			text = text[1:]
			grep.sort_invert = text[0] == '!'
			if grep.sort_invert {
				text = text[1:]
			}
			grep.sort = libc.atoi(cstring(text))
			for is_digit(text[0]) {
				text = text[1:]
			}
			if text[0] == ':' {
				end: [^]u8
				grep.sort_row = c.int(libc.strtol(cstring(text[1:]), &end, 10))
				text = end
			}
		case '&':
			grep.amp = 1
			text = text[1:]
		case '<':
			text = text[1:]
			grep.zoom = libc.atoi(cstring(text))
		case '+':
			// Later it is a part of the words.
			if text != expression {
				return text
			}
			grep.icase = c.int(grep.icase == 0)
			text = text[1:]
		case '^':
			grep.begin = 1
			text = text[1:]
		case '!':
			grep.neg = 1
			text = text[1:]
		case '?':
			grep.counter = 1
			text = text[1:]
			switch text[0] {
			case '.':
				grep.charCounter = true
				text = text[1:]
			case '?':
				cons.filter = true
				rz_cons_grep_help(cons)
				return nil
			}
		case:
			return text
		}
	}
	return text
}

@(private = "file")
Column_Parser :: struct {
	first, last: u64,
	is_range:    bool,
	has_number:  bool,
}

// Select the columns of the list in brackets, for example "2,4-6]". It ends with
// the bracket.
@(private = "file")
parse_columns :: proc "contextless" (cons: ^Cons, list: [^]u8) {
	UNKNOWN :: max(u64)
	grep := &cons.current.grep
	parser := Column_Parser {
		first = UNKNOWN,
		last  = UNKNOWN,
	}
	for i := 0; list[i] != 0; i += 1 {
		switch list[i] {
		case '-':
			parser.is_range = true
			parser.has_number = false
			parser.last = UNKNOWN
		case ',', ']':
			for ; parser.first <= parser.last; parser.first += 1 {
				if parser.first >= GREP_TOKENS {
					// Only the last item can be too large, like the one of "[2-]".
					if list[i + 1] != 0 {
						grep.tokens = {}
						grep.tokens_used = 0
						return
					}
					break
				}
				grep.tokens[parser.first] = 1
				grep.tokens_used = 1
			}
			parser.is_range = false
			parser.has_number = false
		case:
			if parser.has_number {
				continue
			}
			number := util.rz_num_get_leading(cons.num, cstring(list[i:]), nil)
			if !parser.is_range {
				parser.first = number
				parser.last = number
			} else if number != 0 || list[i] == '0' {
				parser.last = number
			}
			parser.has_number = true
		}
	}
}

// Parse the lines behind a colon, for example "3" or "2..-1". text is changed.
@(private = "file")
parse_lines :: proc "contextless" (cons: ^Cons, text: [^]u8) {
	grep := &cons.current.grep
	number_or_zero :: proc "contextless" (cons: ^Cons, text: [^]u8) -> c.int {
		return c.int(util.rz_num_get_leading(cons.num, cstring(text), nil)) if text[0] != 0 else 0
	}
	separator := ([^]u8)(util.strstr(cstring(text), ".."))
	if separator == nil {
		grep.range_line = GREP_ONE_LINE
		grep.line = number_or_zero(cons, text)
		return
	}
	separator[0] = 0
	grep.range_line = GREP_LINE_RANGE
	grep.f_line = number_or_zero(cons, text)
	grep.l_line = number_or_zero(cons, separator[2:])
}

@(private = "file")
add_words :: proc "contextless" (grep: ^Grep, text: string) {
	if len(text) == 0 {
		// It matches every line.
		if grep.nstrings < GREP_WORDS {
			grep.nstrings += 1
		}
		grep.strings[0][0] = 0
		return
	}
	start := 0
	for i in 0 ..= len(text) {
		if i < len(text) && text[i] != ',' {
			continue
		}
		word := text[start:i]
		start = i + 1
		if len(word) == 0 {
			continue
		}
		if len(word) >= GREP_WORD_SIZE - 1 {
			libc.fprintf(libc.stderr, "grep string too long\n")
			continue
		}
		if grep.nstrings >= GREP_WORDS {
			libc.fprintf(libc.stderr, "too many grep strings\n")
			return
		}
		output := &grep.strings[grep.nstrings]
		output[copy(output[:], word)] = 0
		grep.nstrings += 1
	}
}

// Set the filter of the current context to an expression without its '~'.
@(private)
parse_grep_expression :: proc "contextless" (cons: ^Cons, expression: cstring) {
	if expression == nil || ([^]u8)(expression)[0] == 0 {
		return
	}
	grep := &cons.current.grep
	grep.sorted_column = 0
	grep.icase = cons.grep_icase
	if cons.grep_icase == SEARCH_CASE_SMART {
		grep.icase = SEARCH_CASE_INSENSITIVE
		for character in string(expression) {
			if character >= 'A' && character <= 'Z' {
				grep.icase = SEARCH_CASE_SENSITIVE
				break
			}
		}
	}
	text := parse_modifiers(cons, ([^]u8)(expression))
	if text == nil {
		return
	}

	length := int(util.strlen(cstring(text)))
	if length > EXPRESSION_SIZE {
		libc.fprintf(libc.stderr, "rz_cons_grep: too long!\n")
		return
	}
	if length > 1 && text[length - 1] == '?' {
		grep.counter = 1
		length -= 1
	}
	storage: [EXPRESSION_SIZE]u8 = ---
	length = min(length, len(storage) - 1)
	intrinsics.mem_copy_non_overlapping(&storage[0], text, length)
	storage[length] = 0
	words := ([^]u8)(&storage[0])

	columns := libc.strchr(cstring(words), '[')
	columns_end := libc.strchr(cstring(words), ']')
	has_columns := columns != nil && columns_end != nil
	if has_columns && uintptr(columns) < uintptr(columns_end) {
		next := columns_end[1]
		columns_end[1] = 0
		parse_columns(cons, columns[1:])
		columns_end[1] = next
	}

	lines := find_unescaped(words, ':')
	if has_columns {
		// Removing backslashes has moved the text behind them.
		columns = libc.strchr(cstring(words), '[')
	}
	grep.range_line = GREP_ALL_LINES
	if lines != nil && (is_digit(lines[1]) || lines[1] == '-' || lines[1] == '.') {
		parse_lines(cons, lines[1:])
		lines[0] = 0
	}
	if has_columns {
		columns[0] = 0
	}

	length = int(util.strlen(cstring(words)))
	if length > 1 && words[length - 1] == '$' && words[length - 2] != '\\' {
		grep.end = 1
		length -= 1
		words[length] = 0
	}
	util.free(rawptr(grep.str))
	grep.str = util.rz_str_dup(cstring(words))
	add_words(grep, string(words[:length]))
}

// Returns the next '~' that is neither quoted nor escaped, and removes the
// backslashes in front of the escaped ones before it.
@(private = "file")
find_twiddle :: proc "contextless" (command: [^]u8, quotes: cstring) -> [^]u8 {
	rest := command
	for {
		found := ([^]u8)(util.rz_str_firstbut(cstring(rest), '~', quotes))
		if found == nil {
			return nil
		}
		offset := int(uintptr(found) - uintptr(rest))
		if offset == 0 || rest[offset - 1] != '\\' {
			return found
		}
		remove_first(rest[offset - 1:])
		rest = rest[offset:]
		if rest[0] == 0 {
			return nil
		}
	}
}

// Cut the filters from the command and return them as one expression, or nil if
// there is none. For example "~a~b~c~?" becomes "?&a,b,c". The caller must free it.
@(private = "file")
cut_filters :: proc "contextless" (command: [^]u8, quotes: cstring) -> [^]u8 {
	filter := find_twiddle(command, quotes)
	if filter == nil {
		return nil
	}
	length := int(util.strlen(cstring(filter)))
	is_counter := length > 4 && filter[length - 2] == '~' && filter[length - 1] == '?' && filter[length - 3] != '\\'
	if is_counter {
		length -= 2
		filter[length] = 0
	}
	filter[0] = 0
	filter = filter[1:]

	is_joined := false
	rest := filter
	for {
		next := find_twiddle(rest, quotes)
		if next == nil {
			break
		}
		next[0] = ','
		rest = next[1:]
		is_joined = true
	}
	return ([^]u8)(
		util.rz_str_newf("%s%s%s", cstring("?" if is_counter else ""), cstring("&" if is_joined else ""), cstring(filter)),
	)
}

// Cut the filter from the command and use it for the next output. No twiddles are
// found between two characters of quotes.
@(export)
rz_cons_grep_parsecmd :: proc "c" (cons: ^Cons, command: [^]u8, quotes: cstring) {
	if !util.precondition(cons != nil && command != nil && quotes != nil) {
		return
	}
	expression := cut_filters(command, quotes)
	if expression == nil {
		return
	}
	defer util.free(expression)
	util.rz_str_trim(command)
	parse_grep_expression(cons, cstring(expression))
}

// Cut the filter from the command and return it for rz_cons_grep_process(), or nil
// if there is none.
@(export)
rz_cons_grep_strip :: proc "c" (command: [^]u8, quotes: cstring) -> [^]u8 {
	if command == nil {
		return nil
	}
	expression := cut_filters(command, quotes)
	util.rz_str_trim(command)
	return expression
}

// Use the expression, which is consumed, for the next output.
@(export)
rz_cons_grep_process :: proc "c" (cons: ^Cons, expression: [^]u8) {
	if expression == nil {
		return
	}
	defer util.free(expression)
	util.rz_str_trim_tail(expression)
	parse_grep_expression(cons, cstring(expression))
}
