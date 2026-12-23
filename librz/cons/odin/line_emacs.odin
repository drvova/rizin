// SPDX-FileCopyrightText: 2026 Ehab-24 <ehabs1775@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of the emacs mode which change the case of words.
package rz_cons

import "core:c"
import util "rz:util/odin"

// core:c/libc declares the result as int instead of c.int.
@(private = "file", default_calling_convention = "c")
foreign {
	iswalnum :: proc(character: u32) -> c.int ---
	iswalpha :: proc(character: u32) -> c.int ---
}

EMACS_DEFAULT_OPTIONS :: Emacs_Modify_Options {
	move_cursor = true,
}

@(private = "file")
INVALID_CODE_POINT :: util.LAST_CODE_POINT + 1

// Decode the first character of text. An invalid byte is one character.
@(private = "file")
decode :: proc "contextless" (text: []u8) -> (character: util.Code_Point, size: int) {
	size = int(util.rz_utf8_decode(raw_data(text), c.size_t(len(text)), (^util.Code_Point)(rawptr(&character)), false))
	if size == 0 {
		return INVALID_CODE_POINT, 1
	}
	return
}

// Offset of the first character at or behind offset which is part of a word, or
// which is not part of one. The length of text if there is none.
@(private = "file")
find :: proc "contextless" (text: []u8, offset: int, in_word: bool) -> int {
	found := offset
	for found < len(text) {
		character, size := decode(text[found:])
		if (iswalnum(character) != 0) == in_word {
			break
		}
		found += size
	}
	return found
}

@(private = "file")
append_word :: proc "contextless" (output: ^util.String_Buffer, word: []u8, operation: Emacs_Modify_Operation) {
	to_capitalize := operation == .Capitalize
	for i := 0; i < len(word); {
		character, size := decode(word[i:])
		mapping: util.Unicode_Case_Mapping
		switch {
		case to_capitalize:
			// Everything before the first letter is kept.
			if iswalpha(character) != 0 {
				mapping = util.rz_unicode_code_point_find_upper(character)
				to_capitalize = false
			}
		case operation == .To_Upper:
			mapping = util.rz_unicode_code_point_find_upper(character)
		case:
			mapping = util.rz_unicode_code_point_find_lower(character)
		}
		if mapping.values[0] == 0 {
			util.rz_strbuf_append_n(output, raw_data(word[i:]), c.size_t(size))
		}
		for value in mapping.values {
			if value == 0 {
				break
			}
			encoded: [4]u8 = ---
			length := util.rz_utf8_encode(raw_data(&encoded), value)
			util.rz_strbuf_append_n(output, raw_data(&encoded), length)
		}
		i += size
	}
}

// Change the case of the words at and behind the cursor as one action for undo.
// The length of the text can change, because some characters have a longer or
// shorter form in the other case. The text does not change if it gets too long.
line_change_case :: proc "contextless" (line: ^Line, options: Emacs_Modify_Options) {
	text := line_text(line)
	start := find(text, int(line.buffer.index), true)
	end := start
	output: util.String_Buffer
	util.rz_strbuf_init(&output)
	for i: c.size_t = 0; i < (options.word_count if options.word_count_provided else 1); i += 1 {
		word := find(text, end, true)
		if word >= len(text) {
			break
		}
		util.rz_strbuf_append_n(&output, raw_data(text[end:]), c.size_t(word - end))
		end = find(text, word, false)
		append_word(&output, text[word:end], options.op)
	}
	if end > start {
		changed := string(cstring(util.rz_strbuf_get(&output)))
		if line_replace_text(line, start, end, changed) && options.move_cursor {
			line.buffer.index = c.int(start + len(changed))
		}
	}
	util.rz_strbuf_fini(&output)
}
