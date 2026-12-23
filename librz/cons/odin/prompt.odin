// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_line_set_prompt :: proc(line: ^Line, prompt: cstring) ---
}

// Read a line with another prompt. text is shown in the prompt, or nil. Returns
// nil for an empty line, otherwise a string which has to be freed.
@(export)
rz_cons_prompt :: proc "c" (cons: ^Cons, prompt, text: cstring) -> cstring {
	if !util.precondition(cons != nil && prompt != nil) {
		return nil
	}
	line := cons.line
	previous := util.rz_str_dup(line.prompt)
	rz_cons_show_cursor(cons, 1)
	contents := util.rz_str_dup(text) if len(text) > 0 else nil
	util.free(rawptr(line.contents))
	line.contents = contents
	rz_line_set_prompt(line, prompt)

	input: [1024]u8 = ---
	input[0] = 0
	length := rz_cons_fgets(cons, raw_data(input[:]), len(input), 0, nil)
	result: cstring
	if length >= 0 && input[0] != 0 {
		result = util.rz_str_dup(cstring(raw_data(input[:])))
	}
	rz_line_set_prompt(line, previous)
	util.free(rawptr(previous))
	util.free(rawptr(line.contents))
	line.contents = nil
	return result
}
