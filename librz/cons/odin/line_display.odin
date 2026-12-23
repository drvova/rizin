// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_cons_get_size :: proc(cons: ^Cons, rows: ^c.int) -> c.int ---
	rz_cons_gotoxy :: proc(cons: ^Cons, x, y: c.int) ---
	rz_cons_flush :: proc(cons: ^Cons) ---
	rz_cons_clear_line :: proc(cons: ^Cons, stream: ^libc.FILE) ---
}

@(private = "file")
print_bytes :: #force_inline proc "contextless" (bytes: []u8) {
	libc.fwrite(raw_data(bytes), 1, c.size_t(len(bytes)), libc.stdout)
}

// Print the prompt and the text, and place the cursor. If the cursor does not
// fit on the line, only the text before it is shown.
line_print_prompt :: proc "contextless" (line: ^Line) {
	cons := line.cons
	columns := int(rz_cons_get_size(cons, nil)) - 2
	width := max(1, columns - int(util.rz_str_ansi_len(line.prompt)) - 2)
	if cons.line.prompt_type == .Offset {
		rz_cons_gotoxy(cons, 0, cons.rows)
		rz_cons_flush(cons)
	}
	rz_cons_clear_line(cons, libc.stdout)
	if cons.current.color_mode > 0 {
		libc.printf("\r%s%s", cstring(ANSI_RESET), line.prompt)
	} else {
		libc.printf("\r%s", line.prompt)
	}
	text := line_text(line)
	index := int(line.buffer.index)
	print_bytes(text[:min(width, len(text))])
	libc.printf("\r%s", line.prompt)
	first := 0
	if index > width {
		libc.printf("< ")
		first = index - width
	}
	print_bytes(text[first:index])
	libc.fflush(libc.stdout)
}

// Print the state of the search in the history instead of the prompt.
line_print_search :: proc "contextless" (line: ^Line, is_reverse: bool, found: cstring) {
	name: cstring = "reverse-i-search" if is_reverse else "forward-i-search"
	libc.printf("\r (%s (%s)): %s\r", name, cstring(line_bytes(line)), found)
}
