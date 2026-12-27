// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: jumps to an offset or a difference in the visual mode.
package rz_main

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Changes the addresses, which are some of those of the view, to an offset which the user
// types, or by it if it has a sign. Ignores everything which is not a number.
prompt_hex_offset :: proc "contextless" (view: ^Hex_View, addresses: []u64) {
	input: [1024]u8
	terminal := view.cons
	cons.rz_cons_gotoxy(terminal, 0, view.height)
	cons.rz_cons_clear_line(terminal, libc.stdout)
	cons.rz_cons_printf(
		terminal,
		util.COLOR_RESET_ALL +
		" you can input an absolute offset or a relative offset by adding the prefix + or -\n" +
		" offset ",
	)
	cons.rz_line_set_prompt(terminal.line, ":> ")
	cons.rz_cons_flush(terminal)
	cons.rz_cons_fgets(terminal, &input[0], len(input), 0, nil)

	text := ([^]u8)(util.rz_str_trim_head_ro(cstring(&input[0])))
	switch sign := text[0]; sign {
	case '+', '-':
		distance := u64(parse_i64(cstring(text[1:])))
		for &address in addresses {
			address += distance if sign == '+' else -distance
		}
	case '0' ..= '9':
		offset := u64(parse_i64(cstring(text)))
		for &address in addresses {
			address = offset
		}
	}
}

// Fills the buffers from the addresses. count is the number of bytes which both files have
// there, or 0.
@(private = "file")
read_both :: proc "contextless" (view: ^Hex_View, addresses: [2]u64, length: int) -> (count: int) {
	count = length
	for file, i in view.files {
		read := io.rz_io_pread_at(file.io, addresses[i], raw_data(view.buffers[i]), c.size_t(length))
		count = min(count, max(int(read), 0))
	}
	return
}

@(private = "file")
is_equal :: proc "contextless" (view: ^Hex_View, start, length: int) -> bool {
	return libc.memcmp(&view.buffers[0][start], &view.buffers[1][start], c.size_t(length)) == 0
}

// Goes to the first of the next rows which has a difference, or else to the end of the
// files. step is the size of a row.
seek_next_difference :: proc "contextless" (view: ^Hex_View, step: u64) {
	if min(view.files[0].size, view.files[1].size) < step {
		view.addresses = 0
		return
	}
	size := len(view.buffers[0])
	addresses := view.addresses + step
	for {
		count := read_both(view, addresses, size)
		if count == 0 {
			break
		}
		if is_equal(view, 0, count) {
			if count < size {
				// Can wrap around, and is then before the current addresses.
				addresses += u64(count) - step
				break
			}
			addresses += u64(size)
			continue
		}
		for start := 0; start < count; start += int(step) {
			if !is_equal(view, start, min(int(step), count - start)) {
				view.addresses = addresses + u64(start)
				return
			}
		}
	}
	for file, i in view.files {
		if addresses[i] >= file.size {
			addresses[i] = file.size - step
		}
	}
	view.addresses = addresses
}

// Goes to the last of the rows before the current one which has a difference, or else to
// the start of a file. step is the size of a row.
seek_previous_difference :: proc "contextless" (view: ^Hex_View, step: u64) {
	addresses := view.addresses
	for {
		for &address in addresses {
			// An address before the start of the file is a very large one.
			address = u64(max(i64(address - step), 0))
		}
		count := read_both(view, addresses, int(step))
		if count == 0 || !is_equal(view, 0, int(step)) || addresses[0] == 0 || addresses[1] == 0 {
			break
		}
	}
	view.addresses = addresses
}
