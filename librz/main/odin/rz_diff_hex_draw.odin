// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: draws the visual mode.
package rz_main

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
RESET :: util.COLOR_RESET_ALL

// The bytes of a file on the screen, by offset from the first shown address.
@(private = "file")
Window :: struct {
	bytes:      []u8,
	// Those in between are in the file.
	start, end: int,
}

@(private = "file")
Arrows :: struct {
	up, down, left, right: cstring,
}

@(private = "file")
read_window :: proc "contextless" (file: Raw_File, address: u64, buffer: []u8) -> Window {
	size := u64(len(buffer))
	// The address wrapped around, so the screen starts before the file.
	hidden := 0
	if address > size && address + size < size {
		hidden = int(-address)
	}
	visible := buffer[hidden:]
	length := io.rz_io_pread_at(
		file.io,
		0 if hidden > 0 else address,
		raw_data(visible),
		len(visible),
	)
	if length < 1 {
		return {bytes = buffer}
	}
	return {buffer, hidden, hidden + int(length)}
}

@(private = "file")
contains :: proc "contextless" (window: Window, index: int) -> bool {
	return index >= window.start && index < window.end
}

// Appends the address, the hexadecimal values and the characters of a row of one file.
@(private = "file")
append_row :: proc "contextless" (
	view: ^Hex_View,
	line: ^util.String_Buffer,
	address: u64,
	window, other: Window,
	start, count: int,
) {
	color_of :: proc "contextless" (view: ^Hex_View, window, other: Window, index: int) -> cstring {
		is_same := contains(other, index) && window.bytes[index] == other.bytes[index]
		return view.colors.match if is_same else view.colors.mismatch
	}
	util.rz_strbuf_appendf(line, "%s0x%016llx" + RESET + " | ", view.colors.number, address + u64(start))
	for index in start ..< start + count {
		if !contains(window, index) {
			util.rz_strbuf_append(line, "   ")
			continue
		}
		util.rz_strbuf_appendf(
			line,
			"%s%02x" + RESET + " ",
			color_of(view, window, other, index),
			c.int(window.bytes[index]),
		)
	}
	util.rz_strbuf_append(line, " | ")
	for index in start ..< start + count {
		if !contains(window, index) {
			util.rz_strbuf_append(line, " ")
			continue
		}
		character := window.bytes[index]
		if character < ' ' || character > '~' {
			character = '.'
		}
		util.rz_strbuf_appendf(
			line,
			"%s%c" + RESET,
			color_of(view, window, other, index),
			c.int(character),
		)
	}
}

@(private = "file")
write_at :: proc "contextless" (view: ^Hex_View, x, y: c.int, text: cstring) {
	cons.rz_cons_canvas_gotoxy(view.canvas, x, y)
	cons.rz_cons_canvas_write(view.canvas, text)
}

@(private = "file")
draw_rows :: proc "contextless" (view: ^Hex_View, x, y, count: c.int, row: Hex_Row) {
	windows: [2]Window
	for file, i in view.files {
		windows[i] = read_window(file, view.addresses[i], view.buffers[i])
	}
	line: util.String_Buffer
	util.rz_strbuf_init(&line)
	defer util.rz_strbuf_fini(&line)
	for i in 0 ..< count {
		start := int(i) * row.bytes
		util.rz_strbuf_set(&line, "")
		append_row(view, &line, view.addresses[0], windows[0], windows[1], start, row.bytes)
		util.rz_strbuf_append(&line, " | ")
		append_row(view, &line, view.addresses[1], windows[1], windows[0], start, row.bytes)
		util.rz_strbuf_append(&line, " |")
		write_at(view, x, y + i, cstring(util.rz_strbuf_get(&line)))
	}
}

// Number of digits for the sizes of both files.
@(private = "file")
size_digits :: proc "contextless" (files: [2]Raw_File) -> c.int {
	size := max(files[0].size, files[1].size)
	switch {
	case size > u64(max(u32)):
		return 16
	case size > u64(max(u16)):
		return 8
	}
	return 4
}

@(private = "file")
draw_titles :: proc "contextless" (view: ^Hex_View, x: c.int, row: Hex_Row) {
	COLUMNS :: " 0  1  2  3  4  5  6  7  8  9  A  B  C  D  E  F 10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F"
	// Columns of the address and of a value.
	ADDRESS_WIDTH :: 21
	VALUE_WIDTH :: 3
	digits := size_digits(view.files)
	x := x
	for file, i in view.files {
		title: [128]u8
		if view.shows_columns {
			libc.snprintf(
				&title[0],
				len(title),
				"%.*s",
				c.int(row.bytes * VALUE_WIDTH - 1),
				cstring(COLUMNS),
			)
			// The second file has a separator in front of it.
			write_at(view, x + ADDRESS_WIDTH + c.int(i), 1, cstring(&title[0]))
		}
		name := file.path
		if separator := libc.strrchr(([^]u8)(name), '/'); separator != nil {
			name = cstring(separator[1:])
		}
		libc.snprintf(&title[0], len(title), " [%*llx]( %.42s )", digits, file.size, name)
		write_at(view, x, 0, cstring(&title[0]))
		x += row.columns
	}
}

@(private = "file")
arrows_of :: proc "contextless" (terminal: ^cons.Cons) -> Arrows {
	if !terminal.use_utf8 {
		return {"/\\", "\\/", "< ", "> "}
	}
	return {
		cons.RUNE_ARROW_UP + " ",
		cons.RUNE_ARROW_DOWN + " ",
		cons.RUNE_ARROW_LEFT + " ",
		cons.RUNE_ARROW_RIGHT + " ",
	}
}

@(private = "file")
draw_toolbar :: proc "contextless" (view: ^Hex_View, row_count: c.int, row: Hex_Row) {
	line: util.String_Buffer
	util.rz_strbuf_init(&line)
	defer util.rz_strbuf_fini(&line)
	legend := view.colors.legend
	arrows := arrows_of(view.cons)
	util.rz_strbuf_setf(&line, " %s1 2" + RESET + " -/+0x%x | ", legend, c.int(row.bytes) * row_count)
	util.rz_strbuf_appendf(&line, "%sZ A" + RESET + " file0 +/-1 | ", legend)
	util.rz_strbuf_appendf(&line, "%sC D" + RESET + " file1 +/-1 | ", legend)
	util.rz_strbuf_appendf(&line, "%sG B" + RESET + " end/begin | ", legend)
	util.rz_strbuf_appendf(&line, "%sN M" + RESET + " next/prev | ", legend)
	util.rz_strbuf_appendf(
		&line,
		"%s%s%s" + RESET + " +/-%u | ",
		legend,
		arrows.down,
		arrows.up,
		c.uint(row.bytes),
	)
	util.rz_strbuf_appendf(&line, "%s%s%s" + RESET + " +/-1 | ", legend, arrows.left, arrows.right)
	util.rz_strbuf_appendf(&line, "%s:" + RESET + " seek", legend)
	write_at(view, 0, view.height, cstring(util.rz_strbuf_get(&line)))
}

@(private = "file")
draw_help :: proc "contextless" (view: ^Hex_View, row: Hex_Row) {
	Entry :: struct {
		keys, action: cstring,
	}
	legend := view.colors.legend
	arrows := arrows_of(view.cons)
	page, rows, up_down, left_right: [64]u8
	libc.snprintf(
		&page[0],
		len(page),
		"  increase/decrease the offsets by 0x%x",
		c.int(row.bytes) * (view.height - 2),
	)
	libc.snprintf(&rows[0], len(rows), "increase/decrease both offsets by %u", c.uint(row.bytes))
	libc.snprintf(&up_down[0], len(up_down), "%s %s", arrows.down, arrows.up)
	libc.snprintf(&left_right[0], len(left_right), "%s %s", arrows.left, arrows.right)
	entries := [?]Entry {
		{"1 2", cstring(&page[0])},
		{"Z A", "  increase/decrease the offset of the file0 by 1"},
		{"C D", "  increase/decrease the offset of the file1 by 1"},
		{"N M", "  next/previous difference"},
		{"G B", "  seek to end/begin"},
		{"9", "    sets both offsets to a common value"},
		{"0", "    shows/hides the column legenda"},
		{cstring(&up_down[0]), cstring(&rows[0])},
		{cstring(&left_right[0]), "increase/decrease both offsets by 1"},
		{":", "    seek at offset (relative via +-)"},
		{"3", "    file0 seek at offset (relative via +-)"},
		{"4", "    file1 seek at offset (relative via +-)"},
	}

	cons.rz_cons_canvas_fill(view.canvas, 4, 2, 56, 16, ' ')
	cons.rz_cons_canvas_box(view.canvas, 4, 2, 56, 16, legend)
	line: [256]u8
	libc.snprintf(&line[0], len(line), "%sHelp page" + RESET + "\n", legend)
	write_at(view, 6, 3, cstring(&line[0]))
	for entry, i in entries {
		libc.snprintf(&line[0], len(line), "%s%s" + RESET + " %s\n", legend, entry.keys, entry.action)
		write_at(view, 6, 5 + c.int(i), cstring(&line[0]))
	}
}

draw_hex_view :: proc "contextless" (view: ^Hex_View, shows_help: bool) {
	row := hex_row(view.width)
	x := max(view.width / 2 - row.columns, 0)
	// The first row is below the border and the line with the column numbers.
	y: c.int = 2 if view.shows_columns else 1
	row_count := max(view.height - y - 1, 0)

	cons.rz_cons_goto_origin_reset(view.cons)
	cons.rz_cons_clear(view.cons)
	cons.rz_cons_canvas_clear(view.canvas)
	draw_rows(view, x, y, row_count, row)
	cons.rz_cons_canvas_box(view.canvas, 0, 0, view.width, view.height - 1, RESET)
	draw_titles(view, x, row)
	draw_toolbar(view, row_count, row)
	if shows_help {
		draw_help(view, row)
	}
	cons.rz_cons_canvas_print(view.cons, view.canvas)
	cons.rz_cons_flush(view.cons)

	// Lets the terminal refresh before the next print.
	util.rz_sys_usleep(200)
}
