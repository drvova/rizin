// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The widget which shows the options of a completion as a list. It borrows them
// from Line.completion.
package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_cons_printf :: proc(cons: ^Cons, format: cstring, #c_vararg args: ..any) -> c.int ---
	rz_cons_memcat :: proc(cons: ^Cons, text: [^]u8, length: c.int) -> c.int ---
	rz_cons_gotoxy :: proc(cons: ^Cons, x, y: c.int) ---
	rz_cons_get_cur_line :: proc() -> c.int ---
	rz_cons_flush :: proc(cons: ^Cons) ---
}

@(private = "file")
append_text :: proc "contextless" (cons: ^Cons, text: string) {
	rz_cons_memcat(cons, raw_data(text), c.int(len(text)))
}

line_selection_draw :: proc "contextless" (line: ^Line) {
	cons := line.cons
	widget := line.sel_widget
	x := c.int(util.rz_str_ansi_len(line.prompt))
	widget.h = min(widget.h, SELECTION_MAX_HEIGHT)
	for option in widget.options[:widget.options_len] {
		widget.w = max(widget.w, c.int(util.strlen(option)))
	}
	is_up := widget.direction == SELECTION_DIRECTION_UP
	y := cons.rows
	if !is_up {
		y = rz_cons_get_cur_line()
		if y + widget.h > cons.rows {
			padding := util.rz_str_pad('\n', int(widget.h))
			libc.printf("%s\n", cstring(padding))
			util.free(padding)
			y = cons.rows - widget.h - 1
		}
	}
	widget.w = min(widget.w, SELECTION_MAX_WIDTH)

	background, selected: cstring = ANSI_INVERT_RESET, ANSI_INVERT
	if cons.current.color_mode != 0 {
		background = cons.current.pal.widget_bg
		selected = cons.current.pal.widget_sel
	}
	has_scrollbar := widget.options_len > SELECTION_MAX_HEIGHT
	first := widget.selection - widget.scroll
	bar_start, bar_length: c.int
	if has_scrollbar {
		bar_start = SELECTION_MAX_HEIGHT * first / widget.options_len
		bar_length = SELECTION_MAX_HEIGHT * SELECTION_MAX_HEIGHT / widget.options_len
	}
	first = max(first, 0)

	for row in 0 ..< widget.h {
		rz_cons_gotoxy(cons, x + 1, y - row - 1 if is_up else y + row + 1)
		index := row + first
		option := widget.options[index] if index < widget.options_len else ""
		rz_cons_printf(cons, "%s", selected if widget.selection == index else background)
		rz_cons_printf(cons, "%-*.*s", widget.w, widget.w, option)
		if has_scrollbar && bar_start <= row && row <= bar_start + bar_length {
			append_text(cons, ANSI_INVERT + " " + ANSI_INVERT_RESET)
		} else {
			append_text(cons, " ")
		}
	}

	rz_cons_gotoxy(cons, x + line.buffer.length, y)
	append_text(cons, ANSI_RESET_BG)
	rz_cons_flush(cons)
}

// Move the selection by a number of rows on the screen, and draw it.
line_selection_move :: proc "contextless" (line: ^Line, steps: c.int, is_up: bool) {
	widget := line.sel_widget
	if widget == nil {
		return
	}
	last := widget.options_len - 1
	// Above the prompt, the first option is at the bottom.
	if is_up == (widget.direction == SELECTION_DIRECTION_UP) {
		height := min(widget.h, SELECTION_MAX_HEIGHT - 1)
		widget.selection = min(widget.selection + steps, last)
		if steps == 1 {
			widget.scroll = min(widget.scroll + 1, SELECTION_MAX_HEIGHT - 1)
		} else if widget.selection + (height - widget.scroll) > last {
			widget.scroll = height - (last - widget.selection)
		}
	} else {
		widget.selection = max(widget.selection - steps, 0)
		if steps == 1 {
			widget.scroll = max(widget.scroll - 1, 0)
		} else if widget.selection - widget.scroll <= 0 {
			widget.scroll = widget.selection
		}
	}
	line_selection_draw(line)
}

// Overwrite the widget on the screen, and free it.
line_selection_erase :: proc "contextless" (line: ^Line) {
	widget := line.sel_widget
	if widget == nil {
		return
	}
	widget.options_len = 0
	widget.selection = -1
	line_selection_draw(line)
	util.free(widget)
	line.sel_widget = nil
	cons := line.cons
	if cons.event_resize != nil && cons.event_data != nil {
		cons.event_resize(cons.event_data)
	}
	libc.printf("%s", cstring(CLEAR_FROM_CURSOR_TO_END))
}

// Replace the arguments, or the whole text if there are none, with the selected
// option.
line_selection_accept :: proc "contextless" (line: ^Line) {
	widget := line.sel_widget
	if widget == nil || widget.selection < 0 || widget.selection >= widget.options_len {
		return
	}
	start := 0
	for byte, i in line_text(line) {
		if byte == ' ' {
			start = i + 1
			break
		}
	}
	option := string(widget.options[widget.selection])
	option = option[:min(len(option), LINE_BUFFER_SIZE - 1 - start)]
	line_replace_text(line, start, int(line.buffer.length), option)
	line.buffer.index = line.buffer.length
	line_selection_erase(line)
}

// Show the current options, or erase the widget if there is nothing to choose.
line_selection_update :: proc "contextless" (line: ^Line) {
	options := ([^]cstring)(line.completion.args.v.a)[:line.completion.args.v.len]
	if len(options) == 0 || (len(options) == 1 && int(line.buffer.length) >= len(options[0])) {
		line_selection_erase(line)
		return
	}
	widget := line.sel_widget
	if widget == nil {
		widget = (^Selection_Widget)(util.calloc(1, size_of(Selection_Widget)))
		if widget == nil {
			return
		}
		line.sel_widget = widget
	}
	widget.scroll = 0
	widget.selection = 0
	widget.options = raw_data(options)
	widget.options_len = c.int(len(options))
	widget.h = max(widget.h, widget.options_len)
	widget.direction = SELECTION_DIRECTION_DOWN if line.prompt_type == .Default else SELECTION_DIRECTION_UP
	line_selection_draw(line)
	rz_cons_flush(line.cons)
}
