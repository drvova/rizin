// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: the visual mode, which shows the bytes of two files side by side.
package rz_main

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import core "rz:core/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_new :: proc() -> ^core.Core ---
	rz_core_free :: proc(core: ^core.Core) ---
	rz_core_parse_rizinrc :: proc(core: ^core.Core) ---
}

// Everything which depends on the size of the terminal.
Hex_Screen :: struct {
	width, height: c.int,
	canvas:        ^cons.Canvas,
	// The shown bytes of each file.
	buffers:       [2][]u8,
}

// Color codes
Hex_Colors :: struct {
	number:   cstring,
	match:    cstring,
	mismatch: cstring,
	// For the keys and the border of the help.
	legend:   cstring,
}

Hex_View :: struct {
	using screen:  Hex_Screen,
	cons:          ^cons.Cons,
	colors:        Hex_Colors,
	files:         [2]Raw_File,
	// The offset of the first shown byte of each file. Offsets before the start of a file
	// wrap around.
	addresses:     [2]u64,
	shows_columns: bool,
}

// How many bytes a row shows of each file.
Hex_Row :: struct {
	bytes:   int,
	// Number of columns which they need.
	columns: c.int,
}

hex_row :: proc "contextless" (width: c.int) -> Hex_Row {
	@(static, rodata)
	ROWS := [?]Hex_Row{{32, 154}, {16, 90}, {8, 58}}
	for row in ROWS {
		if width >= row.columns * 2 {
			return row
		}
	}
	return ROWS[len(ROWS) - 1]
}

@(private = "file")
open_screen :: proc "contextless" (terminal: ^cons.Cons, width, height: c.int) -> (screen: Hex_Screen, ok: bool) {
	// One row for a very small screen
	MIN_SIZE :: 32
	size := max(int(width / 2) * int(height - 2), MIN_SIZE)
	screen.width = width
	screen.height = height
	screen.canvas = cons.rz_cons_canvas_new(width, height, terminal)
	for &buffer in screen.buffers {
		buffer = ([^]u8)(libc.calloc(1, c.size_t(size)))[:size]
	}
	if screen.canvas == nil || raw_data(screen.buffers[0]) == nil || raw_data(screen.buffers[1]) == nil {
		close_screen(screen)
		return {}, false
	}
	screen.canvas.color = 1
	screen.canvas.linemode = 1
	return screen, true
}

@(private = "file")
close_screen :: proc "contextless" (screen: Hex_Screen) {
	cons.rz_cons_canvas_free(screen.canvas)
	for buffer in screen.buffers {
		util.free(raw_data(buffer))
	}
}

// Keeps the old screen if there is no memory for the new one.
@(private = "file")
resize :: proc "c" (user: rawptr) {
	view := (^Hex_View)(user)
	height: c.int
	width := cons.rz_cons_get_size(view.cons, &height)
	if screen, ok := open_screen(view.cons, width, height); ok {
		close_screen(view.screen)
		view.screen = screen
		draw_hex_view(view, false)
	}
}

@(private = "file")
move :: proc "contextless" (view: ^Hex_View, distance: int) {
	for &address in view.addresses {
		address += u64(distance)
	}
}

// Returns false to quit.
@(private = "file")
handle_key :: proc "contextless" (view: ^Hex_View, key: rune) -> bool {
	row := hex_row(view.width).bytes
	page := row * int(view.height - 2)
	switch key {
	case '0':
		view.shows_columns = !view.shows_columns
	case ':':
		prompt_hex_offset(view, view.addresses[:])
	case '3':
		prompt_hex_offset(view, view.addresses[:1])
	case '4':
		prompt_hex_offset(view, view.addresses[1:])
	case '9':
		view.addresses = min(view.addresses[0], view.addresses[1])
	case 'G', 'g':
		for file, i in view.files {
			view.addresses[i] = file.size - u64(row)
		}
	case 'B', 'b':
		view.addresses = 0
	case 'N', 'n':
		seek_next_difference(view, u64(row))
	case 'M', 'm':
		seek_previous_difference(view, u64(row))
	case 'A', 'a':
		view.addresses[0] -= 1
	case 'Z', 'z':
		view.addresses[0] += 1
	case 'D', 'd':
		view.addresses[1] -= 1
	case 'C', 'c':
		view.addresses[1] += 1
	case '1':
		move(view, -page)
	case '2':
		move(view, page)
	// The arrow keys are translated to these four.
	case 'K', 'k':
		move(view, -row)
	case 'J', 'j':
		move(view, row)
	case 'L', 'l':
		move(view, -1)
	case 'H', 'h':
		move(view, 1)
	case 'Q', 'q', END_OF_INPUT:
		return false
	}
	return true
}

@(private = "file")
END_OF_INPUT :: rune(-1)

@(private = "file")
handle_keys :: proc "contextless" (view: ^Hex_View, interrupt: ^util.Interrupt) {
	shows_help := false
	for !util.rz_interrupt_is_breaked(interrupt) {
		draw_hex_view(view, shows_help)
		key := rune(cons.rz_cons_arrow_to_hjkl(view.cons, cons.rz_cons_readchar(view.cons)))
		closes_help := shows_help && (key == 'q' || key == 'Q')
		shows_help = key == '?'
		if !closes_help && !handle_key(view, key) {
			return
		}
	}
}

@(private = "file")
colors_of :: proc "contextless" (terminal: ^cons.Cons, is_colored: bool) -> Hex_Colors {
	if !is_colored {
		return {"", "", util.COLOR_INVERT, ""}
	}
	palette := &terminal.current.pal
	return {palette.diff_unknown, palette.diff_match, palette.diff_unmatch, palette.comment}
}

diff_hex_view :: proc "contextless" (options: ^Diff_Options) -> bool {
	state := rz_core_new()
	if state == nil {
		log_tool_error("rz-diff: error, cannot allocate core\n")
		return false
	}
	// Also frees the console.
	defer rz_core_free(state)
	rz_core_parse_rizinrc(state)
	terminal := state.cons
	cons.rz_cons_set_interactive(terminal, false)

	view := Hex_View {
		cons          = terminal,
		colors        = colors_of(terminal, options.colors),
		shows_columns = true,
	}
	defer for file in view.files {
		close_raw_file(file)
	}
	for path, i in options.files {
		view.files[i] = open_raw_file(path) or_return
	}

	width, height := options.width, options.height
	if width < 1 && height < 1 {
		width = cons.rz_cons_get_size(terminal, &height)
		if width < 1 && height < 1 {
			log_tool_error("rz-diff: error, invalid screen size; use -S WxH to define the sizes.\n")
			return false
		}
	}
	has_screen: bool
	view.screen, has_screen = open_screen(terminal, width, height)
	if !has_screen {
		log_tool_error(
			"rz-diff: error, cannot allocate canvas. try to use -S WxH to define the sizes.\n",
		)
		return false
	}
	defer close_screen(view.screen)

	cons.rz_cons_show_cursor(terminal, 0)
	cons.rz_cons_enable_mouse(terminal, false)
	terminal.event_data = &view
	terminal.event_resize = resize
	handle_keys(&view, state.intr)
	terminal.event_data = nil
	terminal.event_resize = nil

	cons.rz_cons_show_cursor(terminal, 1)
	cons.rz_cons_goto_origin_reset(terminal)
	cons.rz_cons_clear(terminal)
	cons.rz_cons_strcat(terminal, cons.ANSI_RESET_TERMINAL)
	cons.rz_cons_flush(terminal)
	return true
}
