// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Colors, escape sequences, highlighted words and the text of commands.
package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", rodata)
random_colors := [8]Color {
	COLOR_RED,
	COLOR_WHITE,
	COLOR_GREEN,
	COLOR_MAGENTA,
	COLOR_YELLOW,
	COLOR_CYAN,
	COLOR_BLUE,
	COLOR_GRAY,
}

// Returns any color with alpha if the terminal has more than 16 colors.
@(export)
rz_cons_color_random :: proc "c" (cons: ^Cons, alpha: u8) -> Color {
	if cons.current.color_mode > c.int(Color_Mode.Mode_16) {
		color := Color {
			a = alpha,
		}
		color.r = u8(util.rz_num_rand32(0xff))
		color.g = u8(util.rz_num_rand32(0xff))
		color.b = u8(util.rz_num_rand32(0xff))
		return color
	}
	index := util.rz_num_rand32(2 * len(random_colors))
	color := random_colors[index / 2]
	if index & 1 != 0 {
		color.attr = ATTR_BOLD
	}
	return color
}

// Print the sequence for the nearest one of 256 colors, for the background if
// is_background is not 0.
@(export)
rz_cons_color :: proc "c" (cons: ^Cons, is_background, r, g, b: c.int) {
	red, green, blue := clamp(r, 0, 255), clamp(g, 0, 255), clamp(b, 0, 255)
	index: c.int
	if red == green && green == blue {
		index = 232 + c.int(f64(red) / 10.3)
	} else {
		level :: #force_inline proc "contextless" (value: c.int) -> c.int {
			return c.int(f64(value) / 42.6)
		}
		index = 16 + level(red) * 36 + level(green) * 6 + level(blue)
	}
	rz_cons_printf(cons, "\x1b[%d;5;%dm", c.int(48 if is_background != 0 else 38), index)
}

@(export)
rz_cons_gotoxy :: proc "c" (cons: ^Cons, x, y: c.int) {
	rz_cons_printf(cons, "\x1b[%d;%dH", y, x)
}

@(export)
rz_cons_goto_origin_reset :: proc "c" (cons: ^Cons) {
	rz_cons_gotoxy(cons, 0, 0)
	rz_cons_strcat(cons, ANSI_RESET)
}

// Print spaces for all columns but the last one.
@(export)
rz_cons_fill_line :: proc "c" (cons: ^Cons) {
	count := cons.columns - 1
	if count < 1 {
		return
	}
	line: [1024]u8 = ---
	output := raw_data(line[:])
	is_long := int(count) > len(line)
	if is_long {
		output = ([^]u8)(util.malloc(c.size_t(count)))
		if output == nil {
			return
		}
	}
	util.memset(output, ' ', c.size_t(count))
	if cons.null == 0 {
		rz_cons_memcat(cons, output, count)
	}
	if is_long {
		util.free(output)
	}
}

// Clear the current line of the terminal. stream is stdout or stderr.
@(export)
rz_cons_clear_line :: proc "c" (cons: ^Cons, stream: ^libc.FILE) {
	if !util.precondition(stream == libc.stdout || stream == libc.stderr) {
		return
	}
	libc.fprintf(stream, CLEAR_LINE)
	libc.fflush(stream)
}

@(export)
rz_cons_clear00 :: proc "c" (cons: ^Cons) {
	rz_cons_clear(cons)
	rz_cons_gotoxy(cons, 0, 0)
}

@(export)
rz_cons_reset_colors :: proc "c" (cons: ^Cons) {
	rz_cons_strcat(cons, ANSI_RESET_BG + ANSI_RESET)
}

@(export)
rz_cons_clear :: proc "c" (cons: ^Cons) {
	cons.lines = 0
	rz_cons_strcat(cons, ANSI_RESET + CLEAR_SCREEN)
}

@(export)
rz_cons_invert :: proc "c" (cons: ^Cons, set, color: c.int) {
	rz_cons_strcat(cons, invert_sequence(set != 0, color != 0))
}

@(export)
rz_cons_set_title :: proc "c" (cons: ^Cons, title: cstring) {
	rz_cons_printf(cons, "\x1b]0;%s\a", title)
}

@(export)
rz_cons_enable_highlight :: proc "c" (cons: ^Cons, enable: c.bool) {
	cons.enable_highlight = enable
}

// Highlight a word in the output, now and in later flushes. An empty word or nil
// ends this. If highlighting is disabled, the call only enables it again.
@(export)
rz_cons_highlight :: proc "c" (cons: ^Cons, word: cstring) {
	if !cons.enable_highlight {
		rz_cons_enable_highlight(cons, true)
		return
	}
	state := cons.current
	if len(word) == 0 || state.buffer == nil {
		util.free(rawptr(cons.highlight))
		cons.highlight = nil
		return
	}
	// Find the word in the text without escape sequences.
	clean := ([^]u8)(util.rz_str_ndup(state.buffer, int(state.buffer_len)))
	defer util.free(clean)
	positions: [^]c.int
	length := util.rz_str_ansi_filter(clean, nil, &positions, -1)
	if positions == nil {
		return
	}
	defer util.free(positions)

	if cons.highlight == nil || cons.highlight != word {
		util.free(rawptr(cons.highlight))
		cons.highlight = util.rz_str_dup(word)
	}
	highlighted := util.rz_str_newf(ANSI_INVERT + "%s" + ANSI_INVERT_RESET, word)
	if highlighted == nil {
		return
	}
	defer util.free(rawptr(highlighted))
	state.buffer = util.rz_str_replace_thunked(state.buffer, clean, positions, length, word, highlighted, 1)
	state.buffer_len = util.strlen(cstring(state.buffer)) if state.buffer != nil else 0
	state.buffer_sz = state.buffer_len
	reset_position(state)
}

// Swap the foreground and the background in a color sequence. The result has to
// be freed.
@(export)
rz_cons_swap_ground :: proc "c" (sequence: cstring) -> cstring {
	Pair :: struct {
		prefix, format: cstring,
	}
	// The first two are for 256 colors.
	@(static, rodata)
	pairs := [?]Pair {
		{"\x1b[48;5;", "\x1b[38;5;%s"},
		{"\x1b[38;5;", "\x1b[48;5;%s"},
		{"\x1b[4", "\x1b[3%s"},
		{"\x1b[3", "\x1b[4%s"},
	}
	if sequence == nil {
		return nil
	}
	for pair in pairs {
		length := c.size_t(len(pair.prefix))
		if libc.strncmp(sequence, pair.prefix, length) == 0 {
			return util.rz_str_newf(pair.format, cstring(([^]u8)(sequence)[length:]))
		}
	}
	return util.rz_str_dup(sequence)
}

// Returns the character for one of RUNECODE_*, or nil.
@(export)
rz_cons_get_rune :: proc "c" (code: u8) -> cstring {
	switch code {
	case RUNECODE_LINE_HORIZ:
		return RUNE_LINE_HORIZ
	case RUNECODE_LINE_VERT:
		return RUNE_LINE_VERT
	case RUNECODE_LINE_CROSS:
		return RUNE_LINE_CROSS
	case RUNECODE_CORNER_TL:
		return RUNE_CORNER_TL
	case RUNECODE_CORNER_TR:
		return RUNE_CORNER_TR
	case RUNECODE_CORNER_BR:
		return RUNE_CORNER_BR
	case RUNECODE_CORNER_BL:
		return RUNE_CORNER_BL
	case RUNECODE_CURVE_CORNER_TL:
		return RUNE_CURVE_CORNER_TL
	case RUNECODE_CURVE_CORNER_TR:
		return RUNE_CURVE_CORNER_TR
	case RUNECODE_CURVE_CORNER_BR:
		return RUNE_CURVE_CORNER_BR
	case RUNECODE_CURVE_CORNER_BL:
		return RUNE_CURVE_CORNER_BL
	}
	return nil
}

// Print the help of commands. help has three strings for each line, the command,
// its arguments and the description, and ends with nil.
@(export)
rz_cons_cmd_help :: proc "c" (cons: ^Cons, help: [^]cstring, use_color: c.bool) {
	args_color, help_color, input_color, reset: cstring = "", "", "", ""
	if use_color {
		pal := &cons.current.pal
		args_color, help_color, input_color, reset = pal.args, pal.help, pal.input, pal.reset
	}
	width: c.int
	for i := 0; help[i] != nil; i += 3 {
		if i > 0 {
			width = max(width, c.int(len(help[i]) + len(help[i + 1])))
		}
	}
	for i := 0; help[i] != nil; i += 3 {
		command, arguments, description := help[i], help[i + 1], help[i + 2]
		if libc.strncmp(command, "Usage:", 6) == 0 {
			rz_cons_printf(cons, "%s%s %s  %s%s\n", args_color, command, arguments, description, reset)
		} else if len(arguments) == 0 && len(description) == 0 {
			// The title of a section.
			rz_cons_printf(cons, "%s%s%s\n", help_color, command, reset)
		} else {
			rz_cons_printf(
				cons,
				"| %s%s%s%s%*s  %s%s%s\n",
				input_color,
				command,
				args_color,
				arguments,
				max(width - c.int(len(command) + len(arguments)), 0),
				cstring(""),
				help_color,
				description,
				reset,
			)
		}
	}
}
