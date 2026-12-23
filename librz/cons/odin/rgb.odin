// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 xarkes <antide.petit@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Escape sequences for colors, see https://en.wikipedia.org/wiki/ANSI_escape_code
package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
RGB :: struct {
	r, g, b: u8,
}

// The table of 256 colors has the colors of the terminal, a cube of 6 * 6 * 6
// colors and shades of grey.
@(private = "file")
CUBE_START :: 16
@(private = "file")
CUBE_SIZE :: 6
@(private = "file")
GREY_START :: CUBE_START + CUBE_SIZE * CUBE_SIZE * CUBE_SIZE
@(private = "file")
GREY_DARKEST :: 8
@(private = "file")
GREY_STEP :: 10

@(private = "file", rodata)
cube_levels := [CUBE_SIZE]u8{0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff}

@(private = "file", rodata)
terminal_colors := [CUBE_START]RGB {
	{0x00, 0x00, 0x00},
	{0x80, 0x00, 0x00},
	{0x00, 0x80, 0x00},
	{0x80, 0x80, 0x00},
	{0x00, 0x00, 0x80},
	{0x80, 0x00, 0x80},
	{0x00, 0x80, 0x80},
	{0xc0, 0xc0, 0xc0},
	{0x80, 0x80, 0x80},
	{0xff, 0x00, 0x00},
	{0x00, 0xff, 0x00},
	{0xff, 0xff, 0x00},
	{0x00, 0x00, 0xff},
	{0xff, 0x00, 0xff},
	{0x00, 0xff, 0xff},
	{0xff, 0xff, 0xff},
}

@(private = "file")
cube_index :: proc "contextless" (r, g, b: int) -> int {
	return CUBE_START + r * CUBE_SIZE * CUBE_SIZE + g * CUBE_SIZE + b
}

// Returns the color at index, or black if there is none.
@(private = "file")
color_at_index :: proc "contextless" (index: int) -> RGB {
	switch index {
	case 0 ..< CUBE_START:
		return terminal_colors[index]
	case CUBE_START ..< GREY_START:
		position := index - CUBE_START
		return {
			cube_levels[position / (CUBE_SIZE * CUBE_SIZE)],
			cube_levels[position / CUBE_SIZE % CUBE_SIZE],
			cube_levels[position % CUBE_SIZE],
		}
	case GREY_START ..< 256:
		level := u8(GREY_DARKEST + (index - GREY_START) * GREY_STEP)
		return {level, level, level}
	}
	return {}
}

// Returns the index of a level of the cube, or -1.
@(private = "file")
level_index :: proc "contextless" (value: u8) -> int {
	for level, i in cube_levels {
		if level == value {
			return i
		}
	}
	return -1
}

// Returns the index of the color or of a similar one. The colors of the terminal
// are not used, because the user can change them.
@(private = "file")
nearest_index :: proc "contextless" (color: RGB) -> int {
	r, g, b := level_index(color.r), level_index(color.g), level_index(color.b)
	if r >= 0 && g >= 0 && b >= 0 {
		return cube_index(r, g, b)
	}
	if color.r == color.g && color.r == color.b {
		if color.r >= GREY_DARKEST && (color.r - GREY_DARKEST) % GREY_STEP == 0 {
			return min(GREY_START + int(color.r - GREY_DARKEST) / GREY_STEP, 255)
		}
		return min(GREY_START + int(f64(color.r) / (255 / 24.1)), 255)
	}
	LEVEL_WIDTH :: 256 / CUBE_SIZE
	return cube_index(
		min(int(color.r) / LEVEL_WIDTH, CUBE_SIZE - 1),
		min(int(color.g) / LEVEL_WIDTH, CUBE_SIZE - 1),
		min(int(color.b) / LEVEL_WIDTH, CUBE_SIZE - 1),
	)
}

// The Odin version needs no table which must be initialized.
@(export)
rz_cons_rgb_init :: proc "c" () {
}

@(private = "file")
set_rgb :: #force_inline proc "contextless" (r, g, b: ^u8, color: RGB) {
	if r != nil {
		r^ = color.r
	}
	if g != nil {
		g^ = color.g
	}
	if b != nil {
		b^ = color.b
	}
}

// Parse an escape sequence that sets a color. The parsed values are stored where
// the parameters are not nil, a is set to whether a color of the terminal is for
// the background. Returns 0 if the sequence is incomplete.
@(export)
rz_cons_rgb_parse :: proc "c" (sequence: cstring, r, g, b, a: ^u8) -> c.int {
	if sequence == nil {
		return 0
	}
	p := ([^]u8)(sequence)
	for introducer in ([2]u8{0x1b, '['}) {
		if p[0] == introducer {
			p = p[1:]
			if p[0] == 0 {
				return 0
			}
		}
	}
	is_bold, is_background := false, false
	switch p[0] {
	case '1':
		is_bold = true
		if p[1] == 0 || p[2] == 0 {
			return 0
		}
		p = p[2:]
	case '4':
		is_background = true
	}
	// Returns the text behind the next ';' in the sequence.
	next_parameter :: proc "contextless" (p: [^]u8) -> [^]u8 {
		for i := 0; p[i] != 0 && p[i] != 'm'; i += 1 {
			if p[i] == ';' {
				return p[i + 1:]
			}
		}
		return nil
	}
	if !is_bold && next_parameter(p) != nil {
		for i in 0 ..< 5 {
			if p[i] == 0 {
				return 0
			}
		}
		if p[3] == '5' {
			set_rgb(r, g, b, color_at_index(int(libc.atoi(cstring(p[5:])))))
			return 1
		}
		// The first parameter can already be behind the end of the sequence.
		is_ended := p[0] == 'm' || p[1] == 'm' || p[2] == 'm' || p[3] == 'm' || p[4] == 'm'
		p = p[5:]
		channels := [3]^u8{r, g, b}
		for channel, i in channels {
			if i > 0 {
				p = nil if is_ended else next_parameter(p)
				if p == nil {
					return 0
				}
			}
			if channel != nil {
				channel^ = u8(libc.atoi(cstring(p)))
			}
		}
		return 1
	}
	if a != nil {
		a^ = u8(is_background)
	}
	if p[0] == 0 {
		return 0
	}
	if digit := p[1] - '0'; digit < 8 {
		level: u8 = 255 if is_bold else 127
		set_rgb(
			r,
			g,
			b,
			{level if digit & 1 != 0 else 0, level if digit & 2 != 0 else 0, level if digit & 4 != 0 else 0},
		)
	}
	return 1
}

@(export)
rz_cons_rgb_str_off :: proc "c" (cons: ^Cons, output: [^]u8, size: c.size_t, address: u64) -> cstring {
	color := Color {
		a    = ALPHA_FG,
		r    = u8(address >> 2),
		g    = u8(address >> 6),
		b    = u8(address >> 12),
		id16 = -1,
	}
	return rz_cons_rgb_str(cons, output, size, &color)
}

@(private = "file")
put_byte :: #force_inline proc "contextless" (output: []u8, used: ^int, character: u8) {
	if used^ < len(output) {
		output[used^] = character
	}
	used^ += 1
}

@(private = "file")
put_number :: proc "contextless" (output: []u8, used: ^int, number: int) {
	if number >= 100 {
		put_byte(output, used, '0' + u8(number / 100))
	}
	if number >= 10 {
		put_byte(output, used, '0' + u8(number / 10 % 10))
	}
	put_byte(output, used, '0' + u8(number % 10))
}

// Returns the number of one of the 16 colors relative to the one of black. Bright
// colors are 60 behind the normal ones.
@(private = "file")
terminal_color_offset :: proc "contextless" (color: RGB, id16: i8) -> int {
	BRIGHT :: 60
	if id16 >= 0 && id16 <= 15 {
		return int(id16 & 7) + (BRIGHT if id16 >= 8 else 0)
	}
	bright := 0
	if color == {0x80, 0x80, 0x80} {
		// White is 7, this is the bright black.
		bright = BRIGHT - 7
	} else if color.r == 0xff || color.g == 0xff || color.b == 0xff {
		bright = BRIGHT
	}
	threshold: u8 = 0x80
	if color.r != color.g || color.g != color.b {
		threshold = u8((int(color.r) + int(color.g) + int(color.b)) / 3)
	}
	r, g, b := int(color.r >= threshold), int(color.g >= threshold), int(color.b >= threshold)
	return bright + r + 2 * g + 4 * b
}

// Write a sequence with a NUL, or an empty string if it does not fit or if colors
// are disabled.
@(private = "file")
write_sequence :: proc "contextless" (
	mode: Color_Mode,
	output: []u8,
	attributes: u8,
	is_background: bool,
	color: RGB,
	id16: i8,
) {
	if len(output) == 0 {
		return
	}
	used := 0
	put_byte(output, &used, 0x1b)
	put_byte(output, &used, '[')
	// Attribute bits which have no parameter are ignored.
	for i in u8(1) ..= 5 {
		if attributes & (1 << i) != 0 {
			put_byte(output, &used, '0' + i)
			put_byte(output, &used, ';')
		}
	}
	base := 40 if is_background else 30
	switch mode {
	case .Mode_16:
		put_number(output, &used, base + terminal_color_offset(color, id16))
	case .Mode_256:
		put_number(output, &used, base + 8)
		put_byte(output, &used, ';')
		put_byte(output, &used, '5')
		put_byte(output, &used, ';')
		put_number(output, &used, nearest_index(color))
	case .Mode_True:
		put_number(output, &used, base + 8)
		put_byte(output, &used, ';')
		put_byte(output, &used, '2')
		channels := [3]u8{color.r, color.g, color.b}
		for channel in channels {
			put_byte(output, &used, ';')
			put_number(output, &used, int(channel))
		}
	case .Disabled:
		fallthrough
	case:
		output[0] = 0
		return
	}
	put_byte(output, &used, 'm')
	put_byte(output, &used, 0)
	if used > len(output) {
		output[0] = 0
	}
}

@(private = "file", rodata)
ansi_colors := [16]Color {
	COLOR_BLACK,
	COLOR_RED,
	COLOR_GREEN,
	COLOR_YELLOW,
	COLOR_BLUE,
	COLOR_MAGENTA,
	COLOR_CYAN,
	COLOR_WHITE,
	COLOR_BRIGHT_BLACK,
	COLOR_BRIGHT_RED,
	COLOR_BRIGHT_GREEN,
	COLOR_BRIGHT_YELLOW,
	COLOR_BRIGHT_BLUE,
	COLOR_BRIGHT_MAGENTA,
	COLOR_BRIGHT_CYAN,
	COLOR_BRIGHT_WHITE,
}

// Returns the index of the named color in the table of 16 colors, or -1.
@(private = "file")
ansi_color_index :: proc "contextless" (color: RGB) -> i8 {
	for ansi, i in ansi_colors {
		if (RGB{ansi.r, ansi.g, ansi.b}) == color {
			return i8(i)
		}
	}
	return -1
}

// Write the sequence for the color, or an empty string if it does not fit.
// Returns output, or memory for free() if output is nil.
@(export)
rz_cons_rgb_str_mode :: proc "c" (mode: Color_Mode, output: [^]u8, size: c.size_t, color: ^Color) -> cstring {
	if color == nil {
		return nil
	}
	output, size := output, size
	if output == nil {
		size = 64
		output = ([^]u8)(util.calloc(size, 1))
		if output == nil {
			return nil
		}
	}
	if size == 0 {
		return cstring(output)
	}
	bytes := output[:size]
	bytes[0] = 0
	if color.a == ALPHA_RESET {
		reset := string(ANSI_RESET)
		if len(bytes) > len(reset) {
			copy(bytes, reset)
			bytes[len(reset)] = 0
		}
		return cstring(output)
	}
	if color.a == ALPHA_FGBG {
		// id16 only describes the foreground.
		background := RGB{color.r2, color.g2, color.b2}
		write_sequence(mode, bytes, 0, true, background, ansi_color_index(background))
		bytes = bytes[util.strlen(cstring(output)):]
	}
	write_sequence(mode, bytes, color.attr, color.a == ALPHA_BG, {color.r, color.g, color.b}, color.id16)
	return cstring(output)
}

// Same as rz_cons_rgb_str_mode() with the mode of the console.
@(export)
rz_cons_rgb_str :: proc "c" (cons: ^Cons, output: [^]u8, size: c.size_t, color: ^Color) -> cstring {
	return rz_cons_rgb_str_mode(Color_Mode(cons.current.color_mode), output, size, color)
}

// Returns a name or "#rrggbb", which the caller must free.
@(export)
rz_cons_rgb_tostring :: proc "c" (r, g, b: u8) -> cstring {
	names := [8]cstring{"black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"}
	is_extreme :: #force_inline proc "contextless" (channel: u8) -> bool {
		return channel == 0 || channel == 0xff
	}
	if is_extreme(r) && is_extreme(g) && is_extreme(b) {
		return util.rz_str_dup(names[r & 1 | g & 2 | b & 4])
	}
	return util.rz_str_newf("#%02x%02x%02x", c.uint(r), c.uint(g), c.uint(b))
}
