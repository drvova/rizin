// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 sghctoma <sghctoma@gmail.com>
// SPDX-FileCopyrightText: 2013-2020 xarkes <antide.petit@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cons_color_random :: proc(cons: ^Cons, alpha: u8) -> Color ---
	rz_cons_newline :: proc(cons: ^Cons) ---
	rz_cons_printf :: proc(cons: ^Cons, format: cstring, #c_vararg args: ..any) -> c.int ---
	rz_cons_strcat :: proc(cons: ^Cons, text: cstring) ---
}

@(private = "file")
Palette_Key :: struct {
	name:     cstring,
	// Offsets of the sequence and of the color.
	sequence: uintptr,
	color:    uintptr,
}

@(private = "file", rodata)
palette_keys := [?]Palette_Key {
	{"comment", offset_of(Printable_Palette, comment), offset_of(Palette, comment)},
	{"usrcmt", offset_of(Printable_Palette, usercomment), offset_of(Palette, usercomment)},
	{"args", offset_of(Printable_Palette, args), offset_of(Palette, args)},
	{"fname", offset_of(Printable_Palette, fname), offset_of(Palette, fname)},
	{"floc", offset_of(Printable_Palette, floc), offset_of(Palette, floc)},
	{"fline", offset_of(Printable_Palette, fline), offset_of(Palette, fline)},
	{"flag", offset_of(Printable_Palette, flag), offset_of(Palette, flag)},
	{"label", offset_of(Printable_Palette, label), offset_of(Palette, label)},
	{"help", offset_of(Printable_Palette, help), offset_of(Palette, help)},
	{"flow", offset_of(Printable_Palette, flow), offset_of(Palette, flow)},
	{"flow2", offset_of(Printable_Palette, flow2), offset_of(Palette, flow2)},
	{"prompt", offset_of(Printable_Palette, prompt), offset_of(Palette, prompt)},
	{"offset", offset_of(Printable_Palette, offset), offset_of(Palette, offset)},
	{"input", offset_of(Printable_Palette, input), offset_of(Palette, input)},
	{"invalid", offset_of(Printable_Palette, invalid), offset_of(Palette, invalid)},
	{"other", offset_of(Printable_Palette, other), offset_of(Palette, other)},
	{"b0x00", offset_of(Printable_Palette, b0x00), offset_of(Palette, b0x00)},
	{"b0xlo", offset_of(Printable_Palette, b0xlo), offset_of(Palette, b0xlo)},
	{"b0x7f", offset_of(Printable_Palette, b0x7f), offset_of(Palette, b0x7f)},
	{"b0xhi", offset_of(Printable_Palette, b0xhi), offset_of(Palette, b0xhi)},
	{"b0xff", offset_of(Printable_Palette, b0xff), offset_of(Palette, b0xff)},
	{"math", offset_of(Printable_Palette, math), offset_of(Palette, math)},
	{"bin", offset_of(Printable_Palette, bin), offset_of(Palette, bin)},
	{"btext", offset_of(Printable_Palette, btext), offset_of(Palette, btext)},
	{"push", offset_of(Printable_Palette, push), offset_of(Palette, push)},
	{"pop", offset_of(Printable_Palette, pop), offset_of(Palette, pop)},
	{"crypto", offset_of(Printable_Palette, crypto), offset_of(Palette, crypto)},
	{"jmp", offset_of(Printable_Palette, jmp), offset_of(Palette, jmp)},
	{"cjmp", offset_of(Printable_Palette, cjmp), offset_of(Palette, cjmp)},
	{"call", offset_of(Printable_Palette, call), offset_of(Palette, call)},
	{"nop", offset_of(Printable_Palette, nop), offset_of(Palette, nop)},
	{"ret", offset_of(Printable_Palette, ret), offset_of(Palette, ret)},
	{"trap", offset_of(Printable_Palette, trap), offset_of(Palette, trap)},
	{"ucall", offset_of(Printable_Palette, ucall), offset_of(Palette, ucall)},
	{"ujmp", offset_of(Printable_Palette, ujmp), offset_of(Palette, ujmp)},
	{"swi", offset_of(Printable_Palette, swi), offset_of(Palette, swi)},
	{"cmp", offset_of(Printable_Palette, cmp), offset_of(Palette, cmp)},
	{"reg", offset_of(Printable_Palette, reg), offset_of(Palette, reg)},
	{"creg", offset_of(Printable_Palette, creg), offset_of(Palette, creg)},
	{"num", offset_of(Printable_Palette, num), offset_of(Palette, num)},
	{"mov", offset_of(Printable_Palette, mov), offset_of(Palette, mov)},
	{"func_var", offset_of(Printable_Palette, func_var), offset_of(Palette, func_var)},
	{"func_var_type", offset_of(Printable_Palette, func_var_type), offset_of(Palette, func_var_type)},
	{"func_var_addr", offset_of(Printable_Palette, func_var_addr), offset_of(Palette, func_var_addr)},
	{"widget_bg", offset_of(Printable_Palette, widget_bg), offset_of(Palette, widget_bg)},
	{"widget_sel", offset_of(Printable_Palette, widget_sel), offset_of(Palette, widget_sel)},
	{"meta", offset_of(Printable_Palette, meta), offset_of(Palette, meta)},
	{"ai.read", offset_of(Printable_Palette, ai_read), offset_of(Palette, ai_read)},
	{"ai.write", offset_of(Printable_Palette, ai_write), offset_of(Palette, ai_write)},
	{"ai.exec", offset_of(Printable_Palette, ai_exec), offset_of(Palette, ai_exec)},
	{"ai.seq", offset_of(Printable_Palette, ai_seq), offset_of(Palette, ai_seq)},
	{"ai.ascii", offset_of(Printable_Palette, ai_ascii), offset_of(Palette, ai_ascii)},
	{"graph.box", offset_of(Printable_Palette, graph_box), offset_of(Palette, graph_box)},
	{"graph.box2", offset_of(Printable_Palette, graph_box2), offset_of(Palette, graph_box2)},
	{"graph.box3", offset_of(Printable_Palette, graph_box3), offset_of(Palette, graph_box3)},
	{"graph.box4", offset_of(Printable_Palette, graph_box4), offset_of(Palette, graph_box4)},
	{"graph.true", offset_of(Printable_Palette, graph_true), offset_of(Palette, graph_true)},
	{"graph.false", offset_of(Printable_Palette, graph_false), offset_of(Palette, graph_false)},
	{"graph.ujump", offset_of(Printable_Palette, graph_ujump), offset_of(Palette, graph_ujump)},
	{"graph.current", offset_of(Printable_Palette, graph_current), offset_of(Palette, graph_current)},
	{"graph.traced", offset_of(Printable_Palette, graph_traced), offset_of(Palette, graph_traced)},
	{"diff.unknown", offset_of(Printable_Palette, diff_unknown), offset_of(Palette, diff_unknown)},
	{"diff.new", offset_of(Printable_Palette, diff_new), offset_of(Palette, diff_new)},
	{"diff.match", offset_of(Printable_Palette, diff_match), offset_of(Palette, diff_match)},
	{"diff.unmatch", offset_of(Printable_Palette, diff_unmatch), offset_of(Palette, diff_unmatch)},
	{"gui.match.perfect", offset_of(Printable_Palette, gui_match_perfect), offset_of(Palette, gui_match_perfect)},
	{"gui.match.partial", offset_of(Printable_Palette, gui_match_partial), offset_of(Palette, gui_match_partial)},
	{"gui.cflow", offset_of(Printable_Palette, gui_cflow), offset_of(Palette, gui_cflow)},
	{"gui.dataoffset", offset_of(Printable_Palette, gui_dataoffset), offset_of(Palette, gui_dataoffset)},
	{"gui.background", offset_of(Printable_Palette, gui_background), offset_of(Palette, gui_background)},
	{"gui.alt_background", offset_of(Printable_Palette, gui_alt_background), offset_of(Palette, gui_alt_background)},
	{"gui.border", offset_of(Printable_Palette, gui_border), offset_of(Palette, gui_border)},
	{"wordhl", offset_of(Printable_Palette, wordhl), offset_of(Palette, wordhl)},
	{"linehl", offset_of(Printable_Palette, linehl), offset_of(Palette, linehl)},
}

@(private = "file")
Named_Color :: struct {
	name:                cstring,
	color:               Color,
	sequence:            cstring,
	background_sequence: cstring,
}

@(private = "file", rodata)
named_colors := [?]Named_Color {
	{"black", COLOR_BLACK, ANSI_BLACK, ANSI_BG_BLACK},
	{"red", COLOR_RED, ANSI_RED, ANSI_BG_RED},
	{"white", COLOR_WHITE, ANSI_WHITE, ANSI_BG_WHITE},
	{"green", COLOR_GREEN, ANSI_GREEN, ANSI_BG_GREEN},
	{"magenta", COLOR_MAGENTA, ANSI_MAGENTA, ANSI_BG_MAGENTA},
	{"yellow", COLOR_YELLOW, ANSI_YELLOW, ANSI_BG_YELLOW},
	{"cyan", COLOR_CYAN, ANSI_CYAN, ANSI_BG_CYAN},
	{"blue", COLOR_BLUE, ANSI_BLUE, ANSI_BG_BLUE},
	{"gray", COLOR_GRAY, ANSI_GRAY, ANSI_BG_GRAY},
	{"bblack", COLOR_BRIGHT_BLACK, ANSI_BRIGHT_BLACK, ANSI_BG_BRIGHT_BLACK},
	{"bred", COLOR_BRIGHT_RED, ANSI_BRIGHT_RED, ANSI_BG_BRIGHT_RED},
	{"bwhite", COLOR_BRIGHT_WHITE, ANSI_BRIGHT_WHITE, ANSI_BG_BRIGHT_WHITE},
	{"bgreen", COLOR_BRIGHT_GREEN, ANSI_BRIGHT_GREEN, ANSI_BG_BRIGHT_GREEN},
	{"bmagenta", COLOR_BRIGHT_MAGENTA, ANSI_BRIGHT_MAGENTA, ANSI_BG_BRIGHT_MAGENTA},
	{"byellow", COLOR_BRIGHT_YELLOW, ANSI_BRIGHT_YELLOW, ANSI_BG_BRIGHT_YELLOW},
	{"bcyan", COLOR_BRIGHT_CYAN, ANSI_BRIGHT_CYAN, ANSI_BG_BRIGHT_CYAN},
	{"bblue", COLOR_BRIGHT_BLUE, ANSI_BRIGHT_BLUE, ANSI_BG_BRIGHT_BLUE},
	{"none", COLOR_NULL, ANSI_RESET, ANSI_RESET},
}

// The indices of linehl and widget_bg are fallbacks, the table of 16 colors has
// nothing similar.
@(private = "file", rodata)
default_palette := Palette {
	b0x00              = COLOR_GREEN,
	b0xlo              = COLOR_YELLOW,
	b0x7f              = COLOR_CYAN,
	b0xhi              = COLOR_WHITE,
	b0xff              = COLOR_RED,
	args               = COLOR_YELLOW,
	bin                = COLOR_CYAN,
	btext              = COLOR_YELLOW,
	call               = COLOR_BRIGHT_GREEN,
	ucall              = COLOR_GREEN,
	ujmp               = COLOR_GREEN,
	cjmp               = COLOR_GREEN,
	cmp                = COLOR_CYAN,
	comment            = COLOR_RED,
	usercomment        = COLOR_WHITE,
	creg               = COLOR_CYAN,
	flag               = COLOR_CYAN,
	fline              = COLOR_CYAN,
	floc               = COLOR_CYAN,
	flow               = COLOR_CYAN,
	flow2              = COLOR_BLUE,
	fname              = COLOR_RED,
	help               = COLOR_GREEN,
	input              = COLOR_WHITE,
	invalid            = COLOR_BRIGHT_RED,
	jmp                = COLOR_GREEN,
	label              = COLOR_CYAN,
	math               = COLOR_YELLOW,
	mov                = COLOR_WHITE,
	nop                = COLOR_BLUE,
	num                = COLOR_YELLOW,
	offset             = COLOR_GREEN,
	other              = COLOR_WHITE,
	pop                = COLOR_BRIGHT_MAGENTA,
	prompt             = COLOR_YELLOW,
	push               = COLOR_MAGENTA,
	crypto             = COLOR_BG_BLUE,
	reg                = COLOR_CYAN,
	ret                = COLOR_RED,
	swi                = COLOR_MAGENTA,
	trap               = COLOR_BRIGHT_RED,
	ai_read            = COLOR_GREEN,
	ai_write           = COLOR_BLUE,
	ai_exec            = COLOR_RED,
	ai_seq             = COLOR_MAGENTA,
	ai_ascii           = COLOR_YELLOW,
	gui_cflow          = COLOR_YELLOW,
	gui_dataoffset     = COLOR_YELLOW,
	gui_background     = COLOR_BLACK,
	gui_alt_background = COLOR_WHITE,
	gui_border         = COLOR_BLACK,
	wordhl             = COLOR_BG_RED,
	meta               = COLOR_GRAY,
	linehl             = {a = ALPHA_BG, b = 0x80, id16 = 4},
	func_var           = COLOR_WHITE,
	func_var_type      = COLOR_BLUE,
	func_var_addr      = COLOR_CYAN,
	widget_bg          = {a = ALPHA_BG, r = 0x30, g = 0x30, b = 0x30},
	widget_sel         = COLOR_BG_RED,
	graph_box          = COLOR_NULL,
	graph_box2         = COLOR_BLUE,
	graph_box3         = COLOR_MAGENTA,
	graph_box4         = COLOR_GRAY,
	graph_true         = COLOR_GREEN,
	graph_false        = COLOR_RED,
	graph_ujump        = COLOR_BLUE,
	graph_traced       = COLOR_YELLOW,
	graph_current      = COLOR_BLUE,
	diff_unknown       = COLOR_MAGENTA,
	diff_new           = COLOR_RED,
	diff_match         = COLOR_GRAY,
	diff_unmatch       = COLOR_YELLOW,
	gui_match_partial  = COLOR_RED,
	gui_match_perfect  = COLOR_GREEN,
}

@(private = "file")
Attribute :: struct {
	mask:  u8,
	name:  cstring,
	style: cstring,
}

// There is no style for blinking, which CSS does not support without an animation.
@(private = "file", rodata)
attributes := [?]Attribute {
	{ATTR_BOLD, "bold", " font-weight: bold;"},
	{ATTR_DIM, "dim", " filter: brightness(50%);"},
	{ATTR_ITALIC, "italic", " font-style: italic;"},
	{ATTR_UNDERLINE, "underline", " text-decoration: underline;"},
	{ATTR_BLINK, "blink", nil},
}

@(private = "file")
sequence_at :: #force_inline proc "contextless" (palette: ^Printable_Palette, key: Palette_Key) -> ^cstring {
	return (^cstring)(uintptr(palette) + key.sequence)
}

@(private = "file")
color_at :: #force_inline proc "contextless" (palette: ^Palette, key: Palette_Key) -> ^Color {
	return (^Color)(uintptr(palette) + key.color)
}

// Returns the color with the name, or nil.
@(private = "file")
find_color :: proc "contextless" (cons: ^Cons, name: cstring) -> ^Color {
	for key in palette_keys {
		if util.strcmp(name, key.name) == 0 {
			return color_at(&cons.current.cpal, key)
		}
	}
	return nil
}

// Create the escape sequences and the rainbow, which has all colors sorted by
// their value.
@(private = "file")
update_sequences :: proc "contextless" (ctx: ^Context) {
	values: [len(palette_keys)]u32
	for key, count in palette_keys {
		color := color_at(&ctx.cpal, key)
		sequence := sequence_at(&ctx.pal, key)
		util.free(rawptr(sequence^))
		sequence^ = rz_cons_rgb_str_mode(Color_Mode(ctx.color_mode), nil, 0, color)

		value := u32(color.r) << 16 | u32(color.g) << 8 | u32(color.b)
		i := count
		for ; i > 0 && values[i - 1] > value; i -= 1 {
			values[i] = values[i - 1]
		}
		values[i] = value
	}
	rz_cons_rainbow_free(ctx)
	rz_cons_rainbow_new(ctx, len(values))
	if ctx.pal.rainbow == nil {
		ctx.pal.rainbow_sz = 0
		return
	}
	for value, i in values {
		ctx.pal.rainbow[i] = util.rz_str_newf("rgb:%06x", c.uint(value))
	}
}

// Set the default colors.
@(export)
rz_cons_pal_init :: proc "c" (ctx: ^Context) {
	ctx.cpal = default_palette
	ctx.cpal.call.attr = ATTR_BOLD
	ctx.cpal.invalid.attr = ATTR_BOLD
	ctx.cpal.pop.attr = ATTR_BOLD
	ctx.cpal.trap.attr = ATTR_BOLD
	rz_cons_pal_free(ctx)
	ctx.pal.reset = ANSI_RESET
	update_sequences(ctx)
}

// Release the escape sequences. The colors stay.
@(export)
rz_cons_pal_free :: proc "c" (ctx: ^Context) {
	for key in palette_keys {
		sequence := sequence_at(&ctx.pal, key)
		util.free(rawptr(sequence^))
		sequence^ = nil
	}
	rz_cons_rainbow_free(ctx)
}

// Copy the colors. The sequences of destination are created again and must not
// own memory.
@(export)
rz_cons_pal_copy :: proc "c" (destination, source: ^Context) {
	destination.cpal = source.cpal
	destination.pal = {
		reset = ANSI_RESET,
	}
	update_sequences(destination)
}

@(export)
rz_cons_pal_random :: proc "c" (cons: ^Cons) {
	for key in palette_keys {
		color_at(&cons.current.cpal, key)^ = rz_cons_color_random(cons, ALPHA_FG)
	}
	rz_cons_pal_update_event(cons)
}

// Append as much of the sequence as fits into the output with its NUL.
@(private = "file")
append_sequence :: proc "contextless" (output: []u8, sequence: cstring) {
	used := int(util.strlen(cstring(raw_data(output))))
	used += copy(output[used:len(output) - 1], string(sequence))
	output[used] = 0
}

@(private = "file")
has_prefix :: #force_inline proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

// Parse "rgb:123" or "rgb:112233". Invalid digits count as 0.
@(private = "file")
parse_rgb :: proc "contextless" (text: string) -> (color: [3]u8, ok: bool) {
	PREFIX :: "rgb:"
	if !has_prefix(text, PREFIX) {
		return {}, false
	}
	digits := text[len(PREFIX):]
	if len(digits) != 3 && len(digits) != 6 {
		return {}, false
	}
	width := len(digits) / 3
	for &channel, i in color {
		high, low: u8
		util.rz_hex_to_byte(&high, digits[i * width])
		if width == 2 {
			util.rz_hex_to_byte(&low, digits[i * width + 1])
		}
		channel = high << 4 | low
	}
	return color, true
}

// Returns the bits of the attributes, which are separated by spaces, up to the
// first one that is not known.
@(private = "file")
parse_attributes :: proc "contextless" (text: string) -> (bits: u8) {
	rest := text
	for {
		mask: u8
		for attribute in attributes {
			if has_prefix(rest, string(attribute.name)) {
				mask = attribute.mask
				break
			}
		}
		if mask == 0 {
			libc.fprintf(
				libc.stderr,
				"Failed to parse terminal attributes: %.*s\n",
				c.int(len(rest)),
				raw_data(rest),
			)
			return bits
		}
		bits |= mask
		separator := index_of_space(rest)
		if separator < 0 {
			return bits
		}
		rest = rest[separator + 1:]
	}
}

@(private = "file")
index_of_space :: proc "contextless" (text: string) -> int {
	for i in 0 ..< len(text) {
		if text[i] == ' ' {
			return i
		}
	}
	return -1
}

// Parse "<foreground> [<background> [<attributes>]]". The colors are names,
// rgb:123 or rgb:112233, the foreground can also be #112233 or random. If color is
// nil, the escape sequence is returned, which the caller must free, or nil if there
// is none. Otherwise color is set and nil is returned.
@(export)
rz_cons_pal_parse :: proc "c" (cons: ^Cons, text: cstring, color: ^Color) -> cstring {
	if text == nil || ([^]u8)(text)[0] == 0 {
		return nil
	}
	foreground, background, attribute_names := string(text), "", ""
	has_background, has_attributes := false, false
	// A space at the start belongs to the foreground.
	if end := index_of_space(foreground[1:]) + 1; end > 0 {
		has_background = true
		background = foreground[end + 1:]
		foreground = foreground[:end]
		if end = index_of_space(background); end >= 0 {
			has_attributes = true
			attribute_names = background[end + 1:]
			background = background[:end]
		}
	}

	result := COLOR_BLACK
	result.id16 = -1
	output: [128]u8
	is_colored := false
	if foreground == "random" {
		result = rz_cons_color_random(cons, ALPHA_FG)
		is_colored = true
	} else if foreground[0] == '#' {
		if len(foreground) == 7 {
			digits: [7]u8
			copy(digits[:], foreground[1:])
			// Accepts everything that scanf() does, like signs.
			if libc.sscanf(cstring(&digits[0]), "%02hhx%02hhx%02hhx", &result.r, &result.g, &result.b) != 3 {
				libc.fprintf(
					libc.stderr,
					"Error while parsing HTML color: %.*s\n",
					c.int(len(foreground)),
					raw_data(foreground),
				)
			}
			is_colored = true
		} else {
			libc.fprintf(libc.stderr, "Invalid html color code\n")
		}
	} else if rgb, ok := parse_rgb(foreground); ok {
		result.r, result.g, result.b = rgb[0], rgb[1], rgb[2]
		is_colored = true
	}
	if is_colored && color == nil {
		rz_cons_rgb_str(cons, &output[0], len(output), &result)
	}
	if rgb, ok := parse_rgb(background); ok {
		result.a |= ALPHA_BG
		result.r2, result.g2, result.b2 = rgb[0], rgb[1], rgb[2]
		if color == nil {
			used := util.strlen(cstring(&output[0]))
			rz_cons_rgb_str(cons, &output[used], len(output) - used, &result)
		}
	}
	for named in named_colors {
		if foreground == string(named.name) {
			result.r, result.g, result.b = named.color.r, named.color.g, named.color.b
			result.id16 = named.color.id16
			if color == nil {
				append_sequence(output[:], named.sequence)
			}
		}
		if has_background && background == string(named.name) {
			result.a |= ALPHA_BG
			result.r2, result.g2, result.b2 = named.color.r, named.color.g, named.color.b
			if color == nil {
				append_sequence(output[:], named.background_sequence)
			}
		}
	}
	if has_attributes {
		result.attr |= parse_attributes(attribute_names)
	}
	if color != nil {
		if color.a == ALPHA_BG && !has_background {
			result.a = ALPHA_BG
		}
		color^ = result
		return nil
	}
	return util.rz_str_dup(cstring(&output[0])) if output[0] != 0 else nil
}

@(private = "file")
show_sample :: proc "contextless" (cons: ^Cons, foreground: cstring, color: ^Color) {
	background: [32]u8
	rz_cons_rgb_str(cons, &background[0], len(background), color)
	rz_cons_printf(
		cons,
		"%s%s rgb:%02x%02x%02x " + ANSI_RESET,
		foreground,
		cstring(&background[0]),
		c.uint(color.r),
		c.uint(color.g),
		c.uint(color.b),
	)
}

// Print a sample. Every sixth one ends the line.
@(private = "file")
show_sample_in_grid :: proc "contextless" (cons: ^Cons, foreground: cstring, color: ^Color, count: ^int) {
	show_sample(cons, foreground, color)
	count^ += 1
	if count^ % 6 == 0 {
		rz_cons_newline(cons)
	}
}

@(private = "file")
show_grey :: proc "contextless" (cons: ^Cons) {
	rz_cons_strcat(cons, "\nGreyscale:\n")
	count := 0
	for level := 0x08; level <= 0xee; level += 0xa {
		color := COLOR_BLACK
		color.r, color.g, color.b = u8(level), u8(level), u8(level)
		show_sample_in_grid(cons, ANSI_WHITE if level < 0x76 else ANSI_BLACK, &color, &count)
	}
}

@(private = "file")
show_256 :: proc "contextless" (cons: ^Cons) {
	levels := [?]u8{0x00, 0x5f, 0x50, 0x78, 0xa0, 0xc8, 0xf0}
	rz_cons_strcat(cons, "\n\nXTerm colors:\n")
	color := COLOR_BLACK
	for r in levels {
		for b in levels {
			for g in levels {
				color.r, color.g, color.b = r, g, b
				show_sample(cons, ANSI_WHITE if r <= 0x5f && g <= 0x5f else ANSI_BLACK, &color)
			}
			rz_cons_newline(cons)
		}
	}
}

@(private = "file")
show_rgb :: proc "contextless" (cons: ^Cons) {
	STEP :: 3
	rz_cons_strcat(cons, "\n\nRGB:\n")
	count := 0
	color := COLOR_BLACK
	for r := 0; r <= 0xf; r += STEP {
		for b := 0; b <= 0xf; b += STEP {
			for g := 0; g <= 0xf; g += STEP {
				color.r, color.g, color.b = u8(r * 16), u8(g * 16), u8(b * 16)
				show_sample_in_grid(cons, ANSI_WHITE if r < 6 && g < 5 else ANSI_BLACK, &color, &count)
			}
		}
	}
}

// Print the names of the colors and samples of the color mode.
@(export)
rz_cons_pal_show :: proc "c" (cons: ^Cons) {
	for named in named_colors {
		rz_cons_printf(
			cons,
			"%s%s__" + ANSI_RESET + " %s\n",
			named.sequence,
			named.background_sequence,
			named.name,
		)
	}
	#partial switch Color_Mode(cons.current.color_mode) {
	case .Mode_256:
		show_grey(cons)
		show_256(cons)
	case .Mode_True:
		show_grey(cons)
		show_rgb(cons)
	}
}

// Write the palette as an object to json.
@(export)
rz_cons_pal_list_as_json :: proc "c" (cons: ^Cons, json: ^util.Pj) {
	if !util.precondition(cons != nil && json != nil) {
		return
	}
	util.pj_o(json)
	for key in palette_keys {
		color := color_at(&cons.current.cpal, key)
		util.pj_ko(json, key.name)
		util.pj_ka(json, "rgb")
		util.pj_n(json, u64(color.r))
		util.pj_n(json, u64(color.g))
		util.pj_n(json, u64(color.b))
		util.pj_end(json)
		for attribute in attributes {
			if color.attr & attribute.mask != 0 {
				util.pj_kb(json, attribute.name, true)
			}
		}
		util.pj_end(json)
	}
	util.pj_end(json)
}

// Print the palette as CSS. prefix starts the selectors and may be nil.
@(export)
rz_cons_pal_list_as_css :: proc "c" (cons: ^Cons, prefix: cstring) {
	if !util.precondition(cons != nil) {
		return
	}
	selector_start := util.rz_str_trim_head_ro(prefix) if prefix != nil else ""
	for key in palette_keys {
		color := color_at(&cons.current.cpal, key)
		name: [32]u8
		// The names are shorter.
		length := copy(name[:len(name) - 1], string(key.name))
		for &character in name[:length] {
			if character == '.' {
				character = '_'
			}
		}
		rz_cons_printf(
			cons,
			".%s%s { color: rgb(%u, %u, %u);",
			selector_start,
			cstring(&name[0]),
			c.uint(color.r),
			c.uint(color.g),
			c.uint(color.b),
		)
		for attribute in attributes {
			if color.attr & attribute.mask != 0 && attribute.style != nil {
				rz_cons_strcat(cons, attribute.style)
			}
		}
		rz_cons_strcat(cons, " }\n")
	}
}

// Print the palette for the user.
@(export)
rz_cons_pal_list_visual :: proc "c" (cons: ^Cons) {
	for key in palette_keys {
		color := color_at(&cons.current.cpal, key)
		rz_cons_printf(
			cons,
			" r:%-3u g:%-3u b:%-3u  %s",
			c.uint(color.r),
			c.uint(color.g),
			c.uint(color.b),
			key.name,
		)
		for attribute in attributes {
			if color.attr & attribute.mask != 0 {
				rz_cons_printf(cons, " %s", attribute.name)
			}
		}
		rz_cons_strcat(cons, "\n")
	}
}

// Set the named color, see rz_cons_pal_parse(). It is used after the next
// rz_cons_pal_update_event(). Returns whether there is such a name.
@(export)
rz_cons_pal_set :: proc "c" (cons: ^Cons, name, value: cstring) -> c.int {
	color := find_color(cons, name)
	if color == nil {
		libc.fprintf(libc.stderr, "rz_cons_pal_set: Invalid color %s\n", name)
		return 0
	}
	rz_cons_pal_parse(cons, value, color)
	return 1
}

@(export)
rz_cons_pal_get :: proc "c" (cons: ^Cons, name: cstring) -> Color {
	color := find_color(cons, name)
	return color^ if color != nil else COLOR_NULL
}

@(export)
rz_cons_pal_get_i :: proc "c" (cons: ^Cons, index: c.int) -> Color {
	if index < 0 || index >= len(palette_keys) {
		return COLOR_NULL
	}
	return color_at(&cons.current.cpal, palette_keys[index])^
}

@(export)
rz_cons_pal_get_name :: proc "c" (cons: ^Cons, index: c.int) -> cstring {
	return palette_keys[index].name if index >= 0 && index < len(palette_keys) else nil
}

@(export)
rz_cons_pal_len :: proc "c" () -> c.int {
	return len(palette_keys)
}

// Use the changed colors.
@(export)
rz_cons_pal_update_event :: proc "c" (cons: ^Cons) {
	update_sequences(cons.current)
}

// Allocate an empty rainbow. The strings of the old one are not released.
@(export)
rz_cons_rainbow_new :: proc "c" (ctx: ^Context, size: c.int) {
	ctx.pal.rainbow_sz = size
	util.free(ctx.pal.rainbow)
	ctx.pal.rainbow = ([^]cstring)(util.calloc(size_of(cstring), c.size_t(size)))
}

@(export)
rz_cons_rainbow_free :: proc "c" (ctx: ^Context) {
	if ctx.pal.rainbow != nil {
		for i in 0 ..< ctx.pal.rainbow_sz {
			util.free(rawptr(ctx.pal.rainbow[i]))
		}
	}
	util.free(ctx.pal.rainbow)
	ctx.pal.rainbow = nil
	ctx.pal.rainbow_sz = 0
}

// Returns the sequence of the color number index of count colors which are spread
// over the rainbow, or nil if there is none. A negative count stands for the size of
// the rainbow. The caller must free the result.
@(export)
rz_cons_rainbow_get :: proc "c" (cons: ^Cons, index, count: c.int, is_background: c.bool) -> cstring {
	palette := &cons.current.pal
	count := count if count >= 0 else palette.rainbow_sz
	if index < 0 || index >= count || palette.rainbow == nil {
		return nil
	}
	position := i64(index)
	if count != palette.rainbow_sz {
		position = i64(palette.rainbow_sz) * i64(index) / (i64(count) + 1)
	}
	color := palette.rainbow[position]
	if !is_background || color == nil {
		return rz_cons_pal_parse(cons, color, nil)
	}
	both := util.rz_str_newf("%s %s", color, color)
	defer util.free(rawptr(both))
	return rz_cons_pal_parse(cons, both, nil)
}
