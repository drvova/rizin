// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode for the colors of the palette.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Lines above the preview
@(private = "file")
HEADER_ROWS :: 8

@(private = "file")
KEYS_LINE ::
	"# Press '" + cons.ANSI_RED + "rR" + cons.ANSI_GREEN + "gG" + cons.ANSI_BLUE + "bB" + cons.ANSI_RESET +
	"' or '" + cons.ANSI_BG_RED + "eE" + cons.ANSI_BG_GREEN + "fF" + cons.ANSI_BG_BLUE + "vV" + cons.ANSI_RESET + "' to change foreground/background color\n"

@(private = "file")
Color_Menu :: struct {
	core:            ^Core,
	is_true_color:   bool,
	// Index into the palette
	selected:        c.int,
	color:           cons.Color,
	preview_command: [128]u8,
}

// Limits the parts of the color to the range of the format in which they are set.
@(private = "file")
limit_color :: proc "contextless" (menu: ^Color_Menu) {
	color := &menu.color
	if !menu.is_true_color {
		for part in ([?]^u8{&color.r, &color.g, &color.b, &color.r2, &color.g2, &color.b2}) {
			part^ &= 0xf
		}
	}
	has_background := color.r2 != 0 || color.g2 != 0 || color.b2 != 0
	color.a = cons.ALPHA_FGBG if has_background else cons.ALPHA_FG
}

// Writes the color as the command ec takes it.
@(private = "file")
format_color :: proc "contextless" (menu: ^Color_Menu, text: []u8) {
	color := menu.color
	format: cstring = "rgb:%2.2x%2.2x%2.2x" if menu.is_true_color else "rgb:%x%x%x"
	length := libc.snprintf(raw_data(text), len(text), format, c.int(color.r), c.int(color.g), c.int(color.b))
	if color.a == cons.ALPHA_FGBG {
		text[length] = ' '
		rest := text[length + 1:]
		libc.snprintf(raw_data(rest), len(rest), format, c.int(color.r2), c.int(color.g2), c.int(color.b2))
	}
}

// Prints the escape sequences without their first character, which the terminal would interpret.
@(private = "file")
print_escape_sequences :: proc "contextless" (menu: ^Color_Menu) {
	core := menu.core
	sequences: [64]u8
	cons.rz_cons_rgb_str(core.cons, raw_data(&sequences), len(sequences), &menu.color)
	first := cstring(raw_data(sequences[1:]))
	second := libc.strchr(first, 0x1b)
	length := len(first) if second == nil else int(uintptr(rawptr(second)) - uintptr(rawptr(first)))
	// The index of a color of the mode with 256 colors
	index := libc.atoi(cstring(raw_data(sequences[7:])))
	cons.rz_cons_printf(core.cons, " # %d (\\x1b%.*s)", index, c.int(length), first)
	if second != nil {
		cons.rz_cons_printf(core.cons, " (\\x1b%s)", second[1:])
	}
	cons.rz_cons_newline(core.cons)
}

@(private = "file")
print_header :: proc "contextless" (menu: ^Color_Menu, name, color: cstring) {
	core := menu.core
	theme := rz_core_theme_get(core)
	print_text(core, "# Use '.' to randomize current color and ':' to randomize palette\n")
	print_text(core, KEYS_LINE)
	print_text(core, "# Export colorscheme with command 'ec* > filename'\n")
	cons.rz_cons_printf(
		core.cons,
		"# Preview command: '%s' - Press 'c' to change it\n",
		cstring(raw_data(&menu.preview_command)),
	)
	cons.rz_cons_printf(
		core.cons,
		"# Selected colorscheme : %s  - Use 'hl' or left/right arrow keys to change colorscheme\n",
		theme if theme != nil else "default",
	)
	cons.rz_cons_printf(
		core.cons,
		"# Selected element: %s  - Use 'jk' or up/down arrow keys to change element\n",
		name,
	)
	cons.rz_cons_printf(core.cons, "# ec %s %s", name, color)
	print_escape_sequences(menu)
}

// Sets the color in the palette and shows what it looks like.
@(private = "file")
draw_color_menu :: proc "contextless" (menu: ^Color_Menu) {
	core := menu.core
	cons.rz_cons_clear(core.cons)
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	limit_color(menu)
	color: [64]u8
	format_color(menu, color[:])
	name := cons.rz_cons_pal_get_name(core.cons, menu.selected)
	print_header(menu, name, cstring(raw_data(&color)))
	if cons.rz_cons_pal_set(core.cons, name, cstring(raw_data(&color))) != 0 {
		cons.rz_cons_pal_update_event(core.cons)
	}
	output := rz_core_cmd_str(core, cstring(raw_data(&menu.preview_command)))
	defer util.free(rawptr(output))
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	preview := util.rz_str_ansi_crop(output, 0, 0, u32(columns), u32(rows - HEADER_ROWS))
	defer util.free(preview)
	if preview != nil {
		cons.rz_cons_printf(core.cons, "\n%s", preview)
	}
	cons.rz_cons_flush(core.cons)
}

// Handles the keys which add 1 to a part of the color, or subtract it.
@(private = "file")
change_color_part :: proc "contextless" (color: ^cons.Color, key: c.int) {
	part: ^u8
	switch key {
	case 'r', 'R':
		part = &color.r
	case 'g', 'G':
		part = &color.g
	case 'b', 'B':
		part = &color.b
	case 'e', 'E':
		part = &color.r2
	case 'f', 'F':
		part = &color.g2
	case 'v', 'V':
		part = &color.b2
	case:
		return
	}
	if key >= 'a' {
		part^ = min(part^, 0xfe) + 1
	} else {
		part^ = max(part^, 1) - 1
	}
}

@(private = "file")
ask_for_preview_command :: proc "contextless" (menu: ^Color_Menu) {
	cons.rz_line_set_prompt(menu.core.cons.line, "Preview command> ")
	cons.rz_cons_show_cursor(menu.core.cons, 1)
	cons.rz_cons_fgets(menu.core.cons, raw_data(&menu.preview_command), len(menu.preview_command), 0, nil)
	cons.rz_cons_show_cursor(menu.core.cons, 0)
}

rz_core_visual_colors :: proc "contextless" (core: ^Core) {
	menu := Color_Menu {
		core          = core,
		is_true_color = core.cons.current.color_mode == c.int(cons.Color_Mode.Mode_True),
		color         = cons.rz_cons_pal_get_i(core.cons, 0),
	}
	copy(menu.preview_command[:], "pd $r")
	cons.rz_cons_show_cursor(core.cons, 0)
	for {
		draw_color_menu(&menu)
		key := read_menu_key(core) or_break
		previous := menu.selected
		switch key {
		case 'Q', 'q':
			return
		case 'k':
			menu.selected -= 1
		case 'j':
			menu.selected += 1
		case 'K':
			menu.selected = 0
		case 'J':
			menu.selected = cons.rz_cons_pal_len() - 1
		case 'l', 'h':
			rz_core_theme_nextpal(core, .Next if key == 'l' else .Previous)
			previous = -1
		case ':':
			cons.rz_cons_pal_random(core.cons)
		case '.':
			menu.color.r = u8(util.rz_num_rand32(0xff))
			menu.color.g = u8(util.rz_num_rand32(0xff))
			menu.color.b = u8(util.rz_num_rand32(0xff))
		case 'c':
			ask_for_preview_command(&menu)
		case:
			change_color_part(&menu.color, key)
		}
		if menu.selected < 0 || menu.selected >= cons.rz_cons_pal_len() {
			menu.selected = 0
		}
		if menu.selected != previous {
			menu.color = cons.rz_cons_pal_get_i(core.cons, menu.selected)
		}
	}
}
