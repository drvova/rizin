// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Dumps which show the bytes as bits, tiles or pictures.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
BITS_ROW_SIZE :: 4

// The size of 8 rows of 8 pixels with 2 bits each
@(private = "file")
TILE_SIZE :: 16

@(private = "file", rodata)
pixel_colors := [4]cstring{cons.ANSI_BG_WHITE, cons.ANSI_BG_RED, cons.ANSI_BG_BLUE, cons.ANSI_BG_BLACK}

@(private = "file", rodata)
pixel_symbols := [4]cstring{"##", "==", "--", ".."}

@(private = "file", rodata)
pictures := [256]cstring {
	"🌀", "🌂", "🌅", "🌈", "🌙", "🌞", "🌟", "🌠", "🌰", "🌱", "🌲", "🌳", "🌴", "🌵", "🌷", "🌸",
	"🌹", "🌺", "🌻", "🌼", "🌽", "🌾", "🌿", "🍀", "🍁", "🍂", "🍃", "🍄", "🍅", "🍆", "🍇", "🍈",
	"🍉", "🍊", "🍋", "🍌", "🍍", "🍎", "🍏", "🍐", "🍑", "🍒", "🍓", "🍔", "🍕", "🍖", "🍗", "🍘",
	"🍜", "🍝", "🍞", "🍟", "🍠", "🍡", "🍢", "🍣", "🍤", "🍥", "🍦", "🍧", "🍨", "🍩", "🍪", "🍫",
	"🍬", "🍭", "🍮", "🍯", "🍰", "🍱", "🍲", "🍳", "🍴", "🍵", "🍶", "🍷", "🍸", "🍹", "🍺", "🍻",
	"🍼", "🎀", "🎁", "🎂", "🎃", "🎄", "🎅", "🎈", "🎉", "🎊", "🎋", "🎌", "🎍", "🎎", "🎏", "🎒",
	"🎓", "🎠", "🎡", "🎢", "🎣", "🎤", "🎥", "🎦", "🎧", "🎨", "🎩", "🎪", "🎫", "🎬", "🎭", "🎮",
	"🎯", "🎰", "🎱", "🎲", "🎳", "🎴", "🎵", "🎷", "🎸", "🎹", "🎺", "🎻", "🎽", "🎾", "🎿", "🏀",
	"🏁", "🏂", "🏃", "🏄", "🏆", "🏇", "🏈", "🏉", "🏊", "🐀", "🐁", "🐂", "🐃", "🐄", "🐅", "🐆",
	"🐇", "🐈", "🐉", "🐊", "🐋", "🐌", "🐍", "🐎", "🐏", "🐐", "🐑", "🐒", "🐓", "🐔", "🐕", "🐖",
	"🐗", "🐘", "🐙", "🐚", "🐛", "🐜", "🐝", "🐞", "🐟", "🐠", "🐡", "🐢", "🐣", "🐤", "🐥", "🐦",
	"🐧", "🐨", "🐩", "🐪", "🐫", "🐬", "🐭", "🐮", "🐯", "🐰", "🐱", "🐲", "🐳", "🐴", "🐵", "🐶",
	"🐷", "🐸", "🐹", "🐺", "🐻", "🐼", "🐽", "🐾", "👀", "👂", "👃", "👄", "👅", "👆", "👇", "👈",
	"👉", "👊", "👋", "👌", "👍", "👎", "👏", "👐", "👑", "👒", "👓", "👔", "👕", "👖", "👗", "👘",
	"👙", "👚", "👛", "👜", "👝", "👞", "👟", "👠", "👡", "👢", "👣", "👤", "👥", "👦", "👧", "👨",
	"👩", "👪", "👮", "👯", "👺", "👻", "👼", "👽", "👾", "👿", "💀", "💁", "💂", "💃", "💄", "💅",
}

@(private = "file")
print_bits_address :: proc "contextless" (core: ^Core, addr: u64) {
	shown := addr
	if core.print.pava {
		if virtual := io.rz_io_p2v(core.io, addr); virtual != max(u64) {
			shown = virtual
		}
	}
	section := util.rz_print_section_str(core.print, shown)
	defer util.free(section)
	print_text(core, cstring(section))
	rz_print_offset(core.print, shown, 0, 0, 0, 0, nil)
}

@(private = "file")
print_bits_of_byte :: proc "contextless" (core: ^Core, index: c.int, data: [^]u8) {
	text: [9]u8
	util.rz_str_bits(raw_data(text[:]), data, 8, nil)
	is_selected := bool(util.rz_print_have_cursor(core.print, index, 1))
	if is_selected {
		print_text(core, cons.ANSI_INVERT)
	}
	cons.rz_cons_printf(core.cons, "%.4s.%s  ", raw_data(text[:]), raw_data(text[4:]))
	if is_selected {
		print_text(core, cons.ANSI_INVERT_RESET)
	}
}

rz_print_hexdump_bits_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := signed_length(core, argc, argv)
	if length == 0 {
		return .Ok
	}
	bytes := bytes_at_seek(core, i64(length))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for index in 0 ..< int(length) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		column := index % BITS_ROW_SIZE
		if column == 0 {
			print_bits_address(core, core.offset + u64(index))
		}
		print_bits_of_byte(core, c.int(index), bytes[index:])
		if column != BITS_ROW_SIZE - 1 {
			continue
		}
		row := bytes[index - column:][:BITS_ROW_SIZE]
		characters: [BITS_ROW_SIZE + 1]u8
		for value, position in row {
			characters[position] = value if ' ' <= value && value <= '~' else '.'
		}
		cons.rz_cons_printf(core.cons, "0x%08x  %s\n", u32(read_word(row, true)), raw_data(characters[:]))
	}
	return .Ok
}

rz_print_hexdump_emoji_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := signed_length(core, argc, argv)
	if length == 0 {
		return .Ok
	}
	bytes := bytes_at_seek(core, i64(length))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	columns := int(max(core.print.cols, 1))
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for start := 0; start < int(length); start += columns {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		end := min(start + columns, int(length))
		util.rz_print_addr(core.print, core.offset + u64(start))
		for value in bytes[start:end] {
			cons.rz_cons_printf(core.cons, "%s ", pictures[value])
		}
		for _ in end ..< start + columns {
			print_text(core, "  ")
		}
		print_text(core, " ")
		for value, column in bytes[start:end] {
			util.rz_print_byte(core.print, "%c", c.int(start + column), value)
		}
		cons.rz_cons_newline(core.cons)
	}
	return .Ok
}

@(private = "file")
print_tile_row :: proc "contextless" (core: ^Core, low, high: u8, has_color: bool) {
	for bit := u8(0x80); bit != 0; bit >>= 1 {
		value := (1 if low & bit != 0 else 0) + (2 if high & bit != 0 else 0)
		if has_color {
			cons.rz_cons_printf(core.cons, "%s  ", pixel_colors[value])
		} else {
			print_text(core, pixel_symbols[value])
		}
	}
}

rz_cmd_print_2bpp_tiles_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := length_argument(core, argc, argv)
	if length == 0 {
		return .Ok
	}
	if u64(length) < TILE_SIZE {
		report_error("core: a tile has 16 bytes\n")
		return .Error
	}
	bytes := bytes_at_seek(core, length)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	has_color := i32(config.rz_config_get_i(core.config, "scr.color")) > 0
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for row in 0 ..< TILE_SIZE / 2 {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		for tile in 0 ..< int(length) / TILE_SIZE {
			if util.rz_interrupt_is_breaked(core.intr) {
				break
			}
			start := tile * TILE_SIZE + 2 * row
			print_tile_row(core, bytes[start], bytes[start + 1], has_color)
		}
		if has_color {
			print_text(core, cons.ANSI_RESET)
		}
		cons.rz_cons_newline(core.cons)
	}
	return .Ok
}
