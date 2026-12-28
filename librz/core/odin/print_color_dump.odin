// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// A dump which shows every byte as a coloured cell.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
DEFAULT_COLUMNS :: 32

// From a small value to a large one, for terminals without colours
@(private = "file", rodata)
shades := [9]u8{' ', '.', ',', ':', ';', '!', 'O', '@', '#'}

@(private = "file", rodata)
byte_colors := [256]u32 {
	0x000000, 0x560000, 0x640000, 0x750000, 0x870000, 0x9b0000, 0xb00000, 0xc60000,
	0xdd0000, 0xf50000, 0xff0f0f, 0xff2828, 0xff4343, 0xff5e5e, 0xff7979, 0xfe9595,
	0x4c1600, 0x561900, 0x641e00, 0x752300, 0x872800, 0x9b2e00, 0xb03400, 0xc63b00,
	0xdd4200, 0xf54900, 0xff570f, 0xff6928, 0xff7b43, 0xff8e5e, 0xffa179, 0xfeb595,
	0x4c3900, 0x564000, 0x644b00, 0x755700, 0x876500, 0x9b7400, 0xb08400, 0xc69400,
	0xdda600, 0xf5b800, 0xffc30f, 0xffc928, 0xffd043, 0xffd65e, 0xffdd79, 0xfee495,
	0x4c4c00, 0x565600, 0x646400, 0x757500, 0x878700, 0x9b9b00, 0xb0b000, 0xc6c600,
	0xdddd00, 0xf5f500, 0xffff0f, 0xffff28, 0xffff43, 0xffff5e, 0xffff79, 0xfffe95,
	0x324c00, 0x395600, 0x426400, 0x4e7500, 0x5a8700, 0x679b00, 0x75b000, 0x84c600,
	0x93dd00, 0xa3f500, 0xafff0f, 0xb7ff28, 0xc0ff43, 0xc9ff5e, 0xd2ff79, 0xdbfe95,
	0x1f4c00, 0x235600, 0x296400, 0x307500, 0x388700, 0x409b00, 0x49b000, 0x52c600,
	0x5cdd00, 0x66f500, 0x73ff0f, 0x82ff28, 0x91ff43, 0xa1ff5e, 0xb1ff79, 0xc1fe95,
	0x004c00, 0x005600, 0x006400, 0x007500, 0x008700, 0x009b00, 0x00b000, 0x00c600,
	0x00dd00, 0x00f500, 0x0fff0f, 0x28ff28, 0x43ff43, 0x5eff5e, 0x79ff79, 0x95fe95,
	0x004c19, 0x00561c, 0x006421, 0x007527, 0x00872d, 0x009b33, 0x00b03a, 0x00c642,
	0x00dd49, 0x00f551, 0x0fff5f, 0x28ff70, 0x43ff81, 0x5eff93, 0x79ffa6, 0x95feb8,
	0x004c4c, 0x005656, 0x006464, 0x007575, 0x008787, 0x009b9b, 0x00b0b0, 0x00c6c6,
	0x00dddd, 0x00f5f5, 0x0ffffe, 0x28fffe, 0x43fffe, 0x5efffe, 0x79ffff, 0x95fffe,
	0x00394c, 0x004056, 0x004b64, 0x005775, 0x006587, 0x00749b, 0x0084b0, 0x0094c6,
	0x00a6dd, 0x00b8f5, 0x0fc3ff, 0x28c9ff, 0x43d0ff, 0x5ed6ff, 0x79ddff, 0x95e4fe,
	0x00264c, 0x002b56, 0x003264, 0x003a75, 0x004387, 0x004d9b, 0x0058b0, 0x0063c6,
	0x006edd, 0x007af5, 0x0f87ff, 0x2893ff, 0x43a1ff, 0x5eaeff, 0x79bcff, 0x95cafe,
	0x00134c, 0x001556, 0x001964, 0x001d75, 0x002187, 0x00269b, 0x002cb0, 0x0031c6,
	0x0037dd, 0x003df5, 0x0f4bff, 0x285eff, 0x4372ff, 0x5e86ff, 0x799aff, 0x95b0fe,
	0x19004c, 0x1c0056, 0x210064, 0x270075, 0x2d0087, 0x33009b, 0x3a00b0, 0x4200c6,
	0x4900dd, 0x5100f5, 0x5f0fff, 0x7028ff, 0x8143ff, 0x935eff, 0xa679ff, 0xb895fe,
	0x33004c, 0x390056, 0x420064, 0x4e0075, 0x5a0087, 0x67009b, 0x7500b0, 0x8400c6,
	0x9300dd, 0xa300f5, 0xaf0fff, 0xb728ff, 0xc043ff, 0xc95eff, 0xd279ff, 0xdb95fe,
	0x4c004c, 0x560056, 0x640064, 0x750075, 0x870087, 0x9b009b, 0xb000b0, 0xc600c6,
	0xdd00dd, 0xf500f5, 0xfe0fff, 0xfe28ff, 0xfe43ff, 0xfe5eff, 0xfe79ff, 0xfe95fe,
	0x4c0032, 0x560039, 0x640042, 0x75004e, 0x87005a, 0x9b0067, 0xb00075, 0xc60084,
	0xdd0093, 0xf500a3, 0xff0faf, 0xff28b7, 0xff43c0, 0xff5ec9, 0xff79d2, 0xffffff,
}

@(private = "file")
Color_Dump :: struct {
	core:                ^Core,
	block:               []u8,
	columns:             int,
	is_square:           bool,
	has_color:           bool,
	shows_flags:         bool,
	shows_section:       bool,
	shows_offset:        bool,
	shows_unallocated:   bool,
}

@(private = "file")
byte_color :: proc "contextless" (console: ^cons.Cons, value: u8) -> cstring {
	color := byte_colors[value]
	// The weights are relative to red, so that the largest brightness is more than 3 * 255
	brightness := (color >> 16 & 0xff) + 2 * (color >> 8 & 0xff) + (color & 0xff) / 3
	foreground: cstring = "fff" if brightness <= 3 * 0x7f else "000"
	description := util.rz_str_newf("rgb:%s rgb:%06x", foreground, color)
	defer util.free(rawptr(description))
	return cons.rz_cons_pal_parse(console, description, nil)
}

@(private = "file")
is_shade :: proc "contextless" (character: u8) -> bool {
	for shade in shades {
		if shade == character {
			return true
		}
	}
	return character == 0
}

// The two characters of a square cell: the start of the name of a flag, or twice the character.
@(private = "file")
square_cell :: proc "contextless" (dump: ^Color_Dump, addr: u64, character: u8) -> (u8, u8) {
	if dump.shows_flags {
		if item := flag.rz_flag_get_i(dump.core.flags, addr); item != nil {
			name := ([^]u8)(item.name)
			if name[1] != 0 {
				return name[0], name[1]
			}
			return ' ', name[0]
		}
	}
	return character, character
}

@(private = "file")
print_cell :: proc "contextless" (dump: ^Color_Dump, index: int) {
	core := dump.core
	addr := core.offset + u64(index)
	value := dump.block[index]
	character: u8 = ' '
	color: cstring
	if dump.has_color {
		color = byte_color(core.cons, value)
	} else {
		character = shades[int(f32(value) / 255 * (len(shades) - 1))]
	}
	if core.print.cur_enabled && int(core.print.cur) == index {
		character = '_'
	}
	if dump.shows_unallocated && !core.print.iob.is_valid_offset(core.print.iob.io, addr, 0) {
		character = core.print.io_unalloc_ch
		if dump.has_color {
			util.free(rawptr(color))
			color = util.rz_str_dup(cons.ANSI_RESET)
			character = '.' if character == ' ' else character
		} else {
			character = '?' if is_shade(character) else character
		}
	}
	defer util.free(rawptr(color))
	if dump.is_square {
		first, second := square_cell(dump, addr, character)
		cons.rz_cons_printf(core.cons, "%s%c%c", text_or_empty(color), c.int(first), c.int(second))
	} else {
		cons.rz_cons_printf(core.cons, "%s%c", text_or_empty(color), c.int(character))
	}
}

@(private)
print_color_dump :: proc "contextless" (core: ^Core, block: []u8) {
	settings := core.config
	columns := i32(config.rz_config_get_i(settings, "hex.cols"))
	dump := Color_Dump {
		core              = core,
		block             = block,
		columns           = int(columns) if 1 <= columns && columns <= 0xfffff else DEFAULT_COLUMNS,
		is_square         = config.rz_config_get_i(settings, "scr.square") != 0,
		has_color         = config.rz_config_get_i(settings, "scr.color") != 0,
		shows_flags       = config.rz_config_get_i(settings, "asm.flags") != 0,
		shows_section     = config.rz_config_get_i(settings, "hex.section") != 0,
		shows_offset      = config.rz_config_get_i(settings, "hex.offset") != 0,
		shows_unallocated = .Unallocated in core.print.flags,
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for start := 0; start < len(block); start += dump.columns {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		addr := core.offset + u64(start)
		if dump.shows_section {
			name := section_name_at(core, addr)
			defer util.free(rawptr(name))
			cons.rz_cons_printf(core.cons, "%20s ", text_or_empty(name))
		}
		if dump.shows_offset {
			util.rz_print_addr(core.print, addr)
		}
		for index in start ..< min(start + dump.columns, len(block)) {
			print_cell(&dump, index)
		}
		if dump.has_color {
			print_text(core, cons.ANSI_RESET)
		}
		cons.rz_cons_newline(core.cons)
	}
}
