// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables hex.*.
package rz_core

import "core:c"
import config "rz:config/odin"

@(private = "file")
MAX_COLUMNS :: 1024

@(rodata, private)
HEX_SETTINGS := [?]Setting {
	{name = "hex.header", value = "true", set = set_hex_header, description = "Show header in hexdump"},
	{name = "hex.bytes", value = "true", set = set_hex_bytes, description = "Show bytes column in hexdump"},
	{name = "hex.ascii", value = "true", set = set_hex_ascii, description = "Show ascii column in hexdump"},
	{
		name = "hex.hdroff",
		value = "false",
		set = set_hex_hdroff,
		description = "Show aligned 1 byte in header instead of delta nibble",
	},
	{name = "hex.style", value = "false", set = set_hex_style, description = "Improve the hexdump header style"},
	{name = "hex.pairs", value = "true", set = set_hex_pairs, description = "Show bytes paired in 'px' hexdump"},
	{
		name = "hex.nodot",
		value = "false",
		set = set_hex_nodot,
		description = "Hide the dot before printable characters in HexII mode (pxi)",
	},
	{name = "hex.align", value = "false", set = set_hex_align, description = "Align hexdump with flag + flagsize"},
	{name = "hex.section", value = "false", set = set_hex_section, description = "Show section name before the offset"},
	{
		name = "hex.compact",
		value = "false",
		set = set_hex_compact,
		description = "Show smallest 16 byte col hexdump (60 columns)",
	},
	{
		name = "cmd.hexcursor",
		value = "",
		set = set_cmd_hexcursor,
		description = "If set and cursor is enabled display given pf format string",
	},
	{kind = .Integer, name = "hex.flagsz", description = "If non zero, overrides the flag size in pxa"},
	{kind = .Integer, name = "hex.cols", number = 16, set = set_hex_cols, description = "Number of columns in hexdump"},
	{
		kind = .Integer,
		name = "hex.depth",
		number = 5,
		description = "Maximal level of recurrence while telescoping memory",
	},
	{kind = .Boolean, name = "hex.onechar", value = "false", description = "Number of columns in hexdump"},
	{kind = .Integer, name = "hex.stride", set = set_hex_stride, description = "Line stride in hexdump (default is 0)"},
	{name = "hex.comments", value = "true", set = set_hex_comments, description = "Show comments in 'px' hexdump"},
}

@(private)
set_cmd_hexcursor :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).print.cfmt = node_text(data)
	return true
}

@(private)
set_hex_cols :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.print.cols = c.int(min((^config.Node)(data).i_value, MAX_COLUMNS))
	core.dbg.regcols = core.print.cols / 4
	return true
}

@(private)
set_hex_header :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Header)
}

@(private)
set_hex_bytes :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .No_Hexadecimal, true)
}

@(private)
set_hex_ascii :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .No_Ascii, true)
}

@(private)
set_hex_hdroff :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Header_Offset)
}

@(private)
set_hex_style :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Style)
}

@(private)
set_hex_pairs :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).print.pairs = node_integer(data)
	return true
}

@(private)
set_hex_nodot :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .No_Dot)
}

@(private)
set_hex_align :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Align)
}

@(private)
set_hex_section :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Section)
}

@(private)
set_hex_compact :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Compact)
}

@(private)
set_hex_stride :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).print.stride = node_integer(data)
	return true
}

@(private)
set_hex_comments :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Comment)
}
