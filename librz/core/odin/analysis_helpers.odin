// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Small procedures which the files analysis_*.odin share.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

// Mirrors RZ_FLAGS_FS_*, the names of the spaces of flags.
@(private)
FLAG_SPACE_FUNCTIONS :: "functions"
@(private)
FLAG_SPACE_IMPORTS :: "imports"
@(private)
FLAG_SPACE_CLASSES :: "classes"
@(private)
FLAG_SPACE_SYMBOLS :: "symbols"
@(private)
FLAG_SPACE_STRINGS :: "strings"

// Messages which only exist in debug builds, as RZ_LOG_DEBUG() of the C code.
@(private)
LOG_DEBUG_MESSAGES :: #config(RZ_BUILD_DEBUG, false)

// Mirrors RZ_REG_TYPE_ANY.
@(private)
REGISTER_TYPE_ANY :: -1

// Mirrors rz_read_ble().
@(private)
read_integer :: proc "contextless" (data: [^]u8, is_big_endian: bool, bits: int) -> u64 {
	switch bits {
	case 8, 16, 32, 64:
		return read_word(data[:bits / 8], is_big_endian)
	}
	return max(u64)
}

@(private)
read_word :: proc "contextless" (data: []u8, is_big_endian: bool) -> u64 {
	value := u64(0)
	if is_big_endian {
		for digit in data {
			value = value << 8 | u64(digit)
		}
	} else {
		#reverse for digit in data {
			value = value << 8 | u64(digit)
		}
	}
	return value
}

@(private)
list_first :: proc "contextless" (list: ^util.List) -> rawptr {
	return list.head.val if list != nil && list.head != nil else nil
}

@(private)
list_is_empty :: proc "contextless" (list: ^util.List) -> bool {
	return list == nil || list.head == nil
}

@(private)
list_length :: proc "contextless" (list: ^util.List) -> int {
	return int(list.length) if list != nil else 0
}

// Compares for sorting: -1, 0 or 1.
@(private)
compare_addresses :: proc "contextless" (a, b: u64) -> c.int {
	return c.int(a > b) - c.int(a < b)
}

// Creates a flag in the space for functions.
@(private)
set_function_flag :: proc "contextless" (flags: ^flag.Flag, name: cstring, addr: u64, size: u64) {
	util.rz_spaces_push(&flags.spaces, FLAG_SPACE_FUNCTIONS)
	flag.rz_flag_set(flags, name, addr, u32(size))
	util.rz_spaces_pop(&flags.spaces)
}

// The space can have no name.
@(private)
flag_is_in_space :: proc "contextless" (item: ^flag.Flag_Item, space: cstring) -> bool {
	return item.space != nil && item.space.name == space
}

@(private)
has_prefix :: proc "contextless" (text, prefix: cstring) -> bool {
	return text != nil && util.rz_str_startswith(text, prefix)
}

// Text after a prefix, borrowed from it.
@(private)
text_after :: proc "contextless" (text: cstring, length: int) -> cstring {
	return cstring(([^]u8)(text)[length:])
}

@(private)
xref_of :: proc "contextless" (node: ^util.List_Node) -> ^arch.Xref {
	return (^arch.Xref)(node.val)
}

// Overwrites the line of the terminal which shows what the analysis does.
@(private)
print_progress :: proc "contextless" (console: ^cons.Cons, from, to: u64, depth: c.int) {
	cons.rz_cons_clear_line(console, libc.stderr)
	libc.fprintf(libc.stderr, "0x%08llx > 0x%08llx %d\r", from, to, depth)
}

// Whether all bytes are the same as fill: then the data equals itself moved by a byte.
@(private)
is_filled_with :: proc "contextless" (data: []u8, fill: u8) -> bool {
	if len(data) == 0 {
		return true
	}
	return data[0] == fill && util.memcmp(raw_data(data), raw_data(data[1:]), uint(len(data) - 1)) == 0
}
