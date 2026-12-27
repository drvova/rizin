// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The address in front of a row.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
LABEL_PADDING :: 10

@(private = "file")
DEFAULT_SEGMENT_GRANULARITY :: 4

@(private = "file")
hex_width :: proc "contextless" (value: u64) -> int {
	digits := 1
	for rest := value >> 4; rest != 0; rest >>= 4 {
		digits += 1
	}
	return digits
}

@(private = "file")
address_width :: proc "contextless" (addr: u64) -> int {
	return len("0x") + max(hex_width(addr), 8)
}

@(private = "file")
delta_width :: proc "contextless" (delta: c.int) -> int {
	return len("+0x") + hex_width(u64(i64(delta)))
}

@(private = "file")
segment_of :: proc "contextless" (addr: u64, granularity: c.int) -> (segment, offset: c.int) {
	offset = c.int(addr & 0xffff)
	if 0 <= granularity && granularity < 64 {
		segment = c.int((addr & ~u64(0xffff)) >> uint(granularity) & 0xffff)
	}
	return
}

// Prints spaces, the distance and the end of the colour.
@(private = "file")
print_delta :: proc "contextless" (console: ^cons.Cons, padding: int, delta: c.int, is_decimal: bool, reset: cstring) {
	spaces := util.rz_str_pad(' ', padding)
	defer util.free(spaces)
	cons.rz_cons_printf(console, "%s+%d%s" if is_decimal else "%s+0x%x%s", spaces, delta, reset)
}

@(private = "file")
print_label :: proc "contextless" (
	console: ^cons.Cons,
	color, invert, label, reset: cstring,
	addr: u64,
	delta: c.int,
	is_decimal: bool,
) {
	padding := address_width(addr) + LABEL_PADDING
	cons.rz_cons_printf(console, "%s%s%s%s", color, invert, label, reset)
	if delta > 0 {
		padding -= delta_width(delta)
		cons.rz_cons_printf(console, "+%d" if is_decimal else "+0x%x", delta)
	}
	spaces := util.rz_str_pad(' ', padding)
	defer util.free(spaces)
	cons.rz_cons_strcat(console, cstring(spaces))
}

@(private = "file")
print_colored :: proc "contextless" (
	p: ^util.Print,
	addr: u64,
	is_inverted, is_segmented: bool,
	granularity: c.int,
	is_decimal: bool,
	delta: c.int,
	label: cstring,
) {
	console := (^cons.Cons)(p.cons)
	reset: cstring = cons.ANSI_RESET if p.resetbg else cons.ANSI_RESET_NOBG
	color := console.current.pal.offset
	invert: cstring = cons.ANSI_INVERT if is_inverted else ""
	number: [32]u8
	text := raw_data(number[:])
	switch {
	case is_segmented && is_decimal:
		segment, offset := segment_of(addr, granularity)
		util.snprintf(text, len(number), "%d:%d", segment, offset)
		cons.rz_cons_printf(console, "%s%s%9s%s", color, invert, text, reset)
	case is_segmented:
		segment, offset := segment_of(addr, granularity)
		cons.rz_cons_printf(console, "%s%s%04x:%04x%s", color, invert, segment, offset, reset)
	case label != nil:
		print_label(console, color, invert, label, reset, addr, delta, is_decimal)
	case delta > 0:
		print_delta(console, address_width(addr) - delta_width(delta), delta, is_decimal, reset)
	case is_decimal:
		util.snprintf(text, len(number), "%llu", addr)
		cons.rz_cons_printf(console, "%s%s%10s%s", color, invert, text, reset)
	case bool(p.wide_offsets):
		cons.rz_cons_printf(console, "%s%s0x%016llx%s", color, invert, addr, reset)
	case:
		cons.rz_cons_printf(console, "%s%s0x%08llx%s", color, invert, addr, reset)
	}
	cons.rz_cons_strcat(console, " ")
}

@(private = "file")
print_plain :: proc "contextless" (
	p: ^util.Print,
	addr: u64,
	is_segmented: bool,
	granularity: c.int,
	is_decimal: bool,
	delta: c.int,
) {
	console := (^cons.Cons)(p.cons)
	reset: cstring = cons.ANSI_RESET if p.resetbg else cons.ANSI_RESET_NOBG
	number: [32]u8
	text := raw_data(number[:])
	switch {
	case is_segmented && is_decimal:
		segment, offset := segment_of(addr, granularity)
		util.snprintf(text, len(number), "%d:%d", segment, offset)
		cons.rz_cons_printf(console, "%9s%s", text, reset)
	case is_segmented:
		segment, offset := segment_of(addr, granularity)
		cons.rz_cons_printf(console, "%04x:%04x", segment, offset)
	case delta > 0:
		print_delta(console, address_width(addr) - delta_width(delta) - 8, delta, is_decimal, reset)
	case is_decimal:
		util.snprintf(text, len(number), "%llu", addr)
		cons.rz_cons_printf(console, "%10s", text)
	case:
		cons.rz_cons_printf(console, "0x%08llx ", addr)
	}
}

@(export)
rz_print_offset_sg :: proc "c" (
	p: ^util.Print,
	off: u64,
	invert, offseg, seggrn, offdec, delta: c.int,
	label: cstring,
) {
	if .Color in p.flags {
		print_colored(p, off, invert != 0, offseg != 0, seggrn, offdec != 0, delta, label)
	} else {
		print_plain(p, off, offseg != 0, seggrn, offdec != 0, delta)
	}
}

@(export)
rz_print_offset :: proc "c" (p: ^util.Print, off: u64, invert, offseg, offdec, delta: c.int, label: cstring) {
	rz_print_offset_sg(p, off, invert, offseg, DEFAULT_SEGMENT_GRANULARITY, offdec, delta, label)
}
