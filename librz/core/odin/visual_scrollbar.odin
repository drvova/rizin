// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The scrollbars of the visual mode, which show the flags around the current offset.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

// scr.scrollbar
@(private = "file")
SCROLLBAR_TITLE :: 2

// The debug map or section at the current offset, or the whole file.
@(private = "file")
scroll_range :: proc "contextless" (core: ^Core) -> (from, to: u64) {
	switch {
	case bool(config.rz_config_get_b(core.config, "cfg.debug")):
		return evaluate(core, "$D"), evaluate(core, "$D+$DD")
	case bool(config.rz_config_get_b(core.config, "io.va")):
		return evaluate(core, "$S"), evaluate(core, "$S+$SS")
	}
	return 0, evaluate(core, "$s")
}

@(private = "file")
is_between :: #force_inline proc "contextless" (from, addr, to: u64) -> bool {
	return addr >= from && addr <= to
}

// The address in brackets
@(private = "file")
Address_Label :: struct {
	text:   [32]u8,
	length: c.int,
}

@(private = "file")
make_label :: proc "contextless" (addr: u64) -> (label: Address_Label) {
	label.length = util.snprintf(&label.text[0], len(label.text), "[0x%08llx]", addr)
	return
}

@(private = "file")
print_label_at :: proc "contextless" (core: ^Core, label: ^Address_Label, x, y: c.int) {
	cons.rz_cons_gotoxy(core.cons, x, y)
	cons.rz_cons_strcat(core.cons, cstring(&label.text[0]))
}

// Prints the part of the bar at a position, in reverse if it is the first one with the current offset.
@(private = "file")
print_bar :: proc "contextless" (core: ^Core, bar, highlighted_bar: cstring, from, to: u64, is_found: ^bool) {
	if !is_found^ && is_between(from, core.offset, to) {
		is_found^ = true
		cons.rz_cons_strcat(core.cons, highlighted_bar)
	} else {
		cons.rz_cons_strcat(core.cons, bar)
	}
}

// Shows the flags at the right side of the screen, or at the bottom with scr.scrollbar=3.
rz_core_visual_scrollbar :: proc "contextless" (core: ^Core) {
	style := c.int(config.rz_config_get_i(core.config, "scr.scrollbar"))
	switch {
	case style < SCROLLBAR_TITLE:
		print_right_scrollbar(core)
	case style > SCROLLBAR_TITLE:
		print_bottom_scrollbar(core)
	}
}

@(private = "file")
print_right_scrollbar :: proc "contextless" (core: ^Core) {
	console := core.cons
	rows: c.int
	columns := cons.rz_cons_get_size(console, &rows)
	if columns < 10 || rows < 3 {
		return
	}
	from, to := scroll_range(core)
	first_label, last_label := make_label(from), make_label(to)
	print_label_at(core, &first_label, columns - first_label.length + 1, 2)
	step := (to - from) / u64(rows)
	words := flag.rz_flag_zone_barlist(core.flags, from, step, rows)
	defer util.rz_list_free(words)
	is_found := false
	for i in 0 ..< rows {
		if word := cstring(util.rz_list_pop_head(words)); !util.str_is_empty(word) {
			cons.rz_cons_gotoxy(console, columns - c.int(len(word)) - 1, i + 3)
			cons.rz_cons_printf(console, "%s>", word)
		}
		cons.rz_cons_gotoxy(console, columns, i + 3)
		start := from + step * u64(i)
		print_bar(core, "|", cons.ANSI_INVERT + "|" + cons.ANSI_RESET, start, start + step, &is_found)
	}
	print_label_at(core, &last_label, columns - last_label.length + 1, rows + 1)
	cons.rz_cons_flush(console)
}

@(private = "file")
print_bottom_scrollbar :: proc "contextless" (core: ^Core) {
	console := core.cons
	rows: c.int
	columns := cons.rz_cons_get_size(console, &rows)
	if columns < 10 || rows < 4 {
		return
	}
	from, to := scroll_range(core)
	first_label, last_label := make_label(from), make_label(to)
	print_label_at(core, &first_label, 0, rows + 1)
	left := first_label.length + 1
	width := columns - left * 2 + 1
	step := (to - from) / u64(width) if width > 0 else 0
	words := flag.rz_flag_zone_barlist(core.flags, from, step, rows)
	defer util.rz_list_free(words)
	is_found := false
	for i in 0 ..< width + 1 {
		cons.rz_cons_gotoxy(console, i + left, rows + 1)
		start := from + step * u64(i)
		print_bar(core, "-", cons.ANSI_INVERT + "-" + cons.ANSI_RESET, start, start + step * 2, &is_found)
	}
	for i in 0 ..< width {
		word := cstring(util.rz_list_pop_head(words))
		if util.str_is_empty(word) {
			continue
		}
		start := from + step * u64(i)
		cons.rz_cons_gotoxy(console, i + left - 1, rows)
		is_current := is_between(start, core.offset, start + step * u64(len(word) + 1))
		cons.rz_cons_printf(
			console,
			"%s{%s}%s",
			cstring(cons.ANSI_INVERT if is_current else ""),
			word,
			cstring(cons.ANSI_RESET if is_current else ""),
		)
	}
	print_label_at(core, &last_label, width + left + 1, rows + 1)
	cons.rz_cons_flush(console)
}

// Prints the flags before and behind the current offset in a line above the title, for
// scr.scrollbar=2.
@(private)
print_flag_zones :: proc "contextless" (core: ^Core) {
	if c.int(config.rz_config_get_i(core.config, "scr.scrollbar")) != SCROLLBAR_TITLE {
		return
	}
	console := core.cons
	middle := cons.rz_cons_get_size(console, nil) / 2
	previous, next: cstring
	flag.rz_flag_zone_around(core.flags, core.offset, &previous, &next)
	if previous == nil && next == nil {
		return
	}
	title: [40]u8
	title_length := util.snprintf(&title[0], len(title), "[ 0x%08llx ]", core.offset)
	padding := middle - title_length / 2
	if previous != nil {
		cons.rz_cons_printf(console, "[<< %s]", previous)
		padding -= c.int(len(previous)) + 4
	}
	cons.rz_cons_printf(console, "%*s%s", max(padding, 0), cstring(""), cstring(&title[0]))
	if next != nil {
		padding = middle - title_length - c.int(len(next)) - 4
		cons.rz_cons_printf(console, "%*s[%s >>]", max(padding, 0), cstring(""), next)
	}
	cons.rz_cons_newline(console)
}
