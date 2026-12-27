// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The lines above an instruction with the flags and the case labels there.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
FLAG_PREFIX :: ";-- "

// A flag which is named case.<switch address>.<value> or case.default.<switch address>
@(private = "file")
Case_Label :: struct {
	switch_addr: u64,
	// The address as it is written in the name
	from:        [64]u8,
	is_default:  bool,
	value:       c.int,
}

@(private = "file")
Flag_Printer :: struct {
	using ds:  ^Disassembly,
	// Whether the flags are inside of the instruction, not at its start
	is_inside: bool,
	// The function which starts at the flags
	starting:  ^arch.Analysis_Function,
	count:     c.int,
	// Whether the current line has flags and gets more of them
	is_open:   bool,
	has_case:  bool,
}

@(private = "file")
compare_flags :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^flag.Flag_Item)(a), (^flag.Flag_Item)(b)
	if a.realname != nil && b.realname != nil {
		return util.strcmp(a.realname, b.realname)
	}
	return util.strcmp(a.name, b.name)
}

// Whether the names are the same or only differ in where the symbol is from, like sym.main and
// dbg.main.
@(private = "file")
is_same_symbol :: proc "contextless" (a, b: cstring) -> bool {
	PREFIX_LENGTH :: 4
	is_symbol :: proc "contextless" (name: cstring) -> bool {
		return has_prefix(name, "sym.") || has_prefix(name, "dbg.")
	}
	if util.strcmp(a, b) == 0 {
		return true
	}
	return(
		is_symbol(a) &&
		is_symbol(b) &&
		util.strcmp(text_after(a, PREFIX_LENGTH), text_after(b, PREFIX_LENGTH)) == 0 \
	)
}

@(private = "file")
parse_case_label :: proc "contextless" (core: ^Core, item: ^flag.Flag_Item) -> (label: Case_Label, ok: bool) {
	PREFIX :: "case."
	DEFAULT :: "default."
	if item.realname == nil || !has_prefix(item.name, PREFIX) {
		return
	}
	rest := text_after(item.name, len(PREFIX))
	if has_prefix(rest, DEFAULT) {
		label.is_default = true
		util.rz_str_ncpy(&label.from[0], text_after(rest, len(DEFAULT)), len(label.from))
	} else if libc.sscanf(rest, "%63[^.].%d", &label.from[0], &label.value) != 2 {
		return
	}
	label.switch_addr = evaluate(core, cstring(&label.from[0]))
	return label, true
}

// Finds the end of a range of cases with the same destination. Returns the node of the last one.
@(private = "file")
last_case_of :: proc "contextless" (
	core: ^Core,
	first: ^Case_Label,
	node: ^util.List_Node,
) -> (
	last: ^util.List_Node,
	value: c.int,
) {
	last, value = node, first.value
	if first.is_default {
		return
	}
	for next := node.next; next != nil; next = next.next {
		label := parse_case_label(core, (^flag.Flag_Item)(next.val)) or_break
		is_next := label.value == value || label.value - 1 == value
		if label.is_default || label.switch_addr != first.switch_addr || !is_next {
			break
		}
		last, value = next, label.value
	}
	return
}

// The enum of the values of a switch, or nil.
@(private = "file")
switch_enum :: proc "contextless" (core: ^Core, addr: u64) -> cstring {
	blocks := arch.rz_analysis_get_blocks_in(core.analysis, addr)
	defer util.rz_list_free(blocks)
	node := blocks.head if blocks != nil else nil
	for block in next_list_value(&node, ^arch.Analysis_Block) {
		if block.switch_op != nil && block.switch_op.addr == addr {
			type := block.switch_op.enum_type
			return types.rz_type_identifier(type) if type != nil else nil
		}
	}
	return nil
}

@(private = "file")
print_case_value :: proc "contextless" (core: ^Core, enum_name: cstring, value: c.int, tail: cstring) {
	name: cstring
	if enum_name != nil {
		typedb := arch.rz_analysis_get_type_db(core.analysis)
		name = types.rz_type_db_enum_member_by_val(typedb, enum_name, u64(i64(value)))
	}
	if name != nil {
		cons.rz_cons_printf(core.cons, "%s%s", name, tail)
	} else {
		cons.rz_cons_printf(core.cons, "%d%s", value, tail)
	}
}

@(private = "file")
print_case_label :: proc "contextless" (ds: ^Disassembly, label: ^Case_Label, last: c.int) {
	core := ds.core
	if label.is_default {
		print_text(core, FLAG_PREFIX + "default:")
	} else {
		enum_name := switch_enum(core, label.switch_addr)
		print_text(core, FLAG_PREFIX + "case ")
		if last != label.value {
			print_case_value(core, enum_name, label.value, "...")
		}
		print_case_value(core, enum_name, last, ":")
	}
	align_comment(ds)
	color := color_of(ds, palette_of(ds).comment)
	cons.rz_cons_printf(core.cons, "%s; from %s", color, cstring(&label.from[0]))
}

// Prints the color of the flag, or the one for all flags.
@(private = "file")
print_flag_color :: proc "contextless" (ds: ^Disassembly, item: ^flag.Flag_Item) {
	color := flag_color(ds, item)
	print_text(ds.core, color if color != nil else color_of(ds, palette_of(ds).flag))
	util.free(rawptr(color))
}

// Starts a line for a flag, or continues the current one.
@(private = "file")
begin_flag :: proc "contextless" (state: ^Flag_Printer, item: ^flag.Flag_Item, is_case: bool) {
	ds := state.ds
	if state.is_open && is_case {
		end_line(ds)
		begin_line(ds)
		print_margin_before(ds)
		print_flag_color(ds, item)
		if !ds.settings.offset {
			print_text(ds.core, "     ")
		}
		return
	}
	if state.is_open && !ds.settings.flags_inline {
		end_line(ds)
		state.is_open = false
	}
	if state.is_open {
		return
	}
	begin_line(ds)
	if !ds.settings.flag_offsets {
		print_margin_above(ds, state.starting != nil && !state.is_inside)
		return
	}
	print_margin_before(ds)
	print_offset(ds)
	if ds.settings.offset || !ds.settings.marks {
		print_text(ds.core, " ")
	}
}

@(private = "file")
print_flag_name :: proc "contextless" (state: ^Flag_Printer, item: ^flag.Flag_Item) {
	ds := state.ds
	core := ds.core
	is_inline := ds.settings.flags_inline
	separator: cstring = ", " if state.is_open else ""
	if item.realname == nil {
		cons.rz_cons_printf(core.cons, "%s%s", separator if is_inline else FLAG_PREFIX, item.name)
		return
	}
	if has_prefix(item.name, "switch.") {
		print_text(core, FLAG_PREFIX + "switch")
		return
	}
	if !is_inline || state.count == 1 {
		print_text(core, FLAG_PREFIX)
		if state.is_inside {
			color := color_of(ds, palette_of(ds).offset)
			cons.rz_cons_printf(core.cons, "%s(0x%08llx)", color, ds.at)
			print_flag_color(ds, item)
			print_text(core, " ")
		}
	}
	if is_inline {
		cons.rz_cons_printf(core.cons, "%s%s", separator, item.name)
		return
	}
	name := ([^]u8)(util.rz_str_dup(item.realname))
	if name != nil {
		util.rz_str_ansi_filter(name, nil, nil, -1)
		cons.rz_cons_printf(core.cons, "%s:", cstring(name))
		util.free(name)
	}
}

// Prints the flag of a node. Returns the last node which it covers.
@(private = "file")
print_flag :: proc "contextless" (state: ^Flag_Printer, node: ^util.List_Node) -> ^util.List_Node {
	ds := state.ds
	last := node
	value: c.int
	label, is_case := parse_case_label(ds.core, (^flag.Flag_Item)(node.val))
	if is_case {
		last, value = last_case_of(ds.core, &label, node)
	}
	item := (^flag.Flag_Item)(last.val)
	begin_flag(state, item, is_case)
	print_flag_color(ds, item)
	if is_case {
		print_case_label(ds, &label, value)
		state.has_case = true
	} else {
		print_flag_name(state, item)
	}
	print_color_reset(ds)
	state.is_open = is_case || ds.settings.flags_inline
	if !state.is_open {
		end_line(ds)
	}
	return last
}

// Prints "..." instead of the other flags for the option asm.flags.limit.
@(private = "file")
print_more_flags :: proc "contextless" (state: ^Flag_Printer) {
	ds := state.ds
	if state.is_open {
		print_text(ds.core, "...")
		return
	}
	begin_line(ds)
	print_margin_above(ds, state.starting != nil && !state.is_inside)
	print_text(ds.core, "...")
	end_line(ds)
}

// Prints the flags at the current address.
@(private)
print_flags :: proc "contextless" (ds: ^Disassembly, is_inside := false) {
	if !ds.settings.flags {
		return
	}
	core := ds.core
	all := flag.rz_flag_get_list(core.flags, ds.at)
	if all == nil {
		return
	}
	flags := util.rz_list_uniq(all, compare_flags, nil)
	defer util.rz_list_free(flags)
	state := Flag_Printer {
		ds        = ds,
		is_inside = is_inside,
		starting  = arch.rz_analysis_get_function_at(core.analysis, ds.at),
	}
	limit := ds.settings.flag_limit
	for node := flags.head if flags != nil else nil; node != nil; node = node.next {
		item := (^flag.Flag_Item)(node.val)
		if !is_inside && state.starting != nil && is_same_symbol(item.name, state.starting.name) {
			// The line of the function shows it
			continue
		}
		if limit != 0 && state.count >= limit {
			print_more_flags(&state)
			break
		}
		state.count += 1
		node = print_flag(&state, node)
	}
	if state.is_open {
		if !state.has_case {
			print_text(core, ":")
		}
		end_line(ds)
	}
}
