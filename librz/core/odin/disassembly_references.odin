// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The lines above an instruction about the references to it, and the comments about those from it.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private)
Reference_Direction :: enum {
	From,
	To,
}

// The references from or to an address. The functions of the analysis return all references for max(u64).
// The list is released with rz_list_free().
@(private)
references_at :: proc "contextless" (
	analysis: ^arch.Analysis,
	addr: u64,
	direction: Reference_Direction,
) -> ^util.List {
	references: ^util.List
	switch direction {
	case .From:
		references = arch.rz_analysis_xrefs_get_from(analysis, addr)
	case .To:
		references = arch.rz_analysis_xrefs_get_to(analysis, addr)
	}
	if addr != max(u64) || references == nil {
		return references
	}
	for node := references.head; node != nil; {
		next, reference := node.next, xref_of(node)
		if (reference.to if direction == .To else reference.from) != addr {
			util.rz_list_delete(references, node)
		}
		node = next
	}
	return references
}

// Consecutive references from the same function or flag.
@(private = "file")
Reference_Group :: struct {
	name:              cstring,
	// The function if there is one, or the flag
	origin:            u64,
	is_from_function:  bool,
	first:             ^util.List_Node,
	count:             int,
}

@(private = "file")
group_of :: proc "contextless" (core: ^Core, node: ^util.List_Node) -> Reference_Group {
	addr := xref_of(node).from
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_ANY)
	if function != nil {
		name := real_name_at(core.flags, function.addr)
		return {name if name != nil else function.name, function.addr, true, node, 1}
	}
	item := flag.rz_flag_get_at(core.flags, addr, true)
	if item != nil {
		has_real_name := core.flags.realnames && item.realname != nil
		return {item.realname if has_real_name else item.name, item.offset, false, node, 1}
	}
	return {"unk", 0, false, node, 0}
}

// Whether two references can share a line.
@(private = "file")
are_related :: proc "contextless" (a, b: Reference_Group) -> bool {
	return a.count > 0 && b.count > 0 && a.is_from_function == b.is_from_function && a.origin == b.origin
}

@(private = "file")
append_group :: proc "contextless" (text: ^util.String_Buffer, group: Reference_Group, last: ^util.List_Node) {
	util.rz_strbuf_appendf(
		text,
		"; %s XREF%s from %s @ ",
		arch.rz_analysis_xrefs_type_tostring(xref_of(last).type),
		cstring("S") if group.count > 1 else cstring(""),
		group.name,
	)
	node := group.first
	for i in 0 ..< group.count {
		addr := xref_of(node).from
		if !group.is_from_function {
			addr -= group.origin
		}
		if addr != 0 {
			util.rz_strbuf_appendf(
				text,
				"%s%s0x%llx",
				cstring("") if i == 0 else cstring(", "),
				cstring("") if group.is_from_function else cstring("+"),
				addr,
			)
		}
		node = node.next
	}
	if last.next != nil {
		util.rz_strbuf_append(text, "\n")
	}
}

@(private = "file")
append_groups :: proc "contextless" (core: ^Core, text: ^util.String_Buffer, references: ^util.List) {
	if references.head == nil {
		return
	}
	group := group_of(core, references.head)
	for node := references.head; node != nil; node = node.next {
		next: Reference_Group
		if node.next != nil {
			next = group_of(core, node.next)
			if are_related(group, next) {
				group.count += 1
				continue
			}
		}
		append_group(text, group, node)
		group = next
	}
}

// Appends the type and the address of each reference in columns.
@(private = "file")
append_table :: proc "contextless" (core: ^Core, text: ^util.String_Buffer, references: ^util.List) {
	MARGIN :: 15
	CELL :: 23
	MOST_CELLS :: 5
	last_cell := min((cons.rz_cons_get_size(core.cons, nil) - MARGIN) / CELL, MOST_CELLS)
	util.rz_strbuf_append(text, "; XREFS: ")
	cell: c.int = 0
	for node := references.head; node != nil; node = node.next {
		reference := xref_of(node)
		type := arch.rz_analysis_xrefs_type_tostring(reference.type)
		util.rz_strbuf_appendf(text, "%s 0x%08llx  ", type, reference.from)
		if cell != last_cell {
			cell += 1
			continue
		}
		cell = 0
		if node.next != nil {
			util.rz_strbuf_append(text, "\n; XREFS: ")
		}
	}
}

// The others are grouped by their neighbours, so these have to be removed before.
@(private = "file")
remove_code_references :: proc "contextless" (references: ^util.List) {
	node := references.head
	for node != nil {
		next := node.next
		if xref_of(node).type == .Code {
			util.rz_list_delete(references, node)
		}
		node = next
	}
}

// Describes the references to an address with one or more lines. The options asm.xrefs.max and
// asm.xrefs.fold decide about the amount of details. The result, "" if there are no references,
// is released with free().
@(export)
rz_core_get_xref_comment :: proc "c" (core: ^Core, addr: u64) -> cstring {
	text := util.rz_strbuf_new("")
	references := references_at(core.analysis, addr, .To)
	defer util.rz_list_free(references)
	count := u64(references.length) if references != nil else 0
	switch {
	case count == 0:
	case count > u64(config.rz_config_get_i(core.config, "asm.xrefs.max")):
		util.rz_strbuf_appendf(text, "; XREFS(%d)", c.int(count))
	case count > u64(config.rz_config_get_i(core.config, "asm.xrefs.fold")):
		append_table(core, text, references)
	case:
		if !config.rz_config_get_b(core.config, "asm.xrefs.code") {
			remove_code_references(references)
		}
		append_groups(core, text, references)
	}
	return cstring(util.rz_strbuf_drain(text))
}

// Prints the references to the current address.
@(private)
print_references :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.references || !ds.settings.comments {
		return
	}
	text := rz_core_get_xref_comment(ds.core, ds.at)
	defer util.free(rawptr(text))
	if util.str_is_empty(text) {
		return
	}
	is_function_start := ds.function != nil && ds.function.addr == ds.at
	lines := util.rz_str_split_list(([^]u8)(text), "\n", 0)
	defer util.rz_list_free(lines)
	node := lines.head if lines != nil else nil
	for line in next_list_value(&node, cstring) {
		begin_line(ds)
		print_margin_above(ds, is_function_start)
		ds.comment_count += 1
		start_comment(ds, is_aligned = false)
		print_text(ds.core, color_of(ds, palette_of(ds).comment))
		print_text(ds.core, line)
		print_color_reset(ds)
		end_line(ds)
	}
}

@(private = "file")
is_unknown_call :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	data: [12]u8
	io.rz_io_read_at_mapped(core.io, addr, &data[0], len(data))
	op: arch.Analysis_Op
	defer arch.rz_analysis_op_fini(&op)
	arch.rz_analysis_op(core.analysis, &op, addr, &data[0], len(data), arch.OP_MASK_BASIC)
	return op.type & arch.OP_TYPE_MASK == arch.OP_TYPE_UCALL
}

@(private = "file")
print_named_comment :: proc "contextless" (ds: ^Disassembly, name: cstring) {
	begin_comment(ds)
	cons.rz_cons_printf(ds.core.cons, "; (%s)", name)
	end_comment(ds)
}

// Prints the flags and the comments of the addresses to which the instruction refers, for the
// option asm.cmt.refs.
@(private)
print_reference_comments :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comment_references {
		return
	}
	core := ds.core
	references := references_at(core.analysis, ds.at, .From)
	defer util.rz_list_free(references)
	node := references.head if references != nil else nil
	for reference in next_list_value(&node, ^arch.Xref) {
		flags := flag.rz_flag_get_list(core.flags, reference.to)
		flag_node := flags.head if flags != nil else nil
		for item in next_list_value(&flag_node, ^flag.Flag_Item) {
			print_named_comment(ds, item.name)
		}
		print_text(core, color_of(ds, palette_of(ds).comment))
		comment := arch.rz_meta_get_string(core.analysis, .Comment, reference.to)
		if comment != nil {
			print_named_comment(ds, comment)
		}
		if reference.type != .Null && is_unknown_call(core, reference.from) {
			function := arch.rz_analysis_get_function_at(core.analysis, reference.to)
			if function != nil {
				print_comment(ds, function.name)
			} else {
				begin_comment(ds)
				cons.rz_cons_printf(core.cons, "; 0x%llx", reference.to)
				end_comment(ds)
			}
		}
		print_color_reset(ds)
	}
}
