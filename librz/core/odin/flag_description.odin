// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of `fd`, which describe an address by a flag.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The real name is only shown with asm.flags.real.
@(private = "file")
shown_name :: proc "contextless" (core: ^Core, item: ^flag.Flag_Item) -> cstring {
	return item.realname if core.flags.realnames && item.realname != nil else item.name
}

// "name" for the address of the flag, else "name + delta". Owned by the caller.
@(private = "file")
describe_by_flag :: proc "contextless" (core: ^Core, item: ^flag.Flag_Item, addr: u64) -> cstring {
	name := shown_name(core, item)
	if item.offset == addr {
		return util.rz_str_dup(name)
	}
	return util.rz_str_newf("%s + %lld", name, i64(addr - item.offset))
}

@(private = "file")
set_description_columns :: proc "contextless" (state: ^Command_Output) {
	rz_cmd_state_output_set_columnsf(
		state,
		"ssXXds",
		cstring("name"),
		cstring("realname"),
		cstring("vaddr"),
		cstring("paddr"),
		cstring("size"),
		cstring("comment"),
	)
}

// Describes the address by a flag at it, or without strict_offset also by the closest one before it.
// Returns nil without such a flag. The caller owns the result.
@(export)
rz_core_flag_describe_str :: proc "c" (core: ^Core, addr: u64, strict_offset: c.bool) -> cstring {
	if !util.precondition(core != nil) {
		return nil
	}
	item := flag.rz_flag_get_at(core.flags, addr, !strict_offset)
	return describe_by_flag(core, item, addr) if item != nil else nil
}

@(export)
rz_core_flag_describe :: proc "c" (core: ^Core, addr: u64, strict_offset: c.bool, state: ^Command_Output) {
	item := flag.rz_flag_get_at(core.flags, addr, !strict_offset)
	if item == nil {
		return
	}
	set_description_columns(state)
	#partial switch state.mode {
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_kn(pj, "offset", item.offset)
		util.pj_ks(pj, "name", item.name)
		if item.realname != nil {
			util.pj_ks(pj, "realname", item.realname)
		}
		util.pj_end(pj)
	case .Table:
		description := describe_by_flag(core, item, addr)
		if description == nil {
			return
		}
		util.rz_table_add_rowf(
			state.d.t,
			"ssXXds",
			item.name,
			description,
			addr,
			io.rz_io_v2p(core.io, addr),
			item.size,
			item.comment,
		)
		util.free(rawptr(description))
	case .Standard:
		description := describe_by_flag(core, item, addr)
		if description == nil {
			return
		}
		cons.rz_cons_println(core.cons, description)
		util.free(rawptr(description))
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_flag_describe_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_flag_describe(core, core.offset, false, state)
	return .Ok
}

@(private = "file")
print_flag_at :: proc "contextless" (core: ^Core, item: ^flag.Flag_Item, state: ^Command_Output) {
	#partial switch state.mode {
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", item.name)
		if item.realname != nil {
			util.pj_ks(pj, "realname", item.realname)
		}
		util.pj_end(pj)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"ssXXds",
			item.name,
			shown_name(core, item),
			item.offset,
			io.rz_io_v2p(core.io, item.offset),
			item.size,
			item.comment,
		)
	case .Standard:
		cons.rz_cons_println(core.cons, shown_name(core, item))
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_flag_describe_at_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	items := flag.rz_flag_get_list(core.flags, core.offset)
	if items == nil {
		return .Ok
	}
	rz_cmd_state_output_array_start(state)
	set_description_columns(state)
	for node := items.head; node != nil; node = node.next {
		if node.val != nil {
			print_flag_at(core, (^flag.Flag_Item)(node.val), state)
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(private = "file")
compare_flag_offsets :: proc "c" (first, second, user: rawptr) -> c.int {
	left, right := (^flag.Flag_Item)(first).offset, (^flag.Flag_Item)(second).offset
	return c.int(left > right) - c.int(left < right)
}

@(export)
rz_flag_describe_closest_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	items := flag.rz_flag_all_list(core.flags, true)
	if items == nil {
		return .Ok
	}
	defer util.rz_list_free(items)
	util.rz_list_sort(items, compare_flag_offsets, nil)

	// The last match below the seek and the first one from it on
	below, above: ^flag.Flag_Item
	for node := items.head; node != nil && above == nil; node = node.next {
		item := (^flag.Flag_Item)(node.val)
		if libc.strstr(item.name, argv[1]) == nil {
			continue
		}
		if item.offset < core.offset {
			below = item
		} else {
			above = item
		}
	}
	closest := below
	if below == nil || (above != nil && above.offset - core.offset <= core.offset - below.offset) {
		closest = above
	}
	if closest != nil {
		cons.rz_cons_println(core.cons, closest.name)
	}
	return .Ok
}
