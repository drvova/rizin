// SPDX-FileCopyrightText: 2009-2025 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands m.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import mark "rz:mark/odin"
import util "rz:util/odin"

@(private = "file")
set_comment :: proc "contextless" (item: ^mark.Mark_Item, comment: cstring) -> bool {
	if !util.rz_str_startswith(comment, "base64:") {
		mark.rz_mark_item_set_comment(item, comment)
		return true
	}
	encoded := ([^]u8)(comment)[len("base64:"):]
	decoded := util.rz_base64_decode_dyn(encoded, -1)
	if decoded == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to decode base64-encoded string: \"%s\"\n",
			encoded,
		)
		return false
	}
	mark.rz_mark_item_set_comment(item, cstring(decoded))
	util.free(decoded)
	return true
}

@(private = "file")
add_flag :: proc "contextless" (flags: ^flag.Flag, item: ^mark.Mark_Item) {
	if flags == nil {
		return
	}
	util.rz_spaces_push(&flags.spaces, "marks")
	flag.rz_flag_set(flags, item.name, item.from, u32(item.to - item.from))
	util.rz_spaces_pop(&flags.spaces)
}

// The flag can be renamed or removed independently of its mark.
@(private = "file")
remove_flag :: proc "c" (item: ^mark.Mark_Item, user: rawptr) -> c.bool {
	flags := (^flag.Flag)(user)
	if flag_item := flag.rz_flag_get(flags, item.name); flag_item != nil {
		flag.rz_flag_unset(flags, flag_item)
	}
	return true
}

@(private = "file")
fail_to_create :: proc "contextless" (core: ^Core, name: cstring, end: u64) -> Command_Status {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Cannot create mark \"%s\" from 0x%llx to 0x%llx\n",
		name,
		core.offset,
		end,
	)
	return .Error
}

@(export)
rz_mark_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	name, end := argv[1], data_number(core, argv[2])
	item := mark.rz_mark_get_at(core.marks, core.offset)
	if item != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot create mark \"%s\" from 0x%llx to 0x%llx because there is already \"%s\" mark\n",
			name,
			core.offset,
			end,
			item.name,
		)
		return .Error
	}
	if end < core.offset {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Ending offset (0x%llx) must be greater than or equal to starting offset (0x%llx)\n",
			end,
			core.offset,
		)
		return .Error
	}
	item = mark.rz_mark_set(core.marks, name, core.offset, end)
	if item == nil {
		return fail_to_create(core, name, end)
	}
	add_flag(core.flags, item)
	return data_status(argc < 4 || set_comment(item, argv[3]))
}

@(export)
rz_mark_append_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	name, end := argv[1], data_number(core, argv[2])
	item := mark.rz_mark_set(core.marks, name, core.offset, end)
	if item == nil {
		return fail_to_create(core, name, end)
	}
	add_flag(core.flags, item)
	return data_status(argc < 4 || set_comment(item, argv[3]))
}

@(export)
rz_mark_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc > 1 {
		mark.rz_mark_foreach_regex(core.marks, argv[1], remove_flag, core.flags)
		return data_status(mark.rz_mark_unset_glob(core.marks, argv[1]) >= 0)
	}
	items := mark.rz_mark_get_all_off(core.marks, core.offset)
	if items != nil {
		for node := items.head; node != nil; node = node.next {
			remove_flag((^mark.Mark_Item)(node.val), core.flags)
		}
		util.rz_list_free(items)
	}
	mark.rz_mark_unset_all_off(core.marks, core.offset)
	return .Ok
}

@(export)
rz_mark_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mark.rz_mark_foreach(core.marks, remove_flag, core.flags)
	mark.rz_mark_unset_all(core.marks)
	return .Ok
}

@(export)
rz_mark_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_mark_print(core.marks, state, core.cons)
	return .Ok
}

@(export)
rz_mark_list_at_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_mark_range_print(core.marks, state, core.offset, core.offset + 1, core.cons)
	return .Ok
}

@(export)
rz_mark_range_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	size := data_number(core, argv[1]) if argc > 1 else u64(core.blocksize)
	rz_core_mark_range_print(core.marks, state, core.offset, core.offset + size, core.cons)
	return .Ok
}

@(export)
rz_mark_color_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := mark.rz_mark_get(core.marks, argv[1])
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find the mark '%s'\n", argv[1])
		return .Error
	}
	color := item.color if argc < 3 else mark.rz_mark_item_set_color(item, argv[2])
	if color != nil {
		cons.rz_cons_println(core.cons, color)
	}
	return .Ok
}

@(export)
rz_mark_comment_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := mark.rz_mark_get(core.marks, argv[1])
	if argc > 2 {
		if item == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find mark with name '%s'\n", argv[1])
			return .Error
		}
		return data_status(set_comment(item, argv[2]))
	}
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find mark\n")
		return .Error
	}
	if item.comment != nil {
		cons.rz_cons_println(core.cons, item.comment)
	}
	return .Ok
}

@(export)
rz_mark_rename_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := mark.rz_mark_get(core.marks, argv[1])
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find matching mark\n")
		return .Error
	}
	if mark.rz_mark_rename(core.marks, item, argv[2]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid new mark name\n")
		return .Error
	}
	if flag_item := flag.rz_flag_get(core.flags, argv[1]); flag_item != nil {
		flag.rz_flag_rename(core.flags, flag_item, argv[2])
	}
	return .Ok
}

@(export)
rz_mark_realname_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := mark.rz_mark_get(core.marks, argv[1])
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find mark\n")
		return .Error
	}
	if argc < 3 {
		cons.rz_cons_printf(
			core.cons,
			"%s\n",
			item.name if util.str_is_empty(item.real_name) else item.real_name,
		)
		return .Ok
	}
	mark.rz_mark_item_set_realname(item, argv[2])
	if flag_item := flag.rz_flag_get(core.flags, item.name); flag_item != nil {
		flag.rz_flag_item_set_realname(core.flags, flag_item, argv[2])
	}
	return .Ok
}

@(export)
rz_mark_move_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := mark.rz_mark_get(core.marks, argv[1])
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find matching mark\n")
		return .Error
	}
	start, end := data_number(core, argv[2]), data_number(core, argv[3])
	moved := mark.rz_mark_set(core.marks, item.name, start, end)
	if moved == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot move mark \"%s\" to 0x%llx - 0x%llx\n",
			argv[1],
			start,
			end,
		)
		return .Error
	}
	add_flag(core.flags, moved)
	return .Ok
}

@(private = "file")
Next_Mark :: struct {
	offset: u64,
	// The lowest start behind the offset, or max(u64)
	start:  u64,
}

@(private = "file")
find_next :: proc "c" (item: ^mark.Mark_Item, user: rawptr) -> c.bool {
	next := (^Next_Mark)(user)
	if item.from > next.offset {
		next.start = min(next.start, item.from)
	}
	return true
}

@(export)
rz_mark_distance_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	next := Next_Mark {
		offset = core.offset,
		start  = max(u64),
	}
	mark.rz_mark_foreach_regex(core.marks, util.rz_str_trim_head_ro(argv[1]), find_next, &next)
	cons.rz_cons_printf(core.cons, "%llu\n", next.start - core.offset if next.start != max(u64) else 0)
	return .Ok
}

// Where addr is relative to a mark. No operator stands for an address inside of it.
@(private = "file")
position_of :: proc "contextless" (item: ^mark.Mark_Item, addr: u64) -> (operator: cstring, distance: u64) {
	switch {
	case addr < item.from:
		return "-", item.from - addr
	case addr > item.to:
		return "+", addr - item.to
	}
	return nil, 0
}

@(export)
rz_core_mark_describe :: proc "c" (
	core: ^Core,
	addr: u64,
	item: ^mark.Mark_Item,
	state: ^Command_Output,
) -> Command_Status {
	size := item.to - item.from if item.to >= item.from else 0
	name := item.real_name if item.real_name != nil else item.name
	operator, distance := position_of(item, addr)
	rz_cmd_state_output_set_columnsf(
		state,
		"ssXXns",
		cstring("name"),
		cstring("realname"),
		cstring("from"),
		cstring("to"),
		cstring("size"),
		cstring("comment"),
	)
	#partial switch state.mode {
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", item.name)
		util.pj_kn(pj, "from", item.from)
		util.pj_kn(pj, "to", item.to)
		util.pj_kn(pj, "size", size)
		if item.comment != nil {
			util.pj_ks(pj, "comment", item.comment)
		}
		if item.real_name != nil {
			util.pj_ks(pj, "realname", item.real_name)
		}
		util.pj_end(pj)
	case .Table:
		description: cstring
		if operator != nil {
			description = util.rz_str_newf("%s %s %llu", name, operator, distance)
		}
		util.rz_table_add_rowf(
			state.d.t,
			"ssXXns",
			item.name,
			description if description != nil else name,
			item.from,
			item.to,
			size,
			item.comment,
		)
		util.free(rawptr(description))
	case .Standard:
		if operator != nil {
			cons.rz_cons_printf(
				core.cons,
				"[0x%08llx - 0x%08llx] %s %s %llu\n",
				item.from,
				item.to,
				name,
				operator,
				distance,
			)
		} else {
			cons.rz_cons_printf(core.cons, "[0x%08llx - 0x%08llx] %s\n", item.from, item.to, name)
		}
	case:
		util.warn_if_reached()
	}
	return .Ok
}

@(export)
rz_mark_describe_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	item: ^mark.Mark_Item
	if argc > 1 {
		item = mark.rz_mark_get(core.marks, argv[1])
	} else {
		item = mark.rz_mark_get_at(core.marks, core.offset)
	}
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find mark\n")
		return .Error
	}
	return rz_core_mark_describe(core, core.offset, item, state)
}
