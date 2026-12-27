// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands which group flags: zones `fz`, tags `ft` and spaces `fs`.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
result_status :: proc "contextless" (is_ok: bool) -> Command_Status {
	return .Ok if is_ok else .Error
}

@(export)
rz_flag_zone_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	flag.rz_flag_zone_add(core.flags, argv[1], core.offset)
	return .Ok
}

@(export)
rz_flag_zone_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	flag.rz_flag_zone_del(core.flags, argv[1])
	return .Ok
}

@(export)
rz_flag_zone_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	flag.rz_flag_zone_reset(core.flags)
	return .Ok
}

@(export)
rz_flag_zone_around_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	previous, next: cstring
	flag.rz_flag_zone_around(core.flags, core.offset, &previous, &next)
	cons.rz_cons_printf(
		core.cons,
		"%s %s\n",
		previous if previous != nil else cstring("~"),
		next if next != nil else cstring("~"),
	)
	return .Ok
}

@(export)
rz_flag_zone_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if core.flags.zones == nil {
		return .Ok
	}
	rz_cmd_state_output_array_start(state)
	for node := core.flags.zones.head; node != nil; node = node.next {
		zone := (^flag.Zone)(node.val)
		#partial switch state.mode {
		case .Json:
			util.pj_o(state.d.pj)
			util.pj_ks(state.d.pj, "name", zone.name)
			util.pj_kn(state.d.pj, "from", zone.from)
			util.pj_kn(state.d.pj, "to", zone.to)
			util.pj_end(state.d.pj)
		case .Standard:
			cons.rz_cons_printf(core.cons, "0x%08llx  0x%08llx  %s\n", zone.from, zone.to, zone.name)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_flag_tag_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	flag.rz_flag_tags_set(core.flags, argv[1], argv[2])
	return .Ok
}

@(private = "file")
print_tagged_flags :: proc "contextless" (core: ^Core, tag: cstring) -> bool {
	items := flag.rz_flag_tags_get(core.flags, tag)
	if items == nil {
		return false
	}
	defer util.rz_list_free(items)
	for node := items.head; node != nil; node = node.next {
		item := (^flag.Flag_Item)(node.val)
		cons.rz_cons_printf(core.cons, "0x%08llx  %s\n", item.offset, item.name)
	}
	return true
}

@(private = "file")
print_tag :: proc "contextless" (core: ^Core, tag: cstring, state: ^Command_Output) {
	#partial switch state.mode {
	case .Json:
		pj := state.d.pj
		util.pj_ka(pj, tag)
		if items := flag.rz_flag_tags_get(core.flags, tag); items != nil {
			for node := items.head; node != nil; node = node.next {
				util.pj_s(pj, (^flag.Flag_Item)(node.val).name)
			}
			util.rz_list_free(items)
		}
		util.pj_end(pj)
	case .Long:
		cons.rz_cons_printf(core.cons, "%s:\n", tag)
		print_tagged_flags(core, tag)
	case .Standard:
		cons.rz_cons_printf(core.cons, "%s\n", tag)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_flag_tag_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	tags := flag.rz_flag_tags_list(core.flags)
	if tags == nil {
		return .Error
	}
	defer util.rz_list_free(tags)
	if state.mode == .Json {
		util.pj_o(state.d.pj)
	}
	for node := tags.head; node != nil; node = node.next {
		print_tag(core, cstring(node.val), state)
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return .Ok
}

@(export)
rz_flag_tag_search_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return result_status(print_tagged_flags(core, argv[1]))
}

@(export)
rz_flag_space_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return result_status(util.rz_spaces_set(&core.flags.spaces, argv[1]) != nil)
}

@(export)
rz_flag_space_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_spaces_print(core, &core.flags.spaces, state)
	return .Ok
}

@(export)
rz_flag_space_move_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := flag.rz_flag_get_i(core.flags, core.offset)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find any flag at 0x%llx.\n", core.offset)
		return .Error
	}
	item.space = core.flags.spaces.current
	return .Ok
}

@(export)
rz_flag_space_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !util.rz_spaces_unset(&core.flags.spaces, argv[1]) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find flag space '%s'.\n", argv[1])
		return .Error
	}
	return .Ok
}

@(export)
rz_flag_space_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return result_status(util.rz_spaces_unset(&core.flags.spaces, nil))
}

@(export)
rz_flag_space_rename_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return result_status(util.rz_spaces_rename(&core.flags.spaces, nil, argv[1]))
}

@(export)
rz_flag_space_stack_push_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return result_status(util.rz_spaces_push(&core.flags.spaces, argv[1]))
}

@(export)
rz_flag_space_stack_pop_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return result_status(util.rz_spaces_pop(&core.flags.spaces))
}

@(private = "file")
print_stacked_space :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	ordinal: c.int,
	name: cstring,
	is_selected: bool,
) {
	if state.mode == .Json {
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ki(pj, "ordinal", ordinal)
		util.pj_ks(pj, "name", name)
		util.pj_kb(pj, "selected", is_selected)
		util.pj_end(pj)
		return
	}
	suffix: cstring = " (selected)" if is_selected else ""
	cons.rz_cons_printf(core.cons, "%-2d %s%s\n", ordinal, name, suffix)
}

@(export)
rz_flag_space_stack_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	spaces := &core.flags.spaces
	rz_cmd_state_output_array_start(state)
	ordinal: c.int
	for node := spaces.stack.head; node != nil; node = node.next {
		print_stacked_space(core, state, ordinal, cstring(node.val), false)
		ordinal += 1
	}
	current: cstring = spaces.current.name if spaces.current != nil else "*"
	print_stacked_space(core, state, ordinal, current, true)
	rz_cmd_state_output_array_end(state)
	return .Ok
}
