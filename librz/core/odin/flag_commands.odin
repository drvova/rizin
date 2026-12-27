// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of `f` which work on single flags or list them.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The part of the row of `fl=` which is not the bar
@(private = "file")
FLAG_BAR_MARGIN :: 80

@(private = "file")
log_no_flag :: proc "contextless" (name: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find flag '%s'\n", name)
}

// A comment with the prefix base64: is decoded.
@(private = "file")
set_flag_comment :: proc "contextless" (item: ^flag.Flag_Item, comment: cstring) -> Command_Status {
	PREFIX :: "base64:"
	if !util.rz_str_startswith(comment, PREFIX) {
		flag.rz_flag_item_set_comment(item, comment)
		return .Ok
	}
	encoded := ([^]u8)(comment)[len(PREFIX):]
	decoded := util.rz_base64_decode_dyn(encoded, -1)
	if decoded == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to decode base64-encoded string: \"%s\"\n",
			cstring(encoded),
		)
		return .Error
	}
	flag.rz_flag_item_set_comment(item, cstring(decoded))
	util.free(decoded)
	return .Ok
}

@(private = "file")
flag_size :: proc "contextless" (core: ^Core, arguments: []cstring) -> u64 {
	return util.rz_num_math_ut64(core.num, arguments[2]) if len(arguments) > 2 else 1
}

// Adds the flag `name [size [comment]]` at the seek.
@(private = "file")
add_flag :: proc "contextless" (core: ^Core, arguments: []cstring, size: u64) -> Command_Status {
	name := arguments[1]
	item := flag.rz_flag_set(core.flags, name, core.offset, u32(size))
	if item == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot create flag \"%s\" at 0x%llx\n",
			name,
			core.offset,
		)
		return .Error
	}
	if len(arguments) > 3 {
		return set_flag_comment(item, arguments[3])
	}
	return .Ok
}

@(export)
rz_flag_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	// The expression is evaluated first, because it can move a flag with an alias to the seek
	size := flag_size(core, argv[:argc])
	item := flag.rz_flag_get_at(core.flags, core.offset, false)
	if item == nil {
		return add_flag(core, argv[:argc], size)
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Cannot create flag \"%s\" at 0x%llx because there is already \"%s\" flag (use 'f+' to add another flag at the same offset)\n",
		argv[1],
		core.offset,
		item.name,
	)
	return .Error
}

@(export)
rz_flag_append_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return add_flag(core, argv[:argc], flag_size(core, argv[:argc]))
}

@(export)
rz_flag_relocate_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mask := util.rz_num_math_ut64(core.num, argv[3]) if argc > 3 else 0xffff
	from := util.rz_num_math_ut64(core.num, argv[1])
	to := util.rz_num_math_ut64(core.num, argv[2])
	count := flag.rz_flag_relocate(core.flags, from, mask, to)
	util.rz_log(#procedure, #file, #line, .Info, nil, "Relocated %d flags\n", count)
	return .Ok
}

@(export)
rz_flag_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc < 2 {
		return .Ok if flag.rz_flag_unset_all_off(core.flags, core.offset) else .Error
	}
	return .Ok if flag.rz_flag_unset_glob(core.flags, argv[1]) >= 0 else .Error
}

@(export)
rz_flag_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	flag.rz_flag_unset_all(core.flags)
	return .Ok
}

@(export)
rz_flag_alias_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := flag.rz_flag_get(core.flags, argv[1])
	if item == nil {
		item = flag.rz_flag_set(core.flags, argv[1], core.offset, 1)
	}
	if item == nil {
		log_no_flag(argv[1])
		return .Error
	}
	flag.rz_flag_item_set_alias(item, argv[2])
	return .Ok
}

@(export)
rz_flag_exists_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := flag.rz_flag_get(core.flags, argv[1])
	if item == nil {
		log_no_flag(argv[1])
		return .Error
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"Find flag '%s' at 0x%llx\n",
			argv[1],
			item.offset,
		)
	}
	return .Ok
}

@(private = "file")
Next_Flag :: struct {
	// Exclusive
	start:   u64,
	nearest: u64,
}

@(private = "file")
find_next_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	next := (^Next_Flag)(user)
	if item.offset > next.start {
		next.nearest = min(next.nearest, item.offset)
	}
	return true
}

@(export)
rz_flag_distance_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	glob: cstring
	if argc > 1 {
		glob = util.rz_str_trim_head_ro(argv[1])
	}
	next := Next_Flag {
		start   = core.offset,
		nearest = max(u64),
	}
	flag.rz_flag_foreach_glob(core.flags, glob, find_next_flag, &next)
	distance := next.nearest - next.start if next.nearest != max(u64) else 0
	cons.rz_cons_printf(core.cons, "%llu\n", distance)
	return .Ok
}

@(export)
rz_flag_move_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	address := util.rz_num_math_ut64(core.num, argv[1])
	return .Ok if flag.rz_flag_move(core.flags, core.offset, address) else .Error
}

@(export)
rz_flag_length_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := flag.rz_flag_get_i(core.flags, core.offset)
	if item == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find flag at 0x%llx offset\n",
			core.offset,
		)
		return .Error
	}
	if argc < 2 {
		cons.rz_cons_printf(core.cons, "0x%08llx\n", item.size)
	} else {
		item.size = util.rz_num_math_ut64(core.num, argv[1])
	}
	return .Ok
}

@(export)
rz_flag_realname_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item :=
		flag.rz_flag_get(core.flags, argv[1]) if argc > 1 else flag.rz_flag_get_i(core.flags, core.offset)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find flag\n")
		return .Error
	}
	if argc < 3 {
		cons.rz_cons_printf(core.cons, "%s\n", text_or_empty(item.realname))
	} else {
		flag.rz_flag_item_set_realname(core.flags, item, argv[2])
	}
	return .Ok
}

@(private = "file")
Flag_Bars :: struct {
	core:  ^Core,
	width: c.int,
}

// Prints the place of the flag in its map, or in the file if it is not mapped.
@(private = "file")
print_flag_bar :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	bars := (^Flag_Bars)(user)
	console := bars.core.cons
	start, end: u64 = 0, io.rz_io_size(bars.core.io)
	if mapped := io.rz_io_map_get(bars.core.io, item.offset); mapped != nil {
		start = mapped.interval.addr
		end = start + mapped.interval.size
	}
	cons.rz_cons_printf(console, "0x%08llx ", item.offset)
	options := cons.Bar_Options {
		legend = true,
	}
	buffer := cons.rz_rangebar(&options, item.offset, item.offset + item.size, start, end, bars.width)
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot generate rangebar\n")
	} else {
		text := util.rz_strbuf_drain(buffer)
		cons.rz_cons_strcat(console, cstring(text))
		util.free(text)
	}
	cons.rz_cons_printf(console, "  %s\n", item.name)
	return true
}

@(export)
rz_flag_list_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	columns := cons.rz_cons_get_size(core.cons, nil)
	bars := Flag_Bars {
		core  = core,
		width = columns - FLAG_BAR_MARGIN if columns >= FLAG_BAR_MARGIN else columns,
	}
	glob := argv[1] if argc > 1 else nil
	flag.rz_flag_foreach_space_glob(core.flags, glob, core.flags.spaces.current, print_flag_bar, &bars)
	return .Ok
}

@(export)
rz_flag_color_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := flag.rz_flag_get(core.flags, argv[1])
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find the flag '%s'\n", argv[1])
		return .Error
	}
	color := flag.rz_flag_item_set_color(item, argv[2])
	if color != nil {
		cons.rz_cons_println(core.cons, color)
	}
	return .Ok
}

@(export)
rz_flag_comment_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	item := flag.rz_flag_get(core.flags, argv[1])
	if argc > 2 {
		if item == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Cannot find flag with name '%s'\n",
				argv[1],
			)
			return .Error
		}
		return set_flag_comment(item, argv[2])
	}
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find the flag\n")
		return .Error
	}
	if item.comment != nil {
		cons.rz_cons_println(core.cons, item.comment)
	}
	return .Ok
}

@(private = "file")
Ordinal_Names :: struct {
	flags:  ^flag.Flag,
	// Not terminated, the length is the first argument of "%.*s"
	prefix: string,
	count:  c.int,
}

@(private = "file")
rename_to_ordinal :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	names := (^Ordinal_Names)(user)
	prefix := names.prefix
	name := util.rz_str_newf("%.*s%d", c.int(len(prefix)), raw_data(prefix), names.count)
	names.count += 1
	if name == nil {
		return false
	}
	flag.rz_flag_rename(names.flags, item, name)
	util.free(rawptr(name))
	return true
}

@(export)
rz_flag_ordinals_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	glob := string(argv[1])
	names := Ordinal_Names {
		flags  = core.flags,
		prefix = glob,
	}
	for index in 0 ..< len(glob) {
		if glob[index] == '*' {
			names.prefix = glob[:index]
			break
		}
	}
	flag.rz_flag_foreach_glob(core.flags, argv[1], rename_to_ordinal, &names)
	return .Ok
}

@(export)
rz_flag_rename_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	FUNCTION_PREFIX :: "fcn."
	item := flag.rz_flag_get(core.flags, argv[1])
	if item == nil && util.rz_str_startswith(argv[1], FUNCTION_PREFIX) {
		item = flag.rz_flag_get(core.flags, cstring(([^]u8)(argv[1])[len(FUNCTION_PREFIX):]))
	}
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find matching flag\n")
		return .Error
	}
	if flag.rz_flag_rename(core.flags, item, argv[2]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid new flag name\n")
		return .Error
	}
	return .Ok
}

@(export)
rz_flag_hexdump_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	address := util.rz_num_math_ut64(core.num, argv[1])
	item := flag.rz_flag_get_i(core.flags, address)
	if item == nil {
		log_no_flag(argv[1])
		return .Error
	}
	cons.rz_cons_printf(core.cons, "0x%08llx\n", item.offset)
	command: [128]u8
	util.snprintf(raw_data(&command), len(command), "px %llu @ 0x%llx", item.size, item.offset)
	rz_core_cmd0(core, cstring(raw_data(&command)))
	return .Ok
}

@(export)
rz_flag_range_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	size := util.rz_num_math_ut64(core.num, argv[1]) if argc > 1 else u64(core.blocksize)
	rz_core_flag_range_print(core.flags, state, core.offset, core.offset + size, core.cons)
	return .Ok
}

@(export)
rz_flag_list_at_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_flag_range_print(core.flags, state, core.offset, core.offset + 1, core.cons)
	return .Ok
}

@(export)
rz_flag_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_flag_print(core.flags, state, core.cons)
	return .Ok
}
