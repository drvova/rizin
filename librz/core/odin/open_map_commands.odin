// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands om for the maps of files into the address space.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
map_id_argument :: proc "contextless" (text: cstring) -> (id: u32, ok: bool) {
	if util.rz_num_is_valid_input(nil, text) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid map id '%s'\n", text)
		return 0, false
	}
	return u32(util.rz_num_math_ut64(nil, text)), true
}

@(private = "file")
add_map :: proc "contextless" (core: ^Core, descriptor: ^io.Descriptor, size: u64) -> bool {
	mapped := io.rz_io_map_add(core.io, descriptor.fd, descriptor.perm, 0, 0, size)
	if mapped != nil {
		io.rz_io_map_set_name(mapped, descriptor.name)
	}
	return mapped != nil
}

@(private = "file")
fd_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> c.int {
	return c.int(util.rz_num_math_ut64(nil, argv[1])) if argc > 1 else io.rz_io_fd_get_current(core.io)
}

// Maps the whole address space.
@(export)
rz_open_maps_all_fd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := fd_argument(core, argc, argv)
	descriptor := io.rz_io_desc_get(core.io, fd)
	if descriptor == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not find any file descriptor with fd %d\n",
			fd,
		)
		return .Error
	}
	if !add_map(core, descriptor, max(u64)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not create a IO map for file descriptor %d\n",
			fd,
		)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_maps_map_fd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := fd_argument(core, argc, argv)
	descriptor := io.rz_io_desc_get(core.io, fd)
	if descriptor == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find any descriptor with fd %d\n", fd)
		return .Error
	}
	if !add_map(core, descriptor, io.rz_io_desc_size(descriptor)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot create new map for fd %d\n", fd)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_maps_map_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := c.int(util.rz_num_math_ut64(nil, argv[1]))
	if fd < 3 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Wrong fd, it must be greather than 3\n")
		return .Error
	}
	addr := data_number(core, argv[2])
	size := data_number(core, argv[3]) if argc > 3 else io.rz_io_fd_size(core.io, fd)
	offset := data_number(core, argv[4]) if argc > 4 else 0
	name: cstring = argv[6] if argc > 6 else ""
	perm: c.int
	if argc > 5 {
		perm = util.rz_str_rwx(argv[5])
	} else {
		descriptor := io.rz_io_desc_get(core.io, fd)
		if descriptor == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Could not determine any opened file with fd %d\n",
				fd,
			)
			return .Error
		}
		perm = descriptor.perm
	}
	mapped := io.rz_io_map_add(core.io, fd, perm, offset, addr, size)
	if mapped == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not create new map for fd %d at vaddr %llx\n",
			fd,
			addr,
		)
		return .Error
	}
	io.rz_io_map_set_name(mapped, name)
	return .Ok
}

@(export)
rz_open_maps_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id, ok := map_id_argument(argv[1])
	if !ok {
		return .Error
	}
	if !io.rz_io_map_del(core.io, id) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not delete IO map %d\n", id)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_maps_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	io.rz_io_map_reset(core.io)
	return .Ok
}

@(private = "file")
relocate :: proc "contextless" (core: ^Core, id: u32, addr: u64) -> Command_Status {
	if !io.rz_io_map_remap(core.io, id, addr) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not relocate map with id %d to %llx\n",
			id,
			addr,
		)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_maps_relocate_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id, ok := map_id_argument(argv[1])
	if !ok {
		return .Error
	}
	if util.rz_num_is_valid_input(core.num, argv[2]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid address '%s'\n", argv[2])
		return .Error
	}
	return relocate(core, id, data_number(core, argv[2]))
}

@(export)
rz_open_maps_relocate_current_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if util.rz_num_is_valid_input(core.num, argv[1]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid address '%s'\n", argv[1])
		return .Error
	}
	mapped := io.rz_io_map_get(core.io, core.offset)
	if mapped == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find any IO map at current offset\n")
		return .Error
	}
	return relocate(core, mapped.id, data_number(core, argv[1]))
}

@(export)
rz_open_maps_resize_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id, ok := map_id_argument(argv[1])
	if !ok {
		return .Error
	}
	if util.rz_num_is_valid_input(core.num, argv[2]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid size '%s'\n", argv[2])
		return .Error
	}
	size := data_number(core, argv[2])
	if !io.rz_io_map_resize(core.io, id, size) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not resize map with id %d to %llx\n",
			id,
			size,
		)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_maps_prioritize_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := u32(data_number(core, argv[1]))
	if id == 0 || !io.rz_io_map_exists_for_id(core.io, id) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find any map with mapid %d\n", id)
		return .Error
	}
	io.rz_io_map_priorize(core.io, id)
	rz_core_block_read(core)
	return .Ok
}

@(export)
rz_open_maps_deprioritize_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := u32(data_number(core, argv[1]))
	if id == 0 || !io.rz_io_map_exists_for_id(core.io, id) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find any map with mapid %d\n", id)
		return .Error
	}
	io.rz_io_map_depriorize(core.io, id)
	rz_core_block_read(core)
	return .Ok
}

// Prioritizes the maps of the files with the binary.
@(export)
rz_open_maps_prioritize_binid_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := u32(data_number(core, argv[1]))
	if !binary.rz_bin_file_set_cur_by_id(core.bin, id) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot prioritize bin with fd %d\n", id)
		return .Error
	}
	for node := core.files.head; node != nil; node = node.next {
		file := (^Core_File)(node.val)
		for bin_file in util.pointers(&file.binfiles) {
			if (^binary.Bin_File)(bin_file).id != id {
				continue
			}
			for mapped in util.pointers(&file.maps) {
				io.rz_io_map_priorize(core.io, (^io.Map)(mapped).id)
			}
		}
	}
	return .Ok
}

@(export)
rz_open_maps_prioritize_fd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := c.int(data_number(core, argv[1]))
	if !io.rz_io_map_priorize_for_fd(core.io, fd) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot prioritize any map for fd %d\n", fd)
		return .Error
	}
	return .Ok
}

@(private = "file")
map_at_offset :: proc "contextless" (core: ^Core) -> ^io.Map {
	mapped := io.rz_io_map_get(core.io, core.offset)
	if mapped == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find any map at address %llx\n", core.offset)
	}
	return mapped
}

@(private = "file")
map_with_id :: proc "contextless" (core: ^Core, id: u32) -> ^io.Map {
	mapped := io.rz_io_map_resolve(core.io, id) if id != 0 else nil
	if mapped == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find any map with id %d\n", id)
	}
	return mapped
}

@(export)
rz_open_maps_name_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mapped := map_at_offset(core)
	if mapped == nil {
		return .Error
	}
	io.rz_io_map_set_name(mapped, argv[1])
	return .Ok
}

@(export)
rz_open_maps_name_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mapped := map_at_offset(core)
	if mapped == nil {
		return .Error
	}
	io.rz_io_map_del_name(mapped)
	return .Ok
}

@(export)
rz_open_maps_name_id_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mapped := map_with_id(core, u32(data_number(core, argv[1])))
	if mapped == nil {
		return .Error
	}
	io.rz_io_map_set_name(mapped, argv[2])
	return .Ok
}

@(export)
rz_open_maps_name_id_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mapped := map_with_id(core, u32(data_number(core, argv[1])))
	if mapped == nil {
		return .Error
	}
	io.rz_io_map_del_name(mapped)
	return .Ok
}

@(export)
rz_open_maps_flags_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	perm := util.rz_str_rwx(argv[1])
	mapped: ^io.Map
	if argc > 2 {
		mapped = map_with_id(core, u32(util.rz_num_math_ut64(nil, argv[2])))
	} else {
		mapped = io.rz_io_map_get(core.io, core.offset)
		if mapped == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Cannot find any map at the current address %llx\n",
				core.offset,
			)
		}
	}
	if mapped == nil {
		return .Error
	}
	mapped.perm = perm
	return .Ok
}

// The argument sets the permissions of all maps, or changes them with a '+' or '-' in front.
@(export)
rz_open_maps_flags_global_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	sign := ([^]u8)(argv[1])[0]
	has_sign := sign == '+' || sign == '-'
	perm := util.rz_str_rwx(cstring(([^]u8)(argv[1])[1 if has_sign else 0:]))
	for value in util.pointers(io.rz_io_maps(core.io)) {
		mapped := (^io.Map)(value)
		switch sign {
		case '+':
			mapped.perm |= perm
		case '-':
			mapped.perm &~= perm
		case:
			mapped.perm = perm
		}
	}
	return .Ok
}

@(private = "file")
set_columns :: proc "contextless" (state: ^Command_Output) {
	rz_cmd_state_output_set_columnsf(
		state,
		"ddxxxxxss",
		cstring("id"),
		cstring("fd"),
		cstring("pa"),
		cstring("pa_end"),
		cstring("size"),
		cstring("va"),
		cstring("va_end"),
		cstring("perm"),
		cstring("name"),
	)
	if state.mode == .Table {
		state.d.t.show_fancy = true
	}
}

@(private = "file")
print_map :: proc "contextless" (core: ^Core, state: ^Command_Output, mapped: ^io.Map, is_current: bool) {
	from, size := mapped.interval.addr, mapped.interval.size
	access := util.rz_str_rwx_i(mapped.perm)
	name := text_or_empty(mapped.name)
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_printf(core.cons, "%d %d\n", mapped.fd, mapped.id)
	case .Quietest:
		cons.rz_cons_printf(core.cons, "0x%08llx\n", from)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ki(pj, "map", c.int(mapped.id))
		util.pj_ki(pj, "fd", mapped.fd)
		util.pj_kn(pj, "delta", mapped.delta)
		util.pj_kn(pj, "from", from)
		util.pj_kn(pj, "to", from + size)
		util.pj_ks(pj, "perm", access)
		util.pj_ks(pj, "name", name)
		util.pj_end(pj)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"ddxxxxxss",
			mapped.id,
			mapped.fd,
			mapped.delta,
			mapped.delta + size,
			size,
			from,
			from + size,
			access,
			name,
		)
	case:
		last := from + size - 1 if size != 0 else 0
		mark := c.int('*' if is_current else '-')
		cons.rz_cons_printf(
			core.cons,
			"%2d fd: %i +0x%08llx 0x%08llx %c 0x%08llx %s %s\n",
			mapped.id,
			mapped.fd,
			mapped.delta,
			from,
			mark,
			last,
			access,
			name,
		)
	}
}

@(export)
rz_open_maps_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	fd := c.int(util.rz_num_math_ut64(nil, argv[1])) if argc > 1 else -1
	rz_cmd_state_output_array_start(state)
	set_columns(state)
	current := io.rz_io_map_get(core.io, core.offset) if state.mode == .Standard else nil
	for value in util.pointers(io.rz_io_maps(core.io)) {
		mapped := (^io.Map)(value)
		if fd < 0 || mapped.fd == fd {
			print_map(core, state, mapped, mapped == current)
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_open_maps_list_cur_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	mapped := io.rz_io_map_get(core.io, core.offset)
	if mapped == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find any map at the current address %llx\n",
			core.offset,
		)
		return .Error
	}
	set_columns(state)
	print_map(core, state, mapped, false)
	return .Ok
}

@(export)
rz_open_maps_list_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	ranges := util.rz_list_newf(open_range_free)
	if ranges == nil {
		return .Error
	}
	defer util.rz_list_free(ranges)
	#reverse for value in util.pointers(io.rz_io_maps(core.io)) {
		mapped := (^io.Map)(value)
		fd := util.rz_str_newf("%d", mapped.fd)
		range := debug.rz_debug_listinfo_new(mapped.name, mapped.interval, mapped.interval, mapped.perm, fd)
		util.free(rawptr(fd))
		if range == nil {
			break
		}
		util.rz_list_append(ranges, range)
	}
	text := open_ranges_text(core, ranges)
	cons.rz_cons_printf(core.cons, "%s", text)
	util.free(text)
	return .Ok
}

open_range_free :: proc "c" (range: rawptr) {
	debug.rz_debug_listinfo_free((^debug.Debug_List_Info)(range))
}

// Draws a list of ^debug.Debug_List_Info with bars. The caller owns the result.
open_ranges_text :: proc "contextless" (core: ^Core, ranges: ^util.List) -> [^]u8 {
	table := rz_core_table(core)
	defer util.rz_table_free(table)
	rz_core_debug_listinfo_to_table(
		table,
		ranges,
		core.offset,
		u64(core.blocksize),
		cons.rz_cons_get_size(core.cons, nil),
		config.rz_config_get_i(core.config, "scr.color") != 0,
	)
	return util.rz_table_tostring(table)
}
