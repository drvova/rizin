// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dm for the memory maps of the debugged program or of a core dump.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
MAX_DUMP_SIZE :: 512 * 1024 * 1024

// Finds the map with the current address.
@(private = "file")
current_map :: proc "contextless" (core: ^Core) -> ^debug.Debug_Map {
	for node := core.dbg.maps.head if core.dbg.maps != nil else nil; node != nil; node = node.next {
		area := (^debug.Debug_Map)(node.val)
		if core.offset >= area.addr && core.offset < area.addr_end {
			return area
		}
	}
	return nil
}

// Logs an error if the core cannot change the memory of a process, because there is none.
@(private = "file")
can_change_memory :: proc "contextless" (core: ^Core, action: cstring) -> bool {
	if rz_core_is_core_dump(core) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot %s in core dump mode\n", action)
		return false
	}
	return has_process(core)
}

// dm
@(export)
rz_cmd_debug_list_maps_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if rz_core_is_core_dump(core) {
		return rz_open_maps_list_handler(core, argc, argv, state)
	}
	if !has_process(core) {
		return .Error
	}
	debug.rz_debug_map_sync(core.dbg)
	rz_core_debug_map_print(core, core.offset, state)
	return .Ok
}

// dm=
@(export)
rz_cmd_debug_list_maps_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if rz_core_is_core_dump(core) {
		return rz_open_maps_list_ascii_handler(core, argc, argv)
	}
	if !has_process(core) {
		return .Error
	}
	debug.rz_debug_map_sync(core.dbg)
	// The name of the command without dm
	suffix := cstring(([^]u8)(argv[0])[2:])
	colors := c.int(config.rz_config_get_i(core.config, "scr.color"))
	rz_debug_map_list_visual(core.dbg, core.offset, suffix, colors)
	return .Ok
}

// dm.
@(export)
rz_cmd_debug_map_current_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if rz_core_is_core_dump(core) {
		return rz_open_maps_list_cur_handler(core, argc, argv, state)
	}
	if !has_process(core) {
		return .Error
	}
	debug.rz_debug_map_sync(core.dbg)
	// With the mode Long only the current map is printed
	rz_cmd_state_output_init(state, .Long, core)
	rz_core_debug_map_print(core, core.offset, state)
	rz_cmd_state_output_print(state, core.cons)
	rz_cmd_state_output_fini(state)
	cons.rz_cons_flush(core.cons)
	return .Ok
}

// dm+
@(export)
rz_cmd_debug_allocate_maps_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !can_change_memory(core, "allocate maps") {
		return .Error
	}
	debug.rz_debug_map_alloc(core.dbg, core.offset, int_argument(core, argv[1]), false)
	return .Ok
}

// dmL
@(export)
rz_cmd_debug_dmL_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !can_change_memory(core, "allocate maps") {
		return .Error
	}
	debug.rz_debug_map_alloc(core.dbg, core.offset, int_argument(core, argv[1]), true)
	return .Ok
}

// dm-
@(export)
rz_cmd_debug_deallocate_map_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !can_change_memory(core, "deallocate maps") {
		return .Error
	}
	area := current_map(core)
	if area == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: The address doesn't match with any map.\n")
		return .Error
	}
	debug.rz_debug_map_dealloc(core.dbg, area)
	debug.rz_debug_map_sync(core.dbg)
	return .Ok
}

// dmp
@(export)
rz_debug_memory_permission_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !can_change_memory(core, "change memory permissions") {
		return .Error
	}
	permissions := util.rz_str_rwx(argv[1])
	if argc == 3 {
		size := int_argument(core, argv[2])
		debug.rz_debug_map_protect(core.dbg, core.offset, size, permissions)
		return .Ok
	}
	area := current_map(core)
	if area == nil || permissions < 0 {
		return .Error
	}
	debug.rz_debug_map_protect(core.dbg, area.addr, c.int(area.size), permissions)
	return .Ok
}

// dml
@(export)
rz_cmd_debug_dml_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !can_change_memory(core, "load into memory") {
		return .Error
	}
	debug.rz_debug_map_sync(core.dbg)
	area := current_map(core)
	if area == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: No debug region found here\n")
		return .Error
	}
	size: c.size_t
	data := util.rz_file_slurp(argv[1], &size)
	if data == nil {
		message := cstring("core: Cannot allocate 0x%08llx byte(s)\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, area.size)
		return .Error
	}
	defer util.free(data)
	io.rz_io_write_at(core.io, area.addr, data, size)
	if u64(size) != area.size {
		message := cstring("core: File size differs from region size (%llu vs %lld)\n")
		util.rz_log(#procedure, #file, #line, .Warn, nil, message, u64(size), area.size)
	}
	cons.rz_cons_printf(
		core.cons,
		"Loaded %llu byte(s) into the map region at 0x%08llx\n",
		u64(size),
		area.addr,
	)
	return .Ok
}

// Which maps the commands dmd write to files.
@(private = "file")
Dump_Selection :: enum {
	Current,
	All,
	Writable,
}

@(private = "file")
Dump_Area :: struct {
	from, to: u64,
	perm:     c.int,
}

@(private = "file")
is_selected :: proc "contextless" (core: ^Core, area: Dump_Area, selection: Dump_Selection) -> bool {
	switch selection {
	case .Current:
		return core.offset >= area.from && core.offset < area.to
	case .Writable:
		return area.perm & io.PERM_RW == io.PERM_RW
	case .All:
	}
	return true
}

// Writes the memory to the file, whose default name has the addresses and the permissions.
@(private = "file")
dump_area :: proc "contextless" (core: ^Core, area: Dump_Area, size: u64, path: cstring) {
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot allocate 0x%08llx bytes\n", size)
		return
	}
	defer util.free(data)
	if size > MAX_DUMP_SIZE {
		message := cstring("core: map size is too big to be dumped (0x%08llx > 0x%08x)\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, area.from, c.int(MAX_DUMP_SIZE))
		return
	}
	io.rz_io_read_at_mapped(core.io, area.from, data, c.size_t(size))
	file := path
	if file == nil {
		file = util.rz_str_newf("0x%08llx-0x%08llx-%s.dmp", area.from, area.to, util.rz_str_rwx_i(area.perm))
	}
	defer if path == nil {
		util.free(rawptr(file))
	}
	if util.rz_file_dump(file, data, c.int(size), false) {
		message := cstring("core: Dumped %d byte(s) into %s\n")
		util.rz_log(#procedure, #file, #line, .Warn, nil, message, c.int(size), file)
	} else {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot write '%s'\n", file)
	}
}

@(private = "file")
dump_maps :: proc "contextless" (core: ^Core, selection: Dump_Selection, path: cstring = nil) -> Command_Status {
	if rz_core_is_core_dump(core) {
		for pointer in util.pointers(io.rz_io_maps(core.io)) {
			mapped := (^io.Map)(pointer)
			from, size := mapped.interval.addr, mapped.interval.size
			area := Dump_Area{from, from + size, mapped.perm}
			if is_selected(core, area, selection) {
				dump_area(core, area, size, path)
			}
		}
		return .Ok
	}
	if !has_process(core) {
		return .Error
	}
	debug.rz_debug_map_sync(core.dbg)
	for node := core.dbg.maps.head if core.dbg.maps != nil else nil; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		area := Dump_Area{mapped.addr, mapped.addr_end, mapped.perm}
		if is_selected(core, area, selection) {
			dump_area(core, area, mapped.size, path)
		}
	}
	return .Ok
}

// dmd
@(export)
rz_cmd_debug_dump_maps_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return dump_maps(core, .Current, argv[1] if argc == 2 else nil)
}

// dmda
@(export)
rz_cmd_debug_dump_maps_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return dump_maps(core, .All)
}

// dmdw
@(export)
rz_cmd_debug_dump_maps_writable_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return dump_maps(core, .Writable)
}
