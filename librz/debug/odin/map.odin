// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import util "rz:util/odin"

@(export)
rz_debug_map_new :: proc "c" (name: cstring, begin, end: u64, perm, user: c.int) -> ^Debug_Map {
	// The range is empty for some maps of OpenBSD.
	if begin > end {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"debug: begin address 0x%llx is greater than end address 0x%llx\n",
			c.ulonglong(begin),
			c.ulonglong(end),
		)
		return nil
	}
	result := (^Debug_Map)(util.calloc(1, size_of(Debug_Map)))
	if result == nil {
		return nil
	}
	result.name = util.rz_str_dup(name if name != nil else "")
	result.addr = begin
	result.addr_end = end
	result.size = end - begin
	result.perm = perm
	result.user = user
	return result
}

// Returns an owned list of ^Debug_Map, or nil.
@(export)
rz_debug_modules_list :: proc "c" (debug: ^Debug) -> ^util.List {
	if debug != nil && debug.cur != nil && debug.cur.modules_get != nil {
		return debug.cur.modules_get(debug)
	}
	return nil
}

// Replaces debug.maps, so that all pointers to its elements become invalid.
@(export)
rz_debug_map_sync :: proc "c" (debug: ^Debug) -> c.bool {
	if debug == nil || debug.cur == nil || debug.cur.map_get == nil {
		return false
	}
	maps := debug.cur.map_get(debug)
	if maps == nil {
		return false
	}
	util.rz_list_free(debug.maps)
	debug.maps = maps
	return true
}

@(export)
rz_debug_map_alloc :: proc "c" (debug: ^Debug, addr: u64, size: c.int, huge_pages: c.bool) -> ^Debug_Map {
	if debug != nil && debug.cur != nil && debug.cur.map_alloc != nil {
		return debug.cur.map_alloc(debug, addr, size, huge_pages)
	}
	return nil
}

@(export)
rz_debug_map_dealloc :: proc "c" (debug: ^Debug, area: ^Debug_Map) -> c.int {
	if debug == nil || debug.cur == nil || debug.cur.map_dealloc == nil {
		return 0
	}
	return 1 if debug.cur.map_dealloc(debug, area.addr, c.int(area.size)) != 0 else 0
}

@(export)
rz_debug_map_protect :: proc "c" (debug: ^Debug, addr: u64, size, perms: c.int) -> c.int {
	if debug != nil && debug.cur != nil && debug.cur.map_protect != nil {
		return debug.cur.map_protect(debug, addr, size, perms)
	}
	return 0
}

// Returns a borrowed map, which the next rz_debug_map_sync() frees.
@(export)
rz_debug_map_get :: proc "c" (debug: ^Debug, addr: u64) -> ^Debug_Map {
	node := first_node(debug.maps)
	for area in next_value(&node, ^Debug_Map) {
		if addr >= area.addr && addr < area.addr_end {
			return area
		}
	}
	return nil
}

@(export)
rz_debug_map_free :: proc "c" (area: ^Debug_Map) {
	if area == nil {
		return
	}
	util.free(rawptr(area.name))
	util.free(rawptr(area.file))
	util.free(area)
}

@(export)
rz_debug_map_clone :: proc "c" (area: ^Debug_Map) -> ^Debug_Map {
	if !util.precondition(area != nil) {
		return nil
	}
	clone := rz_debug_map_new(area.name, area.addr, area.addr_end, area.perm, area.user)
	if clone != nil {
		clone.offset = area.offset
		clone.shared = area.shared
		clone.file = util.rz_str_dup(area.file)
	}
	return clone
}

@(private = "file")
free_map :: proc "c" (area: rawptr) {
	rz_debug_map_free((^Debug_Map)(area))
}

@(export)
rz_debug_map_list_new :: proc "c" () -> ^util.List {
	return util.rz_list_newf(free_map)
}

// Returns the borrowed list of the maps of the user, or else of those of the process.
@(export)
rz_debug_map_list :: proc "c" (debug: ^Debug, user_map: c.bool) -> ^util.List {
	return debug.maps_user if user_map else debug.maps
}
