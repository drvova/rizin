// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_flag

import "core:c"
import util "rz:util/odin"

// Mirrors RzFlagZoneItem. Both from and to are included.
Zone :: struct {
	from: u64,
	to:   u64,
	name: cstring,
}

#assert(offset_of(Zone, to) == 8)
#assert(offset_of(Zone, name) == 16)

@(private = "file")
first_zone :: #force_inline proc "contextless" (flag: ^Flag) -> ^util.List_Node {
	return flag.zones.head if flag.zones != nil else nil
}

@(private = "file")
find_zone :: proc "contextless" (flag: ^Flag, name: cstring) -> ^util.List_Node {
	for node := first_zone(flag); node != nil; node = node.next {
		if util.strcmp(name, (^Zone)(node.val).name) == 0 {
			return node
		}
	}
	return nil
}

@(export)
rz_flag_zone_item_free :: proc "c" (zone: rawptr) {
	util.free(rawptr((^Zone)(zone).name))
	util.free(zone)
}

// Create a zone at the address, or extend the one with this name.
@(export)
rz_flag_zone_add :: proc "c" (flag: ^Flag, name: cstring, address: u64) -> c.bool {
	if !util.precondition(flag != nil && !is_empty(name)) {
		return false
	}
	if node := find_zone(flag, name); node != nil {
		zone := (^Zone)(node.val)
		zone.from = min(zone.from, address)
		zone.to = max(zone.to, address)
		return true
	}
	if flag.zones == nil {
		rz_flag_zone_reset(flag)
	}
	zone := (^Zone)(util.malloc(size_of(Zone)))
	if zone == nil {
		return false
	}
	zone^ = {address, address, util.rz_str_dup(name)}
	util.rz_list_append(flag.zones, zone)
	return true
}

// Remove all zones.
@(export)
rz_flag_zone_reset :: proc "c" (flag: ^Flag) -> c.bool {
	util.rz_list_free(flag.zones)
	flag.zones = util.rz_list_newf(rz_flag_zone_item_free)
	return true
}

@(export)
rz_flag_zone_del :: proc "c" (flag: ^Flag, name: cstring) -> c.bool {
	node := find_zone(flag, name)
	if node == nil {
		return false
	}
	util.rz_list_delete(flag.zones, node)
	return true
}

// Get the names of the zones with the closest bounds around the address, or nil.
// The next bound is above it. The previous one may be the end of a zone at the
// address.
@(export)
rz_flag_zone_around :: proc "c" (flag: ^Flag, address: u64, previous, next: ^cstring) -> c.bool {
	previous^, next^ = nil, nil
	low, high := u64(0), max(u64)
	for node := first_zone(flag); node != nil; node = node.next {
		zone := (^Zone)(node.val)
		if zone.from > address && (zone.from < high || high == max(u64)) {
			high, next^ = zone.from, zone.name
		}
		if zone.from < address && zone.from >= low {
			low, previous^ = zone.from, zone.name
		}
		if zone.to <= address && zone.to >= low {
			low, previous^ = zone.to, zone.name
		}
		if zone.to > address && (zone.to < high || high == max(u64)) {
			high, next^ = zone.to, zone.name
		}
	}
	return true
}

// Returns a new list with a name for each row of size bytes: the one of the first
// zone which starts in this row, or an empty one. They must not be released.
@(export)
rz_flag_zone_barlist :: proc "c" (flag: ^Flag, from, size: u64, rows: c.int) -> ^util.List {
	if !util.precondition(flag != nil) {
		return nil
	}
	names := util.rz_list_newf(nil)
	from := from
	for _ in 0 ..< rows {
		name := cstring("")
		for node := first_zone(flag); node != nil; node = node.next {
			zone := (^Zone)(node.val)
			if zone.from >= from && zone.from <= from + size {
				name = zone.name
				break
			}
		}
		util.rz_list_append(names, rawptr(name))
		from += size
	}
	return names
}
