// SPDX-FileCopyrightText: 2017-2020 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2017-2020 MaskRay <i@maskray.me>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "core:c"
import util "rz:util/odin"

@(private = "file")
LIBRARY_ALIGNMENT :: 0x200000
@(private = "file")
LIBRARY_BASE_64 :: 0x60000000000
@(private = "file")
LIBRARY_BASE_32 :: 0x60000000

// In ascending order of priority. The slice is invalid after a change of the
// vector.
io_maps :: #force_inline proc "contextless" (io: ^Io) -> []^Map {
	return ([^]^Map)(io.maps.v.a)[:io.maps.v.len]
}

append_pointer :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) -> bool {
	pointer := pointer
	return util.rz_vector_push(&vector.v, &pointer) != nil
}

// Finds the visible parts of the maps again.
@(private = "file")
update_skyline :: proc "contextless" (io: ^Io) {
	util.rz_vector_clear(&io.map_skyline.v)
	for mapped in io_maps(io) {
		util.rz_skyline_add(&io.map_skyline, mapped.interval, mapped)
	}
}

@(private = "file")
find_map :: proc "contextless" (io: ^Io, id: u32) -> (index: int, ok: bool) {
	for mapped, i in io_maps(io) {
		if mapped.id == id {
			return i, true
		}
	}
	return 0, false
}

// Adds a map on top of the others. The part which reaches over the end of the
// address space becomes a second map at 0.
io_map_new :: proc "contextless" (io: ^Io, fd, perm: c.int, delta, addr, size: u64) -> ^Map {
	if io == nil || io.map_ids == nil {
		return nil
	}
	mapped := (^Map)(util.calloc(1, size_of(Map)))
	if mapped == nil || !util.rz_id_pool_grab_id(io.map_ids, &mapped.id) {
		util.free(mapped)
		return nil
	}
	size := size
	if reaches_over_end(addr, size) {
		first_size := -addr
		io_map_new(io, fd, perm, delta + first_size, 0, size - first_size)
		size = first_size
	}
	mapped.fd = fd
	mapped.perm = perm
	mapped.delta = delta
	mapped.interval = {addr, size}
	append_pointer(&io.maps, mapped)
	util.rz_skyline_add(&io.map_skyline, mapped.interval, mapped)
	return mapped
}

// Returns the map which starts at addr. If the range reaches over the end of the
// address space, there is another one at 0.
@(export)
rz_io_map_new :: proc "c" (io: ^Io, fd, perm: c.int, delta, addr, size: u64) -> ^Map {
	return io_map_new(io, fd, perm, delta, addr, size)
}

// Sets the range of a map without its part behind the end of the address space,
// for which it creates a new map.
@(private = "file")
set_interval :: proc "contextless" (io: ^Io, mapped: ^Map, addr, size: u64) {
	mapped.interval = {addr, size}
	if reaches_over_end(addr, size) {
		first_size := -addr
		mapped.interval.size = first_size
		io_map_new(io, mapped.fd, mapped.perm, mapped.delta + first_size, 0, size - first_size)
	}
	update_skyline(io)
}

@(export)
rz_io_map_remap :: proc "c" (io: ^Io, id: u32, addr: u64) -> c.bool {
	mapped := rz_io_map_resolve(io, id)
	if mapped == nil {
		return false
	}
	set_interval(io, mapped, addr, mapped.interval.size)
	return true
}

@(export)
rz_io_map_resize :: proc "c" (io: ^Io, id: u32, size: u64) -> c.bool {
	mapped := rz_io_map_resolve(io, id)
	if mapped == nil {
		return false
	}
	set_interval(io, mapped, mapped.interval.addr, size)
	return true
}

// Moves the lowest map of a descriptor.
@(export)
rz_io_map_remap_fd :: proc "c" (io: ^Io, fd: c.int, addr: u64) -> c.bool {
	for mapped in io_maps(io) {
		if mapped.fd == fd {
			return rz_io_map_remap(io, mapped.id, addr)
		}
	}
	return false
}

// The event has to be sent before.
@(private = "file")
map_free :: proc "c" (item: rawptr) {
	mapped := (^Map)(item)
	if mapped != nil {
		util.free(rawptr(mapped.name))
		util.free(mapped)
	}
}

@(private = "file")
send_delete_event :: proc "contextless" (io: ^Io, mapped: ^Map) {
	event := Event_Map_Delete{mapped}
	util.rz_event_send(io.event, EVENT_IO_MAP_DEL, &event)
}

// Removes a map, but does not update the skyline.
@(private = "file")
delete_map :: proc "contextless" (io: ^Io, index: int) {
	mapped := (^Map)(util.rz_pvector_remove_at(&io.maps, c.size_t(index)))
	send_delete_event(io, mapped)
	util.rz_id_pool_kick_id(io.map_ids, mapped.id)
	map_free(mapped)
}

@(export)
rz_io_map_init :: proc "c" (io: ^Io) {
	if !util.precondition(io != nil) {
		return
	}
	util.rz_pvector_init(&io.maps, map_free)
	if io.map_ids != nil {
		util.rz_id_pool_free(io.map_ids)
	}
	io.map_ids = util.rz_id_pool_new(1, max(u32))
}

// Returns whether there is a map with the same content, including its id.
@(export)
rz_io_map_exists :: proc "c" (io: ^Io, searched: ^Map) -> c.bool {
	if !util.precondition(io != nil && searched != nil) {
		return false
	}
	for mapped in io_maps(io) {
		if util.memcmp(mapped, searched, size_of(Map)) == 0 {
			return true
		}
	}
	return false
}

@(export)
rz_io_map_exists_for_id :: proc "c" (io: ^Io, id: u32) -> c.bool {
	return rz_io_map_resolve(io, id) != nil
}

@(export)
rz_io_map_resolve :: proc "c" (io: ^Io, id: u32) -> ^Map {
	if !util.precondition(io != nil && id != 0) {
		return nil
	}
	index := find_map(io, id) or_else -1
	return io_maps(io)[index] if index >= 0 else nil
}

// Like rz_io_map_new(), but removes the permissions which the descriptor does
// not have, except for PERM_X. Returns nil if there is no such descriptor.
@(export)
rz_io_map_add :: proc "c" (io: ^Io, fd, perm: c.int, delta, addr, size: u64) -> ^Map {
	descriptor := rz_io_desc_get(io, fd)
	if descriptor == nil {
		return nil
	}
	return io_map_new(io, fd, perm & (descriptor.perm | PERM_X), delta, addr, size)
}

@(export)
rz_io_map_add_batch :: proc "c" (io: ^Io, fd, perm: c.int, delta, addr, size: u64) -> ^Map {
	return rz_io_map_add(io, fd, perm, delta, addr, size)
}

// Has to be called after a change of the interval of a map.
@(export)
rz_io_update :: proc "c" (io: ^Io) {
	update_skyline(io)
}

// Returns the topmost map which contains an offset of its descriptor.
@(export)
rz_io_map_get_paddr :: proc "c" (io: ^Io, paddr: u64) -> ^Map {
	if !util.precondition(io != nil) {
		return nil
	}
	#reverse for mapped in io_maps(io) {
		size := mapped.interval.size
		if mapped.delta <= paddr && paddr <= mapped.delta + (size - 1 if size != 0 else 0) {
			return mapped
		}
	}
	return nil
}

// Returns the topmost map which contains an address.
@(export)
rz_io_map_get :: proc "c" (io: ^Io, addr: u64) -> ^Map {
	if !util.precondition(io != nil) {
		return nil
	}
	item := util.rz_skyline_get_item_intersect(&io.map_skyline, addr, 1)
	return (^Map)(item.user) if item != nil else nil
}

@(export)
rz_io_map_is_mapped :: proc "c" (io: ^Io, addr: u64) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	return rz_io_map_get(io, addr) != nil
}

@(export)
rz_io_map_reset :: proc "c" (io: ^Io) {
	rz_io_map_fini(io)
	rz_io_map_init(io)
	update_skyline(io)
}

@(export)
rz_io_map_del :: proc "c" (io: ^Io, id: u32) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	index, ok := find_map(io, id)
	if ok {
		delete_map(io, index)
		update_skyline(io)
	}
	return c.bool(ok)
}

// Returns whether there was a map of the descriptor.
@(export)
rz_io_map_del_for_fd :: proc "c" (io: ^Io, fd: c.int) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	is_changed := false
	for i := 0; i < len(io_maps(io)); {
		if io_maps(io)[i].fd == fd {
			delete_map(io, i)
			is_changed = true
		} else {
			i += 1
		}
	}
	if is_changed {
		update_skyline(io)
	}
	return c.bool(is_changed)
}

// Moves a map on top of all others.
@(export)
rz_io_map_priorize :: proc "c" (io: ^Io, id: u32) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	index, ok := find_map(io, id)
	if !ok {
		return false
	}
	maps := io_maps(io)
	mapped := maps[index]
	copy(maps[index:], maps[index + 1:])
	maps[len(maps) - 1] = mapped
	util.rz_skyline_add(&io.map_skyline, mapped.interval, mapped)
	return true
}

// Moves a map below all others.
@(export)
rz_io_map_depriorize :: proc "c" (io: ^Io, id: u32) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	index, ok := find_map(io, id)
	if !ok {
		return false
	}
	maps := io_maps(io)
	mapped := maps[index]
	copy(maps[1:], maps[:index])
	maps[0] = mapped
	update_skyline(io)
	return true
}

// Moves all maps of a descriptor on top of the others. Both groups keep their
// order.
@(export)
rz_io_map_priorize_for_fd :: proc "c" (io: ^Io, fd: c.int) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	rz_io_map_cleanup(io)
	moved: util.Pointer_Vector
	util.rz_pvector_init(&moved, nil)
	maps := io_maps(io)
	kept := 0
	for mapped in maps {
		if mapped.fd == fd && append_pointer(&moved, mapped) {
			continue
		}
		maps[kept] = mapped
		kept += 1
	}
	copy(maps[kept:], ([^]^Map)(moved.v.a)[:moved.v.len])
	util.rz_pvector_clear(&moved)
	update_skyline(io)
	return true
}

// Removes the maps which have no descriptor any more.
@(export)
rz_io_map_cleanup :: proc "c" (io: ^Io) {
	if !util.precondition(io != nil) {
		return
	}
	if io.files == nil {
		rz_io_map_fini(io)
		rz_io_map_init(io)
		return
	}
	is_changed := false
	for i := 0; i < len(io_maps(io)); {
		mapped := io_maps(io)[i]
		if mapped == nil {
			util.warn_if_reached()
			util.rz_pvector_remove_at(&io.maps, c.size_t(i))
			is_changed = true
		} else if rz_io_desc_get(io, mapped.fd) == nil {
			delete_map(io, i)
			is_changed = true
		} else {
			i += 1
		}
	}
	if is_changed {
		update_skyline(io)
	}
}

// Removes all maps. rz_io_map_init() has to be called before a new one can be
// added.
@(export)
rz_io_map_fini :: proc "c" (io: ^Io) {
	if !util.precondition(io != nil) {
		return
	}
	for mapped in io_maps(io) {
		send_delete_event(io, mapped)
	}
	util.rz_pvector_clear(&io.maps)
	util.rz_id_pool_free(io.map_ids)
	io.map_ids = nil
	util.rz_vector_clear(&io.map_skyline.v)
}

// The map gets a copy of name. Nothing changes if name is nil.
@(export)
rz_io_map_set_name :: proc "c" (mapped: ^Map, name: cstring) {
	if mapped == nil || name == nil {
		return
	}
	util.free(rawptr(mapped.name))
	mapped.name = util.rz_str_dup(name)
}

@(export)
rz_io_map_del_name :: proc "c" (mapped: ^Map) {
	if mapped != nil {
		util.free(rawptr(mapped.name))
		mapped.name = nil
	}
}

// Returns the first multiple of alignment which is not below addr, or 0 if there
// is none.
@(private = "file")
align_up :: #force_inline proc "contextless" (addr, alignment: u64) -> u64 {
	return addr + (alignment - addr % alignment) % alignment
}

@(private = "file")
find_overlapping_map :: proc "contextless" (io: ^Io, range: util.Address_Interval) -> ^Map {
	for mapped in io_maps(io) {
		if mapped.interval.size != 0 && intervals_overlap(mapped.interval, range) {
			return mapped
		}
	}
	return nil
}

// Finds an address behind the first map where a map with this size would not
// overlap any other. The result is addr or a higher multiple of load_alignment,
// where 0 is the same as 1. It is max(u64) if there is no space up to the end of
// the address space.
@(export)
rz_io_map_next_available :: proc "c" (io: ^Io, addr, size, load_alignment: u64) -> u64 {
	alignment := max(load_alignment, 1)
	next, end := addr, addr + size
	for mapped in io_maps(io) {
		if mapped.interval.size == 0 {
			break
		}
		map_end := interval_end(mapped.interval)
		aligned_end := align_up(map_end, alignment)
		next = max(next, aligned_end)
		is_inside := mapped.interval.addr <= next && next < map_end
		if !is_inside && !interval_contains(mapped.interval, end) {
			break
		}
		next = aligned_end
	}
	if next < addr {
		// The search reached the end of the address space.
		return max(u64)
	}
	range := util.Address_Interval{next, max(size, 1)}
	for {
		mapped := find_overlapping_map(io, range)
		if mapped == nil {
			break
		}
		next = align_up(interval_end(mapped.interval), alignment)
		if next <= range.addr {
			return max(u64)
		}
		range.addr = next
	}
	return max(u64) if reaches_over_end(range.addr, range.size) else range.addr
}

// Returns the next address above addr where a map starts or ends, or max(u64).
@(export)
rz_io_map_next_address :: proc "c" (io: ^Io, addr: u64) -> u64 {
	if addr == max(u64) {
		return addr
	}
	// The distances wrap around for bounds up to addr, which makes them larger
	// than this one.
	first := addr + 1
	distance := max(u64) - first
	for mapped in io_maps(io) {
		interval := mapped.interval
		distance = min(distance, min(interval.addr - first, interval_end(interval) - first))
	}
	return first + distance
}

// Returns a list of borrowed ^Map.
@(export)
rz_io_map_get_for_fd :: proc "c" (io: ^Io, fd: c.int) -> ^util.List {
	list := util.rz_list_newf(nil)
	if list == nil {
		return nil
	}
	for mapped in io_maps(io) {
		if mapped != nil && mapped.fd == fd {
			util.rz_list_append(list, mapped)
		}
	}
	return list
}

// Returns an address where a library with this size does not overlap a map.
@(export)
rz_io_map_location :: proc "c" (io: ^Io, size: u64) -> u64 {
	base: u64 = LIBRARY_BASE_64 if io.bits == 64 else LIBRARY_BASE_32
	return rz_io_map_next_available(io, base, size, LIBRARY_ALIGNMENT)
}

// The vector is only borrowed.
@(export)
rz_io_maps :: proc "c" (io: ^Io) -> ^util.Pointer_Vector {
	if !util.precondition(io != nil) {
		return nil
	}
	return &io.maps
}
