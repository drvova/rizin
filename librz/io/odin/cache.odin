// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
entries :: #force_inline proc "contextless" (io: ^Io) -> []^Cache_Entry {
	return ([^]^Cache_Entry)(io.cache.v.a)[:io.cache.v.len]
}

// Also releases the entries of descriptor caches.
cache_entry_free :: proc "c" (item: rawptr) {
	entry := (^Cache_Entry)(item)
	if entry != nil {
		util.free(entry.data)
		util.free(entry.odata)
		util.free(entry)
	}
}

// Writes to the maps or the descriptor although the cache is enabled.
@(private = "file")
write_uncached :: proc "contextless" (io: ^Io, interval: util.Address_Interval, data: [^]u8) -> bool {
	cached := io.cached
	io.cached = 0
	ok := rz_io_write_at(io, interval.addr, data, c.size_t(interval.size))
	io.cached = cached
	return bool(ok)
}

@(export)
rz_io_cache_at :: proc "c" (io: ^Io, addr: u64) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	return util.rz_skyline_get_item_intersect(&io.cache_skyline, addr, 1) != nil
}

// Also disables the cache.
@(export)
rz_io_cache_init :: proc "c" (io: ^Io) {
	if !util.precondition(io != nil) {
		return
	}
	util.rz_pvector_init(&io.cache, cache_entry_free)
	util.rz_vector_init(&io.cache_skyline.v, size_of(util.Skyline_Item), nil, nil)
	io.cached = 0
}

// The cache can't be used any more before it is initialized again.
@(export)
rz_io_cache_fini :: proc "c" (io: ^Io) {
	if !util.precondition(io != nil) {
		return
	}
	util.rz_pvector_fini(&io.cache)
	util.rz_vector_fini(&io.cache_skyline.v)
	io.cached = 0
}

// Writes all entries which overlap the range to their destination. They stay in
// the cache.
@(export)
rz_io_cache_commit :: proc "c" (io: ^Io, from, to: u64) {
	if !util.precondition(io != nil) {
		return
	}
	range := util.Address_Interval{from, to - from}
	for entry in entries(io) {
		if !intervals_overlap(entry.interval, range) {
			continue
		}
		if write_uncached(io, entry.interval, entry.data) {
			entry.written = 1
		} else {
			libc.fprintf(libc.stderr, "Error writing change at 0x%08llx\n", c.ulonglong(entry.interval.addr))
		}
	}
}

// Removes all entries and sets io.cached.
@(export)
rz_io_cache_reset :: proc "c" (io: ^Io, set: c.int) {
	if !util.precondition(io != nil) {
		return
	}
	io.cached = set
	util.rz_pvector_clear(&io.cache)
	util.rz_vector_clear(&io.cache_skyline.v)
}

// Removes all entries which overlap the range, and writes the data from before
// them to their destination. Returns the number of removed entries.
@(export)
rz_io_cache_invalidate :: proc "c" (io: ^Io, from, to: u64) -> c.int {
	if !util.precondition(io != nil) {
		return 0
	}
	range := util.Address_Interval{from, to - from}
	invalidated: c.int
	for i := len(entries(io)) - 1; i >= 0; i -= 1 {
		entry := entries(io)[i]
		if intervals_overlap(entry.interval, range) {
			write_uncached(io, entry.interval, entry.odata)
			util.rz_pvector_remove_at(&io.cache, c.size_t(i))
			cache_entry_free(entry)
			invalidated += 1
		}
	}
	util.rz_vector_clear(&io.cache_skyline.v)
	for entry in entries(io) {
		util.rz_skyline_add(&io.cache_skyline, entry.interval, entry)
	}
	return invalidated
}

// A range which reaches over the end of the address space continues at 0.
@(export)
rz_io_cache_write :: proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.bool {
	if !util.precondition(io != nil && data != nil) {
		return false
	}
	if length == 0 {
		// An empty interval at 0 would hide all other entries.
		return true
	}
	length := length
	if reaches_over_end(addr, u64(length)) {
		first_length := c.size_t(-addr)
		rz_io_cache_write(io, 0, data[first_length:], length - first_length)
		length = first_length
	}
	entry := (^Cache_Entry)(util.calloc(1, size_of(Cache_Entry)))
	if entry == nil {
		return false
	}
	entry.interval = {addr, u64(length)}
	entry.data = ([^]u8)(util.malloc(length))
	entry.odata = ([^]u8)(util.calloc(1, length))
	if entry.data == nil || entry.odata == nil {
		cache_entry_free(entry)
		return false
	}
	cachemode := io.cachemode
	io.cachemode = false
	rz_io_read_at_mapped(io, addr, entry.odata, length)
	io.cachemode = cachemode
	intrinsics.mem_copy_non_overlapping(entry.data, data, int(length))
	append_pointer(&io.cache, entry)
	util.rz_skyline_add(&io.cache_skyline, entry.interval, entry)
	event := Event_Write{addr, data, length}
	util.rz_event_send(io.event, EVENT_IO_WRITE, &event)
	return true
}

// Overwrites the parts of data which are cached, and leaves the others as they
// are. copied can be nil, otherwise it gets the number of cached bytes. Returns
// true if there is at least one or if length is 0.
@(export)
rz_io_cache_read :: proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t, copied: ^c.size_t) -> c.bool {
	if !util.precondition(io != nil && data != nil) {
		return false
	}
	if copied != nil {
		copied^ = 0
	}
	if length == 0 {
		return true
	}
	length := length
	total: c.size_t
	if reaches_over_end(addr, u64(length)) {
		first_length := c.size_t(-addr)
		rz_io_cache_read(io, 0, data[first_length:], length - first_length, &total)
		length = first_length
	}
	range := util.Address_Interval{addr, u64(length)}
	last := addr + u64(length - 1)
	first_item := util.rz_skyline_get_item_intersect(&io.cache_skyline, addr, u64(length))
	if first_item != nil {
		vector := &io.cache_skyline.v
		items := ([^]util.Skyline_Item)(vector.a)[:vector.len]
		first := (uintptr(first_item) - uintptr(vector.a)) / size_of(util.Skyline_Item)
		for item in items[first:] {
			if item.interval.addr > last {
				break
			}
			part := intersection(item.interval, range)
			entry := (^Cache_Entry)(item.user)
			intrinsics.mem_copy_non_overlapping(data[part.addr - addr:], entry.data[part.addr - entry.interval.addr:], int(part.size))
			total += c.size_t(part.size)
		}
	}
	if copied != nil {
		copied^ = total
	}
	return total > 0
}
