// SPDX-FileCopyrightText: 2017-2018 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2017-2018 alvaro <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Finds the next bytes which are valid without a gap. cached has a bit for each
// byte, first is the position to start from and becomes the end of the result.
// Returns false if there are none.
@(private = "file")
next_run :: #force_inline proc "contextless" (cached: u64, first: ^u64) -> (start, length: u64, ok: bool) {
	rest := cached >> first^ if first^ < DESCRIPTOR_CACHE_SIZE else 0
	if rest == 0 {
		return 0, 0, false
	}
	skipped := intrinsics.count_trailing_zeros(rest)
	start = first^ + skipped
	length = intrinsics.count_trailing_zeros(~(rest >> skipped))
	first^ = start + length
	return start, length, true
}

// The part of a range at paddr which is in the descriptor. This can be all of
// it.
@(private = "file")
clip :: proc "contextless" (descriptor: ^Descriptor, paddr: u64, length: c.size_t) -> u64 {
	size := rz_io_desc_size(descriptor)
	return min(u64(length), size - paddr) if paddr < size else 0
}

// Returns false if there is a cache already.
@(export)
rz_io_desc_cache_init :: proc "c" (descriptor: ^Descriptor) -> c.bool {
	if descriptor == nil || descriptor.cache != nil {
		return false
	}
	descriptor.cache = util.ht_up_new(nil, util.free)
	return descriptor.cache != nil
}

// Returns the number of bytes, which are limited to the size of the descriptor.
@(export)
rz_io_desc_cache_write :: proc "c" (descriptor: ^Descriptor, paddr: u64, data: [^]u8, length: c.size_t) -> c.int {
	count := clip(descriptor, paddr, length)
	if count == 0 || descriptor.io == nil || (descriptor.cache == nil && !rz_io_desc_cache_init(descriptor)) {
		return 0
	}
	for done: u64; done < count; {
		addr := paddr + done
		block := (^Descriptor_Cache)(util.ht_up_find(descriptor.cache, addr / DESCRIPTOR_CACHE_SIZE, nil))
		if block == nil {
			block = (^Descriptor_Cache)(util.calloc(1, size_of(Descriptor_Cache)))
			if block == nil {
				return 0
			}
			util.ht_up_insert(descriptor.cache, addr / DESCRIPTOR_CACHE_SIZE, block)
		}
		start := addr % DESCRIPTOR_CACHE_SIZE
		part := min(count - done, DESCRIPTOR_CACHE_SIZE - start)
		intrinsics.mem_copy_non_overlapping(raw_data(block.data[start:]), data[done:], int(part))
		block.cached |= max(u64) >> (DESCRIPTOR_CACHE_SIZE - part) << start
		done += part
	}
	event := Event_Write{paddr, data, c.size_t(count)}
	util.rz_event_send(descriptor.io.event, EVENT_IO_WRITE, &event)
	return c.int(count)
}

// Overwrites the parts of data which are cached. Returns the number of bytes
// before the end of the descriptor, or 0 if it has no cache.
@(export)
rz_io_desc_cache_read :: proc "c" (descriptor: ^Descriptor, paddr: u64, data: [^]u8, length: c.size_t) -> c.int {
	count := clip(descriptor, paddr, length)
	if count == 0 || descriptor.io == nil || descriptor.cache == nil {
		return 0
	}
	for done: u64; done < count; {
		addr := paddr + done
		start := addr % DESCRIPTOR_CACHE_SIZE
		part := min(count - done, DESCRIPTOR_CACHE_SIZE - start)
		block := (^Descriptor_Cache)(util.ht_up_find(descriptor.cache, addr / DESCRIPTOR_CACHE_SIZE, nil))
		if block != nil {
			// Bit 0 is the byte at start.
			cached := block.cached >> start & (max(u64) >> (DESCRIPTOR_CACHE_SIZE - part))
			position: u64
			for {
				first, run_length := next_run(cached, &position) or_break
				intrinsics.mem_copy_non_overlapping(data[done + first:], raw_data(block.data[start + first:]), int(run_length))
			}
		}
		done += part
	}
	return c.int(count)
}

@(private = "file")
list_block :: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool {
	block := (^Descriptor_Cache)(value)
	position: u64
	for {
		start, length, ok := next_run(block.cached, &position)
		if !ok {
			return true
		}
		entry := (^Cache_Entry)(util.calloc(1, size_of(Cache_Entry)))
		if entry == nil {
			return false
		}
		entry.data = ([^]u8)(util.malloc(c.size_t(length)))
		if entry.data == nil {
			util.free(entry)
			return false
		}
		intrinsics.mem_copy_non_overlapping(entry.data, raw_data(block.data[start:]), int(length))
		entry.interval = {key * DESCRIPTOR_CACHE_SIZE + start, length}
		util.rz_list_push((^util.List)(user), entry)
	}
}

// Returns a list of ^Cache_Entry, or nil if there is no cache.
@(export)
rz_io_desc_cache_list :: proc "c" (descriptor: ^Descriptor) -> ^util.List {
	if descriptor == nil || descriptor.io == nil || descriptor.cache == nil {
		return nil
	}
	io := descriptor.io
	if io.descriptor == nil || io.p_cache == 0 {
		return nil
	}
	writes := util.rz_list_newf(cache_entry_free)
	if writes == nil {
		return nil
	}
	util.ht_up_foreach(descriptor.cache, list_block, writes)

	current, p_cache := io.descriptor, io.p_cache
	io.descriptor, io.p_cache = descriptor, 0
	defer io.descriptor, io.p_cache = current, p_cache
	for node := writes.head; node != nil; node = node.next {
		entry := (^Cache_Entry)(node.val)
		entry.odata = ([^]u8)(util.calloc(1, c.size_t(entry.interval.size)))
		if entry.odata == nil {
			util.rz_list_free(writes)
			return nil
		}
		rz_io_pread_at(io, entry.interval.addr, entry.odata, c.size_t(entry.interval.size))
	}
	return writes
}

@(private = "file")
commit_block :: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool {
	block := (^Descriptor_Cache)(value)
	position: u64
	for {
		start, length, ok := next_run(block.cached, &position)
		if !ok {
			return true
		}
		paddr := key * DESCRIPTOR_CACHE_SIZE + start
		rz_io_pwrite_at((^Io)(user), paddr, raw_data(block.data[start:]), c.size_t(length))
	}
}

// Writes the cache to the descriptor and removes it.
@(export)
rz_io_desc_cache_commit :: proc "c" (descriptor: ^Descriptor) -> c.bool {
	if descriptor == nil || descriptor.perm & PERM_W == 0 || descriptor.io == nil {
		return false
	}
	io := descriptor.io
	if io.files == nil || io.p_cache == 0 {
		return false
	}
	if descriptor.cache == nil {
		return true
	}
	current, p_cache := io.descriptor, io.p_cache
	io.descriptor, io.p_cache = descriptor, 0
	util.ht_up_foreach(descriptor.cache, commit_block, io)
	rz_io_desc_cache_fini(descriptor)
	io.descriptor, io.p_cache = current, p_cache
	return true
}

@(private = "file")
cleanup_block :: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool {
	descriptor := (^Descriptor)(user)
	addr := key * DESCRIPTOR_CACHE_SIZE
	size := rz_io_desc_size(descriptor)
	if size <= addr {
		util.ht_up_delete(descriptor.cache, key)
	} else if size - addr < DESCRIPTOR_CACHE_SIZE {
		block := (^Descriptor_Cache)(value)
		block.cached &= 1 << (size - addr) - 1
	}
	return true
}

// Removes the bytes behind the end of the descriptor.
@(export)
rz_io_desc_cache_cleanup :: proc "c" (descriptor: ^Descriptor) {
	if descriptor != nil && descriptor.cache != nil {
		util.ht_up_foreach(descriptor.cache, cleanup_block, descriptor)
	}
}

@(export)
rz_io_desc_cache_fini :: proc "c" (descriptor: ^Descriptor) {
	if descriptor.cache != nil {
		util.ht_up_free(descriptor.cache)
		descriptor.cache = nil
	}
}

@(private = "file")
fini_descriptor :: proc "c" (_, item: rawptr, _: u32) -> c.bool {
	rz_io_desc_cache_fini((^Descriptor)(item))
	return true
}

@(export)
rz_io_desc_cache_fini_all :: proc "c" (io: ^Io) {
	if io != nil && io.files != nil {
		util.rz_id_storage_foreach(io.files, fini_descriptor, nil)
	}
}
