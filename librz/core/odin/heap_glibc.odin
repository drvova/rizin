// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The structures of the allocator of glibc, and how they are read from the memory.
//
// References:
// - https://sourceware.org/git/glibc.git
// - https://github.com/pwndbg/pwndbg/blob/dev/pwndbg/aglib/heap/structs.py
package rz_core

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The unsorted bin, the small and the large ones, and one that is never used.
GLIBC_BIN_COUNT :: 128
GLIBC_SMALL_BIN_COUNT :: 64
GLIBC_FAST_BIN_COUNT :: 10
GLIBC_BINMAP_COUNT :: 4
GLIBC_MAX_TCACHE_BIN_COUNT :: 76

// Flags in the size of a chunk
GLIBC_PREV_INUSE :: 0x1
GLIBC_IS_MMAPPED :: 0x2
GLIBC_NON_MAIN_ARENA :: 0x4

// Mirrors MallocState.
Glibc_Arena :: struct {
	mutex:            u32,
	flags:            u32,
	// 0 before 2.27
	have_fast_chunks: u32,
	fast_bins:        [GLIBC_FAST_BIN_COUNT]u64,
	top:              u64,
	last_remainder:   u64,
	// fd and bk of every bin
	bins:             [GLIBC_BIN_COUNT * 2 - 2]u64,
	binmap:           [GLIBC_BINMAP_COUNT]u32,
	next:             u64,
	next_free:        u64,
	attached_threads: u64,
	system_mem:       u64,
	max_system_mem:   u64,
}

#assert(size_of(Glibc_Arena) == 2200)
#assert(offset_of(Glibc_Arena, fast_bins) == 16)
#assert(offset_of(Glibc_Arena, bins) == 112)
#assert(offset_of(Glibc_Arena, binmap) == 2144)
#assert(offset_of(Glibc_Arena, max_system_mem) == 2192)

// Mirrors RzHeapChunkListItem.
Glibc_Chunk_Item :: struct {
	addr:   u64,
	size:   u64,
	// Owned, can be nil.
	status: cstring,
}

#assert(size_of(Glibc_Chunk_Item) == 24)

// Mirrors RzArenaListItem.
Glibc_Arena_Item :: struct {
	addr:  u64,
	// Owned
	type:  cstring,
	// Owned
	arena: ^Glibc_Arena,
}

#assert(size_of(Glibc_Arena_Item) == 24)

// Mirrors RzHeapChunkSimple.
Glibc_Chunk_Info :: struct {
	addr:           u64,
	prev_size:      u64,
	// Without the flags
	size:           u64,
	non_main_arena: c.bool,
	prev_inuse:     c.bool,
	is_mmapped:     c.bool,
	fd:             u64,
	bk:             u64,
	fd_nextsize:    u64,
	bk_nextsize:    u64,
}

#assert(size_of(Glibc_Chunk_Info) == 64)
#assert(offset_of(Glibc_Chunk_Info, prev_inuse) == 25)
#assert(offset_of(Glibc_Chunk_Info, fd) == 32)

// Mirrors RzHeapBin.
Glibc_Bin :: struct {
	addr:    u64,
	size:    u64,
	fd:      u64,
	bk:      u64,
	bin_num: c.int,
	// Owned, can be nil.
	type:    cstring,
	// Of ^Glibc_Chunk_Item
	chunks:  ^util.List,
	// Owned. What is wrong with the bin, nil if nothing is.
	message: cstring,
}

#assert(size_of(Glibc_Bin) == 64)
#assert(offset_of(Glibc_Bin, type) == 40)

// Mirrors RzHeapChunk, a chunk as it is in the memory.
Glibc_Chunk :: struct {
	prev_size:   u64,
	size:        u64,
	fd:          u64,
	bk:          u64,
	fd_nextsize: u64,
	bk_nextsize: u64,
}

#assert(size_of(Glibc_Chunk) == 48)

Glibc_Heap_Info :: struct {
	arena:         u64,
	prev:          u64,
	size:          u64,
	mprotect_size: u64,
}

Glibc_Tcache :: struct {
	counts:  [GLIBC_MAX_TCACHE_BIN_COUNT]u16,
	entries: [GLIBC_MAX_TCACHE_BIN_COUNT]u64,
}

@(private = "file")
MAX_ARENA_SIZE :: 2200
@(private = "file")
MAX_CHUNK_SIZE :: 48
@(private = "file")
MAX_TCACHE_SIZE :: 760

// What depends on the version of glibc and the size of a pointer. Sizes are in bytes.
Glibc_Layout :: struct {
	// Three digits, 231 for 2.31
	version:                int,
	ptr_size:               u8,
	is_big_endian:          bool,
	// The part of a chunk before the user data, and the alignment of a chunk
	header_size:            u64,
	min_chunk_size:         u64,
	max_fast_size:          u64,
	arena_size:             u32,
	arena_fast_bins:        u32,
	arena_top:              u32,
	arena_bins:             u32,
	heap_info_size:         u32,
	// Before the first chunk of the heap of a thread
	thread_heap_alignment:  u64,
	tcache_size:            u32,
	tcache_entries:         u32,
	tcache_bin_count:       u32,
	tcache_entry_size:      u32,
	// Size of the chunks of the first bin of the tcache minus 16
	tcache_chunk_extra:     u64,
	has_tcache:             bool,
	has_wide_tcache_counts: bool,
	// Since 2.32 the pointers of single linked lists are encoded.
	has_safe_linking:       bool,
}

glibc_layout :: proc "contextless" (version: int, ptr_size: u8, is_big_endian: bool) -> (layout: Glibc_Layout) {
	word := u32(ptr_size)
	layout.version = version
	layout.ptr_size = ptr_size
	layout.is_big_endian = is_big_endian
	layout.header_size = 2 * u64(word)
	layout.min_chunk_size = 4 * u64(word)
	layout.max_fast_size = 16 * u64(word)

	layout.arena_fast_bins = 8 if version < 227 else 8 + word
	layout.arena_top = layout.arena_fast_bins + GLIBC_FAST_BIN_COUNT * word
	layout.arena_bins = layout.arena_top + 2 * word
	layout.arena_size = layout.arena_bins + (GLIBC_BIN_COUNT * 2 - 2) * word + GLIBC_BINMAP_COUNT * 4 + 5 * word
	layout.heap_info_size = 4 * word if version < 235 else 6 * word
	layout.thread_heap_alignment = 0x18 if ptr_size == 8 else 0x14

	layout.has_tcache = version >= 226
	layout.has_wide_tcache_counts = version >= 230
	layout.has_safe_linking = version >= 232
	layout.tcache_bin_count = GLIBC_MAX_TCACHE_BIN_COUNT if version >= 242 else 64
	layout.tcache_entries = layout.tcache_bin_count * (2 if layout.has_wide_tcache_counts else 1)
	layout.tcache_size = layout.tcache_entries + layout.tcache_bin_count * word
	layout.tcache_entry_size = 2 * word if version >= 229 else word
	layout.tcache_chunk_extra = 0x10 if ptr_size == 8 else 0
	return
}

// Returns zeroed memory for util.free(), or nil.
glibc_new :: proc "contextless" ($T: typeid) -> ^T {
	return (^T)(util.calloc(1, size_of(T)))
}

glibc_chunk_size :: #force_inline proc "contextless" (raw_size: u64, layout: ^Glibc_Layout) -> u64 {
	return raw_size & ~(layout.header_size - 1)
}

// Leaves the chunk as it is if some of its memory is not mapped.
glibc_read_chunk :: proc "contextless" (
	io_handle: ^io.Io,
	addr: u64,
	chunk: ^Glibc_Chunk,
	layout: ^Glibc_Layout,
) -> bool {
	buffer: [MAX_CHUNK_SIZE]u8 = ---
	word := u32(layout.ptr_size)
	bytes := buffer[:6 * word]
	heap_read(io_handle, addr, bytes) or_return
	chunk^ = {
		prev_size   = heap_load_word(bytes, 0, layout.ptr_size),
		size        = heap_load_word(bytes, word, layout.ptr_size),
		fd          = heap_load_word(bytes, 2 * word, layout.ptr_size),
		bk          = heap_load_word(bytes, 3 * word, layout.ptr_size),
		fd_nextsize = heap_load_word(bytes, 4 * word, layout.ptr_size),
		bk_nextsize = heap_load_word(bytes, 5 * word, layout.ptr_size),
	}
	return true
}

// Reads two consecutive pointers.
glibc_read_pair :: proc "contextless" (
	io_handle: ^io.Io,
	addr: u64,
	layout: ^Glibc_Layout,
) -> (
	first, second: u64,
	ok: bool,
) {
	buffer: [16]u8 = ---
	bytes := buffer[:layout.header_size]
	heap_read(io_handle, addr, bytes) or_return
	first = heap_load_word(bytes, 0, layout.ptr_size)
	second = heap_load_word(bytes, u32(layout.ptr_size), layout.ptr_size)
	return first, second, true
}

// Leaves the arena as it is if some of its memory is not mapped.
glibc_read_arena :: proc "contextless" (
	io_handle: ^io.Io,
	addr: u64,
	arena: ^Glibc_Arena,
	layout: ^Glibc_Layout,
) -> bool {
	buffer: [MAX_ARENA_SIZE]u8 = ---
	bytes := buffer[:layout.arena_size]
	heap_read(io_handle, addr, bytes) or_return
	word := u32(layout.ptr_size)

	arena.mutex = heap_load32(bytes, 0)
	arena.flags = heap_load32(bytes, 4)
	arena.have_fast_chunks = heap_load32(bytes, 8) if layout.arena_fast_bins != 8 else 0
	for &head, index in arena.fast_bins {
		head = heap_load_word(bytes, layout.arena_fast_bins + u32(index) * word, layout.ptr_size)
	}
	arena.top = heap_load_word(bytes, layout.arena_top, layout.ptr_size)
	arena.last_remainder = heap_load_word(bytes, layout.arena_top + word, layout.ptr_size)
	for &pointer, index in arena.bins {
		pointer = heap_load_word(bytes, layout.arena_bins + u32(index) * word, layout.ptr_size)
	}
	binmap := layout.arena_bins + len(arena.bins) * word
	for &bits, index in arena.binmap {
		bits = heap_load32(bytes, binmap + u32(index) * 4)
	}
	rest := binmap + size_of(arena.binmap)
	arena.next = heap_load_word(bytes, rest, layout.ptr_size)
	arena.next_free = heap_load_word(bytes, rest + word, layout.ptr_size)
	arena.attached_threads = heap_load_word(bytes, rest + 2 * word, layout.ptr_size)
	arena.system_mem = heap_load_word(bytes, rest + 3 * word, layout.ptr_size)
	arena.max_system_mem = heap_load_word(bytes, rest + 4 * word, layout.ptr_size)
	return true
}

glibc_read_heap_info :: proc "contextless" (
	io_handle: ^io.Io,
	addr: u64,
	layout: ^Glibc_Layout,
) -> (
	info: Glibc_Heap_Info,
	ok: bool,
) {
	buffer: [48]u8 = ---
	bytes := buffer[:layout.heap_info_size]
	heap_read(io_handle, addr, bytes) or_return
	word := u32(layout.ptr_size)
	info.arena = heap_load_word(bytes, 0, layout.ptr_size)
	info.prev = heap_load_word(bytes, word, layout.ptr_size)
	info.size = heap_load_word(bytes, 2 * word, layout.ptr_size)
	info.mprotect_size = heap_load_word(bytes, 3 * word, layout.ptr_size)
	return info, true
}

glibc_read_tcache :: proc "contextless" (
	io_handle: ^io.Io,
	addr: u64,
	tcache: ^Glibc_Tcache,
	layout: ^Glibc_Layout,
) -> bool {
	if !layout.has_tcache {
		return false
	}
	buffer: [MAX_TCACHE_SIZE]u8 = ---
	bytes := buffer[:layout.tcache_size]
	heap_read(io_handle, addr, bytes) or_return
	tcache^ = {}
	for index in 0 ..< layout.tcache_bin_count {
		tcache.counts[index] = heap_load16(bytes, index * 2) if layout.has_wide_tcache_counts else u16(bytes[index])
		offset := layout.tcache_entries + index * u32(layout.ptr_size)
		tcache.entries[index] = heap_load_word(bytes, offset, layout.ptr_size)
	}
	return true
}

// Returns the pointer to the next element, which is stored as pointer at addr in a fast bin or
// in the tcache.
glibc_decode_link :: #force_inline proc "contextless" (pointer, addr: u64, layout: ^Glibc_Layout) -> u64 {
	return pointer ~ (addr >> 12) if layout.has_safe_linking else pointer
}

// Returns the user data behind the one at addr in the tcache, 0 at the end.
glibc_next_tcache_entry :: proc "contextless" (
	io_handle: ^io.Io,
	addr: u64,
	layout: ^Glibc_Layout,
) -> (
	next: u64,
	ok: bool,
) {
	buffer: [16]u8 = ---
	bytes := buffer[:layout.tcache_entry_size]
	heap_read(io_handle, addr, bytes) or_return
	return glibc_decode_link(heap_load_word(bytes, 0, layout.ptr_size), addr, layout), true
}

// The head of a bin is used as a chunk of which only fd and bk exist.
glibc_bin_head :: proc "contextless" (arena_addr: u64, bin: int, layout: ^Glibc_Layout) -> u64 {
	return arena_addr + u64(layout.arena_bins) + layout.header_size * u64(bin) - layout.header_size
}

// Returns the start of the heap of the thread to which an address belongs.
glibc_thread_heap :: #force_inline proc "contextless" (addr: u64) -> u64 {
	return addr >> 16 << 16
}

glibc_free_chunk_item :: proc "c" (data: rawptr) {
	item := (^Glibc_Chunk_Item)(data)
	if item != nil {
		util.free(rawptr(item.status))
		util.free(item)
	}
}

// Returns false if there is no memory. The status can be nil.
glibc_add_chunk_item :: proc "contextless" (list: ^util.List, addr, size: u64, status: cstring) -> bool {
	item := glibc_new(Glibc_Chunk_Item)
	if item == nil {
		return false
	}
	item.addr = addr
	item.size = size
	item.status = util.rz_str_dup(status) if status != nil else nil
	util.rz_list_append(list, item)
	return true
}
