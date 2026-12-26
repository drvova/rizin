// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists and prints the chunks of the heaps of glibc.
package rz_core

import "base:intrinsics"
import "core:c"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_print_hexdump :: proc(core: ^Core, addr: u64, bytes: [^]u8, length, base, step: c.int, zoom_size: c.size_t) ---
}

// Returns a chunk of which only the header is set if the rest is not mapped.
@(private = "file")
read_partial_chunk :: proc "contextless" (io_handle: ^io.Io, addr: u64, layout: ^Glibc_Layout) -> (chunk: Glibc_Chunk) {
	if !glibc_read_chunk(io_handle, addr, &chunk, layout) {
		chunk.prev_size, chunk.size, _ = glibc_read_pair(io_handle, addr, layout)
	}
	return
}

// Returns a chunk which the caller owns. It is empty if the address is not mapped.
@(export)
rz_heap_get_chunk_at_addr :: proc "c" (core: ^Core, addr: u64) -> ^Glibc_Chunk {
	layout := glibc_target_layout(core)
	chunk := glibc_new(Glibc_Chunk)
	if chunk != nil {
		chunk^ = read_partial_chunk(core.io, addr, &layout)
	}
	return chunk
}

// Returns a description of a chunk, which the caller owns.
@(export)
rz_heap_chunk :: proc "c" (core: ^Core, addr: u64) -> ^Glibc_Chunk_Info {
	layout := glibc_target_layout(core)
	info := glibc_new(Glibc_Chunk_Info)
	if info == nil {
		return nil
	}
	chunk := read_partial_chunk(core.io, addr, &layout)
	info^ = {
		addr           = addr,
		prev_size      = chunk.prev_size,
		size           = glibc_chunk_size(chunk.size, &layout),
		non_main_arena = chunk.size & GLIBC_NON_MAIN_ARENA != 0,
		prev_inuse     = chunk.size & GLIBC_PREV_INUSE != 0,
		is_mmapped     = chunk.size & GLIBC_IS_MMAPPED != 0,
		fd             = chunk.fd,
		bk             = chunk.bk,
		fd_nextsize    = chunk.fd_nextsize,
		bk_nextsize    = chunk.bk_nextsize,
	}
	return info
}

@(private = "file")
store_word :: proc "contextless" (bytes: []u8, value: u64, layout: ^Glibc_Layout) {
	target := raw_data(bytes[:layout.ptr_size])
	switch {
	case layout.ptr_size == 8 && layout.is_big_endian:
		intrinsics.unaligned_store((^u64be)(target), u64be(value))
	case layout.ptr_size == 8:
		intrinsics.unaligned_store((^u64le)(target), u64le(value))
	case layout.is_big_endian:
		intrinsics.unaligned_store((^u32be)(target), u32be(u32(value)))
	case:
		intrinsics.unaligned_store((^u32le)(target), u32le(u32(value)))
	}
}

// Writes the header and the pointers of a chunk.
@(export)
rz_heap_write_chunk :: proc "c" (core: ^Core, info: ^Glibc_Chunk_Info) -> c.bool {
	if !util.precondition(core != nil && info != nil) {
		return false
	}
	layout := glibc_target_layout(core)
	size := info.size
	if info.prev_inuse {
		size |= GLIBC_PREV_INUSE
	}
	if info.is_mmapped {
		size |= GLIBC_IS_MMAPPED
	}
	if info.non_main_arena {
		size |= GLIBC_NON_MAIN_ARENA
	}
	words := [?]u64{info.prev_size, size, info.fd, info.bk, info.fd_nextsize, info.bk_nextsize}
	bytes: [size_of(words)]u8
	for word, index in words {
		store_word(bytes[index * int(layout.ptr_size):], word, &layout)
	}
	return io.rz_io_write_at(core.io, info.addr, raw_data(&bytes), len(words) * c.size_t(layout.ptr_size))
}

// The chunks of the tcache with the size of their bin.
@(private = "file")
Tcache_Chunks :: struct {
	// From the address to the size, with IS_FIRST for the first chunk of a bin. Can be nil.
	sizes: ^util.HtUU,
}

// A size is a multiple of 16.
@(private = "file")
IS_FIRST :: 1

// If a chunk is in several bins by mistake, the lowest bin which starts with it is used, else
// the highest one.
@(private = "file")
add_tcache_chunk :: proc "contextless" (sizes: ^util.HtUU, addr, size: u64) {
	found: c.bool
	known := util.ht_uu_find(sizes, addr, &found)
	if !found || known & IS_FIRST == 0 {
		util.ht_uu_update(sizes, addr, size)
	}
}

@(private = "file")
load_tcache_chunks :: proc "contextless" (
	io_handle: ^io.Io,
	addr: u64,
	layout: ^Glibc_Layout,
) -> (
	chunks: Tcache_Chunks,
) {
	tcache: Glibc_Tcache
	if !glibc_read_tcache(io_handle, addr, &tcache, layout) {
		return
	}
	chunks.sizes = util.ht_uu_new()
	if chunks.sizes == nil {
		return
	}
	for bin in 0 ..< layout.tcache_bin_count {
		count := tcache.counts[bin]
		if count == 0 {
			continue
		}
		size := (u64(bin) + 1) * 0x10 + layout.tcache_chunk_extra
		entry := tcache.entries[bin]
		add_tcache_chunk(chunks.sizes, entry - layout.header_size, size | IS_FIRST)
		for _ in 1 ..< count {
			next, ok := glibc_next_tcache_entry(io_handle, entry, layout)
			if !ok || next == 0 {
				break
			}
			add_tcache_chunk(chunks.sizes, next - layout.header_size, size)
			entry = next
		}
	}
	return
}

@(private = "file")
find_tcache_chunk :: proc "contextless" (chunks: Tcache_Chunks, addr: u64) -> (size: u64, ok: bool) {
	if chunks.sizes == nil {
		return 0, false
	}
	found: c.bool
	size = util.ht_uu_find(chunks.sizes, addr, &found)
	return size &~ IS_FIRST, bool(found)
}

@(private = "file")
Fast_Chunks :: struct {
	is_loaded:      bool,
	// The list is a cycle, which can also start behind the head.
	is_double_free: bool,
	// Can be nil.
	addresses:      ^util.Integer_Set,
}

// Follows a fast bin as long as the next chunk is in the heap of the arena. The first chunk is
// only part of the bin if it is the last one too or if the next one is in the heap.
@(private = "file")
load_fast_chunks :: proc "contextless" (
	io_handle: ^io.Io,
	head, heap_start, top: u64,
	layout: ^Glibc_Layout,
) -> (
	chunks: Fast_Chunks,
) {
	chunks.is_loaded = true
	chunk: Glibc_Chunk
	if head == 0 || !glibc_read_chunk(io_handle, head, &chunk, layout) {
		return
	}
	chunks.addresses = util.rz_set_u_new()
	if chunks.addresses == nil {
		return
	}
	next := glibc_decode_link(chunk.fd, head, layout)
	if next == 0 || (next >= heap_start && next < top) {
		util.rz_set_u_add(chunks.addresses, head)
	}
	for next != 0 && next >= heap_start && next < top {
		if util.rz_set_u_contains(chunks.addresses, next) {
			chunks.is_double_free = true
			return
		}
		util.rz_set_u_add(chunks.addresses, next)
		if !glibc_read_chunk(io_handle, next, &chunk, layout) {
			return
		}
		next = glibc_decode_link(chunk.fd, next, layout)
	}
	return
}

// Fast bins with chunks of at most max_fast_size bytes
@(private = "file")
USED_FAST_BIN_COUNT :: 7

@(private = "file")
Chunk_Walk :: struct {
	io:          ^io.Io,
	layout:      ^Glibc_Layout,
	arena:       ^Glibc_Arena,
	heap_start:  u64,
	first_chunk: u64,
	tcache:      Tcache_Chunks,
	fast_bins:   [USED_FAST_BIN_COUNT]Fast_Chunks,
}

@(private = "file")
fast_bin_of_size :: proc "contextless" (walk: ^Chunk_Walk, size: u64) -> ^Fast_Chunks {
	if size > walk.layout.max_fast_size {
		return nil
	}
	index := size / walk.layout.header_size - 2
	bin := &walk.fast_bins[index]
	if !bin.is_loaded {
		bin^ = load_fast_chunks(walk.io, walk.arena.fast_bins[index], walk.heap_start, walk.arena.top, walk.layout)
	}
	return bin
}

// Returns the raw size of the next chunk, 0 at the top one if it can not be read.
@(private = "file")
read_next_size :: proc "contextless" (walk: ^Chunk_Walk, addr: u64) -> (size: u64, ok: bool) {
	chunk: Glibc_Chunk
	if glibc_read_chunk(walk.io, addr, &chunk, walk.layout) {
		return chunk.size, true
	}
	if addr == walk.arena.top {
		return 0, true
	}
	_, size = glibc_read_pair(walk.io, addr, walk.layout) or_return
	return size, true
}

// Appends the chunks from the first one to the top. Returns false if a fast bin is a cycle.
@(private = "file")
append_chunks :: proc "contextless" (walk: ^Chunk_Walk, first_size: u64, list: ^util.List) -> bool {
	top := walk.arena.top
	addr := walk.first_chunk
	size := glibc_chunk_size(first_size, walk.layout)
	for addr != 0 && addr >= walk.heap_start && addr < top {
		if size < walk.layout.min_chunk_size || size > top - addr {
			glibc_add_chunk_item(list, addr, size, "corrupted")
			return true
		}
		is_free := false
		if bin := fast_bin_of_size(walk, size); bin != nil {
			if bin.is_double_free {
				return false
			}
			is_free = bin.addresses != nil && bool(util.rz_set_u_contains(bin.addresses, addr))
		}
		shown_size := size
		if tcache_size, ok := find_tcache_chunk(walk.tcache, addr); ok {
			is_free = true
			shown_size = tcache_size
		}

		next := addr + size
		next_size, ok := read_next_size(walk, next)
		if !ok {
			return true
		}
		if next_size & GLIBC_PREV_INUSE == 0 {
			is_free = true
		}
		if !glibc_add_chunk_item(list, addr, shown_size, "free" if is_free else "allocated") {
			return true
		}
		addr = next
		size = glibc_chunk_size(next_size, walk.layout)
	}
	return true
}

// Finds the heap of the arena, its first chunk and its tcache.
@(private = "file")
start_walk :: proc "contextless" (
	core: ^Core,
	arena: ^Glibc_Arena,
	main_arena, addr: u64,
	layout: ^Glibc_Layout,
) -> (
	walk: Chunk_Walk,
	ok: bool,
) {
	walk.io = core.io
	walk.layout = layout
	walk.arena = arena
	uses_tcache := glibc_uses_tcache(core)
	heap: Heap_Range
	tcache_chunk: u64
	if main_arena == addr {
		heap = glibc_find_heap(core) or_return
		walk.first_chunk = heap.start >> 12 << 12
		if uses_tcache {
			tcache_chunk = walk.first_chunk + layout.header_size
			walk.first_chunk = tcache_chunk + u64(layout.tcache_size)
		}
	} else {
		heap.start = glibc_thread_heap(addr)
		heap.end = heap.start + arena.system_mem
		walk.first_chunk = heap.start + u64(layout.heap_info_size) + u64(layout.arena_size)
		if uses_tcache {
			tcache_chunk = walk.first_chunk + layout.thread_heap_alignment
			walk.first_chunk = tcache_chunk + glibc_first_chunk_offset(core)
		} else {
			walk.first_chunk += 8
		}
	}
	if heap.start == max(u64) || heap.end == max(u64) || walk.first_chunk == max(u64) {
		glibc_log_error("core: no heap section\n")
		return walk, false
	}
	walk.heap_start = heap.start
	if uses_tcache {
		walk.tcache = load_tcache_chunks(core.io, tcache_chunk, layout)
	}
	return walk, true
}

@(private = "file")
finish_walk :: proc "contextless" (walk: ^Chunk_Walk) {
	util.ht_uu_free(walk.tcache.sizes)
	for bin in walk.fast_bins {
		util.rz_set_u_free(bin.addresses)
	}
}

// Returns a list of ^Glibc_Chunk_Item for the chunks of the arena at addr below the top one. A
// warning about a chunk which was freed twice is printed unless is_quiet is set.
glibc_list_chunks :: proc "contextless" (
	core: ^Core,
	arena: ^Glibc_Arena,
	main_arena, addr: u64,
	is_quiet: bool,
	layout: ^Glibc_Layout,
) -> (
	list: ^util.List,
	has_heap: bool,
) {
	list = util.rz_list_newf(glibc_free_chunk_item)
	if core.dbg == nil || core.dbg.maps == nil {
		return list, false
	}
	walk, ok := start_walk(core, arena, main_arena, addr, layout)
	if !ok {
		return list, false
	}
	defer finish_walk(&walk)
	first: Glibc_Chunk
	if !glibc_read_chunk(core.io, walk.first_chunk, &first, layout) {
		return list, false
	}
	if !append_chunks(&walk, first.size, list) && !is_quiet {
		heap_print(core, heap_palette(core).invalid, " Double free in simple-linked list detected ")
	}
	return list, true
}

// Returns a list of ^Glibc_Chunk_Item for the arena at addr, which ends with the top chunk.
@(export)
rz_heap_chunks_list :: proc "c" (core: ^Core, addr: u64) -> ^util.List {
	layout := glibc_target_layout(core)
	main_arena: u64
	arena: Glibc_Arena
	if !rz_heap_resolve_main_arena(core, &main_arena) ||
	   !glibc_is_arena(core, main_arena, addr, &layout) ||
	   !glibc_load_arena(core, addr, &arena, &layout) {
		return util.rz_list_newf(util.free)
	}
	list, has_heap := glibc_list_chunks(core, &arena, main_arena, addr, false, &layout)
	if has_heap {
		top := read_partial_chunk(core.io, arena.top, &layout)
		glibc_add_chunk_item(list, arena.top, glibc_chunk_size(top.size, &layout), "free (top)")
	}
	return list
}

@(private = "file")
Chunk_Flag :: struct {
	bit:  u64,
	name: cstring,
}

@(private = "file", rodata)
CHUNK_FLAGS := [?]Chunk_Flag {
	{GLIBC_NON_MAIN_ARENA, "NON_MAIN_ARENA"},
	{GLIBC_IS_MMAPPED, "IS_MMAPPED"},
	{GLIBC_PREV_INUSE, "PREV_INUSE"},
}

// Prints a chunk in one line without its end. The status can be nil.
glibc_print_chunk :: proc "contextless" (core: ^Core, addr: u64, status: cstring, layout: ^Glibc_Layout) {
	chunk := read_partial_chunk(core.io, addr, layout)
	palette := heap_palette(core)
	console := core.cons
	heap_print(core, palette.args, "Chunk")
	cons.rz_cons_strcat(console, "(")
	if status != nil {
		cons.rz_cons_strcat(console, "status=")
		if status == "free" {
			heap_print(core, palette.args, status)
			cons.rz_cons_strcat(console, ",     ")
		} else {
			cons.rz_cons_strcat(console, status)
			cons.rz_cons_strcat(console, ",")
		}
		cons.rz_cons_strcat(console, " ")
	}
	cons.rz_cons_strcat(console, "addr=")
	heap_print_values(core, palette.offset, "0x%llx", addr)
	cons.rz_cons_strcat(console, ", size=")
	heap_print_values(core, palette.num, "0x%llx", glibc_chunk_size(chunk.size, layout))
	cons.rz_cons_strcat(console, ", flags=")
	is_first := true
	for flag in CHUNK_FLAGS {
		if chunk.size & flag.bit == 0 {
			continue
		}
		if !is_first {
			heap_print(core, palette.invalid, ",")
		}
		heap_print(core, palette.invalid, flag.name)
		is_first = false
	}
	cons.rz_cons_strcat(console, ")")
}

glibc_print_chunk_json :: proc "contextless" (core: ^Core, addr: u64, json: ^util.Pj, layout: ^Glibc_Layout) {
	chunk := read_partial_chunk(core.io, addr, layout)
	util.pj_o(json)
	util.pj_kn(json, "prev_size", chunk.prev_size)
	util.pj_kn(json, "addr", addr)
	util.pj_kn(json, "size", glibc_chunk_size(chunk.size, layout))
	util.pj_kn(json, "non_main_arena", u64(chunk.size & GLIBC_NON_MAIN_ARENA != 0))
	util.pj_kn(json, "mmapped", u64(chunk.size & GLIBC_IS_MMAPPED != 0))
	util.pj_kn(json, "prev_inuse", u64(chunk.size & GLIBC_PREV_INUSE != 0))
	util.pj_kn(json, "fd", chunk.fd)
	util.pj_kn(json, "bk", chunk.bk)
	util.pj_end(json)
}

// Prints the elements of a list of ^Glibc_Chunk_Item, each in a line or as JSON.
glibc_print_linked_chunks :: proc "contextless" (
	core: ^Core,
	list: ^util.List,
	json: ^util.Pj,
	layout: ^Glibc_Layout,
) {
	for node := list.head; node != nil; node = node.next {
		item := (^Glibc_Chunk_Item)(node.val)
		if json != nil {
			glibc_print_chunk_json(core, item.addr, json, layout)
			continue
		}
		cons.rz_cons_strcat(core.cons, " -> ")
		glibc_print_chunk(core, item.addr, nil, layout)
		cons.rz_cons_newline(core.cons)
	}
}

// Prints some of the user data of a chunk below its line.
glibc_print_chunk_preview :: proc "contextless" (core: ^Core, addr: u64, layout: ^Glibc_Layout) {
	bytes: [16]u8
	data := addr + layout.header_size
	io.rz_io_nread_at(core.io, data, raw_data(&bytes), len(bytes))
	flags := core.print.flags
	pairs := core.print.pairs
	core.print.flags -= {.Header}
	core.print.pairs = 0
	cons.rz_cons_strcat(core.cons, "   ")
	rz_core_print_hexdump(core, data, raw_data(&bytes), len(bytes), c.int(layout.header_size), 1, 1)
	core.print.flags = flags
	core.print.pairs = pairs
}

@(private = "file")
print_field :: proc "contextless" (core: ^Core, name: cstring, value: u64) {
	palette := heap_palette(core)
	heap_print(core, palette.args, name)
	heap_print_values(core, palette.num, "0x%llx", value)
}

@(private = "file")
print_flag :: proc "contextless" (core: ^Core, name: cstring, is_set: bool) {
	palette := heap_palette(core)
	heap_print(core, palette.args, name)
	heap_print_values(core, palette.num, "%1llu", u64(is_set))
}

@(private = "file")
print_chunk_data :: proc "contextless" (core: ^Core, addr, chunk_size: u64, layout: ^Glibc_Layout) {
	palette := heap_palette(core)
	limit := u64(layout.ptr_size) * 128
	// Wraps for a chunk which is smaller than its header
	size := chunk_size - layout.header_size
	if size > limit {
		heap_print(core, palette.args, "chunk too big to be displayed\n")
		size = limit
	}
	buffer: [1024]u8
	data := addr + layout.header_size
	heap_read(core.io, data, buffer[:size])
	heap_print(core, palette.args, "chunk data = \n")
	bits := c.int(layout.ptr_size) * 8
	rz_core_print_hexdump(core, data, raw_data(&buffer), c.int(size), bits, c.int(layout.ptr_size), 1)
}

// Prints all fields of a chunk and its user data.
glibc_print_chunk_details :: proc "contextless" (core: ^Core, addr: u64, layout: ^Glibc_Layout) {
	io_handle := core.io
	chunk: Glibc_Chunk
	header_ok: bool
	chunk.prev_size, chunk.size, header_ok = glibc_read_pair(io_handle, addr, layout)
	if !header_ok {
		return
	}
	size := glibc_chunk_size(chunk.size, layout)
	is_large := size > u64(layout.ptr_size) * 128
	if !glibc_read_chunk(io_handle, addr, &chunk, layout) {
		data := addr + layout.header_size
		chunk.fd, chunk.bk, _ = glibc_read_pair(io_handle, data, layout)
		if is_large {
			chunk.fd_nextsize, chunk.bk_nextsize, _ = glibc_read_pair(io_handle, data + layout.header_size, layout)
		}
	}

	print_field(core, "struct malloc_chunk @ ", addr)
	print_field(core, " {\n  prev_size = ", chunk.prev_size)
	print_field(core, ",\n  size = ", size)
	print_flag(core, ",\n  flags: |N:", chunk.size & GLIBC_NON_MAIN_ARENA != 0)
	print_flag(core, " |M:", chunk.size & GLIBC_IS_MMAPPED != 0)
	print_flag(core, " |P:", chunk.size & GLIBC_PREV_INUSE != 0)
	print_field(core, ",\n  fd = ", chunk.fd)
	print_field(core, ",\n  bk = ", chunk.bk)
	if is_large {
		print_field(core, ",\n  fd-nextsize = ", chunk.fd_nextsize)
		print_field(core, ",\n  bk-nextsize = ", chunk.bk_nextsize)
	}
	heap_print(core, heap_palette(core).args, ",\n}\n")
	print_chunk_data(core, addr, size, layout)
}
