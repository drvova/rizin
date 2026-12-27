// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the fields of an arena of glibc and the information about the heaps of threads.
package rz_core

import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
LARGE_BIN_COUNT :: GLIBC_BIN_COUNT - GLIBC_SMALL_BIN_COUNT - 1

glibc_print_arena_json :: proc "contextless" (
	json: ^util.Pj,
	addr: u64,
	arena: ^Glibc_Arena,
	layout: ^Glibc_Layout,
) {
	util.pj_o(json)
	util.pj_kn(json, "addr", addr)
	util.pj_kn(json, "mutex", u64(arena.mutex))
	util.pj_kn(json, "flags", u64(arena.flags))
	if layout.version >= 227 {
		util.pj_kn(json, "have_fastchunks", u64(arena.have_fast_chunks))
	}
	util.pj_ka(json, "fastbinsY")
	for head in arena.fast_bins {
		util.pj_n(json, head)
	}
	util.pj_end(json)
	util.pj_kn(json, "top", arena.top)
	util.pj_kn(json, "last_remainder", arena.last_remainder)
	util.pj_ka(json, "bins")
	for pointer in arena.bins {
		util.pj_n(json, pointer)
	}
	util.pj_end(json)
	util.pj_ka(json, "binmap")
	for bits in arena.binmap {
		util.pj_n(json, u64(bits))
	}
	util.pj_end(json)
	util.pj_kn(json, "next", arena.next)
	util.pj_kn(json, "next_free", arena.next_free)
	util.pj_kn(json, "attached_threads", arena.attached_threads)
	util.pj_kn(json, "system_mem", arena.system_mem)
	util.pj_kn(json, "max_system_mem", arena.max_system_mem)
	util.pj_end(json)
}

@(private = "file")
Bin_Spacing :: struct {
	shift: uint,
	limit: u32,
	first: u32,
}

// Returns the number of the large bin for chunks of a size.
@(private = "file")
large_bin_index :: proc "contextless" (size: u32, ptr_size: u8) -> int {
	first := Bin_Spacing{6, 48, 48} if ptr_size == 8 else Bin_Spacing{6, 38, 56}
	spacings := [?]Bin_Spacing{first, {9, 20, 91}, {12, 10, 110}, {15, 4, 119}, {18, 2, 124}}
	for spacing in spacings {
		if size >> spacing.shift <= spacing.limit {
			return int(spacing.first + size >> spacing.shift)
		}
	}
	return 126
}

// Returns the smallest chunk of every large bin, 0 for the ones which are never used.
@(private = "file")
large_bin_sizes :: proc "contextless" (ptr_size: u8) -> (sizes: [LARGE_BIN_COUNT]u32) {
	next := 0
	for size := u32(ptr_size) * 128; size < 1024 * 1024 && next < LARGE_BIN_COUNT; size += 64 {
		if large_bin_index(size, ptr_size) == next + GLIBC_SMALL_BIN_COUNT + 1 {
			sizes[next] = size
			next += 1
		}
	}
	return
}

@(private = "file")
print_field :: proc "contextless" (core: ^Core, name: cstring, value: u64, end: cstring) {
	palette := heap_palette(core)
	heap_print(core, palette.args, name)
	heap_print_values(core, palette.num, "0x%llx", value)
	heap_print(core, palette.args, end)
}

@(private = "file")
print_fast_bin_heads :: proc "contextless" (core: ^Core, arena: ^Glibc_Arena, layout: ^Glibc_Layout) {
	palette := heap_palette(core)
	for head, index in arena.fast_bins {
		size := layout.min_chunk_size + u64(index) * layout.header_size
		is_used := size <= layout.max_fast_size
		color := palette.offset if is_used else palette.invalid
		heap_print_values(core, color, " Fastbin %02llu\n", u64(index) + 1)
		heap_print(core, palette.args, " chunksize:")
		heap_print_values(core, palette.num, " == %04llu ", size)
		heap_print_values(core, palette.args, "0x%llx", head)
		heap_print(core, palette.args, ",\n")
	}
}

// Prints the sizes of a small or large bin with a bracket around the bins of each kind.
@(private = "file")
print_bin_sizes :: proc "contextless" (
	core: ^Core,
	number: int,
	large_sizes: ^[LARGE_BIN_COUNT]u32,
	layout: ^Glibc_Layout,
) {
	palette := heap_palette(core)
	is_small := number <= GLIBC_SMALL_BIN_COUNT
	first := 2 if is_small else GLIBC_SMALL_BIN_COUNT + 1
	last := GLIBC_SMALL_BIN_COUNT if is_small else GLIBC_BIN_COUNT - 1
	middle := GLIBC_SMALL_BIN_COUNT / 2 if is_small else GLIBC_SMALL_BIN_COUNT / 2 * 3
	bracket: cstring = "             │"
	switch number {
	case first:
		bracket = "             ┌"
	case middle:
		bracket = "  Small Bins │" if is_small else "  Large Bins │"
	case last:
		bracket = "             └"
	}
	heap_print(core, palette.args, bracket)
	heap_print(core, palette.args, " chunksize:")
	switch {
	case is_small:
		size := layout.min_chunk_size + u64(number - 2) * layout.header_size
		heap_print_values(core, palette.num, " == %06llu  ", size)
	case number == last:
		heap_print(core, palette.num, " remaining ")
	case:
		heap_print_values(core, palette.num, " >= %06llu  ", u64(large_sizes[number - first]))
	}
}

@(private = "file")
print_bin_heads :: proc "contextless" (core: ^Core, addr: u64, arena: ^Glibc_Arena, layout: ^Glibc_Layout) {
	palette := heap_palette(core)
	large_sizes := large_bin_sizes(layout.ptr_size)
	for index in 0 ..< GLIBC_BIN_COUNT - 1 {
		number := index + 1
		heap_print_values(core, palette.offset, " Bin %03llu: ", u64(number))
		if index == 0 {
			heap_print(core, palette.args, "Unsorted Bin")
			heap_print(core, palette.args, " [")
			heap_print(core, palette.args, " chunksize:")
			heap_print(core, palette.num, " undefined ")
		} else {
			print_bin_sizes(core, number, &large_sizes, layout)
		}
		head := glibc_bin_head(addr, index, layout)
		heap_print_values(core, palette.args, "0x%llx->fd = ", head)
		heap_print_values(core, palette.num, "0x%llx", arena.bins[2 * index])
		heap_print(core, palette.args, ", ")
		heap_print_values(core, palette.args, "0x%llx->bk = ", head)
		heap_print_values(core, palette.num, "0x%llx", arena.bins[2 * index + 1])
		heap_print(core, palette.args, ", ")
		cons.rz_cons_newline(core.cons)
	}
}

glibc_print_arena :: proc "contextless" (core: ^Core, addr: u64, arena: ^Glibc_Arena, layout: ^Glibc_Layout) {
	palette := heap_palette(core)
	heap_print(core, palette.args, "malloc_state @ ")
	heap_print_values(core, palette.num, "0x%llx\n\n", addr)
	heap_print(core, palette.args, "struct malloc_state main_arena {\n")
	heap_print(core, palette.args, "  mutex = ")
	heap_print_values(core, palette.num, "0x%08llx\n", u64(arena.mutex))
	heap_print(core, palette.args, "  flags = ")
	heap_print_values(core, palette.num, "0x%08llx\n", u64(arena.flags))
	heap_print(core, palette.args, "  fastbinsY = {\n")
	print_fast_bin_heads(core, arena, layout)
	heap_print(core, palette.args, "}\n")
	print_field(core, "  top = ", arena.top, ",\n")
	print_field(core, "  last_remainder = ", arena.last_remainder, ",\n")
	heap_print(core, palette.args, "  bins {\n")
	print_bin_heads(core, addr, arena, layout)
	heap_print(core, palette.args, "  }\n")
	heap_print(core, palette.args, "  binmap = {")
	for bits, index in arena.binmap {
		if index > 0 {
			heap_print(core, palette.args, ",")
		}
		heap_print_values(core, palette.num, "0x%llx", u64(bits))
	}
	heap_print(core, palette.args, "}\n")
	print_field(core, "  next = ", arena.next, ",\n")
	print_field(core, "  next_free = ", arena.next_free, ",\n")
	print_field(core, "  system_mem = ", arena.system_mem, ",\n")
	print_field(core, "  max_system_mem = ", arena.max_system_mem, ",\n")
	heap_print(core, palette.args, "}\n\n")
}

@(private = "file")
print_heap_info :: proc "contextless" (core: ^Core, addr: u64, info: Glibc_Heap_Info) {
	palette := heap_palette(core)
	heap_print(core, palette.offset, "malloc_info @ ")
	heap_print_values(core, palette.num, "0x%llx", addr)
	heap_print(core, palette.offset, " {\n  ar_ptr = ")
	heap_print_values(core, palette.num, "0x%llx\n", info.arena)
	heap_print(core, palette.offset, "  prev = ")
	heap_print_values(core, palette.num, "0x%llx\n", info.prev)
	heap_print(core, palette.offset, "  size = ")
	heap_print_values(core, palette.num, "0x%llx\n", info.size)
	heap_print(core, palette.offset, "  mprotect_size = ")
	heap_print_values(core, palette.num, "0x%llx\n", info.mprotect_size)
	heap_print(core, palette.offset, "}\n\n")
}

@(private = "file")
read_and_print_heap_info :: proc "contextless" (
	core: ^Core,
	addr: u64,
	layout: ^Glibc_Layout,
) -> (
	info: Glibc_Heap_Info,
	ok: bool,
) {
	info = glibc_read_heap_info(core.io, addr, layout) or_return
	print_heap_info(core, addr, info)
	return info, true
}

// Prints the first heap of the arena of a thread and the one with its top chunk.
glibc_print_heap_infos :: proc "contextless" (core: ^Core, addr, top: u64, layout: ^Glibc_Layout) {
	first := glibc_thread_heap(addr)
	info, ok := read_and_print_heap_info(core, first, layout)
	if !ok || info.prev == 0 || info.prev == max(u64) {
		return
	}
	if last := glibc_thread_heap(top); last != first {
		read_and_print_heap_info(core, last, layout)
	}
}
