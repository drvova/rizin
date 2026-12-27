// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The fast, unsorted, small and large bins of an arena of glibc.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Message :: [50]u8

@(private = "file")
set_message :: proc "contextless" (bin: ^Glibc_Bin, format: cstring, addr: u64) {
	text: Message
	util.rz_snprintf(raw_data(&text), size_of(text), format, addr)
	bin.message = util.rz_str_dup(cstring(raw_data(&text)))
}

@(export)
rz_heap_bin_free :: proc "c" (bin: ^Glibc_Bin) {
	if bin == nil {
		return
	}
	util.free(rawptr(bin.type))
	util.free(rawptr(bin.message))
	util.rz_list_free(bin.chunks)
	util.free(bin)
}

// Follows the single linked list of a fast bin, and describes what is wrong with it.
@(private = "file")
list_fast_chunks :: proc "contextless" (
	core: ^Core,
	bin: ^Glibc_Bin,
	heap_start, top: u64,
	layout: ^Glibc_Layout,
) {
	seen := util.rz_set_u_new()
	if seen == nil {
		return
	}
	defer util.rz_set_u_free(seen)
	max_size := top - heap_start
	next := bin.fd
	for next != 0 && next >= heap_start && next < top {
		if !glibc_add_chunk_item(bin.chunks, next, 0, "free") {
			return
		}
		util.rz_set_u_add(seen, next)
		chunk: Glibc_Chunk
		if !glibc_read_chunk(core.io, next, &chunk, layout) {
			return
		}
		next = glibc_decode_link(chunk.fd, next, layout)
		if chunk.prev_size > max_size || glibc_chunk_size(chunk.size, layout) > max_size {
			set_message(bin, "Linked list corrupted @ 0x%llx", next)
			return
		}
		if util.rz_set_u_contains(seen, next) {
			set_message(bin, "Double free detected @ 0x%llx", next)
			return
		}
	}
	if next != 0 {
		set_message(bin, "Linked list corrupted @ 0x%llx", next)
	}
}

@(private = "file")
fast_bin_content :: proc "contextless" (
	core: ^Core,
	arena: ^Glibc_Arena,
	index: c.int,
	layout: ^Glibc_Layout,
) -> ^Glibc_Bin {
	if !util.precondition(core != nil && core.dbg != nil && core.dbg.maps != nil && arena != nil) ||
	   !util.precondition(index >= 0 && index < GLIBC_FAST_BIN_COUNT) {
		return nil
	}
	bin := new_zeroed(Glibc_Bin)
	if bin == nil {
		return nil
	}
	bin^ = {
		size    = layout.min_chunk_size + layout.header_size * u64(index),
		fd      = arena.fast_bins[index],
		bin_num = index + 1,
		type    = util.rz_str_dup("Fast"),
		chunks  = util.rz_list_newf(glibc_free_chunk_item),
	}
	if bin.fd != 0 {
		if heap, ok := glibc_find_heap(core); ok {
			list_fast_chunks(core, bin, heap.start, arena.top, layout)
		}
	}
	return bin
}

// Returns a fast bin with its chunks, which the caller frees with rz_heap_bin_free(). The number
// starts at 0, but it is one more in the result.
@(export)
rz_heap_fastbin_content :: proc "c" (core: ^Core, arena: ^Glibc_Arena, bin_num: c.int) -> ^Glibc_Bin {
	if !util.precondition(core != nil && arena != nil) {
		return nil
	}
	layout := glibc_target_layout(core)
	return fast_bin_content(core, arena, bin_num, &layout)
}

@(private = "file")
bin_type :: proc "contextless" (index: c.int) -> cstring {
	switch {
	case index == 0:
		return "Unsorted"
	case index < GLIBC_SMALL_BIN_COUNT:
		return "Small"
	}
	return "Large"
}

@(private = "file")
is_small_bin :: proc "contextless" (index: c.int) -> bool {
	return index >= 1 && index < GLIBC_SMALL_BIN_COUNT
}

// Follows the double linked list of a bin until end.
@(private = "file")
list_bin_chunks :: proc "contextless" (
	core: ^Core,
	bin: ^Glibc_Bin,
	end, limit, top: u64,
	layout: ^Glibc_Layout,
) {
	seen := util.rz_set_u_new()
	if seen == nil {
		return
	}
	defer util.rz_set_u_free(seen)
	for addr := bin.fd; addr != end; {
		chunk: Glibc_Chunk
		if addr > top ||
		   addr < limit ||
		   util.rz_set_u_contains(seen, addr) ||
		   !glibc_read_chunk(core.io, addr, &chunk, layout) {
			bin.message = util.rz_str_dup("Corrupted list")
			return
		}
		if !glibc_add_chunk_item(bin.chunks, addr, 0, nil) {
			return
		}
		util.rz_set_u_add(seen, addr)
		addr = chunk.fd
	}
}

@(private = "file")
bin_content :: proc "contextless" (
	core: ^Core,
	arena: ^Glibc_Arena,
	index: c.int,
	arena_addr: u64,
	layout: ^Glibc_Layout,
) -> ^Glibc_Bin {
	if !util.precondition(core != nil && arena != nil) ||
	   !util.precondition(index >= 0 && index < GLIBC_BIN_COUNT - 1) {
		return nil
	}
	bin := new_zeroed(Glibc_Bin)
	if bin == nil {
		return nil
	}
	bin^ = {
		fd      = arena.bins[2 * index],
		bk      = arena.bins[2 * index + 1],
		bin_num = index,
		type    = util.rz_str_dup(bin_type(index)),
		chunks  = util.rz_list_newf(glibc_free_chunk_item),
	}
	if is_small_bin(index) {
		bin.size = layout.min_chunk_size + u64(index - 1) * layout.header_size
	}

	// The last chunk leads back to the head of the bin
	last: Glibc_Chunk
	if !glibc_read_chunk(core.io, bin.bk, &last, layout) || last.fd == bin.fd {
		return bin
	}
	heap, ok := glibc_find_heap(core)
	if !ok {
		return bin
	}
	bin.addr = glibc_bin_head(arena_addr, int(index), layout)
	list_bin_chunks(core, bin, last.fd, glibc_first_chunk_limit(core, heap), arena.top, layout)
	return bin
}

// Returns the unsorted, a small or a large bin with its chunks, which the caller frees with
// rz_heap_bin_free().
@(export)
rz_heap_bin_content :: proc "c" (core: ^Core, arena: ^Glibc_Arena, bin_num: c.int, m_arena: u64) -> ^Glibc_Bin {
	layout := glibc_target_layout(core)
	return bin_content(core, arena, bin_num, m_arena, &layout)
}

@(private = "file")
print_fast_bin :: proc "contextless" (core: ^Core, bin: ^Glibc_Bin, json: ^util.Pj, layout: ^Glibc_Layout) {
	palette := heap_palette(core)
	if json != nil {
		util.pj_o(json)
		util.pj_ks(json, "bin_type", "fast")
		util.pj_kn(json, "bin_num", u64(bin.bin_num))
		util.pj_ka(json, "chunks")
	} else {
		cons.rz_cons_strcat(core.cons, "Fast_bin[")
		heap_print_values(core, palette.num, "%02llu", u64(bin.bin_num))
		cons.rz_cons_strcat(core.cons, "] [size: ")
		heap_print_values(core, palette.num, "0x%llx", bin.size)
		cons.rz_cons_strcat(core.cons, "]")
	}
	if bin.chunks != nil && bin.chunks.length > 0 {
		cons.rz_cons_newline(core.cons)
		glibc_print_linked_chunks(core, bin.chunks, json, layout)
		if bin.message != nil && json == nil {
			heap_print_line(core, palette.invalid, bin.message)
		}
	} else if json == nil {
		heap_print(core, palette.invalid, " Empty bin\n")
	}
	if json != nil {
		util.pj_end(json)
		util.pj_end(json)
	}
}

// Prints all fast bins which are in use, or the one with the number in the text.
glibc_print_fast_bins :: proc "contextless" (
	core: ^Core,
	addr: u64,
	arena: ^Glibc_Arena,
	number: cstring,
	json: ^util.Pj,
	layout: ^Glibc_Layout,
) {
	last := heap_config_int(core, "dbg.glibc.fastbinmax") - 1
	last = min(last, c.int(layout.max_fast_size / layout.header_size) - 2)
	first: c.int
	if !util.str_is_empty(number) {
		requested := c.int(util.rz_num_get(nil, number))
		if requested <= 0 || requested - 1 > last {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: the number of bins is greater than %d\n",
				last + 1,
			)
			return
		}
		first = requested - 1
		last = first
	}
	if json == nil {
		cons.rz_cons_strcat(core.cons, "Fast bins in Arena @ ")
		heap_print_values(core, heap_palette(core).offset, "0x%llx", addr)
		cons.rz_cons_newline(core.cons)
	}
	for index in first ..= last {
		bin := fast_bin_content(core, arena, index, layout)
		if bin == nil {
			continue
		}
		print_fast_bin(core, bin, json, layout)
		rz_heap_bin_free(bin)
	}
}

@(private = "file")
print_bin_header :: proc "contextless" (core: ^Core, bin: ^Glibc_Bin) {
	palette := heap_palette(core)
	console := core.cons
	cons.rz_cons_strcat(console, bin.type)
	cons.rz_cons_strcat(console, "_bin[")
	heap_print_values(core, palette.num, "%lld", u64(bin.bin_num))
	cons.rz_cons_strcat(console, "]: fd=")
	heap_print_values(core, palette.offset, "0x%llx", bin.fd)
	cons.rz_cons_strcat(console, ", bk=")
	heap_print_values(core, palette.offset, "0x%llx", bin.bk)
	cons.rz_cons_strcat(console, ", base=")
	heap_print_values(core, palette.offset, "0x%llx", bin.addr)
	if is_small_bin(bin.bin_num) {
		cons.rz_cons_strcat(console, ", size=")
		heap_print_values(core, palette.num, "0x%llx", bin.size)
	}
	cons.rz_cons_newline(console)
}

// Returns the number of chunks. Nothing is printed for an empty bin.
@(private = "file")
print_bin :: proc "contextless" (
	core: ^Core,
	arena: ^Glibc_Arena,
	index: c.int,
	json: ^util.Pj,
	addr: u64,
	layout: ^Glibc_Layout,
) -> (
	count: c.int,
) {
	bin := bin_content(core, arena, index, addr, layout)
	if bin == nil {
		return 0
	}
	defer rz_heap_bin_free(bin)
	if bin.chunks == nil || bin.chunks.length == 0 {
		return 0
	}
	if json == nil {
		print_bin_header(core, bin)
	} else {
		util.pj_kn(json, "fd", bin.fd)
		util.pj_kn(json, "bk", bin.bk)
		util.pj_kn(json, "base", bin.addr)
		util.pj_ka(json, "chunks")
	}
	glibc_print_linked_chunks(core, bin.chunks, json, layout)
	if json != nil {
		util.pj_end(json)
	} else if bin.message != nil {
		heap_print_line(core, heap_palette(core).invalid, bin.message)
	}
	return c.int(bin.chunks.length)
}

Glibc_Bin_Group :: enum u8 {
	Unsorted,
	Small,
	Large,
}

@(private = "file")
Bin_Group_Info :: struct {
	title:     cstring,
	json_name: cstring,
	// Indexes of the bins, the last one is excluded.
	first:     c.int,
	end:       c.int,
}

@(private = "file", rodata)
BIN_GROUPS := [Glibc_Bin_Group]Bin_Group_Info {
	.Unsorted = {"Unsorted bin in Arena @ ", "unsorted", 0, 1},
	.Small    = {"Small bins in Arena @ ", "small", 1, GLIBC_SMALL_BIN_COUNT},
	.Large    = {"Large bins in Arena @ ", "large", GLIBC_SMALL_BIN_COUNT, GLIBC_BIN_COUNT - 2},
}

// Prints the chunks of all bins of a group.
glibc_print_bin_group :: proc "contextless" (
	core: ^Core,
	group: Glibc_Bin_Group,
	addr: u64,
	arena: ^Glibc_Arena,
	json: ^util.Pj,
	layout: ^Glibc_Layout,
) {
	info := BIN_GROUPS[group]
	if json == nil {
		cons.rz_cons_strcat(core.cons, info.title)
		heap_print_values(core, heap_palette(core).offset, "0x%llx\n", addr)
	}
	chunk_count, used_count: c.int
	for index in info.first ..< info.end {
		if json != nil {
			util.pj_o(json)
			util.pj_kn(json, "bin_num", u64(index))
			util.pj_ks(json, "bin_type", info.json_name)
		}
		count := print_bin(core, arena, index, json, addr, layout)
		if json != nil {
			util.pj_end(json)
		}
		chunk_count += count
		used_count += 1 if count > 0 else 0
	}
	if json != nil {
		return
	}
	if group == .Unsorted {
		cons.rz_cons_printf(core.cons, "Found %d chunks in unsorted bin\n", chunk_count)
	} else {
		cons.rz_cons_printf(core.cons, "Found %d chunks in %d %s bins\n", chunk_count, used_count, info.json_name)
	}
}
