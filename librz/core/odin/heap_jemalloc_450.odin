// SPDX-FileCopyrightText: 2017 javierptd <javierptd@gmail.com>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Shows the arenas, bins and chunks of jemalloc 4.5.0.
package rz_core

import util "rz:util/odin"

// The used fields of extent_node_t.
@(private = "file")
Extent_Node :: struct {
	addr: u64,
	next: u64,
}

@(private = "file")
MAX_EXTENT_NODE_SIZE :: 112
@(private = "file")
MAX_BIN_INFO_SIZE :: 112

@(private = "file")
read_extent_node :: proc "contextless" (
	core: ^Core,
	addr: u64,
	layout: ^Jemalloc_450_Layout,
) -> (
	node: Extent_Node,
	ok: bool,
) {
	buffer: [MAX_EXTENT_NODE_SIZE]u8
	bytes := buffer[:layout.extent_node_size]
	heap_read(core.io, addr, bytes) or_return
	node.addr = heap_load_word(bytes, u32(layout.ptr_size), layout.ptr_size)
	node.next = heap_load_word(bytes, layout.extent_node_next, layout.ptr_size)
	return node, true
}

@(private = "file")
print_chunk :: proc "contextless" (core: ^Core, addr, size: u64) {
	palette := heap_palette(core)
	heap_print(core, palette.offset, "   Chunk - start: ")
	heap_print_values(core, palette.num, "0x%08llx", addr)
	heap_print(core, palette.offset, ", end: ")
	heap_print_values(core, palette.num, "0x%08llx", addr + size)
	heap_print(core, palette.offset, ", size: ")
	heap_print_values(core, palette.num, "0x%08llx\n", size)
}

// Prints the ring of chunks from head on, up to a node which was already seen: a damaged ring may
// not lead back to the head.
@(private = "file")
print_chunk_ring :: proc "contextless" (core: ^Core, head: Extent_Node, size: u64, layout: ^Jemalloc_450_Layout) {
	if head.addr == 0 {
		return
	}
	seen := util.rz_set_u_new()
	if seen == nil {
		return
	}
	defer util.rz_set_u_free(seen)
	print_chunk(core, head.addr, size)
	next := head.next
	for next != 0 && !util.rz_set_u_contains(seen, next) {
		node, ok := read_extent_node(core, next, layout)
		if !ok || node.addr == head.addr {
			break
		}
		util.rz_set_u_add(seen, next)
		print_chunk(core, node.addr, size)
		next = node.next
	}
}

@(private = "file")
is_arena_readable :: proc "contextless" (core: ^Core, arena: u64, layout: ^Jemalloc_450_Layout) -> bool {
	bytes, ok := heap_read_new(core.io, arena, layout.arena_size)
	util.free(raw_data(bytes))
	return ok
}

@(private = "file")
print_arena_chunks :: proc "contextless" (core: ^Core, arena, size: u64, layout: ^Jemalloc_450_Layout) {
	if arena == 0 {
		jemalloc_log_error("need an arena_t_450 to associate chunks\n")
		return
	}
	if !is_arena_readable(core, arena, layout) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read arena at 0x%llx\n", arena)
		return
	}
	first, has_first := heap_read_word(core.io, arena + u64(layout.arena.achunks), layout.ptr_size)
	if !has_first {
		jemalloc_log_error("Failed to read achunks list head\n")
		return
	}
	if first == 0 {
		return
	}
	head, ok := read_extent_node(core, first, layout)
	if !ok {
		jemalloc_log_error("Failed to read extent_node\n")
		return
	}
	print_chunk_ring(core, head, size, layout)
}

// Returns the address of the list of arenas, which the symbol refers to.
@(private = "file")
read_arena_list :: proc "contextless" (core: ^Core, symbol: u64, ptr_size: u8) -> (list: u64, ok: bool) {
	list, ok = heap_read_word(core.io, symbol, ptr_size)
	if !ok {
		jemalloc_log_error("Failed to read je_arenas pointer\n")
	}
	return
}

@(private = "file")
print_all_chunks :: proc "contextless" (core: ^Core, size: u64, layout: ^Jemalloc_450_Layout) {
	symbol, is_resolved := jemalloc_resolve(core, "je_arenas")
	if !is_resolved {
		jemalloc_log_error("Cannot resolve je_arenas\n")
		return
	}
	list, has_list := read_arena_list(core, symbol, layout.ptr_size)
	if !has_list {
		return
	}
	palette := heap_palette(core)
	for index in 0 ..< u64(JEMALLOC_MAX_ARENAS) {
		arena, ok := heap_read_word(core.io, list + index * u64(layout.ptr_size), layout.ptr_size)
		if !ok || arena == 0 {
			break
		}
		heap_print_values(core, palette.args, "arenas[%lld]: @ 0x%llx { \n", index, arena)
		defer heap_print(core, palette.args, "}\n")
		if !is_arena_readable(core, arena, layout) {
			continue
		}
		first := heap_read_word(core.io, arena + u64(layout.arena.achunks), layout.ptr_size) or_continue
		if first == 0 {
			continue
		}
		head := read_extent_node(core, first, layout) or_continue
		print_chunk_ring(core, head, size, layout)
	}
}

jemalloc_450_print_chunks :: proc "contextless" (
	core: ^Core,
	has_arena: bool,
	arena: u64,
	layout: ^Jemalloc_450_Layout,
) {
	symbol, is_resolved := jemalloc_resolve(core, "je_chunksize")
	if !is_resolved {
		jemalloc_log_error("Fail at reading symbol je_chunksize\n")
		return
	}
	size, ok := heap_read_word(core.io, symbol, layout.ptr_size)
	if !ok {
		jemalloc_log_error("Failed to read je_chunksize value\n")
		return
	}
	if has_arena {
		print_arena_chunks(core, arena, size, layout)
	} else {
		print_all_chunks(core, size, layout)
	}
}

jemalloc_450_list_arenas :: proc "contextless" (core: ^Core, layout: ^Jemalloc_450_Layout) {
	symbol, has_count := jemalloc_resolve(core, "narenas_total")
	if !has_count {
		jemalloc_log_error("No arenas allocated.\n")
		return
	}
	count := jemalloc_print_arena_count(core, symbol)
	if count == 0 {
		return
	}
	if list_symbol, has_list := jemalloc_resolve(core, "je_arenas"); has_list {
		list, ok := read_arena_list(core, list_symbol, layout.ptr_size)
		if !ok {
			return
		}
		jemalloc_print_arena_list(core, list, count, layout.ptr_size)
	}
	heap_print(core, heap_palette(core).args, "}\n")
}

jemalloc_450_print_arena :: proc "contextless" (core: ^Core, arena: u64, layout: ^Jemalloc_450_Layout) {
	bytes, ok := heap_read_new(core.io, arena, layout.arena_size)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read arena at 0x%llx\n", arena)
		return
	}
	defer util.free(raw_data(bytes))
	at := &layout.arena
	size := layout.ptr_size
	step := u32(size)
	palette := heap_palette(core)
	color := palette.num
	lg_dirty_mult := heap_load_word(bytes, at.lg_dirty_mult, size)
	if size == 4 {
		lg_dirty_mult = u64(i64(i32(lg_dirty_mult)))
	}

	heap_print(core, palette.args, "struct arena_s {\n")
	heap_print_values(core, color, "  ind = 0x%llx\n", u64(heap_load32(bytes, 0)))
	heap_print_values(core, color, "  nthreads: application allocation = 0x%llx\n", u64(heap_load32(bytes, 4)))
	heap_print_values(core, color, "  nthreads: internal metadata allocation = 0x%llx\n", u64(heap_load32(bytes, 8)))
	heap_print_values(core, color, "  lock = 0x%llx\n", arena + u64(at.lock))
	heap_print_values(core, color, "  stats = 0x%llx\n", arena + u64(at.stats))
	heap_print_values(core, color, "  tcache_ql = 0x%llx\n", arena + u64(at.tcache_ql))
	heap_print_values(core, color, "  prof_accumbytes = 0x%llx\n", heap_load64(bytes, at.prof_accumbytes))
	heap_print_values(core, color, "  offset_state = 0x%llx\n", heap_load_word(bytes, at.prof_accumbytes + 8, size))
	dss_prec := heap_load32(bytes, at.prof_accumbytes + 8 + step)
	heap_print_values(core, color, "  dss_prec_t = 0x%llx\n", u64(dss_prec))
	heap_print_values(core, color, "  achunks = 0x%llx\n", arena + u64(at.achunks))
	heap_print_values(core, color, "  extent_sn_next = 0x%llx\n", heap_load_word(bytes, at.extent_sn_next, size))
	heap_print_values(core, color, "  spare = 0x%llx\n", heap_load_word(bytes, at.extent_sn_next + step, size))
	heap_print_values(core, color, "  lg_dirty_mult = 0x%llx\n", lg_dirty_mult)
	heap_print(core, color, "  purging = true\n" if bytes[at.purging] != 0 else "  purging = false\n")
	heap_print_values(core, color, "  nactive = 0x%llx\n", heap_load_word(bytes, at.nactive, size))
	heap_print_values(core, color, "  ndirty = 0x%llx\n", heap_load_word(bytes, at.nactive + step, size))
	heap_print_values(core, color, "  runs_dirty = 0x%llx\n", arena + u64(at.runs_dirty))
	heap_print_values(core, color, "  chunks_cache = 0x%llx\n", arena + u64(at.chunks_cache))
	heap_print_values(core, color, "  huge = 0x%llx\n", arena + u64(at.huge))
	heap_print_values(core, color, "  huge_mtx = 0x%llx\n", arena + u64(at.huge_mtx))
	trees := arena + u64(at.chunks_ad_cached)
	heap_print_values(core, color, "  chunks_szsnad_cached = 0x%llx\n", arena + u64(at.chunks_szsnad_cached))
	heap_print_values(core, color, "  chunks_ad_cached = 0x%llx\n", trees)
	heap_print_values(core, color, "  chunks_szsnad_retained = 0x%llx\n", trees + u64(step))
	heap_print_values(core, color, "  chunks_ad_retained = 0x%llx\n", trees + u64(step) * 2)
	heap_print_values(core, color, "  chunks_mtx = 0x%llx\n", arena + u64(at.chunks_mtx))
	heap_print_values(core, color, "  node_cache = 0x%llx\n", arena + u64(at.node_cache))
	heap_print_values(core, color, "  node_cache_mtx = 0x%llx\n", arena + u64(at.node_cache_mtx))
	heap_print_values(core, color, "  chunks_hooks = 0x%llx\n", arena + u64(at.chunk_hooks))
	heap_print_values(core, color, "  bins = %lld 0x%llx\n", u64(layout.bin_count), arena + u64(at.bins))
	page_sizes := u64(layout.page_size_count)
	heap_print_values(core, color, "  runs_avail = %lld 0x%llx\n", page_sizes, arena + u64(at.runs_avail))
	heap_print(core, palette.args, "}\n")
}

// Prints the descriptions of all bins, which are at bin_info.
jemalloc_450_print_bins :: proc "contextless" (core: ^Core, bin_info: u64, layout: ^Jemalloc_450_Layout) {
	print_field :: proc "contextless" (core: ^Core, label, format: cstring, value: u64) {
		palette := heap_palette(core)
		heap_print(core, palette.offset, label)
		heap_print_values(core, palette.num, format, value)
	}

	color := heap_palette(core).offset
	size := layout.ptr_size
	step := u32(size)
	buffer: [MAX_BIN_INFO_SIZE]u8
	bytes := buffer[:layout.bin_info_size]
	for index in 0 ..< u64(layout.bin_count) {
		if !heap_read(core.io, bin_info + index * u64(layout.bin_info_size), bytes) {
			continue
		}
		heap_print(core, color, "    {\n")
		print_field(core, "       regsize : ", "0x%llx\n", heap_load_word(bytes, 0, size))
		print_field(core, "       redzone size ", "0x%llx\n", heap_load_word(bytes, step, size))
		print_field(core, "       reg_interval : ", "0x%llx\n", heap_load_word(bytes, 2 * step, size))
		print_field(core, "       run_size : ", "0x%llx\n", heap_load_word(bytes, 3 * step, size))
		print_field(core, "       nregs : ", "0x%llx\n", u64(heap_load32(bytes, 4 * step)))
		print_field(core, "       reg0_offset : ", "0x%llx\n\n", u64(heap_load32(bytes, layout.reg0_offset)))
		heap_print(core, color, "    }\n")
	}
}

jemalloc_450_print_all_bins :: proc "contextless" (core: ^Core, layout: ^Jemalloc_450_Layout) {
	bin_info, has_bin_info := jemalloc_resolve(core, "je_arena_bin_info")
	if !has_bin_info {
		jemalloc_log_error("Cannot resolve je_arena_bin_info\n")
		return
	}
	palette := heap_palette(core)
	if symbol, is_resolved := jemalloc_resolve(core, "je_arenas"); is_resolved {
		list, has_list := read_arena_list(core, symbol, layout.ptr_size)
		if !has_list {
			return
		}
		heap_print_values(core, palette.args, "arenas @ 0x%llx {\n", list)
		for index in 0 ..< u64(JEMALLOC_MAX_ARENAS) {
			arena, ok := heap_read_word(core.io, list + index * u64(layout.ptr_size), layout.ptr_size)
			if !ok || arena == 0 {
				break
			}
			heap_print_values(core, palette.offset, "  arenas[%lld]: @ 0x%llx {\n", index, arena)
			jemalloc_450_print_bins(core, bin_info, layout)
			heap_print(core, palette.offset, "  }\n")
		}
	}
	heap_print(core, palette.args, "}\n")
}
