// SPDX-FileCopyrightText: 2017 javierptd <javierptd@gmail.com>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Shows the arenas, bins and extents of jemalloc 5.3.0.
package rz_core

import util "rz:util/odin"

// Enables RZ_LOG_DEBUG(). Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

@(private = "file")
MAX_EXTENT_SIZE :: 1112
@(private = "file")
MAX_BIN_INFO_SIZE :: 88
@(private = "file")
MAX_BIN_SIZE :: 232
@(private = "file")
MAX_LEAF_SIZE :: 16

// Bits of e_bits of edata_t.
@(private = "file")
EXTENT_SLAB_SHIFT :: 12
@(private = "file")
EXTENT_STATE_SHIFT :: 17
@(private = "file")
EXTENT_STATE_MASK :: 7
@(private = "file")
EXTENT_ALIGNMENT :: 128

@(private = "file")
extent_state_name :: proc "contextless" (e_bits: u64) -> cstring {
	switch (e_bits >> EXTENT_STATE_SHIFT) & EXTENT_STATE_MASK {
	case 0:
		return "Active\n"
	case 1:
		return "Dirty\n"
	case 2:
		return "Muzzy\n"
	case 3:
		return "Retained\n"
	}
	return "Unknown\n"
}

// Shows the extent with its description at addr.
jemalloc_530_print_extent :: proc "contextless" (core: ^Core, addr: u64, layout: ^Jemalloc_530_Layout) {
	buffer: [MAX_EXTENT_SIZE]u8 = ---
	bytes := buffer[:layout.extent_size]
	if !heap_read(core.io, addr, bytes) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read edata at 0x%llx\n", addr)
		return
	}
	e_bits := heap_load64(bytes, 0)
	allocation := heap_load_word(bytes, 8, layout.ptr_size)
	// The bits below the page size are a serial number.
	size := heap_load_word(bytes, 8 + u32(layout.ptr_size), layout.ptr_size) >> layout.page_bits << layout.page_bits
	is_slab := (e_bits >> EXTENT_SLAB_SHIFT) & 1 != 0

	palette := heap_palette(core)
	heap_print(core, palette.offset, "Extent @ ")
	heap_print_values(core, palette.num, "0x%llx\n", addr)
	heap_print(core, palette.offset, "  Allocated Address: ")
	heap_print_values(core, palette.num, "0x%llx\n", allocation)
	heap_print(core, palette.offset, "  Size: ")
	heap_print_values(core, palette.num, "0x%llx\n", size)
	heap_print(core, palette.offset, "  Small class (slab): ")
	heap_print(core, palette.num, "true\n" if is_slab else "false\n")
	heap_print(core, palette.offset, "  State: ")
	heap_print(core, palette.num, extent_state_name(e_bits))
}

// Returns the address of the description of the extent of a leaf, 0 if there is none.
@(private = "file")
read_leaf :: proc "contextless" (core: ^Core, addr: u64, layout: ^Jemalloc_530_Layout) -> u64 {
	buffer: [MAX_LEAF_SIZE]u8
	bytes := buffer[:layout.tree_leaf_size]
	if !heap_read(core.io, addr, bytes) {
		return 0
	}
	value := heap_load_word(bytes, 0, layout.ptr_size)
	if !layout.is_tree_leaf_compact {
		return value
	}
	// The upper 16 bits are the size class, and the lower ones are flags.
	return value << 16 >> 16 & ~u64(EXTENT_ALIGNMENT - 1)
}

@(private = "file")
leaf_bits :: proc "contextless" (layout: ^Jemalloc_530_Layout) -> u32 {
	return layout.tree_bits - (layout.tree_height - 1) * layout.tree_bits_per_level
}

@(private = "file")
Extent_Walk :: struct {
	core:         ^Core,
	layout:       ^Jemalloc_530_Layout,
	seen_extents: ^util.Integer_Set,
	// Every table is read once: a damaged tree can refer to the same table many times.
	seen_tables:  ^util.Integer_Set,
	count:        u32,
}

// Returns false if the element is 0 or was already in the set.
@(private = "file")
add_new :: proc "contextless" (set: ^util.Integer_Set, element: u64) -> bool {
	if element == 0 || util.rz_set_u_contains(set, element) {
		return false
	}
	util.rz_set_u_add(set, element)
	return true
}

@(private = "file")
print_leaves :: proc "contextless" (walk: ^Extent_Walk, table: u64) {
	layout := walk.layout
	for index in 0 ..< u64(1) << leaf_bits(layout) {
		extent := read_leaf(walk.core, table + index * u64(layout.tree_leaf_size), layout)
		if !add_new(walk.seen_extents, extent) {
			continue
		}
		jemalloc_530_print_extent(walk.core, extent, layout)
		heap_print(walk.core, nil, "\n")
		walk.count += 1
	}
}

// Prints the extents below a table which has levels of nodes above its leaves.
@(private = "file")
print_nodes :: proc "contextless" (walk: ^Extent_Walk, table: u64, levels: u32) {
	if levels == 0 {
		print_leaves(walk, table)
		return
	}
	layout := walk.layout
	for index in 0 ..< u64(1) << layout.tree_bits_per_level {
		addr := table + index * u64(layout.tree_node_size)
		child := heap_read_word(walk.core.io, addr, layout.ptr_size) or_continue
		if add_new(walk.seen_tables, child) {
			print_nodes(walk, child, levels - 1)
		}
	}
}

@(private = "file")
print_all_extents :: proc "contextless" (core: ^Core, root: u64, layout: ^Jemalloc_530_Layout) {
	walk := Extent_Walk {
		core         = core,
		layout       = layout,
		seen_extents = util.rz_set_u_new(),
		seen_tables  = util.rz_set_u_new(),
	}
	defer util.rz_set_u_free(walk.seen_extents)
	defer util.rz_set_u_free(walk.seen_tables)
	if walk.seen_extents == nil || walk.seen_tables == nil {
		jemalloc_log_error("Failed to allocate hash table\n")
		return
	}
	palette := heap_palette(core)
	heap_print(core, palette.args, "Enumerating extents from rtree...\n")
	print_nodes(&walk, root, layout.tree_height - 1)
	heap_print_values(core, palette.args, "Total extents found: %lld\n", u64(walk.count))
}

// Returns the address of the description of the extent of an allocation, 0 if there is none.
@(private = "file")
find_extent :: proc "contextless" (core: ^Core, root, addr: u64, layout: ^Jemalloc_530_Layout) -> u64 {
	bits := layout.tree_bits_per_level
	leaf := leaf_bits(layout)
	key := addr >> layout.page_bits
	table := root
	for level := layout.tree_height - 1; level > 0; level -= 1 {
		index := key >> (leaf + (level - 1) * bits) & (1 << bits - 1)
		child, ok := heap_read_word(core.io, table + index * u64(layout.tree_node_size), layout.ptr_size)
		if !ok || child == 0 {
			return 0
		}
		table = child
	}
	return read_leaf(core, table + (key & (1 << leaf - 1)) * u64(layout.tree_leaf_size), layout)
}

// Shows all extents or the one of the allocation at addr.
jemalloc_530_print_extents :: proc "contextless" (
	core: ^Core,
	has_addr: bool,
	addr: u64,
	layout: ^Jemalloc_530_Layout,
) {
	tree, is_resolved := jemalloc_resolve(core, "je_arena_emap_global")
	if !is_resolved {
		jemalloc_log_error("Cannot resolve je_arena_emap_global\n")
		return
	}
	root := tree + u64(layout.tree_root)
	if !has_addr {
		print_all_extents(core, root, layout)
		return
	}
	extent := find_extent(core, root, addr, layout)
	if extent == 0 {
		heap_print_values(core, heap_palette(core).invalid, "No extent found for address 0x%llx\n", addr)
		return
	}
	jemalloc_530_print_extent(core, extent, layout)
}

// Prints all bins of the arena, with their descriptions at bin_info.
jemalloc_530_print_bins :: proc "contextless" (core: ^Core, arena, bin_info: u64, layout: ^Jemalloc_530_Layout) {
	print_field :: proc "contextless" (core: ^Core, label: cstring, value: u64) {
		palette := heap_palette(core)
		heap_print(core, palette.offset, label)
		heap_print_values(core, palette.num, "0x%llx\n", value)
	}

	color := heap_palette(core).offset
	size := layout.ptr_size
	step := u32(size)
	info_buffer: [MAX_BIN_INFO_SIZE]u8
	info := info_buffer[:layout.bin_info_size]
	bin_buffer: [MAX_BIN_SIZE]u8
	bin := bin_buffer[:layout.bin_size]
	for index in 0 ..< u64(layout.bin_count) {
		addr := arena + u64(layout.arena.bins) + index * u64(layout.bin_size)
		if !heap_read(core.io, bin_info + index * u64(layout.bin_info_size), info) || !heap_read(core.io, addr, bin) {
			continue
		}
		heap_print_values(core, color, "    bin[%lld] @ 0x%llx {\n", index, addr)
		print_field(core, "      reg_size : ", heap_load_word(info, 0, size))
		print_field(core, "      slab_size : ", heap_load_word(info, step, size))
		print_field(core, "      nregs : ", u64(heap_load32(info, 2 * step)))
		print_field(core, "      n_shards : ", u64(heap_load32(info, 2 * step + 4)))
		print_field(core, "      slabcur : ", heap_load_word(bin, layout.bin_slabcur, size))
		heap_print(core, color, "    }\n")
	}
}

jemalloc_530_print_all_bins :: proc "contextless" (core: ^Core, layout: ^Jemalloc_530_Layout) {
	bin_info, has_bin_info := jemalloc_resolve(core, "je_bin_infos")
	if !has_bin_info {
		jemalloc_log_error("Cannot resolve je_bin_infos\n")
		return
	}
	palette := heap_palette(core)
	if list, is_resolved := jemalloc_resolve(core, "je_arenas"); is_resolved {
		heap_print_values(core, palette.args, "arenas @ 0x%llx {\n", list)
		for index in 0 ..< u64(JEMALLOC_MAX_ARENAS) {
			arena, ok := heap_read_word(core.io, list + index * u64(layout.ptr_size), layout.ptr_size)
			if !ok || arena == 0 {
				break
			}
			heap_print_values(core, palette.offset, "  arenas[%lld]: @ 0x%llx {\n", index, arena)
			jemalloc_530_print_bins(core, arena, bin_info, layout)
			heap_print(core, palette.offset, "  }\n")
		}
	}
	heap_print(core, palette.args, "}\n")
}

jemalloc_530_list_arenas :: proc "contextless" (core: ^Core, layout: ^Jemalloc_530_Layout) {
	symbol, has_count := jemalloc_resolve(core, "narenas_total")
	if !has_count {
		jemalloc_log_error("narena_total not resolved\n")
		return
	}
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "symaddr : %lld\n", symbol)
	}
	count := jemalloc_print_arena_count(core, symbol)
	if count == 0 {
		return
	}
	if list, has_list := jemalloc_resolve(core, "je_arenas"); has_list {
		jemalloc_print_arena_list(core, list, count, layout.ptr_size)
	}
	heap_print(core, heap_palette(core).args, "}\n")
}

jemalloc_530_print_arena :: proc "contextless" (core: ^Core, arena: u64, layout: ^Jemalloc_530_Layout) {
	bytes, ok := heap_read_new(core.io, arena, layout.arena_size)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read arena at 0x%llx\n", arena)
		return
	}
	defer util.free(raw_data(bytes))
	at := &layout.arena
	size := layout.ptr_size
	palette := heap_palette(core)
	color := palette.num

	heap_print(core, palette.args, "struct arena_s {\n")
	heap_print_values(core, color, "  ind = 0x%llx\n", u64(heap_load32(bytes, at.ind)))
	heap_print_values(core, color, "  nthreads: application allocation = 0x%llx\n", u64(heap_load32(bytes, 0)))
	heap_print_values(core, color, "  nthreads: internal metadata allocation = 0x%llx\n", u64(heap_load32(bytes, 4)))
	heap_print_values(core, color, "  binshard_next = 0x%llx\n", u64(heap_load32(bytes, 8)))
	heap_print_values(core, color, "  last_thd = 0x%llx\n", heap_load_word(bytes, at.last_thd, size))
	heap_print_values(core, color, "  stats = 0x%llx\n", arena + u64(at.stats))
	heap_print_values(core, color, "  tcache_ql = 0x%llx\n", arena + u64(at.tcache_ql))
	heap_print_values(core, color, "  cache_bin_array_descriptor_ql = 0x%llx\n", arena + u64(at.cache_bin_arr))
	heap_print_values(core, color, "  tcache_ql_mtx = 0x%llx\n", arena + u64(at.tcache_ql_mtx))
	heap_print_values(core, color, "  dss_prec = 0x%llx\n", u64(heap_load32(bytes, at.dss_prec)))
	heap_print_values(core, color, "  large = 0x%llx\n", arena + u64(at.large))
	heap_print_values(core, color, "  large_mtx = 0x%llx\n", arena + u64(at.large_mtx))
	heap_print_values(core, color, "  pa_shard = 0x%llx\n", arena + u64(at.pa_shard))
	heap_print_values(core, color, "  base = 0x%llx\n", heap_load_word(bytes, at.base, size))
	heap_print_values(core, color, "  create_time.ns = 0x%llx\n", heap_load64(bytes, at.base + u32(size)))
	heap_print_values(core, color, "  bins = 0x%llx\n", arena + u64(at.bins))
	heap_print(core, palette.args, "}\n")
}
