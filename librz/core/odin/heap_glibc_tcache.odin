// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The tcache of glibc: lists of freed chunks which belong to a thread.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
free_bin :: proc "c" (data: rawptr) {
	rz_heap_bin_free((^Glibc_Bin)(data))
}

@(private = "file")
append_entries :: proc "contextless" (
	io_handle: ^io.Io,
	bin: ^Glibc_Bin,
	first: u64,
	count: u16,
	layout: ^Glibc_Layout,
) -> bool {
	bin.fd = first - layout.header_size
	glibc_add_chunk_item(bin.chunks, bin.fd, 0, nil) or_return
	entry := first
	for _ in 1 ..< count {
		entry = glibc_next_tcache_entry(io_handle, entry, layout) or_return
		if entry == 0 {
			break
		}
		glibc_add_chunk_item(bin.chunks, entry - layout.header_size, 0, nil) or_return
	}
	return true
}

// Returns a list of ^Glibc_Bin for all bins of a tcache, or nil if a chunk is not mapped.
@(private = "file")
list_bins :: proc "contextless" (io_handle: ^io.Io, tcache: ^Glibc_Tcache, layout: ^Glibc_Layout) -> ^util.List {
	bins := util.rz_list_newf(free_bin)
	if bins == nil {
		return nil
	}
	for index in 0 ..< layout.tcache_bin_count {
		bin := new_zeroed(Glibc_Bin)
		if bin == nil {
			util.rz_list_free(bins)
			return nil
		}
		bin.type = util.rz_str_dup("Tcache")
		bin.bin_num = c.int(index)
		bin.chunks = util.rz_list_newf(glibc_free_chunk_item)
		util.rz_list_append(bins, bin)

		count := tcache.counts[index]
		entry := tcache.entries[index]
		if count == 0 || entry == 0 {
			continue
		}
		if !append_entries(io_handle, bin, entry, count, layout) {
			util.rz_list_free(bins)
			return nil
		}
	}
	return bins
}

// Returns a list of ^Glibc_Bin for the tcache of the thread which uses the arena, or nil.
glibc_tcache_content :: proc "contextless" (
	core: ^Core,
	addr: u64,
	is_quiet: bool,
	layout: ^Glibc_Layout,
) -> ^util.List {
	if !glibc_uses_tcache(core) {
		if !is_quiet {
			cons.rz_cons_strcat(core.cons, "No tcache present in this version of libc\n")
		}
		return nil
	}
	main_arena: u64
	if !layout.has_tcache || !rz_heap_resolve_main_arena(core, &main_arena) {
		return nil
	}
	heap, ok := glibc_find_heap(core)
	if !ok {
		return nil
	}
	start := heap.start + 0x10
	if addr != main_arena {
		arena: Glibc_Arena
		if !glibc_load_arena(core, addr, &arena, layout) || arena.attached_threads == 0 {
			return nil
		}
		start = glibc_thread_heap(addr) + u64(layout.heap_info_size) + u64(layout.arena_size)
		start += layout.thread_heap_alignment
	}
	tcache: Glibc_Tcache
	if !glibc_read_tcache(core.io, start, &tcache, layout) {
		return nil
	}
	return list_bins(core.io, &tcache, layout)
}

@(export)
rz_heap_tcache_content :: proc "c" (core: ^Core, arena_base: u64) -> ^util.List {
	layout := glibc_target_layout(core)
	return glibc_tcache_content(core, arena_base, false, &layout)
}

// Prints the bins which are not empty and frees the list, which can be nil.
@(private = "file")
print_bins :: proc "contextless" (core: ^Core, bins: ^util.List, json: ^util.Pj, layout: ^Glibc_Layout) {
	if bins == nil {
		return
	}
	defer util.rz_list_free(bins)
	palette := heap_palette(core)
	for node := bins.head; node != nil; node = node.next {
		bin := (^Glibc_Bin)(node.val)
		if bin.chunks == nil || bin.chunks.length == 0 {
			continue
		}
		if json != nil {
			util.pj_o(json)
			util.pj_ks(json, "bin_type", "tcache")
			util.pj_kn(json, "bin_num", u64(bin.bin_num))
			util.pj_ka(json, "chunks")
			glibc_print_linked_chunks(core, bin.chunks, json, layout)
			util.pj_end(json)
			util.pj_end(json)
			continue
		}
		cons.rz_cons_strcat(core.cons, bin.type)
		cons.rz_cons_strcat(core.cons, "_bin[")
		heap_print_values(core, palette.num, "%02llu", u64(bin.bin_num))
		cons.rz_cons_strcat(core.cons, "]: Items:")
		heap_print_values(core, palette.num, "%2llu", u64(bin.chunks.length))
		cons.rz_cons_newline(core.cons)
		glibc_print_linked_chunks(core, bin.chunks, nil, layout)
	}
}

// Prints the tcache of the thread which uses the arena at addr, if it has one.
glibc_print_arena_tcache :: proc "contextless" (
	core: ^Core,
	addr, main_arena: u64,
	json: ^util.Pj,
	layout: ^Glibc_Layout,
) {
	bins := glibc_tcache_content(core, addr, json != nil, layout)
	if bins == nil {
		return
	}
	if json == nil {
		cons.rz_cons_strcat(
			core.cons,
			"Tcache bins in Main Arena @ " if addr == main_arena else "Tcache bins in Thread Arena @ ",
		)
		heap_print_values(core, heap_palette(core).offset, "0x%llx\n", addr)
	}
	print_bins(core, bins, json, layout)
}

// Returns 0 if the memory is not mapped.
@(private = "file")
read_word :: proc "contextless" (io_handle: ^io.Io, addr: u64, layout: ^Glibc_Layout) -> u64 {
	bytes: [8]u8
	io.rz_io_nread_at(io_handle, addr, raw_data(&bytes), len(bytes))
	return heap_load_word(bytes[:], 0, layout.ptr_size)
}

// Whether the map has the size of the first heap of a thread or a process.
@(private = "file")
can_have_tcache :: proc "contextless" (core: ^Core, mapped: ^debug.Debug_Map) -> bool {
	HEAP_SIZE :: 0x21000
	HEAP_SIZE_X86 :: 0x22000
	if mapped.size == HEAP_SIZE && mapped.perm == io.PERM_RW {
		return true
	}
	return mapped.size == HEAP_SIZE_X86 && util.rz_str_cmp(core.dbg.arch, "x86", -1) == 0
}

// Prints the tcache if addr is a pointer to one.
@(private = "file")
print_referenced_tcache :: proc "contextless" (
	core: ^Core,
	addr: u64,
	thread_number: int,
	layout: ^Glibc_Layout,
) -> bool {
	if core.dbg.maps == nil {
		return false
	}
	start := read_word(core.io, addr, layout)
	for node := core.dbg.maps.head; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		if start < mapped.addr || start > mapped.addr_end || !can_have_tcache(core, mapped) {
			continue
		}
		when ODIN_ARCH == .arm64 {
			// The pointer to the main arena is found too
			if glibc_is_arena(core, start, 0, layout) {
				return false
			}
		}
		tcache: Glibc_Tcache
		if !glibc_read_tcache(core.io, start, &tcache, layout) {
			continue
		}
		cons.rz_cons_printf(core.cons, "---------- Tcachebins for thread %d ----------", c.int(thread_number))
		cons.rz_cons_newline(core.cons)
		print_bins(core, list_bins(core.io, &tcache, layout), nil, layout)
		return true
	}
	return false
}

// Searches the memory of the thread for the pointer to its tcache.
// https://github.com/jart/cosmopolitan/blob/06839ab3017d86e87db3ec740a2b5e00d9fe9e11/libc/runtime/enable_tls.c
@(private = "file")
print_tcache_of_thread :: proc "contextless" (
	core: ^Core,
	thread: ^debug.Debug_Process,
	thread_number: int,
	layout: ^Glibc_Layout,
) -> bool {
	if thread.tls == 0 {
		return false
	}
	word := u64(layout.ptr_size)
	when ODIN_ARCH == .amd64 {
		thread_vector := read_word(core.io, thread.tls + word, layout)
		start := read_word(core.io, thread_vector + 2 * word, layout)
	} else when ODIN_ARCH == .arm64 {
		start := thread.tls + 2 * word
	} else {
		return false
	}
	WORD_COUNT :: 0x20
	if start > max(u64) - WORD_COUNT * word {
		return false
	}
	for index in 0 ..= u64(WORD_COUNT) {
		if print_referenced_tcache(core, start + index * word, thread_number, layout) {
			return true
		}
	}
	return false
}

@(private = "file")
print_tcache_of_threads :: proc "contextless" (core: ^Core, threads: ^util.List, layout: ^Glibc_Layout) {
	dbg := core.dbg
	number := 1
	for node := threads.head; node != nil; node = node.next {
		thread := (^debug.Debug_Process)(node.val)
		if thread.tls == 0 {
			thread.tls = debug.rz_debug_get_tls(dbg, thread.pid)
		}
		if !print_tcache_of_thread(core, thread, number, layout) {
			// The thread list can be out of date
			current := debug.rz_debug_native_threads(dbg, dbg.pid)
			if updated := debug.rz_debug_get_thread(current, thread.pid); updated != nil {
				print_tcache_of_thread(core, updated, number, layout)
			}
			util.rz_list_free(current)
		}
		number += 1
	}
}

// Prints the tcache of every thread. Without a debugger only the one of the main thread is known.
glibc_print_all_tcaches :: proc "contextless" (core: ^Core, main_arena: u64, layout: ^Glibc_Layout) {
	when !debug.DEBUGGER {
		return
	} else {
		if config.rz_config_get_b(core.config, "cfg.debug") && core.dbg.threads != nil {
			print_tcache_of_threads(core, core.dbg.threads, layout)
			return
		}
		print_bins(core, glibc_tcache_content(core, main_arena, false, layout), nil, layout)
	}
}
