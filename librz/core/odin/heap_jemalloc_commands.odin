// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dmhj for the heap of jemalloc.
package rz_core

import "core:c"
import util "rz:util/odin"

// An optional address of a structure of jemalloc.
@(private = "file")
Heap_Argument :: struct {
	is_given: bool,
	addr:     u64,
}

// Logs an error if the argument is given but invalid.
@(private = "file")
heap_argument :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	index: c.int,
	description: cstring,
) -> (argument: Heap_Argument, ok: bool) {
	if argc <= index || util.str_is_empty(argv[index]) {
		return {}, true
	}
	if util.rz_num_is_valid_input(core.num, argv[index]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid %s '%s'\n", description, argv[index])
		return
	}
	return {true, util.rz_num_math_ut64(core.num, argv[index])}, true
}

// Without an address, the symbols of a process or a core dump lead to the heap.
@(private = "file")
has_heap :: proc "contextless" (core: ^Core, argument: Heap_Argument) -> bool {
	return argument.is_given || bool(rz_core_is_core_dump(core)) || has_process(core)
}

// dmhja
@(export)
rz_cmd_debug_heap_jemalloc_a_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arena, ok := heap_argument(core, argc, argv, 1, "arena address")
	if !ok || !has_heap(core, arena) {
		return .Error
	}
	return rz_heap_jemalloc_cmd_a(core, c.bool(arena.is_given), arena.addr)
}

// dmhjb
@(export)
rz_cmd_debug_heap_jemalloc_b_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc < 2 || util.str_is_empty(argv[1]) {
		if !has_heap(core, {}) {
			return .Error
		}
		return rz_heap_jemalloc_cmd_b(core, false, 0, false, 0)
	}
	// An arena needs the information about its bins
	if argc < 3 || util.str_is_empty(argv[2]) {
		return .Error
	}
	arena, ok := heap_argument(core, argc, argv, 1, "arena address")
	if !ok {
		return .Error
	}
	bin_info: Heap_Argument
	bin_info, ok = heap_argument(core, argc, argv, 2, "bin info address")
	if !ok {
		return .Error
	}
	return rz_heap_jemalloc_cmd_b(core, true, arena.addr, true, bin_info.addr)
}

// dmhjc
@(export)
rz_cmd_debug_heap_jemalloc_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arena, ok := heap_argument(core, argc, argv, 1, "arena address")
	if !ok || !has_heap(core, arena) {
		return .Error
	}
	return rz_heap_jemalloc_cmd_c(core, c.bool(arena.is_given), arena.addr)
}

// dmhje
@(export)
rz_cmd_debug_heap_jemalloc_e_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	allocation, ok := heap_argument(core, argc, argv, 1, "address")
	if !ok || !has_heap(core, allocation) {
		return .Error
	}
	return rz_heap_jemalloc_cmd_e(core, c.bool(allocation.is_given), allocation.addr)
}

// dmhjei
@(export)
rz_cmd_debug_heap_jemalloc_ei_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	extent, ok := heap_argument(core, argc, argv, 1, "extent address")
	if !ok || !extent.is_given {
		return .Error
	}
	return rz_heap_jemalloc_cmd_ei(core, true, extent.addr)
}
