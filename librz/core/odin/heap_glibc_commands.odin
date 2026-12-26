// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of `dmhg`, which show the heaps of glibc.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_init :: proc(state: ^Command_Output, mode: Output_Mode, core: ^Core) -> c.bool ---
	rz_cmd_state_output_print :: proc(state: ^Command_Output, console: ^cons.Cons) ---
	rz_cmd_state_output_fini :: proc(state: ^Command_Output) ---
}

// The arena on which a command works
@(private = "file")
Selected_Arena :: struct {
	addr:       u64,
	main_arena: u64,
	arena:      Glibc_Arena,
	layout:     Glibc_Layout,
}

@(private = "file")
Selection_Result :: enum u8 {
	Ok,
	// The heap can not be found or read. The reason was logged.
	Unavailable,
	Not_An_Arena,
}

// Resolves the main arena before the address is known.
@(private = "file")
start_selection :: proc "contextless" (core: ^Core) -> (selected: Selected_Arena, ok: bool) {
	selected.layout = glibc_target_layout(core)
	if !rz_heap_resolve_main_arena(core, &selected.main_arena) {
		return selected, false
	}
	selected.addr = selected.main_arena
	return selected, true
}

@(private = "file")
load_selection :: proc "contextless" (core: ^Core, selected: ^Selected_Arena) -> Selection_Result {
	if !glibc_is_arena(core, selected.main_arena, selected.addr, &selected.layout) {
		return .Not_An_Arena
	}
	if !glibc_load_arena(core, selected.addr, &selected.arena, &selected.layout) {
		return .Unavailable
	}
	return .Ok
}

// Selects the arena of the optional argument, by default the main one.
@(private = "file")
select_by_argument :: proc "contextless" (
	core: ^Core,
	arguments: []cstring,
) -> (
	selected: Selected_Arena,
	result: Selection_Result,
) {
	ok: bool
	selected, ok = start_selection(core)
	if !ok {
		return selected, .Unavailable
	}
	if len(arguments) == 2 {
		selected.addr = util.rz_num_get(nil, arguments[1])
	}
	result = load_selection(core, &selected)
	return
}

// Selects the arena at the temporary seek of `@`, by default the main one.
@(private = "file")
seek_or_main_arena :: proc "contextless" (core: ^Core, main_arena: u64) -> u64 {
	return core.offset if core.offset != core.prompt_offset else main_arena
}

// The number of a bin and the arena in `<number>[:<arena>]`. Consecutive separators count as one.
@(private = "file")
Bin_Argument :: struct {
	// Owned
	number: cstring,
	arena:  u64,
}

@(private = "file")
parse_bin_argument :: proc "contextless" (text: cstring) -> (argument: Bin_Argument, ok: bool) {
	argument.number = util.rz_str_dup(text)
	if argument.number == nil {
		return argument, false
	}
	bytes := ([^]u8)(argument.number)
	index := 0
	for bytes[index] == ':' {
		index += 1
	}
	for bytes[index] != 0 && bytes[index] != ':' {
		index += 1
	}
	if bytes[index] == 0 {
		return argument, true
	}
	bytes[index] = 0
	index += 1
	for bytes[index] == ':' {
		index += 1
	}
	arena := bytes[index:]
	for length := 0; arena[length] != 0; length += 1 {
		if arena[length] == ':' {
			arena[length] = 0
			break
		}
	}
	argument.arena = util.rz_num_get(nil, cstring(arena))
	return argument, true
}

// Selects the arena for a command with a bin as optional argument. The caller frees the number.
@(private = "file")
select_by_bin :: proc "contextless" (
	core: ^Core,
	arguments: []cstring,
) -> (
	selected: Selected_Arena,
	number: cstring,
	result: Selection_Result,
) {
	ok: bool
	selected, ok = start_selection(core)
	if !ok {
		return selected, nil, .Unavailable
	}
	if len(arguments) < 2 || util.str_is_empty(arguments[1]) {
		selected.addr = seek_or_main_arena(core, selected.main_arena)
	} else {
		argument, is_parsed := parse_bin_argument(arguments[1])
		if !is_parsed {
			return selected, nil, .Unavailable
		}
		number = argument.number
		if argument.arena != 0 {
			selected.addr = argument.arena
		}
	}
	result = load_selection(core, &selected)
	return
}

@(private = "file")
print_error :: proc "contextless" (core: ^Core, message: cstring) {
	heap_print(core, heap_palette(core).invalid, message)
}

@(export)
rz_cmd_arena_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	layout := glibc_target_layout(core)
	main_arena: u64
	arena: Glibc_Arena
	if !rz_heap_resolve_main_arena(core, &main_arena) || !glibc_load_arena(core, main_arena, &arena, &layout) {
		return .Error
	}
	list := glibc_list_arenas(core, main_arena, &layout)
	if list == nil {
		return .Ok
	}
	defer util.rz_list_free(list)
	color := heap_palette(core).offset
	console := core.cons
	for node := list.head; node != nil; node = node.next {
		item := (^Glibc_Arena_Item)(node.val)
		cons.rz_cons_strcat(console, "Main arena  (addr=" if node == list.head else "Thread arena(addr=")
		heap_print_values(core, color, "0x%llx", item.addr)
		cons.rz_cons_strcat(console, ", lastRemainder=")
		heap_print_values(core, color, "0x%llx", item.arena.last_remainder)
		cons.rz_cons_strcat(console, ", top=")
		heap_print_values(core, color, "0x%llx", item.arena.top)
		cons.rz_cons_strcat(console, ", next=")
		heap_print_values(core, color, "0x%llx", item.arena.next)
		cons.rz_cons_strcat(console, ")\n" if item.arena.attached_threads != 0 else ", free)\n")
	}
	return .Ok
}

@(private = "file")
print_chunk_lines :: proc "contextless" (
	core: ^Core,
	selected: ^Selected_Arena,
	heap: Heap_Range,
	chunks: ^util.List,
	is_long: bool,
) {
	palette := heap_palette(core)
	layout := &selected.layout
	for node := chunks.head; node != nil; node = node.next {
		item := (^Glibc_Chunk_Item)(node.val)
		glibc_print_chunk(core, item.addr, item.status, layout)
		cons.rz_cons_newline(core.cons)
		if is_long {
			glibc_print_chunk_preview(core, item.addr, layout)
		}
	}
	glibc_print_chunk(core, selected.arena.top, "free", layout)
	heap_print(core, palette.invalid, "[top]")
	cons.rz_cons_strcat(core.cons, "[brk_start: ")
	heap_print_values(core, palette.offset, "0x%llx", heap.start)
	cons.rz_cons_strcat(core.cons, ", brk_end: ")
	heap_print_values(core, palette.offset, "0x%llx", heap.end)
	cons.rz_cons_strcat(core.cons, "]")
}

@(private = "file")
print_chunks_json :: proc "contextless" (json: ^util.Pj, chunks: ^util.List, top: u64, heap: Heap_Range) {
	util.pj_o(json)
	util.pj_ka(json, "chunks")
	for node := chunks.head; node != nil; node = node.next {
		item := (^Glibc_Chunk_Item)(node.val)
		util.pj_o(json)
		util.pj_kn(json, "addr", item.addr)
		util.pj_kn(json, "size", item.size)
		util.pj_ks(json, "status", item.status)
		util.pj_end(json)
	}
	util.pj_end(json)
	util.pj_kn(json, "top", top)
	util.pj_kn(json, "brk", heap.start)
	util.pj_kn(json, "end", heap.end)
	util.pj_end(json)
}

@(private = "file")
print_chunks :: proc "contextless" (
	core: ^Core,
	arguments: []cstring,
	mode: Output_Mode,
	json: ^util.Pj,
) -> Command_Status {
	selected, result := select_by_argument(core, arguments)
	if result != .Ok {
		if result == .Not_An_Arena {
			print_error(core, "This address is not a valid arena\n")
		}
		return .Error
	}
	heap: Heap_Range
	if selected.addr == selected.main_arena {
		ok: bool
		heap, ok = glibc_find_heap(core)
		if !ok {
			return .Error
		}
	} else {
		heap.start = glibc_thread_heap(selected.addr)
		heap.end = heap.start + selected.arena.system_mem
	}

	is_quiet := mode == .Json
	chunks, _ := glibc_list_chunks(
		core,
		&selected.arena,
		selected.main_arena,
		selected.addr,
		is_quiet,
		&selected.layout,
	)
	if chunks == nil {
		return .Error
	}
	defer util.rz_list_free(chunks)
	#partial switch mode {
	case .Standard, .Long:
		cons.rz_cons_strcat(core.cons, "Arena @ ")
		heap_print_values(core, heap_palette(core).offset, "0x%llx", selected.addr)
		cons.rz_cons_newline(core.cons)
		print_chunk_lines(core, &selected, heap, chunks, mode == .Long)
	case .Json:
		print_chunks_json(json, chunks, selected.arena.top, heap)
	case .Long_Json:
		if !glibc_print_chunk_graph(core, chunks, selected.arena.top) {
			return .Error
		}
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

@(export)
rz_cmd_heap_chunks_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	json := state.d.pj if state.mode == .Json else nil
	return print_chunks(core, argv[:argc], state.mode, json)
}

@(export)
rz_cmd_heap_chunks_graph_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	// This mode stands for the graph
	state: Command_Output
	if !rz_cmd_state_output_init(&state, .Long_Json, core) {
		return .Error
	}
	status := print_chunks(core, argv[:argc], .Long_Json, nil)
	rz_cmd_state_output_print(&state, core.cons)
	rz_cmd_state_output_fini(&state)
	return status
}

@(export)
rz_cmd_main_arena_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	selected, result := select_by_argument(core, argv[:argc])
	if result != .Ok {
		if result == .Not_An_Arena {
			glibc_log_error("core: This address is not a valid arena\n")
		}
		return .Error
	}
	if state.mode == .Json {
		glibc_print_arena_json(state.d.pj, selected.addr, &selected.arena, &selected.layout)
	} else {
		glibc_print_arena(core, selected.addr, &selected.arena, &selected.layout)
	}
	return .Ok
}

@(export)
rz_cmd_heap_chunk_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	main_arena: u64
	if !rz_heap_resolve_main_arena(core, &main_arena) {
		return .Error
	}
	layout := glibc_target_layout(core)
	glibc_print_chunk_details(core, core.offset, &layout)
	return .Ok
}

@(export)
rz_cmd_heap_info_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	selected, result := select_by_argument(core, argv[:argc])
	if result != .Ok {
		if result == .Not_An_Arena {
			print_error(core, "This address is not a valid arena\n")
		}
		return .Error
	}
	if selected.addr == selected.main_arena {
		print_error(core, "main_arena does not have an instance of malloc_info\n")
	} else if !glibc_is_arena(core, selected.addr, selected.main_arena, &selected.layout) {
		// The ring of arenas does not lead back to the main one
		print_error(core, "This address is not part of the arenas\n")
	} else {
		glibc_print_heap_infos(core, selected.addr, selected.arena.top, &selected.layout)
	}
	return .Ok
}

@(export)
rz_cmd_heap_tcache_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	selected, ok := start_selection(core)
	if !ok {
		return .Error
	}
	if !glibc_uses_tcache(core) {
		cons.rz_cons_strcat(core.cons, "No tcache present in this version of libc\n")
		return .Error
	}
	glibc_print_all_tcaches(core, selected.main_arena, &selected.layout)
	return .Ok
}

@(export)
rz_cmd_heap_bins_list_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	selected, number, result := select_by_bin(core, argv[:argc])
	defer util.free(rawptr(number))
	if result != .Ok {
		if result == .Not_An_Arena {
			glibc_log_error("core: This address is not part of the arenas\n")
		}
		return .Error
	}
	style := Glibc_Bin_Style {
		is_graph = state.mode == .Graph,
		json     = state.d.pj if state.mode == .Json else nil,
	}
	ok := glibc_print_bin_lists(core, selected.addr, &selected.arena, number, style, &selected.layout)
	return .Ok if ok else .Error
}

@(export)
rz_cmd_heap_fastbins_print_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	selected, number, result := select_by_bin(core, argv[:argc])
	defer util.free(rawptr(number))
	if result != .Ok {
		if result == .Not_An_Arena {
			print_error(core, "This address is not part of the arenas\n")
		}
		return .Error
	}
	glibc_print_fast_bins(core, selected.addr, &selected.arena, number, nil, &selected.layout)
	return .Ok
}

// Prints the bins whose type is the text, or all of them for anything else.
@(private = "file")
print_bins_of_type :: proc "contextless" (
	core: ^Core,
	selected: ^Selected_Arena,
	type: cstring,
	json: ^util.Pj,
) {
	is_tcache := type != nil && type == "tcache"
	is_fast := type != nil && type == "fast"
	group: Glibc_Bin_Group
	has_group := true
	switch {
	case type == nil:
		has_group = false
	case type == "unsorted":
		group = .Unsorted
	case type == "small":
		group = .Small
	case type == "large":
		group = .Large
	case:
		has_group = false
	}
	is_any := !is_tcache && !is_fast && !has_group

	layout := &selected.layout
	if is_any || is_tcache {
		glibc_print_arena_tcache(core, selected.addr, selected.main_arena, json, layout)
		cons.rz_cons_newline(core.cons)
	}
	if is_any || is_fast {
		glibc_print_fast_bins(core, selected.addr, &selected.arena, nil, json, layout)
		cons.rz_cons_newline(core.cons)
	}
	for candidate in Glibc_Bin_Group {
		if is_any || (has_group && candidate == group) {
			glibc_print_bin_group(core, candidate, selected.addr, &selected.arena, json, layout)
			cons.rz_cons_newline(core.cons)
		}
	}
}

@(export)
rz_cmd_heap_arena_bins_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	selected, ok := start_selection(core)
	if !ok {
		return .Error
	}
	selected.addr = seek_or_main_arena(core, selected.main_arena)
	switch load_selection(core, &selected) {
	case .Ok:
	case .Not_An_Arena:
		print_error(core, "This address is not part of the arenas\n")
		return .Error
	case .Unavailable:
		return .Error
	}

	type := argv[1] if argc == 2 else nil
	if mode != .Json {
		print_bins_of_type(core, &selected, type, nil)
		return .Ok
	}
	json := util.pj_new()
	if json == nil {
		return .Ok
	}
	defer util.pj_free(json)
	util.pj_o(json)
	util.pj_ka(json, "bins")
	print_bins_of_type(core, &selected, type, json)
	util.pj_end(json)
	util.pj_end(json)
	cons.rz_cons_println(core.cons, cstring(util.pj_string(json)))
	return .Ok
}
