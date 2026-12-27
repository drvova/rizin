// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the version of glibc and its arenas in a process, a core dump or a mapped dump.
package rz_core

import "core:c"
import "core:c/libc"
import "core:math"
import "core:mem"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
DEFAULT_VERSION :: 231

// The memory of the first heap, which grows with brk().
Heap_Range :: struct {
	start: u64,
	end:   u64,
}

@(private = "file")
target_ptr_size :: proc "contextless" (core: ^Core) -> u8 {
	// asm.bits is the size of the instructions, which is 16 for the Thumb code of a 32-bit
	// process.
	bits := arch.rz_asm_get_bits(core.rasm)
	if bits == 0 {
		return 8 if core.dbg.bits & debug.BITS_64 != 0 else 4
	}
	return 8 if bits > 32 else 4
}

@(private = "file")
glibc_banner :: proc "contextless" (core: ^Core, path: cstring) -> (banner: cstring) {
	opened, ok := heap_open_file(core, path)
	if !ok {
		return nil
	}
	defer heap_close_file(core, opened)
	if opened.file.o == nil {
		return nil
	}
	sections := binary.rz_bin_object_get_sections(opened.file.o)
	defer util.rz_pvector_free(sections)
	for section in binary.elements(sections, binary.Bin_Section) {
		if !util.rz_str_startswith(section.name, ".rodata") {
			continue
		}
		// The size comes from the file
		if section.size > util.rz_buf_size(opened.file.buf) {
			return nil
		}
		text := ([^]u8)(util.calloc(1, c.size_t(section.size) + 1))
		if text == nil {
			return nil
		}
		defer util.free(text)
		if util.rz_buf_read_at(opened.file.buf, section.paddr, text, section.size) != i64(section.size) {
			return nil
		}
		LIBRARY_NAME :: "GNU C Library"
		start := util.rz_mem_mem(text, c.int(section.size), raw_data(string(LIBRARY_NAME)), len(LIBRARY_NAME))
		return util.rz_str_dup(cstring(start))
	}
	return nil
}

// Returns the version of glibc as number like 2.31, or 0. The banner, which can be nil, is used
// instead of the file.
@(export)
rz_get_glibc_version :: proc "c" (core: ^Core, libc_path: cstring, banner_start: cstring) -> f64 {
	banner := banner_start
	owned: cstring
	if banner == nil {
		owned = glibc_banner(core, libc_path)
		if owned == nil {
			return 0
		}
		banner = owned
	}
	defer util.free(rawptr(owned))

	regex := util.rz_regex_new(
		"release version (\\d.\\d\\d)",
		util.REGEX_EXTENDED | util.REGEX_CASELESS,
		0,
		nil,
	)
	if regex == nil {
		return 0
	}
	defer util.rz_regex_free(regex)
	matches := util.rz_regex_match_first(regex, banner, util.REGEX_ZERO_TERMINATED, 0, 0)
	defer util.rz_pvector_free(matches)
	groups := binary.elements(matches, util.Regex_Match)
	if len(groups) < 2 || groups[1] == nil {
		return 0
	}
	text := util.rz_str_ndup(([^]u8)(banner)[groups[1].start:], int(groups[1].length))
	if text == nil {
		return 0
	}
	defer util.free(rawptr(text))
	version := f64(libc.strtod(text, nil))
	if version != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"libc version %.2f identified from .rodata banner\n",
			version,
		)
	}
	return version
}

// Returns three digits, or false for anything but a version 2.
@(private = "file")
version_digits :: proc "contextless" (version: f64) -> (digits: c.int, ok: bool) {
	if version >= 2 && version < 3 {
		return c.int(math.round(version * 100)), true
	}
	return 0, false
}

@(private = "file")
find_library_file :: proc "contextless" (core: ^Core) -> cstring {
	debug.rz_debug_map_sync(core.dbg)
	if core.dbg.maps == nil {
		return nil
	}
	for node := core.dbg.maps.head; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		if mapped.name == nil {
			continue
		}
		// The program itself can have such a name
		is_program :=
			core.bin != nil &&
			core.bin.file != nil &&
			util.rz_str_startswith(core.bin.file, mapped.name)
		if is_program {
			continue
		}
		if util.rz_str_casestr(mapped.name, "libc.") != nil || util.rz_str_casestr(mapped.name, "libc-") != nil {
			return mapped.file
		}
	}
	return nil
}

// Returns the layout of the structures of the target. The version comes from the configuration
// or from the library which is mapped in the process.
glibc_target_layout :: proc "contextless" (core: ^Core) -> Glibc_Layout {
	configured := config.rz_config_get(core.config, "dbg.glibc.version")
	found: f64
	if configured != nil && configured != "auto" {
		found = f64(libc.strtod(configured, nil))
	} else if !core.dbg.is_glibc_resolved && config.rz_config_get_b(core.config, "cfg.debug") {
		if file := find_library_file(core); file != nil {
			found = rz_get_glibc_version(core, file, nil)
		}
	}
	if digits, ok := version_digits(found); ok {
		core.dbg.glibc_version = digits
		core.dbg.is_glibc_resolved = true
	}
	version := int(core.dbg.glibc_version)
	return glibc_layout(
		version if version > 0 else DEFAULT_VERSION,
		target_ptr_size(core),
		bool(config.rz_config_get_b(core.config, "cfg.bigendian")),
	)
}

@(private = "file")
is_library_name :: proc "contextless" (name: cstring) -> bool {
	return name != nil && (util.strstr(name, "/libc-") != nil || util.strstr(name, "/libc.") != nil)
}

@(private = "file")
find_symbol :: proc "contextless" (core: ^Core, path, name: cstring) -> (address: u64, ok: bool) {
	found: bool
	address, _, found = heap_symbol_address(core, path, name)
	return address, found && address != max(u64)
}

// Finds the address of the main arena in the code of mallopt(), which locks it:
//     mov edx, 1
//     (lock) cmpxchg dword [<address>], edx
@(private = "file")
main_arena_of_mallopt :: proc "contextless" (io_handle: ^io.Io, addr: u64) -> (arena: u64, ok: bool) {
	@(static, rodata)
	move := [?]u8{0xba, 0x01, 0x00, 0x00, 0x00}
	@(static, rodata)
	exchange := [?]u8{0x0f, 0xb1, 0x15}
	LOCK_PREFIX :: 0xf0

	code: [200]u8
	heap_read(io_handle, addr, code[:])
	found := util.rz_mem_mem(raw_data(&code), len(code), raw_data(&move), len(move))
	if found == nil {
		return 0, false
	}
	index := mem.ptr_sub(found, raw_data(&code))
	if len(code) - index < len(move) + 1 + len(exchange) + size_of(u32) {
		return 0, false
	}
	index += len(move)
	if code[index] == LOCK_PREFIX {
		index += 1
	}
	if mem.compare(code[index:][:len(exchange)], exchange[:]) != 0 {
		return 0, false
	}
	index += len(exchange)
	next_instruction := addr + u64(index) + size_of(u32)
	return next_instruction + u64(heap_load32(code[:], u32(index))), true
}

@(private = "file")
main_arena_of_library :: proc "contextless" (core: ^Core, mapped: ^debug.Debug_Map) -> (arena: u64, ok: bool) {
	if !util.precondition(mapped.addr != max(u64)) {
		return 0, false
	}
	path := mapped.name
	if !util.rz_file_exists(path) {
		return 0, false
	}
	if offset, found := find_symbol(core, path, "main_arena"); found {
		return mapped.addr + offset, true
	}
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil || object.info == nil {
		return 0, false
	}
	info := object.info
	if info.arch == nil || info.arch != "x86" || info.bits != 64 {
		return 0, false
	}
	// Assumes that the first segment has the address 0
	offset := find_symbol(core, path, "mallopt") or_return
	return main_arena_of_mallopt(core.io, mapped.addr + offset)
}

@(private = "file")
main_arena_of_dumped_library :: proc "contextless" (core: ^Core, mapped: ^io.Map) -> (arena: u64, ok: bool) {
	if !util.precondition(mapped.interval.addr != max(u64)) {
		return 0, false
	}
	path := rz_core_io_map_file_path_or_relative(mapped)
	if path == nil || !util.rz_file_exists(path) {
		return 0, false
	}
	offset := find_symbol(core, path, "main_arena") or_return
	return mapped.interval.addr + offset, true
}

// Returns whether the map is a segment without a file: its name is LOAD and a number.
@(private = "file")
is_anonymous_segment :: proc "contextless" (mapped: ^io.Map) -> bool {
	name := rz_core_io_map_strip_prefix(mapped)
	if name == nil || !util.rz_str_startswith(name, "LOAD") {
		return false
	}
	digits := ([^]u8)(name)[len("LOAD"):]
	if digits[0] == 0 {
		return false
	}
	for index := 0; digits[index] != 0; index += 1 {
		if digits[index] < '0' || digits[index] > '9' {
			return false
		}
	}
	return true
}

// A core dump has no names for the memory of brk(). It starts behind the data of the program,
// while all other mappings are at much higher addresses, see brk(2). So it is the first segment
// without a file behind the last one of the program.
@(private = "file")
find_heap_of_core_dump :: proc "contextless" (core: ^Core) -> (heap: Heap_Range, ok: bool) {
	maps := binary.elements(io.rz_io_maps(core.io), io.Map)
	program: cstring
	lowest := max(u64)
	for mapped in maps {
		path := rz_core_io_map_file_path_or_relative(mapped)
		if path != nil && mapped.interval.addr < lowest {
			lowest = mapped.interval.addr
			program = path
		}
	}
	if program == nil {
		return {}, false
	}

	program_end: u64
	for mapped in maps {
		path := rz_core_io_map_file_path_or_relative(mapped)
		if path != nil && path == program {
			program_end = max(program_end, mapped.interval.addr + mapped.interval.size)
		}
	}
	for mapped in maps {
		if mapped.interval.addr > program_end && is_anonymous_segment(mapped) {
			return {mapped.interval.addr, mapped.interval.addr + mapped.interval.size}, true
		}
	}
	return {}, false
}

glibc_find_heap :: proc "contextless" (core: ^Core) -> (heap: Heap_Range, ok: bool) {
	HEAP_NAME :: "[heap]"
	if config.rz_config_get_b(core.config, "cfg.debug") {
		debug.rz_debug_map_sync(core.dbg)
		if core.dbg.maps == nil {
			return {}, false
		}
		for node := core.dbg.maps.head; node != nil; node = node.next {
			mapped := (^debug.Debug_Map)(node.val)
			if mapped.name != nil && util.strstr(mapped.name, HEAP_NAME) != nil {
				return {mapped.addr, mapped.addr_end}, true
			}
		}
		return {}, false
	}
	for mapped in binary.elements(io.rz_io_maps(core.io), io.Map) {
		if mapped.name != nil && util.strstr(mapped.name, HEAP_NAME) != nil {
			return {mapped.interval.addr, mapped.interval.addr + mapped.interval.size}, true
		}
	}
	return find_heap_of_core_dump(core)
}

// The lowest address of a chunk which is accepted in the double linked list of a bin.
glibc_first_chunk_limit :: proc "contextless" (core: ^Core, heap: Heap_Range) -> u64 {
	limit := heap.start >> 12 << 12
	if glibc_uses_tcache(core) {
		limit += glibc_first_chunk_offset(core)
	}
	return limit
}

glibc_uses_tcache :: proc "contextless" (core: ^Core) -> bool {
	return heap_config_int(core, "dbg.glibc.tcache") != 0
}

// The distance from the chunk of the tcache to the first one behind it, or its lower limit.
glibc_first_chunk_offset :: proc "contextless" (core: ^Core) -> u64 {
	return u64(i64(heap_config_int(core, "dbg.glibc.fc_offset")))
}

// Where the main arena can be, and its address if a symbol is known.
@(private = "file")
Library_Data :: struct {
	start:      u64,
	end:        u64,
	arena:      u64,
	has_symbol: bool,
}

@(private = "file")
find_data_of_process :: proc "contextless" (core: ^Core) -> (data: Library_Data) {
	data.start = max(u64)
	debug.rz_debug_map_sync(core.dbg)
	if core.dbg.maps == nil {
		return
	}
	is_first := true
	for node := core.dbg.maps.head; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		if !is_library_name(mapped.name) {
			continue
		}
		if is_first {
			is_first = false
			data.arena, data.has_symbol = main_arena_of_library(core, mapped)
		}
		if mapped.perm == io.PERM_RW {
			data.start = mapped.addr
			data.end = mapped.addr_end
			return
		}
	}
	return
}

@(private = "file")
find_data_of_dump :: proc "contextless" (core: ^Core, is_core_dump: bool) -> (data: Library_Data) {
	data.start = max(u64)
	is_first := true
	for mapped in binary.elements(io.rz_io_maps(core.io), io.Map) {
		end := mapped.interval.addr + mapped.interval.size
		if mapped.name != nil && util.strstr(mapped.name, "arena") != nil {
			data.start = mapped.interval.addr
			data.end = end
			return
		}
		if !is_core_dump || !is_library_name(mapped.name) {
			continue
		}
		if is_first {
			is_first = false
			data.arena, data.has_symbol = main_arena_of_dumped_library(core, mapped)
		}
		data.start = min(data.start, mapped.interval.addr)
		data.end = max(data.end, end)
	}
	return
}

// Outside of the debugger only the configuration knows whether there is a tcache.
@(private = "file")
detect_tcache :: proc "contextless" (core: ^Core, is_debugged: bool, layout: ^Glibc_Layout) -> bool {
	if is_debugged {
		return layout.has_tcache
	}
	value := heap_config_int(core, "dbg.glibc.tcache")
	util.rz_log(#procedure, #file, #line, .Warn, nil, "core: dbg.glibc.tcache has been set to %i\n", value)
	return value != 0
}

@(private = "file")
log_warning :: proc "contextless" (message: cstring) {
	util.rz_log(#procedure, #file, #line, .Warn, nil, "%s", message)
}

log_error_message :: proc "contextless" (message: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
}

// Finds the main arena and updates `dbg.glibc.tcache`.
@(export)
rz_heap_resolve_main_arena :: proc "c" (core: ^Core, m_arena: ^u64) -> c.bool {
	if !util.precondition(core != nil && core.dbg != nil && core.dbg.maps != nil) {
		return false
	}
	is_debugged := bool(config.rz_config_get_b(core.config, "cfg.debug"))
	layout := glibc_target_layout(core)
	config.rz_config_set_i(core.config, "dbg.glibc.tcache", u64(detect_tcache(core, is_debugged, &layout)))

	data := find_data_of_process(core) if is_debugged else find_data_of_dump(core, bool(rz_core_is_core_dump(core)))
	if data.start == max(u64) || data.end == 0 {
		if is_debugged {
			log_warning("core: Can't find glibc mapped in memory (see dm)\n")
		} else {
			log_warning("core: Can't find arena mapped in memory (see om)\n")
		}
		return false
	}
	heap, has_heap := glibc_find_heap(core)
	if !has_heap {
		log_error_message("core: no heap section\n")
		return false
	}
	if data.has_symbol {
		m_arena^ = data.arena
		core.dbg.main_arena_resolved = true
		return true
	}

	arena: Glibc_Arena
	for addr := data.start; addr < data.end; addr += u64(layout.ptr_size) {
		glibc_read_arena(core.io, addr, &arena, &layout)
		if arena.top > heap.start && arena.top < heap.end && arena.system_mem == heap.end - heap.start {
			m_arena^ = addr
			if is_debugged {
				core.dbg.main_arena_resolved = true
			}
			return true
		}
	}
	log_warning("core: Can't find main_arena in mapped memory\n")
	return false
}

// Reads an arena. With a tcache an arena without a next one is rejected.
glibc_load_arena :: proc "contextless" (
	core: ^Core,
	addr: u64,
	arena: ^Glibc_Arena,
	layout: ^Glibc_Layout,
) -> bool {
	glibc_read_arena(core.io, addr, arena, layout) or_return
	return !glibc_uses_tcache(core) || arena.next != 0
}

@(export)
rz_heap_update_main_arena :: proc "c" (core: ^Core, m_arena: u64, main_arena: ^Glibc_Arena) -> c.bool {
	if !util.precondition(core != nil && main_arena != nil) {
		return false
	}
	layout := glibc_target_layout(core)
	return c.bool(glibc_load_arena(core, m_arena, main_arena, &layout))
}

// Returns whether addr is in the ring of arenas of the main one. An addr of 0 is found if the
// ring is closed.
glibc_is_arena :: proc "contextless" (core: ^Core, main_arena, addr: u64, layout: ^Glibc_Layout) -> bool {
	if main_arena == addr {
		return true
	}
	// A damaged ring may not lead back to the main arena
	seen := util.rz_set_u_new()
	if seen == nil {
		return false
	}
	defer util.rz_set_u_free(seen)
	arena: Glibc_Arena
	current := main_arena
	for !util.rz_set_u_contains(seen, current) {
		if !glibc_load_arena(core, current, &arena, layout) {
			return false
		}
		util.rz_set_u_add(seen, current)
		current = arena.next
		if current == addr {
			return true
		}
		if current == max(u64) || current == main_arena {
			return addr == 0
		}
	}
	return false
}

@(private = "file")
free_arena_item :: proc "c" (data: rawptr) {
	item := (^Glibc_Arena_Item)(data)
	util.free(item.arena)
	util.free(rawptr(item.type))
	util.free(item)
}

@(private = "file")
append_arena :: proc "contextless" (
	core: ^Core,
	list: ^util.List,
	addr: u64,
	type: cstring,
	layout: ^Glibc_Layout,
) -> (
	next: u64,
	ok: bool,
) {
	arena := new_zeroed(Glibc_Arena)
	item := new_zeroed(Glibc_Arena_Item)
	if arena == nil || item == nil || !glibc_load_arena(core, addr, arena, layout) {
		util.free(arena)
		util.free(item)
		return 0, false
	}
	item^ = {
		addr  = addr,
		type  = util.rz_str_dup(type),
		arena = arena,
	}
	util.rz_list_append(list, item)
	return arena.next, true
}

// Returns a list of ^Glibc_Arena_Item, which starts with the main arena.
glibc_list_arenas :: proc "contextless" (core: ^Core, main_arena: u64, layout: ^Glibc_Layout) -> ^util.List {
	list := util.rz_list_newf(free_arena_item)
	next, ok := append_arena(core, list, main_arena, "Main", layout)
	if !ok {
		return list
	}
	// A damaged ring may not lead back to the main arena
	seen := util.rz_set_u_new()
	if seen == nil {
		return list
	}
	defer util.rz_set_u_free(seen)
	for next != main_arena && !util.rz_set_u_contains(seen, next) {
		util.rz_set_u_add(seen, next)
		next = append_arena(core, list, next, "Thread", layout) or_break
	}
	return list
}

@(export)
rz_heap_arenas_list :: proc "c" (core: ^Core) -> ^util.List {
	main_arena: u64
	if !rz_heap_resolve_main_arena(core, &main_arena) {
		return util.rz_list_newf(util.free)
	}
	layout := glibc_target_layout(core)
	return glibc_list_arenas(core, main_arena, &layout)
}

// Returns a copy of an arena, which the caller owns, or of the main one if the address is 0.
@(export)
rz_heap_get_arena :: proc "c" (core: ^Core, m_state: u64) -> ^Glibc_Arena {
	main_arena: u64
	if !rz_heap_resolve_main_arena(core, &main_arena) {
		return nil
	}
	layout := glibc_target_layout(core)
	addr := m_state if m_state != 0 else main_arena
	if !glibc_is_arena(core, main_arena, addr, &layout) {
		return nil
	}
	arena := new_zeroed(Glibc_Arena)
	if arena != nil && !glibc_load_arena(core, addr, arena, &layout) {
		util.free(arena)
		return nil
	}
	return arena
}
