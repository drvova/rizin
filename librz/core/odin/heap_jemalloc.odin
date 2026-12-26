// SPDX-FileCopyrightText: 2017 javierptd <javierptd@gmail.com>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of `dmhj`, and how they find jemalloc in a process or in a core dump.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("The page size of the kernel is only detected on Linux")
}

// Both versions keep the index of an arena in 12 bits and reserve the last value. The memory of
// a process can always be read, so the end of a damaged list of arenas has to be known.
JEMALLOC_MAX_ARENAS :: 4095

@(private = "file")
Jemalloc_Version :: enum u8 {
	Unknown,
	Version_450,
	Version_530,
}

jemalloc_log_error :: proc "contextless" (message: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
}

@(private = "file")
find_symbol_address :: proc "contextless" (object: ^binary.Bin_Object, name: cstring) -> (address: u64, ok: bool) {
	symbols := binary.rz_bin_object_get_symbols(object)
	if symbols == nil {
		return 0, false
	}
	for symbol in binary.elements(symbols, binary.Bin_Symbol) {
		if symbol.name == name {
			return symbol.vaddr, true
		}
	}
	return 0, false
}

// Loads the file for a moment to find a symbol. A file which is not position independent has its
// final addresses.
@(private = "file")
read_symbol_address :: proc "contextless" (core: ^Core, path, name: cstring) -> (address: u64, is_pie, ok: bool) {
	bin := core.bin
	current := binary.rz_bin_cur(bin)

	options: binary.Bin_Options
	binary.rz_bin_options_init(&options, -1, 0, 0, false)
	load := &options.obj_opts
	load.elf_load_sections = config.rz_config_get_bool(core.config, "elf.load.sections")
	load.elf_checks_sections = config.rz_config_get_bool(core.config, "elf.checks.sections")
	load.elf_checks_segments = config.rz_config_get_bool(core.config, "elf.checks.segments")

	file := binary.rz_bin_open(bin, path, &options)
	if file == nil {
		return
	}
	object := binary.rz_bin_cur_object(bin)
	if object != nil {
		address, ok = find_symbol_address(object, name)
		is_pie = object.info != nil && bool(object.info.has_pie)
	}
	binary.rz_bin_file_delete(bin, file)
	if current != nil {
		binary.rz_bin_file_set_obj(current, current.o)
		binary.rz_bin_set_cur_binfile(bin, current)
	}
	return
}

// Returns the lowest address of the maps of a file, unless an earlier map belongs to it too.
@(private = "file")
file_base :: proc "contextless" (maps: []^io.Map, path: cstring, index: int) -> (base: u64, is_first: bool) {
	base = maps[index].interval.addr
	for other, other_index in maps {
		if util.rz_str_cmp(rz_core_io_map_file_path_or_relative(other), path, -1) != 0 {
			continue
		}
		if other_index < index {
			return 0, false
		}
		base = min(base, other.interval.addr)
	}
	return base, true
}

@(private = "file")
resolve_in_core_dump :: proc "contextless" (core: ^Core, name: cstring) -> (address: u64, ok: bool) {
	maps := binary.elements(io.rz_io_maps(core.io), io.Map)
	for mapped, index in maps {
		path := rz_core_io_map_file_path_or_relative(mapped)
		if !util.rz_file_exists(path) {
			continue
		}
		base, is_first := file_base(maps, path, index)
		if !is_first {
			continue
		}
		offset, is_pie, found := read_symbol_address(core, path, name)
		if found {
			return base + offset if is_pie else offset, true
		}
	}
	return 0, false
}

@(private = "file")
Mapped_File :: struct {
	path: cstring,
	base: u64,
}

@(private = "file")
add_mapped_address :: proc "contextless" (file: ^Mapped_File, mapped: ^debug.Debug_Map) {
	if file.path == nil || mapped.addr < file.base {
		file^ = {mapped.name, mapped.addr}
	}
}

// The library and the program of the process, the path is nil if there is none.
@(private = "file")
find_mapped_files :: proc "contextless" (maps: ^util.List) -> (library, program: Mapped_File) {
	for node := maps.head; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		if util.str_is_empty(mapped.name) {
			continue
		}
		if util.strstr(mapped.name, "libjemalloc.") != nil {
			add_mapped_address(&library, mapped)
		}
		if util.strstr(mapped.name, ".so") == nil &&
		   util.strstr(mapped.name, "lib") == nil &&
		   util.strstr(mapped.name, "[") == nil {
			add_mapped_address(&program, mapped)
		}
	}
	return
}

// Finds a symbol of jemalloc in the shared library or in a program with a static one.
jemalloc_resolve :: proc "contextless" (core: ^Core, name: cstring) -> (address: u64, ok: bool) {
	if core.dbg == nil || core.dbg.maps == nil {
		return 0, false
	}
	if rz_core_is_core_dump(core) {
		return resolve_in_core_dump(core, name)
	}
	debug.rz_debug_map_sync(core.dbg)
	library, program := find_mapped_files(core.dbg.maps)
	if library.path != nil && util.rz_file_exists(library.path) {
		if offset, _, found := read_symbol_address(core, library.path, name); found {
			return library.base + offset, true
		}
	}
	if program.path != nil && util.rz_file_exists(program.path) {
		if offset, is_pie, found := read_symbol_address(core, program.path, name); found {
			return program.base + offset if is_pie else offset, true
		}
	}
	return 0, false
}

// Prints the elements of the pointers at list, or that they are empty.
jemalloc_print_arena_list :: proc "contextless" (core: ^Core, list: u64, count: u32, ptr_size: u8) {
	palette := heap_palette(core)
	heap_print_values(core, palette.args, "arenas[%lld] @ 0x%llx {\n", u64(count), list)
	for index in 0 ..< u64(min(count, JEMALLOC_MAX_ARENAS)) {
		arena, ok := heap_read_word(core.io, list + index * u64(ptr_size), ptr_size)
		if !ok {
			continue
		}
		if arena == 0 {
			heap_print_values(core, palette.offset, "  arenas[%lld]: (empty)\n", index)
			continue
		}
		heap_print_values(core, palette.offset, "  arenas[%lld]: ", index)
		heap_print_values(core, palette.num, "@ 0x%llx\n", arena)
	}
}

// Prints the number of arenas, which is 0 after an error.
jemalloc_print_arena_count :: proc "contextless" (core: ^Core, symbol: u64) -> u32 {
	count, ok := heap_read_word(core.io, symbol, 4)
	if !ok {
		jemalloc_log_error("Failed to read narenas_total\n")
		return 0
	}
	heap_print_values(core, heap_palette(core).args, "narenas : %lld\n", count)
	if count == 0 {
		jemalloc_log_error("No arenas allocated.\n")
	}
	return u32(count)
}

// Stores a new version in the configuration if it is not there yet.
@(private = "file")
set_version :: proc "contextless" (core: ^Core, version, message: cstring) {
	if config.rz_config_get(core.config, "dbg.jemalloc.version") != version {
		config.rz_config_set(core.config, "dbg.jemalloc.version", version)
		util.rz_log(#procedure, #file, #line, .Info, nil, "%s", message)
	}
}

// Only version 4.5.0 has chunks, and only later ones have a global map of extents.
@(private = "file")
detect_version :: proc "contextless" (core: ^Core) {
	if _, has_chunks := jemalloc_resolve(core, "je_chunksize"); has_chunks {
		set_version(core, "4.5.0", "Detected jemalloc 4.5.0 (je_chunksize symbol found)\n")
		return
	}
	if _, has_map := jemalloc_resolve(core, "je_arena_emap_global"); has_map {
		set_version(core, "5.3.0", "Detected jemalloc 5.3.0 (je_arena_emap_global symbol found)\n")
		return
	}
	config.rz_config_set(core.config, "dbg.jemalloc.version", "NULL")
	util.rz_log(#procedure, #file, #line, .Warn, nil, "jemalloc version cannot be determined\n")
}

@(private = "file")
find_version :: proc "contextless" (core: ^Core) -> Jemalloc_Version {
	version := text_or_empty(config.rz_config_get(core.config, "dbg.jemalloc.version"))
	if version == "" || version == "auto" || version == "NULL" {
		detect_version(core)
		version = text_or_empty(config.rz_config_get(core.config, "dbg.jemalloc.version"))
	}
	switch version {
	case "4.5.0":
		return .Version_450
	case "5.3.0":
		return .Version_530
	}
	jemalloc_log_error("Unknown jemalloc version. Please set dbg.jemalloc.version to '4.5.0' or '5.3.0'\n")
	return .Unknown
}

// The page size of the kernel for the first map of the process.
@(private = "file")
kernel_page_size :: proc "contextless" (pid: c.int) -> Jemalloc_Page_Size {
	if pid <= 0 {
		return .Page_4k
	}
	path: [64]u8
	util.snprintf(raw_data(&path), len(path), "/proc/%d/smaps", pid)
	content := util.rz_file_slurp(cstring(raw_data(&path)), nil)
	if content == nil {
		return .Page_4k
	}
	defer util.free(content)
	FIELD :: "KernelPageSize:"
	field := util.strstr(cstring(content), FIELD)
	if field == nil {
		return .Page_4k
	}
	switch util.rz_num_get(nil, util.rz_str_trim_head_ro(cstring(([^]u8)(field)[len(FIELD):]))) {
	case 16:
		return .Page_16k
	case 64:
		return .Page_64k
	}
	return .Page_4k
}

@(private = "file")
find_page_size :: proc "contextless" (core: ^Core, target: Jemalloc_Target) -> Jemalloc_Page_Size {
	name := config.rz_config_get(core.config, "dbg.jemalloc.page_size")
	if name != nil && name != "auto" {
		switch name {
		case "16k", "16K":
			return .Page_16k
		case "64k", "64K":
			return .Page_64k
		}
		return .Page_4k
	}
	// Only this architecture has more than one page size.
	is_aarch64 := target.arch != nil && jemalloc_is_arm(target.arch) && target.bits == 64
	if !is_aarch64 || target.os == nil {
		return .Page_4k
	}
	if jemalloc_is_darwin(target.os) {
		return .Page_16k
	}
	if target.os == "linux" && core.dbg != nil {
		return kernel_page_size(core.dbg.pid)
	}
	return .Page_4k
}

// Returns the layout of the used version, the others are nil. Both are nil after an error.
@(private = "file")
find_layout :: proc "contextless" (
	core: ^Core,
	supported: bit_set[Jemalloc_Version] = {.Version_450, .Version_530},
) -> (
	layout_450: ^Jemalloc_450_Layout,
	layout_530: ^Jemalloc_530_Layout,
) {
	target := Jemalloc_Target {
		arch = config.rz_config_get(core.config, "asm.arch"),
		os   = config.rz_config_get(core.config, "asm.os"),
		bits = int(config.rz_config_get_i(core.config, "asm.bits")),
	}
	target.page_size = find_page_size(core, target)
	version := find_version(core)
	switch version {
	case .Unknown:
	case .Version_450:
		if version not_in supported {
			jemalloc_log_error("Command not supported for jemalloc 4.5.0\n")
			return
		}
		layout_450 = jemalloc_450_layout(target)
		if layout_450 == nil {
			jemalloc_log_error("Failed to get jemalloc 4.5.0 configuration\n")
		}
	case .Version_530:
		if version not_in supported {
			jemalloc_log_error("Command not supported for jemalloc 5.3.0\n")
			return
		}
		layout_530 = jemalloc_530_layout(target)
		if layout_530 == nil {
			jemalloc_log_error("Failed to get jemalloc 5.3.0 configuration\n")
		}
	}
	return
}

// Lists the arenas, or shows the one at addr.
@(export)
rz_heap_jemalloc_cmd_a :: proc "c" (core: ^Core, has_addr: c.bool, addr: u64) -> Command_Status {
	layout_450, layout_530 := find_layout(core)
	switch {
	case layout_450 != nil && bool(has_addr):
		jemalloc_450_print_arena(core, addr, layout_450)
	case layout_450 != nil:
		jemalloc_450_list_arenas(core, layout_450)
	case layout_530 != nil && bool(has_addr):
		jemalloc_530_print_arena(core, addr, layout_530)
	case layout_530 != nil:
		jemalloc_530_list_arenas(core, layout_530)
	case:
		return .Error
	}
	return .Ok
}

// Shows the bins of all arenas, or of the one at addr with their descriptions at bin_info.
@(export)
rz_heap_jemalloc_cmd_b :: proc "c" (
	core: ^Core,
	has_addr: c.bool,
	addr: u64,
	has_bin_info: c.bool,
	bin_info: u64,
) -> Command_Status {
	layout_450, layout_530 := find_layout(core)
	if layout_450 == nil && layout_530 == nil {
		return .Error
	}
	if !has_addr {
		if layout_450 != nil {
			jemalloc_450_print_all_bins(core, layout_450)
		} else {
			jemalloc_530_print_all_bins(core, layout_530)
		}
		return .Ok
	}
	if !has_bin_info {
		jemalloc_log_error("Usage: dmhjb <arena_addr> <bin_info_addr>\n")
		return .Ok
	}
	palette := heap_palette(core)
	bin_count := layout_450.bin_count if layout_450 != nil else layout_530.bin_count
	heap_print_values(core, palette.args, "arena_t @ 0x%llx bins[%lld] {\n", addr, u64(bin_count))
	if layout_450 != nil {
		jemalloc_450_print_bins(core, bin_info, layout_450)
	} else {
		jemalloc_530_print_bins(core, addr, bin_info, layout_530)
	}
	heap_print(core, palette.args, "}\n")
	return .Ok
}

// Shows the chunks of all arenas or of the one at addr.
@(export)
rz_heap_jemalloc_cmd_c :: proc "c" (core: ^Core, has_addr: c.bool, addr: u64) -> Command_Status {
	layout, _ := find_layout(core, {.Version_450})
	if layout == nil {
		return .Error
	}
	jemalloc_450_print_chunks(core, bool(has_addr), addr, layout)
	return .Ok
}

// Shows all extents or the one of the allocation at addr.
@(export)
rz_heap_jemalloc_cmd_e :: proc "c" (core: ^Core, has_addr: c.bool, addr: u64) -> Command_Status {
	_, layout := find_layout(core, {.Version_530})
	if layout == nil {
		return .Error
	}
	jemalloc_530_print_extents(core, bool(has_addr), addr, layout)
	return .Ok
}

// Shows the extent with its description at addr.
@(export)
rz_heap_jemalloc_cmd_ei :: proc "c" (core: ^Core, has_addr: c.bool, addr: u64) -> Command_Status {
	_, layout := find_layout(core, {.Version_530})
	if layout == nil {
		return .Error
	}
	if has_addr {
		jemalloc_530_print_extent(core, addr, layout)
	} else {
		jemalloc_log_error("Usage: dmhjei <edata_addr>\n")
	}
	return .Ok
}
