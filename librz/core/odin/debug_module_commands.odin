// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dmm, dmi and dmS for the libraries of the debugged program or of a core dump, and
// their symbols and sections.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Path of a mapped file. nil if the map has none.
@(private = "file")
map_path :: proc "contextless" (mapped: ^io.Map) -> cstring {
	return rz_core_io_map_file_path_or_relative(mapped)
}

// The first map of each file in a core dump. The caller owns the result, but not its elements,
// which all have a path.
@(private = "file")
dumped_modules :: proc "contextless" (core: ^Core) -> ^util.Pointer_Vector {
	modules := util.rz_pvector_new(nil)
	previous: cstring
	for pointer in util.pointers(io.rz_io_maps(core.io)) {
		path := map_path((^io.Map)(pointer))
		if path != nil && (previous == nil || path != previous) {
			element := pointer
			util.rz_vector_push(&modules.v, &element)
			previous = path
		}
	}
	return modules
}

@(private = "file")
distance :: #force_inline proc "contextless" (a, b: u64) -> u64 {
	return a - b if a > b else b - a
}

// Finds the module of a core dump which has the address in any of its maps. There is one map of
// each module. A file which is loaded more than once has several.
@(private = "file")
dumped_module_at :: proc "contextless" (core: ^Core, modules: ^util.Pointer_Vector, addr: u64) -> (found: ^io.Map) {
	area := io.rz_io_map_get(core.io, addr)
	path := map_path(area) if area != nil else nil
	if path == nil {
		return nil
	}
	for pointer in util.pointers(modules) {
		mapped := (^io.Map)(pointer)
		from := mapped.interval.addr
		if addr >= from && addr - from < mapped.interval.size {
			return mapped
		}
		if map_path(mapped) == path && (found == nil || distance(from, addr) < distance(found.interval.addr, addr)) {
			found = mapped
		}
	}
	return
}

// Finds the module which has the address in any of its maps, which must be synchronized. There is
// the first map of each module. A file which is loaded more than once has several.
@(private = "file")
loaded_module_at :: proc "contextless" (core: ^Core, modules: ^util.List, addr: u64) -> (found: ^debug.Debug_Map) {
	path: cstring
	if area := debug.rz_debug_map_get(core.dbg, addr); area != nil {
		path = area.file if area.file != nil else area.name
	}
	for node := modules.head if modules != nil else nil; node != nil; node = node.next {
		module := (^debug.Debug_Map)(node.val)
		if addr >= module.addr && addr < module.addr_end {
			return module
		}
		if path == nil || module.file == nil || module.file != path {
			continue
		}
		if found == nil || distance(module.addr, addr) < distance(found.addr, addr) {
			found = module
		}
	}
	return
}

@(private = "file")
print_dumped_modules :: proc "contextless" (core: ^Core, state: ^Command_Output, only_current: bool) {
	modules := dumped_modules(core)
	defer util.rz_pvector_free(modules)
	current := dumped_module_at(core, modules, core.offset) if only_current else nil
	for pointer in util.pointers(modules) {
		mapped := (^io.Map)(pointer)
		if only_current && mapped != current {
			continue
		}
		from := mapped.interval.addr
		to := from + mapped.interval.size
		#partial switch state.mode {
		case .Standard:
			cons.rz_cons_printf(core.cons, "0x%08llx 0x%08llx  %s\n", from, to, map_path(mapped))
		case .Json:
			json := state.d.pj
			util.pj_o(json)
			util.pj_kn(json, "addr", from)
			util.pj_kn(json, "addr_end", to)
			util.pj_ks(json, "file" if only_current else "name", map_path(mapped))
			util.pj_end(json)
		}
	}
}

@(private = "file")
print_loaded_modules :: proc "contextless" (core: ^Core, state: ^Command_Output, only_current: bool) {
	if only_current {
		debug.rz_debug_map_sync(core.dbg)
	}
	modules := debug.rz_debug_modules_list(core.dbg)
	if modules == nil {
		return
	}
	defer util.rz_list_free(modules)
	current := loaded_module_at(core, modules, core.offset) if only_current else nil
	for node := modules.head; node != nil; node = node.next {
		area := (^debug.Debug_Map)(node.val)
		if only_current && area != current {
			continue
		}
		#partial switch state.mode {
		case .Standard:
			cons.rz_cons_printf(core.cons, "0x%08llx 0x%08llx  %s\n", area.addr, area.addr_end, area.file)
		case .Json:
			json := state.d.pj
			util.pj_o(json)
			util.pj_kn(json, "addr", area.addr)
			util.pj_kn(json, "addr_end", area.addr_end)
			util.pj_ks(json, "file", area.file)
			if !only_current {
				util.pj_ks(json, "name", area.name)
			}
			util.pj_end(json)
		}
	}
}

@(private = "file")
print_modules :: proc "contextless" (core: ^Core, state: ^Command_Output, only_current: bool) -> Command_Status {
	is_dump := bool(rz_core_is_core_dump(core))
	if !is_dump && !has_process(core) {
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	if is_dump {
		print_dumped_modules(core, state, only_current)
	} else {
		print_loaded_modules(core, state, only_current)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// dmm
rz_cmd_debug_modules_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_modules(core, state, false)
}

// dmm.
rz_cmd_debug_current_modules_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_modules(core, state, true)
}

// A mapped library. The strings are borrowed from its map, the name can be nil.
@(private = "file")
Library :: struct {
	addr:       u64,
	path, name: cstring,
}

@(private = "file")
has_file_name :: proc "contextless" (path, name: cstring) -> bool {
	return libc.strstr(util.rz_file_basename(path), name) != nil
}

@(private = "file")
find_dumped_library :: proc "contextless" (maps: ^util.Pointer_Vector, name: cstring) -> ^io.Map {
	for pointer in util.pointers(maps) {
		path := map_path((^io.Map)(pointer))
		if path != nil && has_file_name(path, name) {
			return (^io.Map)(pointer)
		}
	}
	return nil
}

// Finds the library in the core dump, first by the first map of each file, then by all maps.
@(private = "file")
dumped_library :: proc "contextless" (core: ^Core, argument: cstring) -> (library: Library, ok: bool) {
	name := util.rz_file_basename(argument)
	modules := dumped_modules(core)
	mapped := find_dumped_library(modules, name)
	util.rz_pvector_free(modules)
	if mapped == nil {
		mapped = find_dumped_library(io.rz_io_maps(core.io), name)
	}
	if mapped == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown library '%s' not found\n", argument)
		return
	}
	return {mapped.interval.addr, map_path(mapped), mapped.name}, true
}

// Address of the first map whose file name contains the text.
@(private = "file")
address_by_name :: proc "contextless" (maps: ^util.List, name: cstring) -> (addr: u64, ok: bool) {
	for node := maps.head if maps != nil else nil; node != nil; node = node.next {
		area := (^debug.Debug_Map)(node.val)
		if has_file_name(area.name, name) {
			return area.addr, true
		}
	}
	return
}

@(private = "file")
map_at :: proc "contextless" (maps: ^util.List, addr: u64) -> ^debug.Debug_Map {
	for node := maps.head if maps != nil else nil; node != nil; node = node.next {
		area := (^debug.Debug_Map)(node.val)
		if addr >= area.addr && addr < area.addr_end {
			return area
		}
	}
	return nil
}

// Finds the library in the debugged program. The caller owns the result.
@(private = "file")
loaded_library :: proc "contextless" (core: ^Core, argument: cstring) -> ^debug.Debug_Map {
	name := util.rz_file_basename(argument)
	debug.rz_debug_map_sync(core.dbg)
	modules := debug.rz_debug_modules_list(core.dbg)
	defer util.rz_list_free(modules)
	addr, ok := address_by_name(modules, name)
	if !ok {
		addr, ok = address_by_name(core.dbg.maps, name)
	}
	if !ok || addr == max(u64) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown library '%s' not found\n", argument)
		return nil
	}
	area := map_at(modules, addr)
	if area == nil {
		area = map_at(core.dbg.maps, addr)
	}
	if area == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Didn't find library map at 0x%llx\n", addr)
		return nil
	}
	return debug.rz_debug_map_clone(area)
}

// Prints information about a file which is not open. It is loaded for this and becomes the current
// file until the end of the procedure.
@(private = "file")
print_file :: proc "contextless" (
	core: ^Core,
	path: cstring,
	addr: u64,
	information: Bin_Information,
	filter: ^Bin_Filter,
	state: ^Command_Output,
) -> bool {
	fd := io.rz_io_fd_open(core.io, path, io.PERM_R, 0)
	if fd == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to open file: %s\n", path)
		return false
	}
	defer io.rz_io_fd_close(core.io, fd)
	options := binary.Bin_Options {
		fd = fd,
		sz = io.rz_io_fd_size(core.io, fd),
		obj_opts = {
			baseaddr = addr,
			elf_load_sections = true,
			elf_checks_sections = true,
			elf_checks_segments = true,
		},
	}
	previous := binary.rz_bin_cur(core.bin)
	file := binary.rz_bin_open_io(core.bin, &options)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to create RzBinFile for: %s\n", path)
		return false
	}
	rz_core_bin_print(core, file, information, filter, state, nil)
	binary.rz_bin_file_delete(core.bin, file)
	if previous != nil {
		binary.rz_bin_file_set_obj(previous, previous.o)
		binary.rz_bin_set_cur_binfile(core.bin, previous)
	}
	return true
}

@(private = "file")
print_library :: proc "contextless" (
	core: ^Core,
	argument: cstring,
	information: Bin_Information,
	symbol: cstring,
	state: ^Command_Output,
) -> Command_Status {
	library: Library
	ok: bool
	loaded: ^debug.Debug_Map
	defer debug.rz_debug_map_free(loaded)
	if rz_core_is_core_dump(core) {
		library, ok = dumped_library(core, argument)
	} else if !has_process(core) {
		return .Error
	} else if loaded = loaded_library(core, argument); loaded != nil {
		path := loaded.file if loaded.file != nil else loaded.name
		library, ok = {loaded.addr, path, loaded.name}, true
	}
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to get map from %s\n", argument)
		return .Error
	}
	filter := Bin_Filter{max(u64), symbol}
	if !print_file(core, library.path, library.addr, information, &filter, state) {
		message := cstring("Failed to get binary information for map: '%s' in file: '%s'\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, library.name, library.path)
		return .Error
	}
	return .Ok
}

// dmi: the symbols of a library, or the libraries without one
rz_cmd_debug_dmi_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc == 1 {
		return print_modules(core, state, false)
	}
	return print_library(core, argv[1], {.Symbols}, argv[2] if argc == 3 else nil, state)
}

// dmia
rz_cmd_debug_dmi_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc > 1 {
		return print_library(core, argv[1], ALL_INFORMATION - {.Info}, nil, state)
	}
	status := print_modules(core, state, false)
	if status == .Ok {
		rz_cmd_state_output_print(state, core.cons)
		cons.rz_cons_flush(core.cons)
	}
	return status
}

@(private = "file")
closest_symbol :: proc "contextless" (symbols: ^util.Pointer_Vector, addr: u64) -> (closest: ^binary.Bin_Symbol) {
	shortest := max(u64)
	for pointer in util.pointers(symbols) {
		symbol := (^binary.Bin_Symbol)(pointer)
		distance := symbol.vaddr - addr if symbol.vaddr > addr else addr - symbol.vaddr
		if distance < shortest {
			shortest = distance
			closest = symbol
		}
	}
	return
}

// dmi.
rz_cmd_debug_dmi_closest_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No object present.\n")
		return .Error
	}
	symbols := binary.rz_bin_object_get_symbols(object)
	if symbols == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to get symbols from object.\n")
		return .Error
	}
	symbol := closest_symbol(symbols, core.offset)
	if symbol == nil {
		message := cstring("Did not found any symbol close to 0x%llx\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
		return .Error
	}
	filter := Bin_Filter{max(u64), symbol.name}
	rz_core_bin_print(core, binary.rz_bin_cur(core.bin), {.Symbols}, &filter, state, nil)
	return .Ok
}

// Prints the sections of a module as iS does for the binary.
@(private = "file")
print_module_sections :: proc "contextless" (
	core: ^Core,
	path: cstring,
	addr: u64,
	filter: ^Bin_Filter,
	state: ^Command_Output,
) {
	module_state: Command_Output
	if !rz_cmd_state_output_init(&module_state, state.mode, core) {
		return
	}
	defer rz_cmd_state_output_fini(&module_state)
	json := module_state.d.pj if state.mode == .Json else nil
	if json != nil {
		util.pj_o(json)
		util.pj_ks(json, "file", path)
		util.pj_kn(json, "addr", addr)
	}
	// Without the name of the module, the sections of different modules look the same
	previous := core.bin.prefix
	name := util.rz_str_dup(util.rz_file_basename(path))
	core.bin.prefix = name
	ok := print_file(core, path, addr, {.Sections}, filter, &module_state)
	core.bin.prefix = previous
	util.free(rawptr(name))
	if ok && json != nil {
		util.pj_end(json)
		util.pj_j(state.d.pj, cstring(util.pj_string(json)))
	}
}

// Selects the module with an address or with a part of a name, or all modules.
@(private = "file")
Module_Selection :: struct {
	addr: u64,
	name: cstring,
}

@(private = "file")
select_module :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (selection: Module_Selection) {
	selection.addr = max(u64)
	if argc < 2 {
		return
	}
	switch ([^]u8)(argv[1])[0] {
	case '0' ..= '9':
		selection.addr = util.rz_num_math_ut64(core.num, argv[1])
	}
	if selection.addr == 0 || selection.addr == max(u64) {
		selection.name = argv[1]
	}
	return
}

@(private = "file")
is_module_selected :: proc "contextless" (selection: Module_Selection, is_at_address: bool, name: cstring) -> bool {
	if is_at_address {
		return true
	}
	if selection.name != nil {
		return libc.strstr(name, selection.name) != nil
	}
	return selection.addr == max(u64)
}

// dmS
rz_cmd_debug_dmS_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	selection := select_module(core, argc, argv)
	is_single := argc > 1
	filter := Bin_Filter{max(u64), argv[2] if argc == 3 else nil}
	if rz_core_is_core_dump(core) {
		modules := dumped_modules(core)
		defer util.rz_pvector_free(modules)
		at_address := dumped_module_at(core, modules, selection.addr) if selection.addr != max(u64) else nil
		rz_cmd_state_output_array_start(state)
		for pointer in util.pointers(modules) {
			mapped := (^io.Map)(pointer)
			if !is_module_selected(selection, mapped == at_address, mapped.name) {
				continue
			}
			print_module_sections(core, map_path(mapped), mapped.interval.addr, &filter, state)
			if is_single {
				break
			}
		}
		rz_cmd_state_output_array_end(state)
		return .Ok
	}
	if !has_process(core) {
		return .Error
	}
	debug.rz_debug_map_sync(core.dbg)
	modules := debug.rz_debug_modules_list(core.dbg)
	defer util.rz_list_free(modules)
	at_address := loaded_module_at(core, modules, selection.addr) if selection.addr != max(u64) else nil
	rz_cmd_state_output_array_start(state)
	for node := modules.head if modules != nil else nil; node != nil; node = node.next {
		area := (^debug.Debug_Map)(node.val)
		if !is_module_selected(selection, area == at_address, area.name) {
			continue
		}
		path := area.file if area.file != nil else area.name
		print_module_sections(core, path, area.addr, &filter, state)
		if is_single {
			break
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}
