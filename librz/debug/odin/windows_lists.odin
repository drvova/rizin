// SPDX-FileCopyrightText: 2014-2017 LemonBoy
// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Conversions of the lists from rzwinkd to those of rz_debug. All procedures
// return nil if there is not enough memory, and an empty list for nil.
package rz_debug

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_debug_pid_free :: proc(process: ^Debug_Process) -> ^Debug_Process ---
	rz_debug_map_free :: proc(m: ^Debug_Map) ---
}

@(private = "file")
free_process :: proc "c" (process: rawptr) {
	rz_debug_pid_free((^Debug_Process)(process))
}

@(private = "file")
free_map :: proc "c" (m: rawptr) {
	rz_debug_map_free((^Debug_Map)(m))
}

@(private = "file")
append_new :: proc "contextless" (list: ^util.List, $T: typeid) -> ^T {
	item := (^T)(util.calloc(1, size_of(T)))
	if item != nil {
		util.rz_list_append(list, item)
	}
	return item
}

// The status of a process is 'r' if its address is in running, else 's'.
debug_processes_of :: proc "contextless" (processes: ^util.List, running: []u64) -> ^util.List {
	list := util.rz_list_newf(free_process)
	if list == nil {
		return nil
	}
	node := first_node(processes)
	for source in next_value(&node, ^Windows_Process) {
		process := append_new(list, Debug_Process)
		if process == nil {
			util.rz_list_free(list)
			return nil
		}
		process.path = util.rz_str_dup(cstring(raw_data(&source.name)))
		process.pid = i32(source.id)
		process.status = PROCESS_STOP
		process.runnable = 1
		for addr in running {
			if addr == source.eprocess {
				process.status = PROCESS_RUN
			}
		}
	}
	return list
}

debug_threads_of :: proc "contextless" (threads: ^util.List) -> ^util.List {
	list := util.rz_list_newf(util.free)
	if list == nil {
		return nil
	}
	node := first_node(threads)
	for source in next_value(&node, ^Windows_Thread) {
		thread := append_new(list, Debug_Process)
		if thread == nil {
			util.rz_list_free(list)
			return nil
		}
		thread.pid = i32(source.id)
		thread.status = source.status
		thread.runnable = i32(source.runnable)
	}
	return list
}

// Moves the paths out of the modules. The maps only have a name if with_names.
debug_modules_of :: proc "contextless" (modules: ^util.List, with_names: bool) -> ^util.List {
	list := util.rz_list_newf(free_map)
	if list == nil {
		return nil
	}
	node := first_node(modules)
	for source in next_value(&node, ^Windows_Module) {
		module := append_new(list, Debug_Map)
		if module == nil {
			util.rz_list_free(list)
			return nil
		}
		module.file = source.name
		source.name = nil
		if with_names && module.file != nil {
			module.name = util.rz_str_dup(util.rz_file_dos_basename(module.file))
		}
		module.size = u64(source.size)
		module.addr = source.addr
		module.addr_end = source.addr + u64(source.size)
	}
	return list
}

// Moves the paths out of the maps.
debug_maps_of :: proc "contextless" (maps: ^util.List) -> ^util.List {
	list := util.rz_list_newf(free_map)
	if list == nil {
		return nil
	}
	node := first_node(maps)
	for source in next_value(&node, ^Windows_Map) {
		m := append_new(list, Debug_Map)
		if m == nil {
			util.rz_list_free(list)
			return nil
		}
		if source.file != nil {
			m.file = source.file
			source.file = nil
			m.name = util.rz_str_dup(util.rz_file_dos_basename(m.file))
		}
		m.size = source.end - source.start
		m.addr = source.start
		m.addr_end = source.end
		m.perm = i32(source.perm)
	}
	return list
}
