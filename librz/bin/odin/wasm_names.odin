// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The custom section with the names of functions and locals.

@(private = "file")
free_name :: proc "c" (value: rawptr) {
	name := (^Wasm_Name)(value)
	if name != nil {
		util.free(rawptr(name.name))
		util.free(name)
	}
}

@(private = "file")
free_local_names :: proc "c" (value: rawptr) {
	names := (^Wasm_Local_Names)(value)
	util.ht_up_free(names.names)
	util.free(names)
}

@(private = "file")
free_names :: proc "c" (value: rawptr) {
	names := (^Wasm_Names)(value)
	switch names.kind {
	case .Module:
		free_name(names.module)
	case .Function:
		if names.function != nil {
			util.ht_up_free(names.function.names)
			util.free(names.function)
		}
	case .Local:
		if names.local != nil {
			util.rz_list_free(names.local.functions)
			util.free(names.local)
		}
	}
	util.free(names)
}

@(private = "file")
read_name :: proc "contextless" (reader: ^Wasm_Reader) -> ^Wasm_Name {
	name := new_zeroed(Wasm_Name)
	if name == nil {
		return nil
	}
	ok: bool
	name.name, name.length, ok = wasm_read_text(reader)
	if !ok {
		util.free(name)
		return nil
	}
	return name
}

// Read names by their index. The first one is used if an index has several names.
@(private = "file")
read_name_map :: proc "contextless" (reader: ^Wasm_Reader) -> (names: ^util.HtUP, count: u32, ok: bool) {
	names = util.ht_up_new(nil, free_name)
	if names == nil {
		return
	}
	defer if !ok {
		util.ht_up_free(names)
	}
	count = wasm_read_u32(reader) or_return
	for _ in 0 ..< count {
		index := wasm_read_u32(reader) or_return
		name := read_name(reader)
		if name == nil {
			return
		}
		if !util.ht_up_insert(names, u64(index), name) {
			free_name(name)
		}
	}
	return names, count, true
}

@(private = "file")
read_local_names :: proc "contextless" (reader: ^Wasm_Reader, all: ^Wasm_All_Local_Names) -> bool {
	all.count = wasm_read_u32(reader) or_return
	all.functions = util.rz_list_newf(free_local_names)
	if all.functions == nil {
		return false
	}
	for _ in 0 ..< all.count {
		names := new_zeroed(Wasm_Local_Names)
		if names == nil {
			return false
		}
		if util.rz_list_append(all.functions, names) == nil {
			util.free(names)
			return false
		}
		names.index = wasm_read_u32(reader) or_return
		names.names, names.count = read_name_map(reader) or_return
	}
	return true
}

// Read a part of the section with names of the same kind, and move the reader
// behind it. Fields of names are set as far as they could be read.
@(private = "file")
read_names :: proc "contextless" (reader: ^Wasm_Reader, names: ^Wasm_Names) -> bool {
	kind := wasm_read_u7(reader) or_return
	names.kind = Wasm_Name_Kind(kind)
	names.size = wasm_read_u32(reader) or_return
	if u64(names.size) > reader.end - reader.offset {
		return false
	}
	part := reader^
	part.end = part.offset + u64(names.size)
	reader.offset = part.end
	switch names.kind {
	case .Module:
		names.module = read_name(&part)
		return names.module != nil
	case .Function:
		names.function = new_zeroed(Wasm_Function_Names)
		if names.function == nil {
			return false
		}
		names.function.names, names.function.count = read_name_map(&part) or_return
	case .Local:
		names.local = new_zeroed(Wasm_All_Local_Names)
		return names.local != nil && read_local_names(&part, names.local)
	}
	// Other names, for example of globals and data segments, are skipped.
	return true
}

// Returns nil if a part is malformed.
wasm_load_names :: proc "contextless" (reader: Wasm_Reader) -> ^util.List {
	reader := reader
	result := util.rz_list_newf(free_names)
	if result == nil {
		return nil
	}
	// A part has at least two bytes.
	for reader.offset + 1 < reader.end {
		names := new_zeroed(Wasm_Names)
		if names == nil || util.rz_list_append(result, names) == nil {
			util.free(names)
			util.rz_list_free(result)
			return nil
		}
		if !read_names(&reader, names) {
			util.rz_list_free(result)
			return nil
		}
	}
	return result
}

// Returns a borrowed name, or nil.
wasm_function_name :: proc "contextless" (file: ^Wasm_File, index: u32) -> cstring {
	if file.names == nil {
		return nil
	}
	node := file.names.head
	for value in next_value(&node) {
		names := (^Wasm_Names)(value)
		if names.kind == .Function {
			if name := (^Wasm_Name)(util.ht_up_find(names.function.names, u64(index), nil)); name != nil {
				return name.name
			}
		}
	}
	return nil
}
