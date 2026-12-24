// SPDX-FileCopyrightText: 2017-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017-2021 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
MAGIC :: [4]u8{0, 'a', 's', 'm'}

@(private = "file")
NONE: cstring : "NONE"

// Returns nil if there is no loaded module.
@(private = "file")
file_of :: proc "contextless" (file: ^Bin_File) -> ^Wasm_File {
	return (^Wasm_File)(file.o.bin_obj) if file != nil && file.o != nil else nil
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [4]u8
	return buffer != nil && buffer_read(buffer, 0, &magic) && magic == MAGIC
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && buffer != nil && util.rz_buf_size(buffer) != max(u64)) {
		return false
	}
	if !check_buffer(buffer) {
		return false
	}
	object.bin_obj = wasm_new(buffer, util.rz_buf_size(file.buf))
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if source := file_of(file); source != nil {
		wasm_free(source)
		file.o.bin_obj = nil
	}
}

@(private = "file")
base_address :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
special_symbol :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return nil
}

// The start function, or the first one if there is none.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	if source == nil {
		return nil
	}
	address := wasm_entrypoint(source)
	if address == 0 {
		if first := source.codes.head; first != nil {
			address = (^Wasm_Code)(first.val).code
		}
	}
	if address == 0 {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	if entry := new_zeroed(Bin_Addr); entry != nil {
		entry.paddr = u64(address)
		entry.vaddr = u64(address)
		append_pointer(result, entry)
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	if source == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	node := source.sections.head
	for value in next_value(&node) {
		section := (^Wasm_Section)(value)
		added := new_zeroed(Bin_Section)
		if added == nil || !append_pointer(result, added) {
			util.free(added)
			util.rz_pvector_free(result)
			return nil
		}
		added.name = util.rz_str_dup(section.name)
		added.is_data = section.id == .Data || section.id == .Memory
		added.size = u64(section.payload_length)
		added.vsize = added.size
		added.vaddr = u64(section.offset)
		added.paddr = added.vaddr
	}
	return result
}

@(private = "file")
add_import_symbols :: proc "contextless" (result: ^util.Pointer_Vector, source: ^Wasm_File) -> (functions: u32, ok: bool) {
	node := source.imports.head
	for value in next_value(&node) {
		import_ := (^Wasm_Import)(value)
		symbol := new_zeroed(Bin_Symbol)
		if symbol == nil {
			return
		}
		symbol.ordinal = u32(result.v.len)
		if !append_pointer(result, symbol) {
			util.free(symbol)
			return
		}
		symbol.name = util.rz_str_dup(import_.field)
		symbol.libname = util.rz_str_dup(import_.module)
		symbol.is_imported = true
		symbol.forwarder = NONE
		symbol.bind = NONE
		switch import_.kind {
		case .Function:
			symbol.type = BIN_TYPE_FUNC_STR
			functions += 1
		case .Table:
			symbol.type = "TABLE"
		case .Memory:
			symbol.type = "MEMORY"
		case .Global:
			symbol.type = "GLOBAL"
		}
		symbol.vaddr = CACHE_UNMAPPED
		symbol.paddr = CACHE_UNMAPPED
	}
	return functions, true
}

// Returns a set with the indices of the exported functions, or nil on failure.
@(private = "file")
exported_functions :: proc "contextless" (source: ^Wasm_File) -> ^util.HtUP {
	result := util.ht_up_new(nil, nil)
	if result == nil {
		return nil
	}
	node := source.exports.head
	for value in next_value(&node) {
		if export := (^Wasm_Export)(value); export.kind == .Function {
			util.ht_up_insert(result, u64(export.index), export)
		}
	}
	return result
}

// A function is only global if it is exported and has a name in the name section.
@(private = "file")
add_function_symbols :: proc "contextless" (result: ^util.Pointer_Vector, source: ^Wasm_File, first_index: u32) -> bool {
	exported := exported_functions(source)
	if exported == nil {
		return false
	}
	defer util.ht_up_free(exported)
	index := first_index
	node := source.codes.head
	for value in next_value(&node) {
		code := (^Wasm_Code)(value)
		symbol := new_zeroed(Bin_Symbol)
		if symbol == nil {
			return false
		}
		symbol.ordinal = u32(result.v.len)
		if !append_pointer(result, symbol) {
			util.free(symbol)
			return false
		}
		symbol.bind = NONE
		if name := wasm_function_name(source, index); name != nil {
			symbol.name = util.rz_str_dup(name)
			if util.ht_up_find(exported, u64(index), nil) != nil {
				symbol.bind = BIN_BIND_GLOBAL_STR
			}
		} else {
			symbol.name = util.rz_str_newf("fcn.%d", index)
		}
		symbol.forwarder = NONE
		symbol.type = BIN_TYPE_FUNC_STR
		symbol.size = code.length
		symbol.vaddr = u64(code.code)
		symbol.paddr = u64(code.code)
		index += 1
	}
	return true
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	if source == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result == nil {
		return nil
	}
	functions, ok := add_import_symbols(result, source)
	if !ok || !add_function_symbols(result, source, functions) {
		util.rz_pvector_free(result)
		return nil
	}
	return result
}

@(private = "file")
imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	source := file_of(file)
	if source == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_import_free)))
	if result == nil {
		return nil
	}
	node := source.imports.head
	for value in next_value(&node) {
		import_ := (^Wasm_Import)(value)
		added := new_zeroed(Bin_Import)
		if added == nil {
			util.rz_pvector_free(result)
			return nil
		}
		added.ordinal = u32(result.v.len)
		if !append_pointer(result, added) {
			util.free(added)
			util.rz_pvector_free(result)
			return nil
		}
		added.name = util.rz_str_dup(import_.field)
		added.classname = util.rz_str_dup(import_.module)
		added.bind = NONE
		switch import_.kind {
		case .Function:
			added.type = "FUNC"
		case .Table:
			added.type = "TABLE"
		case .Memory:
			added.type = "MEM"
		case .Global:
			added.type = "GLOBAL"
		}
	}
	return result
}

@(private = "file")
libraries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return nil
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("module")
	result.rclass = util.rz_str_dup("wasm")
	result.os = util.rz_str_dup("WebAssembly")
	result.arch = util.rz_str_dup("wasm")
	result.machine = util.rz_str_dup("wasm")
	result.subsystem = util.rz_str_dup("wasm")
	result.type = util.rz_str_dup("EXEC")
	result.bits = 32
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
file_size :: proc "c" (file: ^Bin_File) -> u64 {
	return util.rz_buf_size(file.buf) if file != nil && file.buf != nil else 0
}

// Returns a module without sections, the code and data are not used.
@(private = "file")
create :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	header := [8]u8{0, 'a', 's', 'm', 1, 0, 0, 0}
	return util.rz_buf_new_with_bytes(raw_data(&header), len(header))
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	options.mode = .Read_Only_Sections
	// Names are UTF-8, see
	// https://webassembly.github.io/spec/core/bikeshed/#binary-utf8
	options.string_encoding = .Utf8
	return rz_bin_file_strings(file, &options)
}

@(private = "file")
add_number :: proc "contextless" (data: ^util.Structured_Data, key: cstring, number: $T, hex := false) {
	util.rz_structured_data_map_add_unsigned(data, key, u64(number), hex)
}

// Add an array with a map for each element of a list.
@(private = "file")
add_elements :: proc "contextless" (
	parent: ^util.Structured_Data,
	key: cstring,
	list: ^util.List,
	fill: proc "contextless" (element: ^util.Structured_Data, value: ^$T),
) {
	array := util.rz_structured_data_new_array()
	if array == nil {
		return
	}
	node := list.head
	for value in next_value(&node) {
		element := util.rz_structured_data_new_map()
		if element == nil {
			util.rz_structured_data_free(array)
			return
		}
		fill(element, (^T)(value))
		util.rz_structured_data_array_add(array, element)
	}
	util.rz_structured_data_map_add(parent, key, array)
}

@(private = "file")
describe_section :: proc "contextless" (data: ^util.Structured_Data, section: ^Wasm_Section) {
	add_number(data, "id", section.id)
	add_number(data, "size", section.size)
	add_number(data, "name_len", section.name_length)
	add_number(data, "offset", section.offset, true)
	add_number(data, "payload_data", section.payload, true)
	add_number(data, "payload_len", section.payload_length)
	add_number(data, "count", section.count)
}

@(private = "file")
describe_type :: proc "contextless" (data: ^util.Structured_Data, type: ^Wasm_Type) {
	add_number(data, "form", type.form)
	add_number(data, "param_count", type.parameter_count)
	util.rz_structured_data_map_add_signed(data, "return_count", i64(type.return_count))
	add_number(data, "return_type", type.return_type)
	if type.parameter_count != 0 {
		parameters := util.rz_structured_data_new_array()
		if parameters == nil {
			return
		}
		for parameter in type.parameters[:type.parameter_count] {
			util.rz_structured_data_array_add_unsigned(parameters, u64(parameter), false)
		}
		util.rz_structured_data_map_add(data, "param_types", parameters)
	}
}

@(private = "file")
describe_import :: proc "contextless" (data: ^util.Structured_Data, import_: ^Wasm_Import) {
	add_number(data, "module_len", import_.module_length)
	add_number(data, "field_len", import_.field_length)
	add_number(data, "kind", import_.kind)
}

@(private = "file")
describe_table :: proc "contextless" (data: ^util.Structured_Data, table: ^Wasm_Table) {
	add_number(data, "element_type", table.type)
}

@(private = "file")
describe_memory :: proc "contextless" (data: ^util.Structured_Data, memory: ^Wasm_Memory) {}

@(private = "file")
describe_global :: proc "contextless" (data: ^util.Structured_Data, global: ^Wasm_Global) {
	add_number(data, "content_type", global.type)
	add_number(data, "mutability", global.mutable)
}

@(private = "file")
describe_export :: proc "contextless" (data: ^util.Structured_Data, export: ^Wasm_Export) {
	add_number(data, "field_len", export.field_length)
	add_number(data, "kind", export.kind)
	add_number(data, "index", export.index)
}

@(private = "file")
describe_code :: proc "contextless" (data: ^util.Structured_Data, code: ^Wasm_Code) {
	add_number(data, "body_size", code.body_size)
	add_number(data, "local_count", code.local_count)
	add_number(data, "code", code.code, true)
	add_number(data, "len", code.length)
}

@(private = "file")
describe_data :: proc "contextless" (data: ^util.Structured_Data, segment: ^Wasm_Data) {
	add_number(data, "index", segment.index)
	add_number(data, "size", segment.size)
	add_number(data, "data", segment.data, true)
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	source := file_of(file)
	if !util.precondition(source != nil) {
		return nil
	}
	result := util.rz_structured_data_new_map()
	if result == nil {
		return nil
	}
	data := util.rz_structured_data_map_add_map(result, "wasm")
	if data == nil {
		util.rz_structured_data_free(result)
		return nil
	}
	add_number(data, "size", source.size)
	add_number(data, "entrypoint", source.entrypoint, true)
	add_elements(data, "sections", source.sections, describe_section)
	add_elements(data, "types", source.types, describe_type)
	add_elements(data, "imports", source.imports, describe_import)
	add_elements(data, "tables", source.tables, describe_table)
	add_elements(data, "memories", source.memories, describe_memory)
	add_elements(data, "globals", source.globals, describe_global)
	add_elements(data, "exports", source.exports, describe_export)
	add_elements(data, "codes", source.codes, describe_code)
	add_elements(data, "datas", source.datas, describe_data)
	return result
}

@(export)
rz_bin_plugin_wasm: Bin_Plugin = {
	name          = "wasm",
	desc          = "WebAssembly",
	license       = "MIT",
	author        = "pancake",
	load_buffer   = load_buffer,
	size          = file_size,
	destroy       = destroy,
	check_buffer  = check_buffer,
	baddr         = base_address,
	binsym        = special_symbol,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	symbols       = symbols,
	imports       = imports,
	info          = info,
	libs          = libraries,
	create        = create,
	strings       = strings,
	bin_structure = structure,
}
