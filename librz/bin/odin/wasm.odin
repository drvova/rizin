// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file", rodata)
SECTION_NAMES := [Wasm_Section_Id]cstring {
	.Custom   = "",
	.Type     = "type",
	.Import   = "import",
	.Function = "function",
	.Table    = "table",
	.Memory   = "memory",
	.Global   = "global",
	.Export   = "export",
	.Start    = "start",
	.Element  = "element",
	.Code     = "code",
	.Data     = "data",
}

@(private = "file")
free_section :: proc "c" (value: rawptr) {
	section := (^Wasm_Section)(value)
	util.free(rawptr(section.name))
	util.free(section)
}

// The size is not 0, and the section is completely in the file.
@(private = "file")
read_section_header :: proc "contextless" (reader: ^Wasm_Reader) -> (id: u8, size: u32, ok: bool) {
	id = wasm_read_u7(reader) or_return
	size = wasm_read_u32(reader) or_return
	return id, size, size != 0 && u64(size) <= reader.end - reader.offset
}

// Read a section behind its size and move the reader to the next one.
@(private = "file")
read_section :: proc "contextless" (reader: ^Wasm_Reader, section: ^Wasm_Section, size: u32) -> bool {
	section.size = size
	section.offset = u32(reader.offset)
	if section.id == .Custom {
		section.name, section.name_length = wasm_read_text(reader) or_return
	} else {
		section.name = util.rz_str_dup(SECTION_NAMES[section.id])
		section.name_length = u32(util.strlen(SECTION_NAMES[section.id]))
	}
	if section.id != .Custom && section.id != .Start {
		section.count = wasm_read_u32(reader) or_return
	}
	section.payload = u32(reader.offset)
	section.payload_length = size - (section.payload - section.offset)
	if section.payload_length > size {
		return false
	}
	reader.offset += u64(section.payload_length)
	return true
}

// Returns the sections in front of the first malformed one. Those with an unknown
// id are skipped.
@(private = "file")
load_sections :: proc "contextless" (file: ^Wasm_File) -> ^util.List {
	result := util.rz_list_newf(free_section)
	if result == nil {
		return nil
	}
	HEADER_SIZE :: 8
	reader := Wasm_Reader {
		buffer = file.buffer,
		offset = HEADER_SIZE,
		end    = util.rz_buf_size(file.buffer),
	}
	for reader.offset < reader.end {
		id, size, ok := read_section_header(&reader)
		if !ok {
			log_error("wasm: failed to read sections\n", "wasm")
			break
		}
		if id > u8(max(Wasm_Section_Id)) {
			util.rz_log("wasm", #file, #line, .Error, nil, "wasm: unkown section id: %d\n", c.int(id))
			reader.offset += u64(size)
			continue
		}
		section := new_zeroed(Wasm_Section)
		if section == nil {
			break
		}
		section.id = Wasm_Section_Id(id)
		if !read_section(&reader, section, size) {
			free_section(section)
			log_error("wasm: failed to read sections\n", "wasm")
			break
		}
		if util.rz_list_append(result, section) == nil {
			free_section(section)
			break
		}
	}
	return result
}

// Returns the first section with the id, or nil. Custom sections must have the name.
@(private = "file")
find_section :: proc "contextless" (file: ^Wasm_File, id: Wasm_Section_Id, name: cstring = nil) -> ^Wasm_Section {
	node := file.sections.head
	for value in next_value(&node) {
		section := (^Wasm_Section)(value)
		if section.id == id && (name == nil || util.strcmp(section.name, name) == 0) {
			return section
		}
	}
	return nil
}

@(private = "file")
payload_reader :: proc "contextless" (file: ^Wasm_File, section: ^Wasm_Section) -> Wasm_Reader {
	return {
		buffer = file.buffer,
		offset = u64(section.payload),
		end = u64(section.payload) + u64(section.payload_length),
	}
}

// Returns the elements of the first section with the id up to the first malformed
// one, which read reports by false after it released what it added to the element.
@(private = "file")
load_elements :: proc "contextless" (
	file: ^Wasm_File,
	id: Wasm_Section_Id,
	read: proc "contextless" (reader: ^Wasm_Reader, element: ^$T) -> bool,
	release: util.List_Free,
) -> ^util.List {
	result := util.rz_list_newf(release)
	section := find_section(file, id)
	if result == nil || section == nil {
		return result
	}
	reader := payload_reader(file, section)
	for _ in 0 ..< section.count {
		if reader.offset >= reader.end {
			break
		}
		element := new_zeroed(T)
		if element == nil || util.rz_list_append(result, element) == nil {
			util.free(element)
			break
		}
		if !read(&reader, element) {
			release(util.rz_list_pop(result))
			util.rz_log(
				"wasm",
				#file,
				#line,
				.Error,
				nil,
				"wasm: failed to read entries for section %s\n",
				section.name,
			)
			break
		}
	}
	return result
}

@(private = "file")
free_type :: proc "c" (value: rawptr) {
	util.free((^Wasm_Type)(value).parameters)
	util.free(value)
}

@(private = "file")
read_type :: proc "contextless" (reader: ^Wasm_Reader, type: ^Wasm_Type) -> bool {
	type.form = wasm_read_u7(reader) or_return
	type.parameter_count = wasm_read_u32(reader) or_return
	// There is at least the number of results behind the parameters.
	if reader.offset + u64(type.parameter_count) >= reader.end {
		return false
	}
	if type.parameter_count != 0 {
		type.parameters = new_zeroed_array(i8, u64(type.parameter_count))
		if type.parameters == nil {
			return false
		}
	}
	for &parameter in type.parameters[:type.parameter_count] {
		parameter = wasm_read_value_type(reader) or_return
	}
	count := wasm_read_u32(reader) or_return
	if count > u32(max(u8)) {
		return false
	}
	type.return_count = u8(count)
	for i in 0 ..< count {
		result := wasm_read_value_type(reader) or_return
		if i == 0 {
			type.return_type = result
		}
	}
	return true
}

@(private = "file")
free_import :: proc "c" (value: rawptr) {
	import_ := (^Wasm_Import)(value)
	util.free(rawptr(import_.module))
	util.free(rawptr(import_.field))
	util.free(import_)
}

@(private = "file")
read_import :: proc "contextless" (reader: ^Wasm_Reader, import_: ^Wasm_Import) -> bool {
	import_.module, import_.module_length = wasm_read_text(reader) or_return
	import_.field, import_.field_length = wasm_read_text(reader) or_return
	kind := wasm_read_u7(reader) or_return
	import_.kind = Wasm_External_Kind(kind)
	switch import_.kind {
	case .Function:
		import_.function = wasm_read_u32(reader) or_return
	case .Table:
		import_.table.type = wasm_read_value_type(reader) or_return
		import_.table.limits = wasm_read_limits(reader) or_return
	case .Memory:
		import_.memory = wasm_read_limits(reader) or_return
	case .Global:
		import_.global.type = wasm_read_value_type(reader) or_return
		import_.global.mutable = wasm_read_flag(reader) or_return
	case:
		return false
	}
	return true
}

@(private = "file")
free_export :: proc "c" (value: rawptr) {
	util.free(rawptr((^Wasm_Export)(value).field))
	util.free(value)
}

@(private = "file")
read_export :: proc "contextless" (reader: ^Wasm_Reader, export: ^Wasm_Export) -> bool {
	export.field, export.field_length = wasm_read_text(reader) or_return
	kind := wasm_read_u7(reader) or_return
	export.kind = Wasm_External_Kind(kind)
	export.index = wasm_read_u32(reader) or_return
	return true
}

@(private = "file")
read_table :: proc "contextless" (reader: ^Wasm_Reader, table: ^Wasm_Table) -> bool {
	table.type = wasm_read_value_type(reader) or_return
	table.limits = wasm_read_limits(reader) or_return
	return true
}

@(private = "file")
read_memory :: proc "contextless" (reader: ^Wasm_Reader, memory: ^Wasm_Memory) -> bool {
	memory.limits = wasm_read_limits(reader) or_return
	return true
}

@(private = "file")
read_global :: proc "contextless" (reader: ^Wasm_Reader, global: ^Wasm_Global) -> bool {
	global.type = wasm_read_u7(reader) or_return
	global.mutable = wasm_read_flag(reader) or_return
	wasm_skip_expression(reader) or_return
	return true
}

@(private = "file")
free_code :: proc "c" (value: rawptr) {
	util.free((^Wasm_Code)(value).locals)
	util.free(value)
}

@(private = "file")
read_code :: proc "contextless" (reader: ^Wasm_Reader, code: ^Wasm_Code) -> bool {
	code.body_size = wasm_read_u32(reader) or_return
	body := reader.offset
	if u64(code.body_size) > reader.end - body {
		return false
	}
	code.local_count = wasm_read_u32(reader) or_return
	if code.local_count != 0 {
		// Every element has at least two bytes.
		if u64(code.local_count) > (reader.end - reader.offset) / 2 {
			return false
		}
		code.locals = new_zeroed_array(Wasm_Local, u64(code.local_count))
		if code.locals == nil {
			return false
		}
	}
	for &local in code.locals[:code.local_count] {
		local.count = wasm_read_u32(reader) or_return
		local.type = wasm_read_value_type(reader) or_return
	}
	end := body + u64(code.body_size)
	if reader.offset > end {
		return false
	}
	code.code = u32(reader.offset)
	code.length = u32(end - reader.offset)
	reader.offset = end
	return(
		code.length != 0 &&
		buffer_read(reader.buffer, end - 1, &code.last_byte) &&
		code.last_byte == WASM_END_OF_CODE \
	)
}

@(private = "file")
read_data :: proc "contextless" (reader: ^Wasm_Reader, data: ^Wasm_Data) -> bool {
	data.index = wasm_read_u32(reader) or_return
	data.offset_length = c.size_t(wasm_skip_expression(reader) or_return)
	data.size = wasm_read_u32(reader) or_return
	data.data = u32(reader.offset)
	reader.offset += u64(data.size)
	return true
}

@(private = "file")
load_start :: proc "contextless" (file: ^Wasm_File) -> ^Wasm_Start {
	section := find_section(file, .Start)
	if section == nil {
		return nil
	}
	reader := payload_reader(file, section)
	index, ok := wasm_read_u32(&reader)
	if !ok {
		log_error("wasm: failed to read start payload\n", "wasm")
		return nil
	}
	start := new_zeroed(Wasm_Start)
	if start != nil {
		start.index = index
	}
	return start
}

// Returns the offset of the start function, or 0 if there is none or if it is
// imported.
wasm_entrypoint :: proc "contextless" (file: ^Wasm_File) -> u32 {
	if file.entrypoint != 0 {
		return file.entrypoint
	}
	if file.start == nil {
		file.start = load_start(file)
	}
	if file.start == nil {
		return 0
	}
	// The imported functions have the first indices.
	index := file.start.index
	node := file.imports.head
	for value in next_value(&node) {
		if (^Wasm_Import)(value).kind == .Function {
			if index == 0 {
				return 0
			}
			index -= 1
		}
	}
	code := (^Wasm_Code)(util.rz_list_get_n(file.codes, index))
	return code.code if code != nil else 0
}

wasm_free :: proc "contextless" (file: ^Wasm_File) {
	if file == nil {
		return
	}
	util.rz_buf_free(file.buffer)
	util.rz_list_free(file.sections)
	util.rz_list_free(file.types)
	util.rz_list_free(file.imports)
	util.rz_list_free(file.exports)
	util.rz_list_free(file.tables)
	util.rz_list_free(file.memories)
	util.rz_list_free(file.globals)
	util.rz_list_free(file.codes)
	util.rz_list_free(file.datas)
	util.rz_list_free(file.names)
	util.free(file.start)
	util.free(file)
}

// Takes its own reference to the buffer. All lists except of the names are set.
// Returns nil if there is no memory, malformed parts are left out.
wasm_new :: proc "contextless" (buffer: ^util.Buffer, file_size: u64) -> ^Wasm_File {
	file := new_zeroed(Wasm_File)
	if file == nil {
		return nil
	}
	file.buffer = util.rz_buf_ref(buffer)
	file.size = c.size_t(u32(file_size))
	file.sections = load_sections(file)
	if file.sections == nil {
		wasm_free(file)
		return nil
	}
	file.types = load_elements(file, .Type, read_type, free_type)
	file.imports = load_elements(file, .Import, read_import, free_import)
	file.exports = load_elements(file, .Export, read_export, free_export)
	file.tables = load_elements(file, .Table, read_table, util.free)
	file.memories = load_elements(file, .Memory, read_memory, util.free)
	file.globals = load_elements(file, .Global, read_global, util.free)
	file.codes = load_elements(file, .Code, read_code, free_code)
	file.datas = load_elements(file, .Data, read_data, util.free)
	if file.types == nil ||
	   file.imports == nil ||
	   file.exports == nil ||
	   file.tables == nil ||
	   file.memories == nil ||
	   file.globals == nil ||
	   file.codes == nil ||
	   file.datas == nil {
		wasm_free(file)
		return nil
	}
	if section := find_section(file, .Custom, "name"); section != nil {
		file.names = wasm_load_names(payload_reader(file, section))
	} else {
		file.names = util.rz_list_new()
	}
	file.entrypoint = wasm_entrypoint(file)
	return file
}
