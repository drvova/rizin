// SPDX-FileCopyrightText: 2026 Farhan-25 <shadowfinder1799@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Returns the container of a loaded file, otherwise nil with a message.
@(private = "file")
container_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Pef_Container {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	return (^Pef_Container)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return c.bool(pef_check_buffer(buffer))
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil) {
		return false
	}
	container := pef_new(buffer)
	if container == nil {
		return false
	}
	object.bin_obj = container
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	pef_free((^Pef_Container)(file.o.bin_obj))
	file.o.bin_obj = nil
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	container := container_of(file)
	if container == nil {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	is_ppc := container.header.arch == PEF_ARCH_PPC
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("Executable")
	result.bclass = util.rz_str_dup("PEF")
	result.rclass = util.rz_str_dup("pef")
	result.os = util.rz_str_dup("Mac OS")
	result.arch = util.rz_str_dup("ppc" if is_ppc else "m68k")
	result.machine = util.rz_str_dup("PowerPC" if is_ppc else "Motorola 68000")
	result.bits = 32
	result.big_endian = true
	result.has_va = true
	return result
}

// Returns the name and the permissions of a section. The name is nil if the kind does
// not have one.
@(private = "file")
describe_kind :: proc "contextless" (kind: Pef_Section_Kind) -> (name: cstring, perm: u32) {
	#partial switch kind {
	case .Executable_Readonly:
		return ".text", io.PERM_RX
	case .Executable_Readwrite:
		return nil, io.PERM_RWX
	case .Unpacked_Data:
		return ".data", io.PERM_RW
	case .Constant:
		return ".rodata", io.PERM_R
	case .Loader:
		return ".loader", io.PERM_R
	}
	return nil, io.PERM_R
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	container := container_of(file)
	if container == nil {
		return nil
	}
	result := loader_new_sections()
	if result == nil {
		return nil
	}
	for section, i in pef_sections(container) {
		name, perm := describe_kind(section.kind)
		numbered: [32]u8
		if name == nil {
			util.snprintf(&numbered[0], size_of(numbered), "section_%u", c.uint(i))
			name = cstring(&numbered[0])
		}
		loader_add_section(
			result,
			name,
			u64(section.container_offset),
			u64(section.default_address),
			u64(section.packed_size),
			u64(section.total_size),
			perm,
		)
	}
	return result
}

// The first section with code, or nil.
@(private = "file")
find_code :: proc "contextless" (container: ^Pef_Container) -> ^Pef_Section {
	for &section in pef_sections(container) {
		if section.kind == .Executable_Readonly {
			return &section
		}
	}
	return nil
}

// The entry is in the loader section, which is not read yet. Use the start of the code.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	container := container_of(file)
	if container == nil {
		return nil
	}
	code := find_code(container)
	if code == nil {
		return util.rz_pvector_new(util.free)
	}
	return loader_new_entry(u64(code.container_offset), u64(code.default_address))
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	container := container_of(file)
	if container == nil {
		return 0
	}
	code := find_code(container)
	return u64(code.default_address) if code != nil else 0
}

@(private = "file")
section_kind_name :: proc "contextless" (kind: Pef_Section_Kind) -> cstring {
	switch kind {
	case .Executable_Readonly:
		return "executable_readonly"
	case .Unpacked_Data:
		return "unpacked_data"
	case .Pattern_Data:
		return "pattern_data"
	case .Constant:
		return "constant"
	case .Loader:
		return "loader"
	case .Executable_Readwrite:
		return "executable_readwrite"
	}
	return "reserved"
}

@(private = "file")
share_kind_name :: proc "contextless" (kind: Pef_Share_Kind) -> cstring {
	switch kind {
	case .Process:
		return "process"
	case .Global:
		return "global"
	case .Protected:
		return "protected"
	}
	return "unknown"
}

@(private = "file")
add_header :: proc "contextless" (root: ^util.Structured_Data, header: ^Pef_Header) {
	node := util.rz_structured_data_map_add_map(root, "header")
	if node == nil {
		return
	}
	loader_add_bytes(node, "magic1", &header.magic1)
	loader_add_bytes(node, "magic2", &header.magic2)
	loader_add_number(node, "arch_raw", u64(header.arch), .Decimal)
	loader_add_number(node, "format_version", u64(header.format_version), .Decimal)
	loader_add_number(node, "timestamp", u64(header.timestamp), .Decimal)
	loader_add_number(node, "old_def_version", u64(header.old_def_version), .Decimal)
	loader_add_number(node, "old_imp_version", u64(header.old_imp_version), .Decimal)
	loader_add_number(node, "current_version", u64(header.current_version), .Decimal)
	loader_add_number(node, "section_count", u64(header.section_count), .Decimal)
	loader_add_number(node, "inst_section_count", u64(header.inst_section_count), .Decimal)
}

@(private = "file")
add_sections :: proc "contextless" (root: ^util.Structured_Data, sections: []Pef_Section) {
	array := util.rz_structured_data_map_add_array(root, "sections")
	if array == nil {
		return
	}
	for section in sections {
		node := util.rz_structured_data_array_add_map(array)
		if node == nil {
			return
		}
		loader_add_number(node, "name_offset", u64(section.name_offset), .Hexadecimal)
		loader_add_number(node, "default_address", u64(section.default_address), .Hexadecimal)
		loader_add_number(node, "total_size", u64(section.total_size), .Decimal)
		loader_add_number(node, "unpacked_size", u64(section.unpacked_size), .Decimal)
		loader_add_number(node, "packed_size", u64(section.packed_size), .Decimal)
		loader_add_number(node, "container_offset", u64(section.container_offset), .Hexadecimal)
		loader_add_number(node, "section_kind", u64(section.kind), .Hexadecimal)
		util.rz_structured_data_map_add_string(node, "section_kind_name", section_kind_name(section.kind))
		loader_add_number(node, "share_kind", u64(section.share), .Hexadecimal)
		util.rz_structured_data_map_add_string(node, "share_kind_name", share_kind_name(section.share))
		loader_add_number(node, "alignment_power", u64(section.alignment), .Decimal)
	}
}

@(private = "file")
add_loader_header :: proc "contextless" (root: ^util.Structured_Data, header: ^Pef_Loader_Header) {
	node := util.rz_structured_data_map_add_map(root, "header")
	if node == nil {
		return
	}
	// The indices are shown like the other numbers, so -1 is the highest one.
	loader_add_number(node, "main_symbol_index", u64(header.main_symbol_index), .Decimal)
	loader_add_number(node, "main_symbol_offset", u64(header.main_symbol_offset), .Hexadecimal)
	loader_add_number(node, "init_symbol_index", u64(header.init_symbol_index), .Decimal)
	loader_add_number(node, "init_symbol_offset", u64(header.init_symbol_offset), .Hexadecimal)
	loader_add_number(node, "term_symbol_index", u64(header.term_symbol_index), .Decimal)
	loader_add_number(node, "term_symbol_offset", u64(header.term_symbol_offset), .Hexadecimal)
	loader_add_number(node, "imported_lib_count", u64(header.imported_lib_count), .Decimal)
	loader_add_number(node, "imported_symbol_count", u64(header.imported_symbol_count), .Decimal)
	loader_add_number(node, "rel_section_count", u64(header.rel_section_count), .Decimal)
	loader_add_number(node, "rel_commands_offset", u64(header.rel_commands_offset), .Hexadecimal)
	loader_add_number(node, "string_table_offset", u64(header.string_table_offset), .Hexadecimal)
	loader_add_number(node, "export_hash_offset", u64(header.export_hash_offset), .Hexadecimal)
	loader_add_number(node, "export_hash_power", u64(header.export_hash_power), .Decimal)
	loader_add_number(node, "exported_symbol_count", u64(header.exported_symbol_count), .Decimal)
}

@(private = "file")
add_import_libraries :: proc "contextless" (root: ^util.Structured_Data, libraries: []Pef_Import_Library) {
	array := util.rz_structured_data_map_add_array(root, "import_libraries")
	if array == nil {
		return
	}
	for library in libraries {
		node := util.rz_structured_data_array_add_map(array)
		if node == nil {
			return
		}
		loader_add_number(node, "name_offset", u64(library.name_offset), .Hexadecimal)
		loader_add_number(node, "old_imp_version", u64(library.old_imp_version), .Decimal)
		loader_add_number(node, "current_version", u64(library.current_version), .Decimal)
		loader_add_number(node, "imported_symbol_count", u64(library.imported_symbol_count), .Decimal)
		loader_add_number(node, "start_index", u64(library.start_index), .Decimal)
		loader_add_number(node, "options", u64(library.options), .Decimal)
	}
}

@(private = "file")
add_packed_symbol :: proc "contextless" (node: ^util.Structured_Data, symbol: Pef_Packed_Symbol) {
	loader_add_number(node, "raw", u64(u32(symbol)), .Decimal)
	loader_add_number(node, "flags", u64(symbol.flags), .Decimal)
	loader_add_number(node, "type", u64(symbol.type), .Decimal)
	loader_add_number(node, "name_offset", u64(symbol.name_offset), .Hexadecimal)
}

@(private = "file")
add_import_symbols :: proc "contextless" (root: ^util.Structured_Data, symbols: []Pef_Packed_Symbol) {
	array := util.rz_structured_data_map_add_array(root, "import_symbols")
	if array == nil {
		return
	}
	for symbol in symbols {
		node := util.rz_structured_data_array_add_map(array)
		if node == nil {
			return
		}
		add_packed_symbol(node, symbol)
	}
}

@(private = "file")
add_export_symbols :: proc "contextless" (root: ^util.Structured_Data, symbols: []Pef_Export_Symbol) {
	array := util.rz_structured_data_map_add_array(root, "export_symbols")
	if array == nil {
		return
	}
	for symbol in symbols {
		node := util.rz_structured_data_array_add_map(array)
		if node == nil {
			return
		}
		add_packed_symbol(node, symbol.symbol)
		loader_add_number(node, "value", u64(symbol.value), .Hexadecimal)
		loader_add_number(node, "section_index", u64(symbol.section_index), .Decimal)
	}
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	container := container_of(file)
	if container == nil {
		return nil
	}
	result, root := loader_new_structure("pef")
	if result == nil {
		return nil
	}
	add_header(root, &container.header)
	add_sections(root, pef_sections(container))
	node := util.rz_structured_data_map_add_map(root, "loader")
	if node == nil {
		util.rz_structured_data_free(result)
		return nil
	}
	loader := &container.loader
	add_loader_header(node, &loader.header)
	add_import_libraries(node, vector_elements(&loader.libraries, Pef_Import_Library))
	add_import_symbols(node, vector_elements(&loader.import_symbols, Pef_Packed_Symbol))
	add_export_symbols(node, vector_elements(&loader.export_symbols, Pef_Export_Symbol))
	return result
}

@(export)
rz_bin_plugin_pef: Bin_Plugin = {
	name          = "pef",
	desc          = "Preferred Executable Format",
	license       = "LGPL3",
	author        = "farhan-25",
	check_buffer  = check_buffer,
	load_buffer   = load_buffer,
	destroy       = destroy,
	entries       = entries,
	sections      = sections,
	maps          = rz_bin_maps_of_file_sections,
	info          = info,
	baddr         = baddr,
	bin_structure = structure,
}
