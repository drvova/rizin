// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The tables of the plugins mach0 and mach064. Their callbacks need a procedure
// with the C calling convention for each class.

@(private = "file", default_calling_convention = "c")
foreign _ {
	parse_classes :: proc(file: ^Bin_File, cache: rawptr) -> ^util.Pointer_Vector ---
	parse_classes_64 :: proc(file: ^Bin_File, cache: rawptr) -> ^util.Pointer_Vector ---
	rz_xnu_kernelcache_buf_is_kernelcache :: proc(buffer: ^util.Buffer) -> c.bool ---
}

@(private = "file")
read_magic :: proc "contextless" (buffer: ^util.Buffer) -> (magic: Mach0_Magic) {
	mach0_read_bytes(buffer, 0, ([^]u8)(&magic), size_of(magic))
	return
}

@(private = "file")
check_buffer_32 :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic := read_magic(buffer)
	return magic == .Mach_32 || magic == .Mach_32_Swapped
}

@(private = "file")
check_buffer_64 :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if util.rz_buf_size(buffer) <= size_of(Mach0_Magic) {
		return false
	}
	#partial switch read_magic(buffer) {
	case .Mach_64_Swapped:
		return true
	case .Mach_64:
		return !rz_xnu_kernelcache_buf_is_kernelcache(buffer)
	}
	return false
}

// The end of the last section in the file. It is 0 if the sections are loaded.
@(private = "file")
size_32 :: proc "c" (file: ^Bin_File) -> u64 {
	if file.o.sections != nil {
		return 0
	}
	file.o.sections = mach0_plugin_sections(u32, file)
	offset, length: u64
	for section in elements(file.o.sections, Bin_Section) {
		if section.paddr > offset {
			offset = section.paddr
			length = section.size
		}
	}
	return offset + length
}

@(private = "file")
create_32 :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	BASE :: 0x1000
	if !util.precondition(bin != nil && options != nil) {
		return nil
	}
	if options.bits == 64 {
		log_error("Please use mach064 instead of mach0\n", "mach0_create")
		return nil
	}
	type := Mach0_Cpu_Type.Arm if util.strstr(options.arch, "arm") != nil else .X86
	return mach0_create(u32, BASE, type, 3, code, code_length, data, data_length)
}

@(private = "file")
create_64 :: proc "c" (
	bin: ^Bin,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
	options: ^Bin_Arch_Options,
) -> ^util.Buffer {
	BASE :: 0x100001000
	return mach0_create(u64, BASE, .X86_64, 0x80000003, code, code_length, data, data_length)
}

@(private = "file")
get_sdb_32 :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return mach0_plugin_database(u32, file)
}

@(private = "file")
get_sdb_64 :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return mach0_plugin_database(u64, file)
}

@(private = "file")
load_buffer_32 :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return mach0_plugin_load(u32, file, object, buffer, sdb)
}

@(private = "file")
load_buffer_64 :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return mach0_plugin_load(u64, file, object, buffer, sdb)
}

@(private = "file")
destroy_32 :: proc "c" (file: ^Bin_File) {
	mach0_release((^Mach0_Object(u32))(file.o.bin_obj))
}

@(private = "file")
destroy_64 :: proc "c" (file: ^Bin_File) {
	mach0_release((^Mach0_Object(u64))(file.o.bin_obj))
}

@(private = "file")
baddr_32 :: proc "c" (file: ^Bin_File) -> u64 {
	return mach0_plugin_base(u32, file)
}

@(private = "file")
baddr_64 :: proc "c" (file: ^Bin_File) -> u64 {
	return mach0_plugin_base(u64, file)
}

@(private = "file")
binsym_32 :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return mach0_plugin_main(u32, file, symbol)
}

@(private = "file")
binsym_64 :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return mach0_plugin_main(u64, file, symbol)
}

@(private = "file")
signature_32 :: proc "c" (file: ^Bin_File, json: c.bool) -> cstring {
	return mach0_plugin_signature(u32, file, json)
}

@(private = "file")
signature_64 :: proc "c" (file: ^Bin_File, json: c.bool) -> cstring {
	return mach0_plugin_signature(u64, file, json)
}

@(private = "file")
info_32 :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return mach0_plugin_info(u32, file)
}

@(private = "file")
info_64 :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return mach0_plugin_info(u64, file)
}

@(private = "file")
structure_32 :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	return mach0_plugin_structure(u32, file)
}

@(private = "file")
structure_64 :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	return mach0_plugin_structure(u64, file)
}

@(private = "file")
virtual_files_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_virtual_files(u32, file)
}

@(private = "file")
virtual_files_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_virtual_files(u64, file)
}

@(private = "file")
maps_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_maps(u32, file)
}

@(private = "file")
maps_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_maps(u64, file)
}

@(private = "file")
entries_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_entries(u32, file)
}

@(private = "file")
entries_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_entries(u64, file)
}

@(private = "file")
sections_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_sections(u32, file)
}

@(private = "file")
sections_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_sections(u64, file)
}

@(private = "file")
symbols_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_symbols(u32, file)
}

@(private = "file")
symbols_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_symbols(u64, file)
}

@(private = "file")
imports_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_imports(u32, file)
}

@(private = "file")
imports_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_imports(u64, file)
}

@(private = "file")
fields_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_fields(u32, file)
}

@(private = "file")
fields_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_fields(u64, file)
}

@(private = "file")
libs_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_libraries(u32, file)
}

@(private = "file")
libs_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_libraries(u64, file)
}

@(private = "file")
relocs_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_relocs(u32, file)
}

@(private = "file")
relocs_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return mach0_plugin_relocs(u64, file)
}

@(private = "file")
classes_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return parse_classes(file, nil)
}

@(private = "file")
classes_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return parse_classes_64(file, nil)
}

@(export)
rz_bin_plugin_mach0: Bin_Plugin = {
	name                   = "mach0",
	desc                   = "Mach-O (Mach Object)",
	license                = "LGPL3",
	author                 = "pancake",
	get_sdb                = get_sdb_32,
	load_buffer            = load_buffer_32,
	destroy                = destroy_32,
	check_buffer           = check_buffer_32,
	baddr                  = baddr_32,
	binsym                 = binsym_32,
	entries                = entries_32,
	signature              = signature_32,
	virtual_files          = virtual_files_32,
	maps                   = maps_32,
	sections               = sections_32,
	symbols                = symbols_32,
	imports                = imports_32,
	info                   = info_32,
	size                   = size_32,
	bin_structure          = structure_32,
	fields                 = fields_32,
	libs                   = libs_32,
	relocs                 = relocs_32,
	create                 = create_32,
	classes                = classes_32,
	section_type_to_string = section_type_to_string,
	section_flag_to_rzlist = section_flag_to_rzlist,
}

@(export)
rz_bin_plugin_mach064: Bin_Plugin = {
	name                   = "mach064",
	desc                   = "Mach-O 64-bit",
	license                = "LGPL3",
	author                 = "nibble",
	get_sdb                = get_sdb_64,
	load_buffer            = load_buffer_64,
	destroy                = destroy_64,
	check_buffer           = check_buffer_64,
	baddr                  = baddr_64,
	binsym                 = binsym_64,
	entries                = entries_64,
	signature              = signature_64,
	virtual_files          = virtual_files_64,
	maps                   = maps_64,
	sections               = sections_64,
	symbols                = symbols_64,
	imports                = imports_64,
	info                   = info_64,
	bin_structure          = structure_64,
	fields                 = fields_64,
	libs                   = libs_64,
	relocs                 = relocs_64,
	create                 = create_64,
	classes                = classes_64,
	section_type_to_string = section_type_to_string_64,
	section_flag_to_rzlist = section_flag_to_rzlist_64,
}
