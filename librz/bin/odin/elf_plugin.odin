// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugins for ELF files, one for each class. Their functions only select the
// class of the object.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
is_loaded :: #force_no_inline proc "contextless" (file: ^Bin_File) -> bool {
	return util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil)
}

// Like is_loaded, without a failed precondition.
@(private = "file")
has_object :: proc "contextless" (file: ^Bin_File) -> bool {
	return file != nil && file.o != nil && file.o.bin_obj != nil
}

@(private = "file")
no_virtual_files :: proc "contextless" () -> ^util.Pointer_Vector {
	return util.rz_pvector_new(util.Pointer_Free(rz_bin_virtual_file_free))
}

// Callers can tell a missing object of the file from a missing file.
@(private = "file")
no_address :: proc "contextless" (file: ^Bin_File) -> u64 {
	return 0 if file != nil && file.o != nil else max(u64)
}

@(private = "file")
object_32 :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Elf32_Object {
	return (^Elf32_Object)(file.o.bin_obj)
}

@(private = "file")
object_64 :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Elf64_Object {
	return (^Elf64_Object)(file.o.bin_obj)
}

// The class of the file, or ELFCLASSNONE if it is no ELF file. Also used for the segments of MDT files.
@(export)
elf_check_buffer_aux :: proc "c" (buffer: ^util.Buffer) -> c.int {
	if !util.precondition(buffer != nil) {
		return ELFCLASSNONE
	}
	// The class is behind the magic number.
	header: [SELFMAG + 1]u8
	if util.rz_buf_read_at(buffer, 0, raw_data(header[:]), len(header)) < 0 || string(header[:SELFMAG]) != ELFMAG {
		return ELFCLASSNONE
	}
	return c.int(header[SELFMAG])
}

@(private = "file")
file_type :: proc "contextless" (type: u16) -> Bin_File_Type {
	switch type {
	case ET_REL:
		return .Rel
	case ET_CORE:
		return .Core
	}
	return .Default
}

@(private = "file")
get_sdb_32 :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return object_32(file).kv if is_loaded(file) else nil
}

@(private = "file")
load_buffer_32 :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(object != nil && buffer != nil) {
		return false
	}
	elf := elf_new(Elf32_Object, buffer, &object.opts)
	if elf != nil {
		object.bin_obj = elf
	}
	return elf != nil
}

@(private = "file")
destroy_32 :: proc "c" (file: ^Bin_File) {
	elf_free(object_32(file))
}

@(private = "file")
check_buffer_32 :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return elf_check_buffer_aux(buffer) == ELFCLASS32
}

@(private = "file")
baddr_32 :: proc "c" (file: ^Bin_File) -> u64 {
	return elf_base_address(object_32(file), &file.o.opts) if is_loaded(file) else no_address(file)
}

@(private = "file")
boffset_32 :: proc "c" (file: ^Bin_File) -> u64 {
	return elf_base_offset(object_32(file)) if is_loaded(file) else no_address(file)
}

@(private = "file")
binsym_32 :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return elf_new_special_address(object_32(file), symbol) if is_loaded(file) else nil
}

@(private = "file")
entries_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_entries(object_32(file)) if is_loaded(file) else nil
}

@(private = "file")
virtual_files_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_virtual_files(object_32(file), file) if has_object(file) else no_virtual_files()
}

@(private = "file")
maps_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_maps(object_32(file), file) if has_object(file) else nil
}

@(private = "file")
sections_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_sections(object_32(file), u64(file.size)) if has_object(file) else nil
}

@(private = "file")
symbols_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_symbols(object_32(file)) if is_loaded(file) else nil
}

@(private = "file")
imports_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_imports(object_32(file)) if is_loaded(file) else nil
}

@(private = "file")
info_32 :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return elf_new_info(object_32(file), file) if is_loaded(file) else nil
}

@(private = "file")
structure_32 :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	return elf_header_structure(object_32(file)) if is_loaded(file) else nil
}

@(private = "file")
fields_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_fields(object_32(file)) if is_loaded(file) else nil
}

@(private = "file")
size_32 :: proc "c" (file: ^Bin_File) -> u64 {
	return elf_file_size(object_32(file), file) if is_loaded(file) else 0
}

@(private = "file")
libs_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_libraries(object_32(file)) if is_loaded(file) else nil
}

@(private = "file")
relocs_32 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_relocs(object_32(file), file) if is_loaded(file) else nil
}

@(private = "file")
regstate_32 :: proc "c" (file: ^Bin_File) -> cstring {
	return elf_registers_text(object_32(file)) if is_loaded(file) else nil
}

@(private = "file")
get_file_type_32 :: proc "c" (file: ^Bin_File) -> Bin_File_Type {
	return file_type(object_32(file).ehdr.e_type) if is_loaded(file) else .Default
}

@(private = "file")
get_sdb_64 :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return object_64(file).kv if is_loaded(file) else nil
}

@(private = "file")
load_buffer_64 :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(object != nil && buffer != nil) {
		return false
	}
	elf := elf_new(Elf64_Object, buffer, &object.opts)
	if elf != nil {
		object.bin_obj = elf
	}
	return elf != nil
}

@(private = "file")
destroy_64 :: proc "c" (file: ^Bin_File) {
	elf_free(object_64(file))
}

@(private = "file")
check_buffer_64 :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return elf_check_buffer_aux(buffer) == ELFCLASS64
}

@(private = "file")
baddr_64 :: proc "c" (file: ^Bin_File) -> u64 {
	return elf_base_address(object_64(file), &file.o.opts) if is_loaded(file) else no_address(file)
}

@(private = "file")
boffset_64 :: proc "c" (file: ^Bin_File) -> u64 {
	return elf_base_offset(object_64(file)) if is_loaded(file) else no_address(file)
}

@(private = "file")
binsym_64 :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	return elf_new_special_address(object_64(file), symbol) if is_loaded(file) else nil
}

@(private = "file")
entries_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_entries(object_64(file)) if is_loaded(file) else nil
}

@(private = "file")
virtual_files_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_virtual_files(object_64(file), file) if has_object(file) else no_virtual_files()
}

@(private = "file")
maps_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_maps(object_64(file), file) if has_object(file) else nil
}

@(private = "file")
sections_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_sections(object_64(file), u64(file.size)) if has_object(file) else nil
}

@(private = "file")
symbols_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_symbols(object_64(file)) if is_loaded(file) else nil
}

@(private = "file")
imports_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_imports(object_64(file)) if is_loaded(file) else nil
}

@(private = "file")
info_64 :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return elf_new_info(object_64(file), file) if is_loaded(file) else nil
}

@(private = "file")
structure_64 :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	return elf_header_structure(object_64(file)) if is_loaded(file) else nil
}

@(private = "file")
fields_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_fields(object_64(file)) if is_loaded(file) else nil
}

@(private = "file")
size_64 :: proc "c" (file: ^Bin_File) -> u64 {
	return elf_file_size(object_64(file), file) if is_loaded(file) else 0
}

@(private = "file")
libs_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_libraries(object_64(file)) if is_loaded(file) else nil
}

@(private = "file")
relocs_64 :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return elf_new_relocs(object_64(file), file) if is_loaded(file) else nil
}

@(private = "file")
regstate_64 :: proc "c" (file: ^Bin_File) -> cstring {
	return elf_registers_text(object_64(file)) if is_loaded(file) else nil
}

@(private = "file")
get_file_type_64 :: proc "c" (file: ^Bin_File) -> Bin_File_Type {
	return file_type(object_64(file).ehdr.e_type) if is_loaded(file) else .Default
}

// The address after the file was moved.
@(private = "file")
get_vaddr_64 :: proc "c" (file: ^Bin_File, baddr, paddr, vaddr: u64) -> u64 {
	object := object_64(file)
	return object.baddr - object.boffset + vaddr
}

// Used for the segments of MDT files.
@(export)
elf_structure :: proc "c" (object: ^Elf32_Object) -> ^util.Structured_Data {
	return elf_header_structure(object) if util.precondition(object != nil) else nil
}

@(export)
rz_bin_plugin_elf: Bin_Plugin = {
	name                   = "elf",
	desc                   = "ELF (Executable and Linkable Format)",
	author                 = "nibble",
	license                = "LGPL3",
	get_sdb                = get_sdb_32,
	load_buffer            = load_buffer_32,
	size                   = size_32,
	destroy                = destroy_32,
	check_buffer           = check_buffer_32,
	baddr                  = baddr_32,
	boffset                = boffset_32,
	virtual_files          = virtual_files_32,
	maps                   = maps_32,
	binsym                 = binsym_32,
	entries                = entries_32,
	sections               = sections_32,
	symbols                = symbols_32,
	imports                = imports_32,
	info                   = info_32,
	bin_structure          = structure_32,
	fields                 = fields_32,
	libs                   = libs_32,
	relocs                 = relocs_32,
	section_type_to_string = elf_section_type_text,
	section_flag_to_rzlist = elf_section_flag_names,
	create                 = elf_create_32,
	regstate               = regstate_32,
	file_type              = get_file_type_32,
}

@(export)
rz_bin_plugin_elf64: Bin_Plugin = {
	name                   = "elf64",
	desc                   = "ELF64 (64-bit Executable and Linkable Format)",
	author                 = "nibble",
	license                = "LGPL3",
	get_sdb                = get_sdb_64,
	load_buffer            = load_buffer_64,
	size                   = size_64,
	destroy                = destroy_64,
	check_buffer           = check_buffer_64,
	baddr                  = baddr_64,
	boffset                = boffset_64,
	virtual_files          = virtual_files_64,
	maps                   = maps_64,
	binsym                 = binsym_64,
	entries                = entries_64,
	sections               = sections_64,
	symbols                = symbols_64,
	imports                = imports_64,
	info                   = info_64,
	bin_structure          = structure_64,
	fields                 = fields_64,
	libs                   = libs_64,
	relocs                 = relocs_64,
	get_vaddr              = get_vaddr_64,
	section_type_to_string = elf_section_type_text,
	section_flag_to_rzlist = elf_section_flag_names,
	create                 = elf_create_64,
	regstate               = regstate_64,
	file_type              = get_file_type_64,
}

// The files of the Cyber Grand Challenge only differ in the magic number.
@(export)
rz_bin_plugin_cgc: Bin_Plugin = {
	name                   = "cgc",
	desc                   = "CGC (Cyber Grand Challenge)",
	author                 = "ret2libc",
	license                = "LGPL3",
	get_sdb                = get_sdb_32,
	load_buffer            = load_buffer_32,
	size                   = size_32,
	destroy                = destroy_32,
	check_buffer           = elf_is_cgc,
	baddr                  = baddr_32,
	boffset                = boffset_32,
	virtual_files          = virtual_files_32,
	maps                   = maps_32,
	binsym                 = binsym_32,
	entries                = entries_32,
	sections               = sections_32,
	symbols                = symbols_32,
	imports                = imports_32,
	info                   = info_32,
	bin_structure          = structure_32,
	fields                 = fields_32,
	libs                   = libs_32,
	relocs                 = relocs_32,
	section_type_to_string = elf_section_type_text,
	section_flag_to_rzlist = elf_section_flag_names,
	create                 = elf_create_cgc,
	regstate               = regstate_32,
	file_type              = get_file_type_32,
}
