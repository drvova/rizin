// SPDX-FileCopyrightText: 2026 Farhan-25 <shadowfinder1799@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The Preferred Executable Format of Mac OS, see chapter 8 in
// https://developer.apple.com/library/archive/documentation/mac/pdf/MacOS_RT_Architectures.pdf
// All numbers in a file are big endian. The types mirror pef.h.

PEF_ARCH_PPC :: 0x70777063 // pwpc
PEF_ARCH_M68K :: 0x6d36386b // m68k

// Mirrors PefHeader.
Pef_Header :: struct {
	magic1:             [4]u8,
	magic2:             [4]u8,
	// PEF_ARCH_*
	arch:               u32,
	format_version:     u32,
	timestamp:          u32,
	old_def_version:    u32,
	old_imp_version:    u32,
	current_version:    u32,
	section_count:      u16,
	// The sections which are needed at runtime.
	inst_section_count: u16,
	reserved:           u32,
}
#assert(size_of(Pef_Header) == 40)

// Mirrors PEFSectionKind. The other kinds are reserved.
Pef_Section_Kind :: enum u8 {
	Executable_Readonly  = 0,
	Unpacked_Data        = 1,
	// The data is compressed.
	Pattern_Data         = 2,
	Constant             = 3,
	Loader               = 4,
	Executable_Readwrite = 6,
}

// Mirrors PEFShareKind.
Pef_Share_Kind :: enum u8 {
	Process   = 1,
	Global    = 4,
	// Global and only writable by privileged code.
	Protected = 5,
}

// Mirrors PefSectionHeader.
Pef_Section :: struct {
	// In the table of strings of the loader, max(u32) if there is none.
	name_offset:      u32,
	default_address:  u32,
	// In memory, the part after unpacked_size is 0.
	total_size:       u32,
	unpacked_size:    u32,
	// In the file.
	packed_size:      u32,
	container_offset: u32,
	kind:             Pef_Section_Kind,
	share:            Pef_Share_Kind,
	// As a power of 2.
	alignment:        u8,
	reserved:         u8,
}
#assert(size_of(Pef_Section) == 28)

// Mirrors PEFLoaderSectionHeader. A symbol has the index of a section, or -1 if it
// does not exist, and the offset in the section.
Pef_Loader_Header :: struct {
	main_symbol_index:     i32,
	main_symbol_offset:    u32,
	init_symbol_index:     i32,
	init_symbol_offset:    u32,
	term_symbol_index:     i32,
	term_symbol_offset:    u32,
	imported_lib_count:    u32,
	imported_symbol_count: u32,
	rel_section_count:     u32,
	rel_commands_offset:   u32,
	string_table_offset:   u32,
	export_hash_offset:    u32,
	export_hash_power:     u32,
	exported_symbol_count: u32,
}
#assert(size_of(Pef_Loader_Header) == 56)

// Mirrors PEFLoaderImportLibrary.
Pef_Import_Library :: struct {
	name_offset:           u32,
	old_imp_version:       u32,
	current_version:       u32,
	imported_symbol_count: u32,
	start_index:           u32,
	options:               u8,
	reserved1:             u8,
	reserved2:             u16,
}
#assert(size_of(Pef_Import_Library) == 24)

// The flags, the type and the offset of the name of a symbol. Mirrors
// PEFLoaderImportSymbol.
Pef_Packed_Symbol :: bit_field u32 {
	name_offset: u32 | 24,
	type:        u8  | 4,
	flags:       u8  | 4,
}

// Mirrors PEFLoaderExportSymbol.
Pef_Export_Symbol :: struct {
	symbol:        Pef_Packed_Symbol,
	value:         u32,
	section_index: u16,
	reserved:      u16,
}
#assert(size_of(Pef_Export_Symbol) == 12)

// Mirrors Loader_Section.
Pef_Loader :: struct {
	header:              Pef_Loader_Header,
	libraries:           util.Vector, // Pef_Import_Library
	import_symbols:      util.Vector, // Pef_Packed_Symbol
	reloc_headers:       util.Vector,
	export_hash_entries: util.Vector,
	export_hash_keys:    util.Vector,
	export_symbols:      util.Vector, // Pef_Export_Symbol
	string_table_offset: u32,
	string_table_size:   u32,
	string_table:        [^]u8,
	reloc_data:          [^]u8,
	reloc_data_size:     u32,
}

// Mirrors PefContainer. The content of the loader section is not read yet, so it is
// empty.
Pef_Container :: struct {
	header:   Pef_Header,
	sections: util.Vector, // Pef_Section
	loader:   Pef_Loader,
}
#assert(offset_of(Pef_Container, loader) == 96)
#assert(offset_of(Pef_Loader, libraries) == 56)
#assert(offset_of(Pef_Loader, export_symbols) == 336)
#assert(size_of(Pef_Container) == 520)

pef_check_buffer :: proc "contextless" (buffer: ^util.Buffer) -> bool {
	if buffer == nil || util.rz_buf_size(buffer) < size_of(Pef_Header) {
		return false
	}
	cursor := Loader_Cursor {
		buffer     = buffer,
		big_endian = true,
	}
	magic1, magic2: [4]u8
	arch: u32
	loader_read(&cursor, &magic1) or_return
	loader_read(&cursor, &magic2) or_return
	loader_read(&cursor, &arch) or_return
	if magic1 != "Joy!" || magic2 != "peff" {
		return false
	}
	return arch == PEF_ARCH_PPC || arch == PEF_ARCH_M68K
}

@(private = "file")
read_header :: proc "contextless" (cursor: ^Loader_Cursor, header: ^Pef_Header) -> bool {
	loader_read(cursor, &header.magic1) or_return
	loader_read(cursor, &header.magic2) or_return
	loader_read_words(
		cursor,
		&header.arch,
		&header.format_version,
		&header.timestamp,
		&header.old_def_version,
		&header.old_imp_version,
		&header.current_version,
	) or_return
	loader_read(cursor, &header.section_count) or_return
	loader_read(cursor, &header.inst_section_count) or_return
	return loader_read(cursor, &header.reserved)
}

@(private = "file")
read_section :: proc "contextless" (cursor: ^Loader_Cursor) -> (section: Pef_Section, ok: bool) {
	loader_read_words(
		cursor,
		&section.name_offset,
		&section.default_address,
		&section.total_size,
		&section.unpacked_size,
		&section.packed_size,
		&section.container_offset,
	) or_return
	loader_read(cursor, (^u8)(&section.kind)) or_return
	loader_read(cursor, (^u8)(&section.share)) or_return
	loader_read(cursor, &section.alignment) or_return
	loader_read(cursor, &section.reserved) or_return
	return section, true
}

@(private = "file")
read_container :: proc "contextless" (buffer: ^util.Buffer, container: ^Pef_Container) -> bool {
	cursor := Loader_Cursor {
		buffer     = buffer,
		big_endian = true,
	}
	read_header(&cursor, &container.header) or_return
	count := container.header.section_count
	if cursor.offset + u64(count) * size_of(Pef_Section) > util.rz_buf_size(buffer) {
		return false
	}
	for _ in 0 ..< count {
		section := read_section(&cursor) or_return
		util.rz_vector_push(&container.sections, &section)
	}
	return true
}

// Load a file. The result has to be released with pef_free(). Returns nil if a header
// is not in the file.
pef_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Pef_Container {
	if !pef_check_buffer(buffer) {
		return nil
	}
	container := new_zeroed(Pef_Container)
	if container == nil {
		return nil
	}
	util.rz_vector_init(&container.sections, size_of(Pef_Section), nil, nil)
	loader := &container.loader
	util.rz_vector_init(&loader.libraries, size_of(Pef_Import_Library), nil, nil)
	util.rz_vector_init(&loader.import_symbols, size_of(Pef_Packed_Symbol), nil, nil)
	util.rz_vector_init(&loader.export_symbols, size_of(Pef_Export_Symbol), nil, nil)
	loader.header.main_symbol_index = -1
	loader.header.init_symbol_index = -1
	loader.header.term_symbol_index = -1
	if !read_container(buffer, container) {
		pef_free(container)
		return nil
	}
	return container
}

pef_free :: proc "contextless" (container: ^Pef_Container) {
	if container == nil {
		return
	}
	util.rz_vector_fini(&container.sections)
	util.rz_vector_fini(&container.loader.libraries)
	util.rz_vector_fini(&container.loader.import_symbols)
	util.rz_vector_fini(&container.loader.export_symbols)
	util.free(container)
}

pef_sections :: #force_inline proc "contextless" (container: ^Pef_Container) -> []Pef_Section {
	return vector_elements(&container.sections, Pef_Section)
}
